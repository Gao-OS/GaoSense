defmodule GaoSense.Configd.WanAddress do
  @moduledoc """
  Reconcile a delegation across one to four dedicated LANs. Stage only
  verified /64 aliases. A failed DAD or service deployment compensates
  newly created aliases before any predecessor can be deprecated.
  """
  alias GaoSense.Configd.{ChangeAudit, WanJournal}
  alias GaoSense.Configd.NetworkAdapter.{IPv6, Probe}

  @horizon 300
  @ifconfig "/sbin/ifconfig"

  def sync(s, wanted) do
    journal = WanJournal.read(s)

    if is_nil(wanted) do
      drain(s, WanJournal.entries(journal))
    else
      old = recover(s, journal)
      apply_lease(s, old, wanted)
    end
  catch
    :throw, reason -> {:error, reason}
    _, _ -> {:error, :wan_conflict}
  end

  # Retry a partially failed revocation even if the next solicitation
  # cannot reach the server or authorization has since been withdrawn.
  def retry_drain(s) do
    case WanJournal.read(s) do
      {"draining", rows, [], []} ->
        case drain(s, rows) do
          {:ok, nil} -> :ok
          {:error, reason} -> {:revoked, reason}
        end

      _ ->
        :ok
    end
  catch
    :throw, reason -> {:error, reason}
    _, _ -> {:error, :wan_conflict}
  end

  @doc false
  def entries(s) do
    {:ok, WanJournal.entries(WanJournal.read(s))}
  catch
    _, _ -> {:error, :storage}
  end

  defp stop_services(s) do
    disabled = Map.merge(s, %{services_enabled: false, current?: fn -> true end})
    disabled.services.(disabled, [], [])
  catch
    _, _ -> {:error, :unconfirmed}
  end

  # An explicit withdrawal cannot be delayed by a service failure. Keep
  # the journal if cleanup of any independently owned alias is uncertain.
  defp drain(s, rows) do
    # Keep a revocation marker through any partial removal. If a write
    # fails, the original journal still records every candidate address.
    if rows != [] do
      try do
        WanJournal.draining(s, rows)
      catch
        :storage -> :ok
      end
    end

    result = stop_services(s)
    remove_all(s, rows)

    with :ok <- result do
      if rows != [], do: WanJournal.settle(s, [])
      {:ok, nil}
    end
  end

  defp recover(s, {"ready", rows, [], []}) do
    live = present(s, rows)
    if live != rows, do: WanJournal.settle(s, live)
    live
  end

  defp recover(s, {"draining", rows, [], []}) do
    case drain(s, rows) do
      {:ok, nil} -> []
      {:error, reason} -> throw(reason)
    end
  end

  defp recover(s, {phase, before, active, _}) when phase in ["staging", "restoring"],
    do: rollback(s, before, active)

  # A crash while synchronizing services leaves their publication
  # uncertain. Quiesce the private service group before undoing its LANs.
  defp recover(s, {"serving", before, active, []}) do
    if stop_services(s) != :ok, do: throw(:recovery_required)
    rollback(s, before, active)
  end

  defp recover(s, {"published", before, active, retired}) do
    finish(s, before, active, retired)
  end

  defp rollback(s, before, active) do
    {new, renewed} =
      Enum.split_with(active, fn row -> not Enum.any?(before, &same?(&1, row)) end)

    remove_all(s, Enum.reverse(new))
    # A renewal can shorten one lifetime while extending the other.
    # Compensate only extensions. Persist the intersection before touching
    # any port, so all three possible outcomes remain attributable.
    bounded =
      for row <- renewed, old = Enum.find(before, &same?(&1, row)), old != row do
        %{
          row
          | "expires" => min(row["expires"], old["expires"]),
            "preferred" => min(row["preferred"], old["preferred"])
        }
      end

    # A previously published advertisement may now outlive a shorter
    # renewal. A later successful check can publish the shorter timers.
    shortened = Enum.any?(bounded, &(&1 not in before))
    stopped = if shortened, do: stop_services(s), else: :ok
    if bounded != [], do: WanJournal.save(s, "restoring", before, active, bounded)

    for row <- bounded do
      candidates = Enum.filter(renewed ++ before, &same?(&1, row))

      case present(s, [row | candidates]) do
        [current] when current != row ->
          if row["expires"] <= s.clock.(), do: remove(s, current), else: install(s, row, :restore)

        _ ->
          :ok
      end
    end

    live = present(s, bounded ++ renewed ++ before)
    if stopped != :ok, do: throw(:recovery_required)
    WanJournal.settle(s, live)
    live
  end

  defp remove_all(s, rows) do
    errors =
      for {_, candidates} <- Enum.group_by(rows, & &1["address"]) do
        try do
          Enum.each(present(s, candidates), &remove(s, &1))
          :ok
        catch
          _, _ -> :error
        end
      end

    if :error in errors, do: throw(:wan_conflict)
  end

  defp same?(left, right), do: left["dev"] == right["dev"] and left["address"] == right["address"]

  defp apply_lease(s, before, lease) do
    now = s.clock.()
    expiry = min(lease.expires, now + @horizon)
    preferred = min(lease.preferred, expiry)
    true = expiry > now + 5 and preferred >= now

    rows =
      for target <- lease.targets do
        next = %{
          "dev" => target.lan,
          "mac" => target.mac,
          "address" => target.address,
          "preferred" => preferred,
          "expires" => expiry
        }

        previous = Enum.find(before, &same?(&1, next))
        if reusable?(previous, next, now, s.services_enabled), do: previous, else: next
      end

    # Port reassignments and MAC changes require an explicit drain.
    true =
      Enum.all?(before, fn old ->
        Enum.any?(rows, &(&1["dev"] == old["dev"] and &1["mac"] == old["mac"]))
      end)

    true =
      Enum.all?(rows, fn row ->
        Enum.all?(before, &(&1["address"] != row["address"] or same?(&1, row)))
      end)

    retired = retirement(before, rows, lease.grace, now)
    changed = rows ++ retired != before
    stage(s, before, rows, retired, changed)
    live = if changed, do: finish(s, before, rows, retired), else: before

    unless Enum.all?(rows, &(&1 in live and &1["preferred"] > s.clock.())) do
      if stop_services(s) != :ok, do: throw(:recovery_required)
      throw(:unconfirmed)
    end

    {:ok, rows, Enum.filter(retired, &(&1 in live))}
  end

  defp reusable?(nil, _, _, _), do: false

  defp reusable?(old, next, now, services) do
    minimum = if services, do: 40, else: 30

    old["expires"] <= next["expires"] and old["preferred"] <= next["preferred"] and
      (old == next or
         (old["expires"] - now > div(@horizon, 2) and old["preferred"] - now > minimum))
  end

  defp retirement(_, _, 0, _), do: []

  defp retirement(before, rows, grace, now) do
    for row <- rows,
        prior = Enum.filter(before, &(&1["dev"] == row["dev"] and not same?(&1, row))),
        old = Enum.max_by(prior, & &1["preferred"], fn -> nil end),
        old != nil,
        old["expires"] > now do
      %{
        old
        | "preferred" => min(now, old["preferred"]),
          "expires" => min(now + grace, old["expires"])
      }
    end
  end

  defp stage(s, before, rows, retired, changed) do
    Enum.reduce(rows, [], fn row, done ->
      old = Enum.find(before, &same?(&1, row))

      if row != old do
        true = IPv6.dad?(row["dev"], s.run)
        if is_nil(old), do: check_routes(s, IPv6.network(row["address"] <> "/64"))
        true = s.current?.()
        preflight(probe(s), row, before, old, s.clock.())
        WanJournal.save(s, "staging", before, done ++ [row])
        install(s, row, :preferred)
      end

      done ++ [row]
    end)

    # Validate every port again after the last DAD completed. No service
    # can see a partial allocation or an externally replaced first LAN.
    true = s.current?.()

    all = probe(s)
    now = s.clock.()

    for row <- rows do
      preflight(all, row, rows ++ before, row, now)
      true = row["preferred"] > now and row["expires"] > now + 5
    end

    for old <- before, not Enum.any?(rows, &same?(&1, old)) do
      [{^old, flags}] = match_live(all, [old], now)
      true = flags in [[], ["deprecated"]]
    end

    if changed, do: WanJournal.save(s, "serving", before, rows)

    result =
      try do
        if s.services_enabled,
          do: s.services.(s, rows, retired),
          else: s.services.(s, [], [])
      catch
        _, _ -> {:error, :recovery_required}
      end

    case result do
      :ok ->
        :ok

      {:error, reason} ->
        if reason == :recovery_required and stop_services(s) != :ok,
          do: throw(:recovery_required)

        if changed, do: WanJournal.save(s, "staging", before, rows)
        throw(reason)
    end
  catch
    kind, error ->
      case WanJournal.read(s) do
        {"staging", ^before, active, []} -> rollback(s, before, active)
        _ -> :ok
      end

      :erlang.raise(kind, error, __STACKTRACE__)
  end

  defp preflight(all, row, before, current, now) do
    dev = row["dev"]
    {:ok, nic} = Probe.ethernet(all, dev)
    true = nic.mac == row["mac"]
    allowed = for old <- before, old["dev"] == dev, do: old["address"] <> "/64"
    true = Enum.sort(Enum.map(IPv6.addresses(nic), &elem(&1, 0))) == Enum.sort(Enum.uniq(allowed))
    target = IPv6.network(row["address"] <> "/64")

    false =
      Enum.any?(all, fn {name, iface} ->
        name != dev and
          Enum.any?(IPv6.addresses(iface), fn {_, net, _} -> IPv6.overlap?(net, target) end)
      end)

    if current do
      [{^current, flags}] = match_live(all, [current], now)
      true = flags == [] or (flags == ["deprecated"] and current["preferred"] <= now)
    end
  end

  defp finish(s, before, rows, retired) do
    WanJournal.save(s, "published", before, rows, retired)

    # Only the immediately preceding prefix may grace each LAN. A third
    # generation retires the oldest one early without extending its lease.
    obsolete = Enum.reject(before, fn row -> Enum.any?(rows ++ retired, &same?(&1, row)) end)
    remove_all(s, obsolete)

    for row <- retired do
      old = Enum.find(before, &same?(&1, row))

      case present(s, [row, old]) do
        [^old] when old != row ->
          if row["expires"] <= s.clock.(), do: remove(s, old), else: install(s, row, :deprecated)

        _ ->
          :ok
      end
    end

    observed = present(s, rows ++ retired)
    live = Enum.filter(rows ++ retired, &(&1 in observed))
    WanJournal.settle(s, live)
    live
  end

  defp install(s, row, state) do
    now = s.clock.()
    ttl = row["expires"] - now
    preferred = max(0, row["preferred"] - now)
    true = ttl in 1..@horizon and preferred <= ttl
    if state == :preferred, do: true = ttl > 5 and preferred > 0

    args = [
      "-n",
      row["dev"],
      "inet6",
      row["address"],
      "prefixlen",
      "64",
      "pltime",
      to_string(preferred),
      "vltime",
      to_string(ttl),
      "alias"
    ]

    mutate(s, row, "install", args, fn -> ready(s, row, state, 40) end)
  end

  defp probe(s) do
    {:ok, all} = Probe.interfaces(fn path, args -> s.run.(path, ["-L" | args]) end)
    all
  end

  defp present(_, []), do: []

  defp present(s, rows) do
    all = probe(s)

    found =
      for {_, candidates} <- Enum.group_by(rows, &{&1["dev"], &1["address"]}),
          {row, _} <- match_live(all, candidates, s.clock.()),
          do: row

    Enum.filter(Enum.uniq(rows), &(&1 in found))
  end

  # Services must observe the remaining lifetimes (-L) just like the
  # address writer. An ordinary ifconfig listing can show initial timers.
  @doc false
  def active?(all, row, now) do
    match?([{^row, []}], match_live(all, [row], now)) and row["preferred"] > now
  rescue
    _ -> false
  end

  defp match_live(all, [row | _] = candidates, now) do
    {:ok, nic} = Probe.ethernet(all, row["dev"])
    true = row["mac"] == nic.mac
    ip = row["address"]
    lines = Enum.filter(nic.lines, &String.starts_with?(&1, "inet6 " <> ip <> " "))

    case lines do
      [] ->
        []

      [line] ->
        ["inet6", ^ip, "prefixlen", "64" | rest] = String.split(line)
        {flags, ["pltime", pl, "vltime", vl]} = Enum.split_while(rest, &(&1 != "pltime"))
        true = flags in [[], ["deprecated"], ["tentative"], ["duplicated"]]
        ttl = String.to_integer(vl)
        preferred = String.to_integer(pl)
        true = ttl in 0..(@horizon + 3) and preferred in 0..ttl

        match =
          Enum.find(candidates, fn item ->
            item["expires"] >= now and (item["preferred"] > now or preferred == 0) and
              abs(max(0, item["expires"] - now) - ttl) <= 3 and
              abs(max(0, item["preferred"] - now) - preferred) <= 3
          end)

        true = is_map(match)
        [{match, flags}]
    end
  end

  defp check_routes(s, target) do
    {:ok, routes} = Probe.routes6(s.run)

    for %{destination: dest} <- routes, dest not in ["default", "::/0"] do
      false = IPv6.overlap?(IPv6.network(dest), target)
    end
  end

  defp ready(s, row, state, left) do
    case match_live(probe(s), [row], s.clock.()) do
      [{^row, []}] ->
        :ok

      [{^row, ["deprecated"]}] when state in [:deprecated, :restore] ->
        :ok

      [{^row, ["tentative"]}] when left > 0 ->
        s.sleep.(150)
        ready(s, row, state, left - 1)

      _ ->
        throw(:unconfirmed)
    end
  end

  defp remove(s, row) do
    if match_live(probe(s), [row], s.clock.()) != [] do
      mutate(s, row, "remove", [row["dev"], "inet6", row["address"], "-alias"], fn ->
        [] = match_live(probe(s), [row], s.clock.())
        :ok
      end)
    end
  end

  defp mutate(s, row, action, args, verify) do
    verb = "wan." <> action
    :ok = ChangeAudit.record(s.audit, :system, verb, row["dev"], :started)

    outcome =
      try do
        {:ok, _} = s.run.(@ifconfig, args)
        :ok = verify.()
      catch
        _, _ -> :unknown
      end

    :ok = ChangeAudit.record(s.audit, :system, verb, row["dev"], outcome)
    if outcome != :ok, do: throw(:unconfirmed)
  end
end
