defmodule GaoSense.Configd.WanAddress do
  @moduledoc """
  A single expiring, delegated LAN /64. Install a new address, wait for
  DAD, then retire its predecessor. The boot-local journal records both
  sides of an interrupted mutation. A matching IP alone grants no rights.
  """
  alias GaoSense.Configd.{ChangeAudit, PrivateFiles, PFPlan}
  alias GaoSense.Configd.NetworkAdapter.{IPv6, Probe}

  @horizon 300
  @ifconfig "/sbin/ifconfig"

  def sync(s, wanted) do
    case {read(s), wanted} do
      {[], nil} ->
        {:ok, nil}

      {saved, nil} ->
        Enum.each(present(s, saved), &remove(s, &1))
        write(s, [])
        {:ok, nil}

      {saved, {:retire, ip}} ->
        {expired, keep} = Enum.split_with(saved, &(&1["address"] == ip))
        Enum.each(present(s, expired), &remove(s, &1))
        if expired != [], do: write(s, keep)
        {:ok, nil}

      {saved, lease} ->
        old = present(s, saved)
        apply_lease(s, old, lease)
    end
  catch
    :throw, reason -> {:error, reason}
    _, _ -> {:error, :wan_conflict}
  end

  @doc false
  def entries(s) do
    {:ok, read(s)}
  catch
    _, _ -> {:error, :storage}
  end

  defp read(s) do
    case PrivateFiles.read(s.file, s.uid, 4096) do
      :missing ->
        []

      {:ok, data} ->
        {:ok, [1, entries]} = PFPlan.decode(data)
        true = is_list(entries) and length(entries) <= 3

        Enum.each(entries, fn %{
                                "dev" => dev,
                                "mac" => mac,
                                "address" => ip,
                                "preferred" => p,
                                "expires" => e
                              } = row ->
          true = map_size(row) == 5 and is_integer(p) and is_integer(e) and e >= p
          true = Regex.match?(~r/\A[a-z][a-z0-9]{0,14}\z/, dev) and is_binary(mac)
          true = IPv6.host?(ip)
        end)

        true = length(Enum.uniq_by(entries, &{&1["dev"], &1["mac"]})) <= 1
        true = length(Enum.uniq_by(entries, & &1["address"])) <= 2
        entries

      _ ->
        throw(:storage)
    end
  end

  defp write(s, entries) do
    if PrivateFiles.replace(s.file, JSON.encode!([1, entries])) != :ok, do: throw(:storage)
  end

  defp probe(s) do
    {:ok, all} = Probe.interfaces(fn path, args -> s.run.(path, ["-L" | args]) end)
    all
  end

  defp present(_, []), do: []

  defp present(s, rows) do
    all = probe(s)

    for {_, candidates} <- Enum.group_by(rows, &{&1["dev"], &1["address"]}),
        {row, _} <- match_live(all, candidates, s.clock.()),
        do: row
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
            abs(max(0, item["expires"] - now) - ttl) <= 3 and
              abs(max(0, item["preferred"] - now) - preferred) <= 3
          end)

        true = is_map(match)
        [{match, flags}]
    end
  end

  defp apply_lease(s, old, lease) do
    dev = lease.lan
    target = IPv6.network(lease.address <> "/64")
    {same, others} = Enum.split_with(old, &(&1["address"] == lease.address))
    true = length(others) <= 1
    now = s.clock.()
    ttl = min(lease.expires - now, @horizon)
    preferred = min(lease.preferred - now, ttl)
    true = ttl > 5 and preferred >= 0
    current = List.first(same)

    next = %{
      "dev" => dev,
      "mac" => lease.mac,
      "address" => lease.address,
      "preferred" => now + preferred,
      "expires" => now + ttl
    }

    keep =
      current && current["expires"] <= lease.expires && current["preferred"] <= lease.preferred &&
        (current == next or
           (current["expires"] - now > div(@horizon, 2) and current["preferred"] - now > 30))

    unless keep do
      true = IPv6.dad?(dev, s.run)
      if is_nil(current), do: check_routes(s, target)
    end

    # Recheck the target and ownership after potentially slow DAD and route probes.
    all = probe(s)
    {:ok, nic} = Probe.ethernet(all, dev)
    true = nic.mac == lease.mac
    true = Enum.all?(old, &(&1["dev"] == dev and &1["mac"] == nic.mac))
    allowed = Enum.map(old, &(&1["address"] <> "/64"))
    true = Enum.sort(Enum.map(IPv6.addresses(nic), &elem(&1, 0))) == Enum.sort(allowed)

    false =
      Enum.any?(all, fn {name, iface} ->
        name != dev and
          Enum.any?(IPv6.addresses(iface), fn {_, net, _} -> IPv6.overlap?(net, target) end)
      end)

    if current do
      [{^current, flags}] = match_live(all, [current], s.clock.())
      true = flags in [[], ["deprecated"]]
    end

    installed =
      if keep do
        current
      else
        # Never round the validity up after a slow route or DAD probe.
        write(s, [next | old])
        elapsed = s.clock.() - now
        true = elapsed in 0..10 and ttl > elapsed + 5 and preferred > elapsed

        args = [
          "-n",
          dev,
          "inet6",
          lease.address,
          "prefixlen",
          "64",
          "pltime",
          to_string(preferred - elapsed),
          "vltime",
          to_string(ttl - elapsed),
          "alias"
        ]

        try do
          mutate(s, next, "install", args, fn -> ready(s, next, 40) end)
          next
        catch
          _, _ ->
            if is_nil(current) do
              remove(s, next)
              write(s, old)
            end

            throw(:unconfirmed)
        end
      end

    Enum.each(others, &remove(s, &1))
    if old != [installed] or read(s) != [installed], do: write(s, [installed])
    {:ok, installed}
  end

  defp check_routes(s, target) do
    {:ok, routes} = Probe.routes6(s.run)

    for %{destination: dest} <- routes, dest not in ["default", "::/0"] do
      false = IPv6.overlap?(IPv6.network(dest), target)
    end
  end

  defp ready(s, row, left) do
    case match_live(probe(s), [row], s.clock.()) do
      [{^row, []}] ->
        :ok

      [{^row, ["tentative"]}] when left > 0 ->
        s.sleep.(150)
        ready(s, row, left - 1)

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
