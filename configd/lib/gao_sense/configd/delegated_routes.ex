defmodule GaoSense.Configd.DelegatedRoutes do
  @moduledoc """
  Reconcile a small, opt-in set of leased IPv6 routes in the gateway writer.
  A route must have both a private intent and a matching, expiring FIB entry.
  Leave ordinary routes alone, even when they have the desired next hop.
  """
  alias GaoSense.Configd.{ChangeAudit, GatewayAdapter, PFPlan, PrivateFiles}
  alias GaoSense.Configd.NetworkAdapter.{IPv6, Probe}

  @max 8
  @horizon 180
  @renew 90
  @guard 5
  @journal "/var/run/gaosense-gateway/pd.json"

  def store do
    %{
      file: @journal,
      uid: 0,
      run: &GatewayAdapter.run/2,
      clock: fn -> System.system_time(:second) end,
      audit: ChangeAudit.store()
    }
  end

  def limit, do: @max

  # This probe is deliberately read-only. A review must not settle an
  # interrupted write or claim ownership of a route absent from the journal.
  @doc false
  def snapshot(store) do
    saved = load(store)
    {saved, recover(store, saved)}
  end

  def sync(store, wanted) when is_list(wanted) and length(wanted) <= @max do
    desired = index(wanted)
    true = map_size(desired) == length(wanted)
    true = Enum.all?(wanted, &valid?/1)
    {saved, current} = snapshot(store)

    # Check even an empty journal. Otherwise losing the last route between
    # approval and withdrawal would silently pause automatic renewal.
    if store[:reviewed] && store.reviewed != {saved, current}, do: throw(:stale_preview)

    if saved == [] and wanted == [] do
      {:ok, %{routes: [], changes: 0}}
    else
      if current != saved, do: save!(store, current)
      # Withdraw released delegations and previous next hops first.
      {keep, drop} =
        Enum.split_with(current, fn row ->
          match?(%{}, desired[row["prefix"]]) and same?(row, desired[row["prefix"]])
        end)

      {left, count} =
        Enum.reduce(drop, {current, 0}, fn old, acc -> update(store, old, nil, acc) end)

      kept = index(keep)

      {entries, changes} =
        Enum.reduce(wanted, {left, count}, fn row, acc ->
          now = store.clock.()
          expires = min(row["expires"], now + @horizon)
          old = kept[row["prefix"]]

          cond do
            expires <= now + @guard and old == nil ->
              acc

            expires <= now + @guard ->
              update(store, old, nil, acc)

            old &&
                (old["expires"] == expires or
                   (old["expires"] < expires and old["expires"] > now + @renew)) ->
              acc

            true ->
              update(store, old, %{row | "expires" => expires}, acc)
          end
        end)

      {:ok, %{routes: entries, changes: changes}}
    end
  rescue
    _ -> {:error, :pd_conflict}
  catch
    :throw, reason when reason in [:pd_conflict, :storage, :unconfirmed, :stale_preview] ->
      {:error, reason}

    _, _ ->
      {:error, :unconfirmed}
  end

  def sync(_, _), do: {:error, :invalid_parameters}

  defp index(rows), do: Map.new(rows, &{&1["prefix"], &1})
  defp same?(a, b), do: a["via"] == b["via"] and a["device"] == b["device"]

  defp valid?(%{"prefix" => cidr, "via" => gw, "device" => dev, "expires" => end_time} = row)
       when map_size(row) == 4 and is_binary(dev) and is_integer(end_time) do
    Regex.match?(~r/\A[a-z][a-z0-9]{0,14}\z/, dev) and IPv6.route?(cidr, gw) and
      elem(IPv6.network(cidr), 3) in 49..64 and end_time in 1..4_294_967_295
  end

  defp valid?(_), do: false

  defp load(store) do
    case PrivateFiles.read(store.file, store.uid, 8192) do
      :missing ->
        []

      {:ok, bytes} ->
        {:ok, [1, rows]} = PFPlan.decode(bytes)
        true = is_list(rows) and length(rows) <= @max + 1 and Enum.all?(rows, &valid?/1)
        true = valid_intent?(rows)
        rows

      _ ->
        throw(:storage)
    end
  end

  # Only one in-flight change may duplicate a prefix. Its new lifetime
  # comes first and the previous route has the same next hop and device.
  defp valid_intent?([]), do: true

  defp valid_intent?([first | rest]) do
    previous = index(rest)
    old = previous[first["prefix"]]

    map_size(previous) == length(rest) and
      if old, do: same?(old, first) and old != first, else: length(rest) < @max
  end

  defp save!(store, rows) do
    if PrivateFiles.replace(store.file, JSON.encode!([1, rows])) != :ok, do: throw(:storage)
  end

  # If the writer died while changing a lifetime, either the old or the
  # intended expiry may be in the FIB. A missing route has no owner.
  defp recover(_, []), do: []

  defp recover(store, saved) do
    routes = fib!(store)
    now = store.clock.()

    current =
      for {cidr, candidates} <- Enum.group_by(saved, & &1["prefix"]),
          route = exact!(routes, cidr) do
        Enum.find(candidates, &owned?(&1, route, now)) || throw(:pd_conflict)
      end

    true = length(current) <= @max
    Enum.sort_by(current, & &1["prefix"])
  end

  defp fib!(store) do
    {:ok, routes} = Probe.dynamic_routes6(store.run)
    routes
  end

  defp exact!(routes, cidr) do
    case Enum.filter(routes, &(&1.destination == cidr)) do
      [] -> nil
      [entry] -> entry
      _ -> throw(:pd_conflict)
    end
  end

  defp owned?(row, %{flags: "UGS2", weight: 1, multipath: false, remaining: ttl} = found, now)
       when is_integer(ttl) and ttl > 0 do
    row["device"] == found.netif and row["via"] == found.gateway and
      abs(now + ttl - row["expires"]) <= 3
  end

  defp owned?(_, _, _), do: false

  defp update(store, old, new, {current, count}) do
    verb =
      cond do
        new == nil -> "delete"
        old == nil -> "add"
        true -> "change"
      end

    row = new || old
    %{"device" => dev, "prefix" => prefix, "via" => gateway} = row
    routes = fib!(store)
    found = exact!(routes, prefix)

    if old do
      true = owned?(old, found, store.clock.())
    else
      true = is_nil(found)
    end

    if new do
      {:ok, nics} = Probe.interfaces(store.run)
      op = %{"action" => "route6-add", "target" => prefix, "address" => gateway}
      rest = Enum.reject(routes, &(&1.destination == prefix))
      {:ok, %{"device" => ^dev}, :before, _} = IPv6.observe_route(op, nics, rest)
      save!(store, [new | current])
    end

    :ok = ChangeAudit.record(store.audit, :system, "pd." <> verb, dev, :started)
    args = ["-n", verb, "-inet6", prefix, gateway]

    args =
      if new, do: args ++ ["-proto2", "-expire", Integer.to_string(new["expires"])], else: args

    if store[:approved?] && not store.approved?.() do
      # This write was never attempted. Do not leave an intent that could
      # later be mistaken for ownership of another writer's route.
      if new, do: save!(store, current)
      ChangeAudit.record(store.audit, :system, "pd." <> verb, dev, :failed)
      throw(:unconfirmed)
    end

    if new && new["expires"] <= store.clock.() + 2, do: throw(:unconfirmed)
    # Reconcile the result, including a lost command acknowledgement.
    store.run.("/sbin/route", args)
    after_route = exact!(fib!(store), prefix)
    ok = if new, do: owned?(new, after_route, store.clock.()), else: is_nil(after_route)

    unless ok do
      ChangeAudit.record(store.audit, :system, "pd." <> verb, dev, :unknown)
      throw(:unconfirmed)
    end

    rows = List.delete(current, old)
    rows = if new, do: [new | rows], else: rows
    rows = Enum.sort_by(rows, & &1["prefix"])
    save!(store, rows)
    :ok = ChangeAudit.record(store.audit, :system, "pd." <> verb, dev, :ok)
    {rows, count + 1}
  end
end
