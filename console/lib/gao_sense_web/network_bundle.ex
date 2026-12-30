defmodule GaoSenseWeb.NetworkBundle do
  @moduledoc """
  Compose the typed network queue, optional portable PF plan and profile
  names for one gateway review. Only the watchdog reads live service files.
  """
  alias GaoSenseWeb.{NetworkIPv6, NetworkPlan, ServicePlan}

  @services [
    {"", "None"},
    {"unbound", "Unbound"},
    {"dnsmasq", "Dnsmasq"},
    {"kea", "Kea DHCPv4"},
    {"unbound.dnsmasq", "Unbound + Dnsmasq"},
    {"unbound.kea", "Unbound + Kea DHCPv4"},
    {"kea6", "Kea DHCPv6"},
    {"radvd", "Router advertisements · SLAAC"},
    {"kea6.radvd", "Kea DHCPv6 + RA"},
    {"unbound.kea6.radvd", "Unbound + Kea DHCPv6 + RA"}
  ]

  defstruct queue: [], include_policy: false, services: ""
  def choices, do: @services

  def options(bundle, %{"policy" => policy, "services" => services})
      when policy in ["true", "false"] do
    if List.keymember?(@services, services, 0),
      do: {:ok, %{bundle | include_policy: policy == "true", services: services}},
      else: :error
  end

  def options(_, _), do: :error

  @links ~w(bridge-add bridge-delete lagg-add lagg-delete)
  @vips ~w(vip-add vip-delete)
  @gateways ~w(gateway-add gateway-delete gateway6-add gateway6-delete)
  @routes ~w(route-add route-delete route6-add route6-delete)
  @queue_only @links ++ @vips ++ @gateways ++ ~w(route6-add route6-delete)

  def queue_only?(op), do: op in @queue_only

  def item(ctx, op, fields) when op in @links do
    [kind, _] = String.split(op, "-")

    with {:ok, link, ports} <- NetworkPlan.link(ctx, kind, fields),
         do: {:ok, entry(op, link, ports)}
  end

  def item(ctx, op, fields) when op in @vips do
    with {:ok, nic, ip} <- NetworkPlan.vip(ctx, op, fields), do: {:ok, entry(op, nic, ip)}
  end

  def item(ctx, op, fields) when op in ~w(route6-add route6-delete) do
    with {:ok, prefix, ip} <- NetworkIPv6.route(ctx, op, fields), do: {:ok, entry(op, prefix, ip)}
  end

  def item(ctx, op, fields) when op in @gateways do
    with {:ok, name, ip} <-
           NetworkPlan.gateway(ctx, fields, op in ~w(gateway6-add gateway6-delete)),
         do: {:ok, entry(op, name, ip)}
  end

  def item(ctx, op, fields) when op in ~w(route-add route-delete vlan-add vlan-delete) do
    with {:ok, ["persist", _, ^op, target, value]} <-
           NetworkPlan.network_args(ctx, op, Map.put(fields, "revision", "0")) do
      {:ok, entry(op, target, value)}
    end
  end

  def item(_, _, _), do: {:error, "Address changes require an individual trial."}
  defp entry(op, target, address), do: %{"action" => op, "target" => target, "address" => address}

  # Keep validation independent of insertion order. A named gateway and
  # its route share a next hop, while an alias may never be that next hop.
  defp conflict?(%{"action" => "route-" <> _, "target" => a}, %{
         "action" => "route-" <> _,
         "target" => b
       }),
       do: not Range.disjoint?(NetworkPlan.range(a), NetworkPlan.range(b))

  defp conflict?(%{"action" => "route6-" <> _, "target" => a}, %{
         "action" => "route6-" <> _,
         "target" => b
       }),
       do: not Range.disjoint?(NetworkIPv6.range(a), NetworkIPv6.range(b))

  defp conflict?(%{"action" => left} = a, %{"action" => right} = b)
       when left in @gateways and right in @gateways,
       do: a["address"] == b["address"] or a["target"] == b["target"]

  defp conflict?(%{"action" => "vlan-" <> _} = a, %{"action" => "vlan-" <> _} = b),
    do: a["address"] == b["address"]

  defp conflict?(%{"action" => op} = link, other) when op in @links,
    do:
      link["target"] == other["target"] or
        Enum.any?(String.split(link["address"], ","), &(&1 in ports(other)))

  defp conflict?(other, %{"action" => op} = link) when op in @links,
    do: conflict?(link, other)

  defp conflict?(%{"action" => op} = a, %{"action" => other} = b) when op in @vips do
    cond do
      other in @vips ->
        a["address"] == b["address"] or a["target"] == b["target"]

      other in ~w(gateway-add gateway-delete route-add route-delete) ->
        a["address"] == b["address"] <> "/32"

      true ->
        false
    end
  end

  defp conflict?(other, %{"action" => op} = vip) when op in @vips, do: conflict?(vip, other)
  defp conflict?(_, _), do: false

  defp ports(%{"action" => op, "address" => ports}) when op in @links,
    do: String.split(ports, ",")

  defp ports(row), do: [row["target"]]

  def append(%{queue: queue} = bundle, row) do
    cond do
      length(queue) >= 8 ->
        {:error, "Limit each deployment to eight network operations."}

      Enum.any?(queue, &conflict?(&1, row)) ->
        {:error,
         "Check for a duplicate tag, link, port, alias or gateway and for overlapping routes."}

      true ->
        {:ok, %{bundle | queue: queue ++ [row]}}
    end
  end

  def move(%{queue: rows} = bundle, direction, index) do
    with {i, ""} when i >= 0 and i < length(rows) <- Integer.parse(index) do
      queue =
        case direction do
          "remove" -> List.delete_at(rows, i)
          "up" when i > 0 -> Enum.slide(rows, i, i - 1)
          "down" when i + 1 < length(rows) -> Enum.slide(rows, i, i + 1)
          _ -> rows
        end

      %{bundle | queue: queue}
    else
      _ -> bundle
    end
  end

  # Revalidate the queue against the latest snapshot even if the browser
  # retains a draft while an interface is removed or an import changes.
  defp validate(%{"action" => action, "target" => target, "address" => value} = row, ctx) do
    [first | rest] = String.split(value, ",")

    fields = %{
      "device" => target,
      "link" => target,
      "first" => first,
      "second" => List.first(rest),
      "alias" => value,
      "tag" => value,
      "prefix" => target,
      "name" => target,
      "gateway" => value
    }

    item(ctx, action, fields) == {:ok, row}
  end

  # Pair exact, already validated next hops. Unpaired routes still need
  # gateway-side checks against the installed configuration.
  def dependencies(rows) do
    indexed = Enum.with_index(rows)

    for {%{"action" => op, "address" => ip}, route} <- indexed,
        op in @routes,
        {%{"action" => action, "address" => hop}, gateway} <- indexed,
        action in @gateways and hop == ip do
      state =
        cond do
          String.replace_prefix(op, "route", "gateway") != action -> :incompatible
          String.ends_with?(op, "-add") == gateway < route -> :ordered
          true -> :reversed
        end

      %{route: route, gateway: gateway, state: state}
    end
  end

  defp order(rows) do
    if Enum.all?(dependencies(rows), &(&1.state == :ordered)),
      do: :ok,
      else:
        {:error, "Add gateways before dependent routes. Delete dependent routes before gateways."}
  end

  # Only move a gateway past its own dependants. Preserve all non-gateway
  # rows in their original relative order, even for interleaved families.
  def reorder(%{queue: rows} = bundle) do
    edges = dependencies(rows)

    if Enum.any?(edges, &(&1.state == :incompatible)) do
      :error
    else
      queue =
        for index <- Enum.uniq_by(edges, & &1.gateway), reduce: rows do
          queue ->
            gateway = Enum.at(rows, index.gateway)
            current = Enum.find_index(queue, &(&1 == gateway))

            routes =
              for {r, i} <- Enum.with_index(queue),
                  r["action"] in @routes and r["address"] == gateway["address"],
                  do: i

            positions = [current | routes]

            target =
              if String.ends_with?(gateway["action"], "-add"),
                do: Enum.min(positions),
                else: Enum.max(positions)

            Enum.slide(queue, current, target)
        end

      {:ok, %{bundle | queue: queue}}
    end
  end

  def export(%{queue: []}, _, _),
    do: {:error, "Queue at least one network operation on Network."}

  def export(bundle, plan, context) do
    with true <- Enum.all?(bundle.queue, &validate(&1, context)),
         :ok <- order(bundle.queue),
         {:ok, policy} <- policy(bundle, plan, context),
         data = %{
           "network" => bundle.queue,
           "policy" => policy,
           "services" => String.split(bundle.services, ".", trim: true)
         },
         json when byte_size(json) <= 65_536 <- Jason.encode!(data, pretty: true) do
      {:ok, json}
    else
      false ->
        {:error,
         "The network queue is out of date. Check the active interfaces and imported actions."}

      {:error, message} when is_binary(message) ->
        {:error, message}

      {:error, _} ->
        {:error, "Check the firewall draft and its assigned interfaces before deployment."}

      _ ->
        {:error, "Limit the deployment to 64 KiB."}
    end
  end

  defp policy(%{include_policy: false}, _, _), do: {:ok, nil}

  defp policy(_, plan, context) do
    with {:ok, _} <- NetworkPlan.export(plan, context.assignments), do: {:ok, plan}
  end

  def decode(["bundle_plan", rev, bytes], %{
        "revision" => revision,
        "sha256" => digest,
        "network" => rows,
        "policy" => policy,
        "profiles" => profiles
      })
      when is_integer(revision) and is_list(profiles) do
    %{"network" => ^rows, "policy" => source, "services" => names} = JSON.decode!(bytes)
    true = GaoSense.Configd.ProfileGroups.bundle?(names)
    true = rev == Integer.to_string(revision) and digest?(digest)
    true = if is_nil(source), do: is_nil(policy), else: digest?(policy)

    checked =
      Enum.map(Enum.zip(names, profiles), fn {name, row} ->
        true = map_size(row) == 3 and not Map.has_key?(row, "sha256")

        {:ok, %{allowed: true} = checked} =
          ServicePlan.decode(["profile_preview", name], Map.put(row, "sha256", digest))

        {name, checked}
      end)

    true = length(checked) == length(names) and length(names) == length(profiles)
    {:ok, %{digest: digest, policy: policy, profiles: checked}}
  rescue
    _ -> {:error, :unknown}
  end

  def decode(_, _), do: {:error, :unknown}

  defp digest?(value), do: is_binary(value) and Regex.match?(~r/\A[0-9a-f]{64}\z/, value)
end
