defmodule GaoSenseWeb.NetworkBundle do
  @moduledoc """
  Compose the typed network queue, optional portable PF plan and profile
  names for one gateway review. Only the watchdog reads live service files.
  """
  alias GaoSenseWeb.{NetworkPlan, ServicePlan}

  @services [
    {"", "None"},
    {"unbound", "Unbound"},
    {"dnsmasq", "Dnsmasq"},
    {"kea", "Kea DHCPv4"},
    {"unbound.dnsmasq", "Unbound + Dnsmasq"},
    {"unbound.kea", "Unbound + Kea DHCPv4"}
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

  def item(ctx, op, fields) when op in ~w(gateway-add gateway-delete) do
    with {:ok, name, ip} <- NetworkPlan.gateway(ctx, fields), do: {:ok, entry(op, name, ip)}
  end

  def item(ctx, op, fields) when op in ~w(route-add route-delete vlan-add vlan-delete) do
    with {:ok, ["persist", _, ^op, target, value]} <-
           NetworkPlan.network_args(ctx, op, Map.put(fields, "revision", "0")) do
      {:ok, entry(op, target, value)}
    end
  end

  def item(_, _, _), do: {:error, "IPv4 address changes require an individual trial."}
  defp entry(op, target, address), do: %{"action" => op, "target" => target, "address" => address}

  defp conflict?(%{"action" => "vlan-" <> _, "address" => a}, %{
         "action" => "vlan-" <> _,
         "address" => b
       }),
       do: a == b

  defp conflict?(%{"action" => "route-" <> _, "target" => a}, %{
         "action" => "route-" <> _,
         "target" => b
       }),
       do: not Range.disjoint?(NetworkPlan.range(a), NetworkPlan.range(b))

  defp conflict?(%{"action" => "gateway-" <> _} = a, %{"action" => "gateway-" <> _} = b),
    do: a["address"] == b["address"] or a["target"] == b["target"]

  defp conflict?(_, _), do: false

  def append(%{queue: queue} = bundle, row) do
    cond do
      length(queue) >= 8 ->
        {:error, "Limit each deployment to eight network operations."}

      Enum.any?(queue, &conflict?(&1, row)) ->
        {:error,
         "Check for a duplicate VLAN tag, an overlapping route or a gateway with the same name or IP."}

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
    fields = %{
      "device" => target,
      "tag" => value,
      "prefix" => target,
      "name" => target,
      "gateway" => value
    }

    item(ctx, action, fields) == {:ok, row}
  end

  defp order(rows) do
    entries = Enum.with_index(rows)

    dependencies =
      for {%{"action" => "route-" <> operation, "address" => ip}, route} <- entries,
          {%{"action" => "gateway-" <> change, "address" => gateway}, index} <- entries,
          gateway == ip do
        case {operation, change} do
          {"add", "add"} -> index < route
          {"delete", "delete"} -> index > route
          _ -> false
        end
      end

    if Enum.all?(dependencies),
      do: :ok,
      else:
        {:error, "Add gateways before dependent routes. Delete dependent routes before gateways."}
  end

  def export(%{queue: []}, _, _),
    do: {:error, "Queue at least one VLAN, gateway or route on Network."}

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
