defmodule GaoSenseWeb.PolicyDraft do
  @moduledoc """
  Session-only editing helpers for the portable policy. No compiled PF text
  or raw configuration can be imported into a policy draft.
  """
  alias GaoSenseWeb.NetworkPlan

  def parse(data, interfaces) when is_binary(data) and byte_size(data) <= 65_536 do
    with {plan, nil, ""} <- JSON.decode(data, nil, object_finish: &unique_keys/2),
         {:ok, normalized} <- NetworkPlan.export(plan, interfaces) do
      {:ok, %{plan: plan, normalized: normalized}}
    else
      {:error, reason} when is_atom(reason) -> {:error, reason}
      _ -> {:error, :invalid_plan}
    end
  rescue
    _ -> {:error, :invalid_plan}
  end

  def parse(_, _), do: {:error, :too_large}

  defp unique_keys(pairs, previous) do
    object = Map.new(pairs)
    true = map_size(object) == length(pairs)
    {object, previous}
  end

  defdelegate usages(plan, name), to: GaoSense.AliasCatalog

  def references(plan, name), do: Enum.sum(for u <- usages(plan, name), do: length(u.fields))

  defdelegate rename(plan, kind, index, item), to: GaoSense.AliasCatalog

  def suggestions(plan, interfaces, fields) do
    ipv6 = fields["family"] == "inet6"
    endpoints = Enum.flat_map(interfaces, &[&1.id, &1.id <> "ip"])

    addresses =
      for %{"type" => type, "name" => name, "values" => values} <- plan["aliases"],
          type != "port",
          Enum.any?(values, &(String.contains?(&1, ":") == ipv6)),
          do: name

    ports = for %{"type" => "port", "name" => name} <- plan["aliases"], do: name

    hosts =
      for %{"type" => "host", "name" => name, "values" => [ip]} <- plan["aliases"],
          not String.contains?(ip, ":"),
          do: name

    single_ports =
      for %{"type" => "port", "name" => name, "values" => [value]} <- plan["aliases"],
          {lo, hi} <- [GaoSense.FirewallPlan.port_span(value)],
          hi - lo < 64,
          do: name

    %{
      addresses: ["any"] ++ endpoints ++ addresses,
      ports: ["any" | ports],
      single_ports: single_ports,
      hosts: hosts
    }
  end
end
