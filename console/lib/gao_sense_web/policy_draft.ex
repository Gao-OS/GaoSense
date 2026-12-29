defmodule GaoSenseWeb.PolicyDraft do
  @moduledoc """
  Session-only editing helpers for the portable policy. No compiled PF text
  or raw configuration can be imported into a policy draft.
  """
  alias GaoSenseWeb.NetworkPlan

  @references %{
    "rules" => ~w(source destination port),
    "nat" => ~w(source destination target),
    "forwards" => ~w(source port target target_port)
  }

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

  def usages(plan, name) do
    for kind <- ~w(rules nat forwards),
        {row, index} <- Enum.with_index(plan[kind]),
        fields = Enum.filter(@references[kind], &(row[&1] == name)),
        fields != [] do
      %{kind: kind, index: index, interface: row["interface"], fields: fields}
    end
  end

  def references(plan, name), do: Enum.sum(for u <- usages(plan, name), do: length(u.fields))

  # Rewrite only fields that accept aliases. Other fields, e.g. protocol
  # and action, may contain a string that is also a legal alias name.
  def rename(plan, "aliases", index, %{"name" => name}) when is_integer(index) do
    old = Enum.fetch!(plan["aliases"], index)["name"]

    Enum.reduce(@references, plan, fn {kind, keys}, acc ->
      Map.update!(acc, kind, fn rows ->
        for row <- rows do
          Enum.reduce(keys, row, fn key, r ->
            if r[key] == old, do: Map.put(r, key, name), else: r
          end)
        end
      end)
    end)
  end

  def rename(plan, _, _, _), do: plan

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
      for %{"type" => "port", "name" => name, "values" => [_]} <- plan["aliases"], do: name

    %{
      addresses: ["any"] ++ endpoints ++ addresses,
      ports: ["any" | ports],
      single_ports: single_ports,
      hosts: hosts
    }
  end
end
