defmodule GaoSenseWeb.PolicyDraft do
  @moduledoc """
  Session-only editing helpers for the portable policy. No compiled PF text
  or raw configuration can be imported into a policy draft.
  """
  alias GaoSenseWeb.NetworkPlan

  @references %{
    "rules" => ~w(source destination port),
    "nat" => ~w(source destination),
    "forwards" => ~w(source)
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

  def references(plan, name) do
    for {kind, keys} <- @references,
        row <- plan[kind],
        key <- keys,
        row[key] == name,
        reduce: 0 do
      count -> count + 1
    end
  end

  # Only address and filter port fields can refer to an alias. Body fields
  # and interface names must never be rewritten as a side effect of renaming.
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
    %{addresses: ["any"] ++ endpoints ++ addresses, ports: ["any" | ports]}
  end

  # Managed inbound rules use quick. Only flag exact or wildcard coverage,
  # without trying to predict address overlap in dynamic interface networks.
  def shadowed_by(rules, i) do
    row = Enum.fetch!(rules, i)

    rules
    |> Enum.take(i)
    |> Enum.find_index(fn prior ->
      prior["family"] == row["family"] and prior["interface"] == row["interface"] and
        Enum.all?(~w(protocol source destination port), &(prior[&1] in ["any", row[&1]]))
    end)
  end
end
