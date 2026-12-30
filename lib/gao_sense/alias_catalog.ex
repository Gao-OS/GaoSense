defmodule GaoSense.AliasCatalog do
  @moduledoc """
  Typed and versioned copies of portable PF aliases. Dependencies refer to
  a specific draft or confirmed plan, never to a mutable kernel table.
  """

  @references %{
    "rules" => ~w(source source_port destination port),
    "nat" => ~w(source source_port destination port target),
    "forwards" => ~w(source source_port port target target_port)
  }

  def snapshot(revision, rows)
      when is_integer(revision) and revision in 0..9_223_372_036_854_775_807 do
    draft = %{"version" => 1, "aliases" => rows, "rules" => [], "nat" => [], "forwards" => []}

    with :ok <- GaoSense.FirewallPlan.validate_draft(draft),
         true <- revision > 0 or rows == [] do
      # Use ordered arrays to make the digest independent of JSON key order.
      entries = for row <- rows, do: [row["name"], row["type"], row["values"]]
      bytes = JSON.encode!(["aliases-v1", revision, entries])
      digest = Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
      {:ok, %{"revision" => revision, "aliases" => rows, "sha256" => digest}}
    else
      _ -> {:error, :invalid_alias}
    end
  end

  def snapshot(_, _), do: {:error, :invalid_alias}

  def valid?(%{"revision" => rev, "aliases" => rows} = data),
    do: snapshot(rev, rows) == {:ok, data}

  def valid?(_), do: false

  def replace(plan, rows) do
    draft = %{plan | "aliases" => rows}
    with :ok <- GaoSense.FirewallPlan.validate_draft(draft), do: {:ok, draft}
  end

  def changes(plan, rows) do
    old = Map.new(plan["aliases"], &{&1["name"], &1})
    new = Map.new(rows, &{&1["name"], &1})
    names = Enum.uniq(Map.keys(old) ++ Map.keys(new))

    for name <- Enum.sort(names), old[name] != new[name] do
      %{name: name, draft: old[name], saved: new[name], usages: usages(plan, name)}
    end
  end

  def usages(plan, name) do
    for kind <- ~w(rules nat forwards),
        {row, index} <- Enum.with_index(plan[kind]),
        fields = Enum.filter(@references[kind], &(row[&1] == name)),
        fields != [] do
      %{kind: kind, index: index, interface: row["interface"], fields: fields}
    end
  end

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
end
