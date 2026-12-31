defmodule GaoSenseWeb.PolicyForwards do
  @moduledoc """
  Link a validated portable draft's forwards to post-translation quick rules.
  Check every listening port (at most 256 per draft) without enumerating
  addresses or source ports. Stop at the first possible match to avoid
  claiming a later action for a partially covered client set.
  """
  alias GaoSenseWeb.PolicyOrder

  def analyze(%{"forwards" => []}), do: []

  def analyze(plan) do
    filters = PolicyOrder.entries(plan, "rules")
    forwards = PolicyOrder.entries(plan, "forwards")

    Enum.flat_map(forwards, fn {row, index} ->
      [{lo, hi}] = row.ports
      {[target], offset} = row.action
      {:ok, ip} = :inet.parse_strict_address(String.to_charlist(target))
      n = PolicyOrder.number(ip)
      translated = %{row | destination: [{n, n}], ports: [{lo + offset, hi + offset}]}
      earlier = candidates(Enum.take(forwards, index), "forwards", row)
      inbound = candidates(filters, "rules", translated)

      lo..hi
      |> Enum.map(fn port ->
        result =
          first(earlier, port) || first(inbound, port + offset) ||
            {:unmatched, nil, nil}

        {port, result}
      end)
      |> Enum.chunk_by(&elem(&1, 1))
      |> Enum.map(fn ports ->
        {from, {status, kind, prior}} = hd(ports)
        {to, _} = List.last(ports)

        %{
          index: index,
          interface: row.interface,
          protocol: row.protocol,
          listen: {from, to},
          target: target,
          mapped: {from + offset, to + offset},
          status: status,
          kind: kind,
          prior: prior
        }
      end)
    end)
  end

  defp candidates(entries, kind, row) do
    for {candidate, i} <- entries,
        scope = PolicyOrder.port_scope(candidate, row),
        scope != :disjoint do
      status =
        cond do
          scope == :review -> :review
          kind == "forwards" -> :shadowed
          true -> candidate.action
        end

      {candidate.ports, {status, kind, i}}
    end
  end

  defp first(entries, port) do
    Enum.find_value(entries, fn {spans, result} ->
      if spans == :any or Enum.any?(spans, fn {lo, hi} -> port in lo..hi end), do: result
    end)
  end
end
