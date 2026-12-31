defmodule GaoSenseWeb.PolicyOrder do
  @moduledoc """
  Analyze single-rule containment separately for filters, NAT and redirects.
  Report only complete coverage. Dynamic interface references are opaque.
  """

  def translations(plan), do: Map.new(~w(nat forwards), &{&1, check(plan, &1)})

  def check(plan, kind \\ "rules") do
    indexed = entries(plan, kind)

    for {rule, index} <- indexed,
        {earlier, prior} <- [
          Enum.find(indexed, fn {other, i} -> i < index and covers?(other, rule) end)
        ],
        into: %{} do
      {index, %{prior: prior, conflict: earlier.action != rule.action}}
    end
  end

  defdelegate entries(plan, kind), to: GaoSense.PacketPath
  defdelegate number(ip), to: GaoSense.PacketPath

  # At any destination port shared by the two rows, how much of the
  # client selection can this earlier entry match? Compare large source
  # aliases once per pair rather than once for every translated port.
  @doc false
  def port_scope(earlier, row) do
    cond do
      earlier.interface != row.interface or earlier.family != row.family or
          earlier.protocol not in ["any", row.protocol] ->
        :disjoint

      Enum.any?([:ports, :source_ports, :destination, :source], fn field ->
        disjoint?(earlier[field], row[field])
      end) ->
        :disjoint

      covers?(%{earlier | ports: :any}, row) ->
        :covers

      true ->
        :review
    end
  end

  defp disjoint?(a, b) when is_list(a) and is_list(b) do
    Enum.all?(a, fn {lo, hi} ->
      Enum.all?(b, fn {first, last} -> hi < first or last < lo end)
    end)
  end

  defp disjoint?(_, _), do: false

  defp covers?(earlier, rule) do
    earlier.interface == rule.interface and earlier.family == rule.family and
      earlier.protocol in ["any", rule.protocol] and
      contains?(earlier.ports, rule.ports) and contains?(earlier.source_ports, rule.source_ports) and
      contains?(earlier.source, rule.source) and contains?(earlier.destination, rule.destination)
  end

  defp contains?(:any, _), do: true
  defp contains?(same, same), do: true

  defp contains?(left, right) when is_list(left) and is_list(right) do
    Enum.all?(right, fn {lo, hi} ->
      Enum.any?(left, fn {first, last} -> first <= lo and hi <= last end)
    end)
  end

  defp contains?(_, _), do: false
end
