defmodule GaoSense.Configd.NetworkImpact do
  @moduledoc """
  Count the impact of destructive PF and ARP operations. Fixed read probes
  only. Never return packet endpoints, MACs, PF identifiers or command text.
  """
  alias GaoSense.Configd.{FilterData, Interfaces}

  def dispatch("filter.flush." <> table, [], read) when table in ~w(states sources) do
    output = read.(~w(-v -s info))
    info = FilterData.info(output)

    count =
      case table do
        "states" ->
          info.states

        "sources" ->
          [_, n] =
            Regex.run(~r/^Source Tracking Table[^\n]*\n +current entries +(\d+) *$/m, output)

          String.to_integer(n)
      end

    %{preview: true, pf_enabled: info.enabled, target: table, affected: count}
  end

  def dispatch("filter.kill.table", [name], read) do
    unless FilterData.table_name?(name), do: throw(:invalid_parameters)
    counts = FilterData.table_counts(read.(~w(-vv -s Tables)))

    %{
      preview: true,
      table: name,
      present: Map.has_key?(counts, name),
      addresses: Map.get(counts, name, 0)
    }
  end

  def dispatch("filter.kill.state", [selector], read) do
    unless Regex.match?(~r/\A[0-9a-f]{16}\/[0-9a-f]{8}\z/i, selector),
      do: throw(:invalid_parameters)

    [id, creator] = String.downcase(selector, :ascii) |> String.split("/")
    text = read.(~w(-vv -s states))
    rows = FilterData.states(text)

    ids =
      Regex.scan(
        ~r/^\s*id:\s+([a-f0-9]{16})\s+creatorid:\s+([a-f0-9]{8})\b/im,
        String.downcase(text, :ascii),
        capture: :all_but_first
      )

    true = length(ids) == length(rows)
    true = length(Enum.uniq(ids)) == length(ids)
    matches = for {[^id, ^creator], row} <- Enum.zip(ids, rows), do: row
    %{preview: true, affected: length(matches), matches: matches}
  end

  def dispatch("interface.flush.arp", [], read), do: arp(read, nil)

  def dispatch("interface.remove.arp", [ip], read) do
    case FilterData.ip(ip) do
      {:ok, {_, _, _, _}} -> arp(read, ip)
      _ -> throw(:invalid_parameters)
    end
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp arp(read, target) do
    {:ok, entries} = Interfaces.Tables.parse(:arp, read.(:arp_cache))
    matches = for row <- entries, is_nil(target) or row.ip == target, do: row
    {reserved, dynamic} = Enum.split_with(matches, & &1.permanent)

    %{
      preview: true,
      permanent: length(reserved),
      dynamic: length(dynamic),
      ambiguous: not is_nil(target) and length(matches) > 1,
      dynamic_by_interface: Enum.frequencies_by(dynamic, & &1.intf)
    }
  end
end
