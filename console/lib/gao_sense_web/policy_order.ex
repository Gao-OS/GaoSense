defmodule GaoSenseWeb.PolicyOrder do
  @moduledoc """
  Analyze single-rule containment separately for filters, NAT and redirects.
  Report only complete coverage. Dynamic interface references are opaque.
  """

  alias GaoSense.FirewallPlan

  def translations(plan), do: Map.new(~w(nat forwards), &{&1, check(plan, &1)})

  def check(plan, kind \\ "rules") do
    aliases = Map.new(plan["aliases"], &{&1["name"], &1["values"]})

    indexed =
      plan[kind]
      |> Enum.map(&normalize(&1, aliases))
      |> Enum.with_index()

    for {rule, index} <- indexed,
        {earlier, prior} <- [
          Enum.find(indexed, fn {other, i} -> i < index and covers?(other, rule) end)
        ],
        into: %{} do
      {index, %{prior: prior, conflict: earlier.action != rule.action}}
    end
  end

  defp normalize(rule, aliases) do
    family = rule["family"] || "inet"
    ports = port_ranges(rule["port"], aliases)

    outcome =
      cond do
        rule["action"] ->
          rule["action"]

        rule["target_port"] ->
          # A covered subrange translates identically when its offset matches.
          [{listen, _}] = ports
          [{target, _}] = port_ranges(rule["target_port"], aliases)
          {values(aliases, rule["target"]), target - listen}

        true ->
          {values(aliases, rule["target"]), Map.get(rule, "port_mode", "auto")}
      end

    %{
      action: outcome,
      interface: rule["interface"],
      family: family,
      protocol: rule["protocol"] || "any",
      source: address(rule["source"], family, aliases),
      destination: address(rule["destination"] || rule["interface"] <> "ip", family, aliases),
      ports: ports,
      source_ports: port_ranges(rule["source_port"], aliases)
    }
  end

  defp values(aliases, name), do: Map.get(aliases, name, [name])

  defp port_ranges(name, _) when name in [nil, "any"], do: :any

  defp port_ranges(name, aliases) do
    # Combine consecutive spans so a range covered by adjacent members
    # of a single alias is recognized without enumerating individual ports.
    values(aliases, name)
    |> Enum.map(&FirewallPlan.port_span/1)
    |> Enum.sort()
    |> Enum.reduce([], fn
      {lo, hi}, [{first, last} | rest] when lo == last + 1 -> [{first, hi} | rest]
      span, acc -> [span | acc]
    end)
  end

  defp address("any", _, _), do: :any

  defp address(name, family, aliases) do
    # Aliases may mix IPv4 and IPv6. The compiler expands just one family.
    ranges =
      for item <- values(aliases, name),
          String.contains?(item, ":") == (family == "inet6"),
          [host | prefix] = String.split(item, "/"),
          {:ok, ip} <- [:inet.parse_strict_address(String.to_charlist(host))] do
        width = if family == "inet6", do: 16, else: 8
        bytes = for word <- Tuple.to_list(ip), into: <<>>, do: <<word::size(width)>>
        first = :binary.decode_unsigned(bytes)
        bits = tuple_size(ip) * width
        size = if prefix == [], do: 1, else: Integer.pow(2, bits - String.to_integer(hd(prefix)))
        {first, first + size - 1}
      end

    if ranges == [], do: {:dynamic, name}, else: ranges
  end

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
