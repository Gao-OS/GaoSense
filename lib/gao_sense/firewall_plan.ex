defmodule GaoSense.FirewallPlan do
  @moduledoc """
  The portable, unprivileged policy format. List order determines rule
  order. The root compiler resolves logical interfaces on the target.
  """

  @collections ~w(aliases rules nat forwards)
  @interface ~r/\A(?:lan|wan|opt[1-9][0-9]*)\z/
  @reference ~r/\A(?:lan|wan|opt[1-9][0-9]*)(?:ip)?\z/
  @name ~r/\A(?:[A-Za-z][A-Za-z0-9_]{0,30}|_[A-Za-z0-9][A-Za-z0-9_]{0,29})\z/

  def validate(plan), do: validate(plan, :complete)

  def validate_interfaces(plan, interfaces) do
    with :ok <- validate(plan) do
      known = MapSet.new(Enum.flat_map(interfaces, &[&1.id, &1.id <> "ip"]))

      endpoints =
        for kind <- ~w(rules nat forwards),
            item <- plan[kind],
            key <- ~w(interface source destination target),
            name <- [item[key]],
            is_binary(name) and Regex.match?(@reference, name),
            do: name

      if Enum.all?(endpoints, &MapSet.member?(known, &1)), do: :ok, else: {:error, :interface}
    end
  end

  # Keep metadata and drafts compact. Expand only for the appliance
  # compiler, which handles scalar translations in both import paths.
  def bind(plan), do: validate(plan, :bind)

  # Allow an alias library or an in-progress draft before the first filter.
  # All existing references are still validated, including NAT destinations.
  def validate_draft(plan), do: validate(plan, :draft)

  defp validate(%{"version" => 1} = plan, mode) when map_size(plan) == 5 do
    with true <- Enum.all?(@collections, &is_list(plan[&1])),
         true <- Enum.all?(@collections, &(length(plan[&1]) <= 64)) or throw(:too_large),
         true <- byte_size(JSON.encode!(plan)) <= 65_536 or throw(:too_large) do
      aliases = Map.new(plan["aliases"], &parse_alias/1)
      if map_size(aliases) != length(plan["aliases"]), do: throw(:invalid_alias)

      unless (mode == :draft or plan["rules"] != []) and
               Enum.all?(plan["rules"], &rule?(&1, aliases)),
             do: throw(:invalid_rule)

      unless Enum.all?(plan["nat"], &nat?(&1, aliases)), do: throw(:invalid_nat)

      {entries, _} =
        Enum.map_reduce(plan["forwards"], 0, fn row, total ->
          {first, last, offset} = forward(row, aliases)
          count = total + last - first + 1
          if count > 256, do: throw(:too_large)
          {{row, first, last, offset}, count}
        end)

      if mode == :bind do
        forwards =
          for {row, first, last, offset} <- entries, port <- first..last do
            %{
              row
              | "port" => Integer.to_string(port),
                "target_port" => Integer.to_string(port + offset)
            }
          end

        {:ok, %{plan | "forwards" => forwards}}
      else
        :ok
      end
    else
      _ -> {:error, :invalid_plan}
    end
  rescue
    _ -> {:error, :invalid_plan}
  catch
    :throw, reason -> {:error, reason}
  end

  defp validate(_, _), do: {:error, :invalid_plan}

  defp parse_alias(%{"name" => name, "type" => type, "values" => values} = entry)
       when map_size(entry) == 3 and is_binary(name) and is_list(values) and
              length(values) in 1..32 do
    valid =
      Regex.match?(@name, name) and not Regex.match?(@reference, name) and
        name not in ["any", "all", "self"] and values == Enum.uniq(values)

    unless valid, do: throw(:invalid_alias)

    case type do
      "port" ->
        spans = Enum.map(values, &port_span/1)
        if nil in spans or overlap?(Enum.sort(spans)), do: throw(:invalid_alias)
        {name, %{families: [], type: :port, spans: spans}}

      kind when kind in ["host", "network"] ->
        for value <- values do
          unless is_binary(value) and String.contains?(value, "/") == (kind == "network") and
                   (literal?(value, "inet") or literal?(value, "inet6")),
                 do: throw(:invalid_alias)
        end

        families =
          Enum.uniq(Enum.map(values, &if(String.contains?(&1, ":"), do: "inet6", else: "inet")))

        {name, %{families: families, type: kind, single: length(values) == 1}}

      _ ->
        throw(:invalid_alias)
    end
  end

  defp parse_alias(_), do: throw(:invalid_alias)

  defp rule?(row, aliases) do
    fields?(row, ~w(action interface family protocol source destination port), ~w(source_port)) and
      row["action"] in ["pass", "block"] and row["family"] in ["inet", "inet6"] and
      protocol?(row["family"], row["protocol"]) and
      address?(row["source"], row["family"], aliases) and
      address?(row["destination"], row["family"], aliases) and
      match_port?(row, "port", aliases) and match_port?(row, "source_port", aliases)
  end

  defp protocol?("inet", "icmp"), do: true
  defp protocol?("inet6", "ipv6-icmp"), do: true
  defp protocol?(_, proto), do: proto in ["any", "tcp", "udp"]

  # A translation must resolve to exactly one operand, before any
  # family projection. Never select just the first member of a group.
  defp target?(value, aliases),
    do: ipv4?(value) or match?(%{type: "host", single: true, families: ["inet"]}, aliases[value])

  defp match_port?(row, key, aliases) do
    value = Map.get(row, key, "any")

    value == "any" or
      (row["protocol"] in ~w(tcp udp) and
         (port_span(value) != nil or match?(%{type: :port}, aliases[value])))
  end

  defp nat?(row, aliases) do
    fields?(row, ~w(interface source destination target), ~w(protocol source_port port port_mode)) and
      Map.get(row, "protocol", "any") in ~w(any tcp udp) and
      Map.get(row, "port_mode", "auto") in ~w(auto static) and
      match_port?(row, "port", aliases) and match_port?(row, "source_port", aliases) and
      address?(row["source"], "inet", aliases) and address?(row["destination"], "inet", aliases) and
      (row["target"] == row["interface"] <> "ip" or target?(row["target"], aliases))
  end

  defp forward(row, aliases) do
    with true <-
           fields?(row, ~w(interface protocol source port target target_port), ~w(source_port)),
         true <- row["protocol"] in ~w(tcp udp),
         true <- match_port?(row, "source_port", aliases),
         true <- address?(row["source"], "inet", aliases) and target?(row["target"], aliases),
         {first, last} <- translation(row["port"], aliases),
         {target, final} <- translation(row["target_port"], aliases),
         true <- last - first == final - target and last - first < 64 do
      {first, last, target - first}
    else
      _ -> throw(:invalid_forward)
    end
  end

  defp translation(value, aliases) do
    case aliases[value] do
      %{type: :port, spans: [span]} -> span
      nil -> port_span(value)
      _ -> nil
    end
  end

  defp fields?(row, required, optional) do
    is_map(row) and Map.keys(row) -- (required ++ optional) == [] and
      Enum.all?(required, &Map.has_key?(row, &1)) and
      Enum.all?(row, fn {_, v} -> is_binary(v) and byte_size(v) in 1..64 end) and
      Regex.match?(@interface, row["interface"])
  end

  defp address?(value, family, aliases) do
    value == "any" or Regex.match?(@reference, value) or
      (is_map(aliases[value]) and family in aliases[value].families) or literal?(value, family)
  end

  @doc "Parse an inclusive decimal port or first:last interval without enumerating the ports."
  def port_span(value) when is_binary(value) and byte_size(value) in 1..11 do
    case Regex.run(~r/\A([1-9][0-9]{0,4})(?::([1-9][0-9]{0,4}))?\z/, value,
           capture: :all_but_first
         ) do
      [one] ->
        port = String.to_integer(one)
        if port <= 65_535, do: {port, port}

      [first, last] ->
        lo = String.to_integer(first)
        hi = String.to_integer(last)
        if lo < hi and hi <= 65_535, do: {lo, hi}

      _ ->
        nil
    end
  end

  def port_span(_), do: nil

  defp overlap?([{_, hi}, {lo, _} | _]) when lo <= hi, do: true
  defp overlap?([_ | rest]), do: overlap?(rest)
  defp overlap?([]), do: false

  defp ipv4?(value), do: not String.contains?(value, "/") and literal?(value, "inet")

  defp literal?(value, family) when byte_size(value) <= 64 do
    [host | mask] = String.split(value, "/", parts: 2)

    with true <- Regex.match?(~r/\A[0-9A-Fa-f:.]+\z/, host),
         {:ok, ip} <- :inet.parse_strict_address(String.to_charlist(host)),
         true <- family == "inet" == (tuple_size(ip) == 4) do
      width = if family == "inet", do: 8, else: 16
      bits = width * tuple_size(ip)

      case mask do
        [] ->
          true

        [p] ->
          with true <- Regex.match?(~r/\A(?:0|[1-9][0-9]{0,2})\z/, p),
               n when n <= bits <- String.to_integer(p) do
            bytes = for part <- Tuple.to_list(ip), into: <<>>, do: <<part::size(width)>>
            <<_::size(n), rest::size(bits - n)>> = bytes
            rest == 0
          else
            _ -> false
          end
      end
    else
      _ -> false
    end
  end

  defp literal?(_, _), do: false
end
