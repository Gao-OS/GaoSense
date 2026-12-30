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
      unless Enum.all?(plan["forwards"], &forward?(&1, aliases)), do: throw(:invalid_forward)
      :ok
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
        unless Enum.all?(values, &port?/1), do: throw(:invalid_alias)
        {name, %{families: [], type: :port, single: length(values) == 1}}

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
    fields?(row, ~w(action interface family protocol source destination port)) and
      row["action"] in ["pass", "block"] and row["family"] in ["inet", "inet6"] and
      protocol?(row["family"], row["protocol"]) and
      address?(row["source"], row["family"], aliases) and
      address?(row["destination"], row["family"], aliases) and
      (row["port"] == "any" or
         (row["protocol"] in ["tcp", "udp"] and
            (port?(row["port"]) or match?(%{type: :port}, aliases[row["port"]]))))
  end

  defp protocol?("inet", "icmp"), do: true
  defp protocol?("inet6", "ipv6-icmp"), do: true
  defp protocol?(_, proto), do: proto in ["any", "tcp", "udp"]

  # A translation must resolve to exactly one operand, before any
  # family projection. Never select just the first member of a group.
  defp target?(value, aliases),
    do: ipv4?(value) or match?(%{type: "host", single: true, families: ["inet"]}, aliases[value])

  defp translation_port?(value, aliases),
    do: port?(value) or match?(%{type: :port, single: true}, aliases[value])

  defp nat?(row, aliases) do
    fields?(row, ~w(interface source destination target)) and
      address?(row["source"], "inet", aliases) and address?(row["destination"], "inet", aliases) and
      (row["target"] == row["interface"] <> "ip" or target?(row["target"], aliases))
  end

  defp forward?(row, aliases) do
    fields?(row, ~w(interface protocol source port target target_port)) and
      row["protocol"] in ["tcp", "udp"] and address?(row["source"], "inet", aliases) and
      translation_port?(row["port"], aliases) and translation_port?(row["target_port"], aliases) and
      target?(row["target"], aliases)
  end

  defp fields?(row, keys) do
    is_map(row) and map_size(row) == length(keys) and
      Enum.all?(keys, &(is_binary(row[&1]) and byte_size(row[&1]) in 1..64)) and
      Regex.match?(@interface, row["interface"])
  end

  defp address?(value, family, aliases) do
    value == "any" or Regex.match?(@reference, value) or
      (is_map(aliases[value]) and family in aliases[value].families) or literal?(value, family)
  end

  defp port?(s),
    do:
      is_binary(s) and Regex.match?(~r/\A[1-9][0-9]{0,4}\z/, s) and String.to_integer(s) <= 65_535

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
