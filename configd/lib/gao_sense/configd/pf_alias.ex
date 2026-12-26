defmodule GaoSense.Configd.PFAlias do
  @moduledoc false
  import GaoSense.Configd.PFPolicy.Fields
  alias GaoSense.Configd.FilterData

  # Static aliases are expanded directly into the rule transaction. No
  # separate, mutable PF table namespace survives a restore. Never evaluate
  # DNS names, URLs, files, shell snippets or nested aliases.
  @name ~r/\A(?:[A-Za-z][A-Za-z0-9_]{0,30}|_[A-Za-z0-9][A-Za-z0-9_]{0,29})\z/
  @ifaddr ~r/\A(wan|lan|opt[0-9]+)ip\z/

  def parse(node, interfaces) do
    version(node, "1.0.2")
    section = fields(node)
    unless Map.keys(section) -- ~w(geoip aliases) == [], do: throw(:invalid_alias)
    rows = children(section["aliases"])
    if length(rows) > 512, do: throw(:too_large)

    aliases =
      Enum.reduce(rows, %{}, fn row, aliases ->
        unless row.tag == "alias" and Map.keys(row.attrs) -- ["uuid"] == [],
          do: throw(:invalid_alias)

        data = fields(row)
        name = scalar(data, "name")

        unless Regex.match?(@name, name) and name != "any" and
                 not Regex.match?(@ifaddr, name) and not Map.has_key?(interfaces, name) and
                 not Map.has_key?(aliases, name),
               do: throw(:invalid_alias)

        value =
          case scalar(data, "enabled") do
            "1" -> parse_value(data)
            "0" -> nil
            _ -> throw(:invalid_alias)
          end

        Map.put(aliases, name, value)
      end)

    Map.reject(aliases, fn {_, v} -> is_nil(v) end)
  end

  defp parse_value(data) do
    validate(
      data,
      ~w(enabled name type content categories description),
      ~w(counters),
      ~w(path_expression proto interface updatefreq password username authtype expire)
    )

    content = scalar(data, "content")
    if byte_size(content) > 16_384, do: throw(:too_large)
    entries = String.split(content, "\n") |> Enum.map(&String.trim/1) |> Enum.reject(&(&1 == ""))
    if entries == [], do: throw(:invalid_alias)
    if length(entries) > 256, do: throw(:too_large)

    case scalar(data, "type") do
      "port" ->
        {:port, entries |> Enum.map(&port(&1, true)) |> Enum.uniq()}

      type when type in ["network", "host"] ->
        by_family =
          entries
          |> Enum.map(&literal(&1, type == "network"))
          |> Enum.uniq()
          |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))

        {:address, by_family}

      _ ->
        throw(:invalid_alias)
    end
  end

  def match(row, family, kind, ctx) do
    proto = protocol(row, family, kind)
    {src, s} = endpoint(row, "source", family, proto, kind, ctx)
    {dst, d} = endpoint(row, "destination", family, proto, kind, ctx)
    count = if proto == " proto { tcp udp }", do: s * d * 2, else: s * d
    {proto <> " from " <> src <> " to " <> dst, count}
  end

  defp endpoint(row, key, family, proto, kind, ctx) do
    name = scalar(row, key <> "_net")
    values = addresses(name, family, kind, ctx)
    inverse = flag(row, key <> "_not")

    if inverse and (ctx.preview or length(values) != 1 or name == "any"),
      do: throw(:unsupported_rule)

    prefix = if inverse, do: "! ", else: ""
    address = prefix <> group(values)

    case scalar(row, key <> "_port") do
      value when value in ["", "any"] ->
        {address, length(values)}

      _ when proto in ["", " proto icmp", " proto ipv6-icmp"] ->
        throw(:unsupported_rule)

      value ->
        ports = ports(ctx, value)
        {address <> " port " <> group(ports), length(values) * length(ports)}
    end
  end

  defp group([one]), do: one
  defp group(many), do: "{ " <> Enum.join(many, " ") <> " }"

  defp addresses("any", _, _, _), do: ["any"]

  defp addresses(name, family, kind, ctx) do
    cond do
      Map.has_key?(ctx.interfaces, name) ->
        {device, _} = interface(ctx, name)
        value = "(#{device}:network)"

        if family == "inet6" and kind in [:preview, :filter],
          do: [value, "fe80::/10"],
          else: [value]

      not ctx.preview and Regex.match?(@ifaddr, name) ->
        [interface_address(ctx, name, "")]

      true ->
        resolve(ctx, name, family)
    end
  end

  defp interface_address(ctx, value, suffix) do
    [_, name] = Regex.run(@ifaddr, value)
    {device, _} = interface(ctx, name)
    "(#{device}#{suffix})"
  end

  defp resolve(ctx, name, family) do
    case ctx.aliases[name] do
      nil ->
        case literal(name, true) do
          {^family, value} -> [value]
          _ -> throw(:unsupported_rule)
        end

      {:address, groups} ->
        groups[family] || throw(:unsupported_rule)

      _ ->
        throw(:unsupported_rule)
    end
  end

  def target(ctx, value, family, kind) do
    if Regex.match?(@ifaddr, value) do
      interface_address(ctx, value, if(kind == :nat, do: ":0", else: ""))
    else
      case resolve(ctx, value, family) do
        [host] ->
          if String.contains?(host, "/"), do: throw(:unsupported_rule)
          host

        _ ->
          throw(:unsupported_rule)
      end
    end
  end

  defp ports(ctx, name) do
    case ctx.aliases[name] do
      nil -> [port(name, not ctx.preview)]
      {:port, ports} -> ports
      _ -> throw(:unsupported_rule)
    end
  end

  def translation_port(ctx, name, ranges \\ false) do
    case ports(ctx, name) do
      [value] ->
        if not ranges and String.contains?(value, ":"), do: throw(:unsupported_rule)
        value

      _ ->
        throw(:unsupported_rule)
    end
  end

  defp port(value, ranges) when byte_size(value) <= 11 do
    case String.split(value, [":", "-"], parts: 2) do
      [one] ->
        Integer.to_string(number(one, 65_535))

      [first, last] when ranges ->
        a = number(first, 65_535)
        b = number(last, 65_535)
        if a >= b, do: throw(:unsupported_rule)
        "#{a}:#{b}"

      _ ->
        throw(:unsupported_rule)
    end
  end

  defp port(_, _), do: throw(:unsupported_rule)

  defp literal(value, networks) when byte_size(value) <= 64 do
    [host | suffix] = String.split(value, "/", parts: 2)

    case FilterData.ip(host) do
      {:ok, ip} ->
        family = if tuple_size(ip) == 4, do: "inet", else: "inet6"
        host = to_string(:inet.ntoa(ip))

        case suffix do
          [] ->
            {family, host}

          [prefix] when networks ->
            width = if family == "inet", do: 8, else: 16
            bits = width * tuple_size(ip)
            n = if prefix == "0", do: 0, else: number(prefix, bits)
            bytes = for part <- Tuple.to_list(ip), into: <<>>, do: <<part::size(width)>>
            <<_::size(n), rest::size(bits - n)>> = bytes
            if rest != 0, do: throw(:unsupported_rule)
            {family, "#{host}/#{n}"}

          _ ->
            throw(:unsupported_rule)
        end

      _ ->
        throw(:unsupported_rule)
    end
  end

  defp literal(_, _), do: throw(:unsupported_rule)
end
