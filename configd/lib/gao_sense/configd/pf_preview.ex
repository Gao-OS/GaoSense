defmodule GaoSense.Configd.PFPreview do
  @moduledoc """
  Compile the OPNsense MVC user filter section into a private PF fragment.
  This is deliberately incomplete as an appliance policy. There are no
  automatic rules, NAT, anchors, external aliases or plugin contributions.
  """

  alias GaoSense.Configd.{Config, FilterData}

  @header "# GaoSense preview only - MVC user filter rules, incomplete policy\n"
  @fields ~w(enabled sequence action quick interface direction ipprotocol protocol
             source_net source_port destination_net destination_port log statetype
             disablereplyto description audit categories)
  @off ~w(interfacenot received-on-not source_not destination_not allowopts nosync
          nopfsync tcpflags_any)
  @empty ~w(state-policy received-on icmptype icmp6type divert-to gateway replyto
            statetimeout udp-first udp-multiple udp-single max-src-nodes max-src-states
            max-src-conn max max-src-conn-rate max-src-conn-rates max-pkt-rate-number
            max-pkt-rate-seconds overload adaptivestart adaptiveend prio set-prio
            set-prio-low tag tagged tcpflags1 tcpflags2 sched tos shaper1 shaper2)
  @protocols %{
    "any" => "",
    "TCP" => " proto tcp",
    "UDP" => " proto udp",
    "tcp" => " proto tcp",
    "udp" => " proto udp",
    "TCP/UDP" => " proto { tcp udp }",
    "tcp/udp" => " proto { tcp udp }"
  }

  @spec compile(binary()) ::
          {:ok, %{content: binary(), rules: pos_integer(), disabled: non_neg_integer()}}
          | {:error, atom()}
  def compile(xml) do
    with {:ok, tree} <- Config.parse(xml) do
      unless Config.select(tree, ~w(filter rule)) == [], do: throw(:legacy_filter)
      interfaces = tree |> section(["interfaces"]) |> assignments()
      filter = tree |> section(~w(OPNsense Firewall Filter)) |> unique_children()

      unless Map.keys(filter) -- ~w(general rules snatrules npt onetoone) == [],
        do: throw(:invalid_rules)

      rules = children(filter["rules"] || throw(:invalid_rules))
      unless length(rules) in 1..4096, do: throw(:invalid_rules)

      entries = Enum.map(rules, &rule(&1, interfaces))
      active = Enum.reject(entries, &is_nil/1)
      if active == [], do: throw(:no_active_rules)
      keys = Enum.map(active, &elem(&1, 0))
      if Enum.uniq(keys) != keys, do: throw(:ambiguous_order)

      lines = active |> Enum.sort_by(&elem(&1, 0)) |> Enum.map(&elem(&1, 1))

      {:ok,
       %{
         content: IO.iodata_to_binary([@header, lines]),
         rules: length(active),
         disabled: length(entries) - length(active)
       }}
    end
  catch
    :throw, reason when is_atom(reason) -> {:error, reason}
  end

  defp section(node, []), do: node

  defp section(node, [key | rest]) do
    case Config.select(node, [key]) do
      [child] -> section(child, rest)
      _ -> throw(:invalid_rules)
    end
  end

  defp children(node) do
    Enum.reject(node.content, fn
      text when is_binary(text) ->
        unless String.trim(text) == "", do: throw(:invalid_rules)
        true

      _ ->
        false
    end)
  end

  defp unique_children(node, keys \\ :all) do
    Enum.reduce(children(node), %{}, fn child, acc ->
      if Map.has_key?(acc, child.tag), do: throw(:invalid_rules)
      if keys == :all or child.tag in keys, do: Map.put(acc, child.tag, child), else: acc
    end)
  end

  defp assignments(node) do
    Map.new(unique_children(node), fn {name, child} ->
      fields = unique_children(child, ~w(enable if ipaddr ipaddrv6 gateway gatewayv6))
      {name, Map.new(fields, fn {key, _} -> {key, scalar(fields, key)} end)}
    end)
  end

  defp rule(%Config{tag: "rule", attrs: attrs} = node, interfaces) do
    unless Map.keys(attrs) -- ["uuid"] == [], do: throw(:unsupported_rule)
    fields = unique_children(node)

    case scalar(fields, "enabled") do
      "0" -> nil
      "1" -> active_rule(fields, interfaces)
      _ -> throw(:unsupported_rule)
    end
  end

  defp rule(_, _), do: throw(:invalid_rules)

  defp active_rule(fields, interfaces) do
    Enum.each(fields, fn {key, _} ->
      value = scalar(fields, key)

      unless key in @fields or (key in @off and value == "0") or
               (key in @empty and value == ""),
             do: throw(:unsupported_rule)
    end)

    unless scalar(fields, "quick") == "1" and scalar(fields, "direction") == "in",
      do: throw(:unsupported_rule)

    seq = number(scalar(fields, "sequence"), 999_999)
    family = choice(scalar(fields, "ipprotocol"), ~w(inet inet6))
    action = choice(scalar(fields, "action"), ~w(pass block))
    state = choice(scalar(fields, "statetype", "keep"), ~w(keep none))
    log = choice(scalar(fields, "log", "0"), ~w(0 1))
    reply_off = choice(scalar(fields, "disablereplyto", "0"), ~w(0 1))
    proto = Map.get(@protocols, scalar(fields, "protocol")) || throw(:unsupported_rule)
    {device, assignment} = interface(scalar(fields, "interface"), interfaces)

    # A gateway may cause OPNsense to synthesize reply-to from runtime state.
    if action == "pass" and reply_off == "0" and routed?(assignment, family),
      do: throw(:unsupported_rule)

    from = endpoint(fields, "source", family, proto, interfaces)
    to = endpoint(fields, "destination", family, proto, interfaces)
    verb = if action == "pass", do: "pass", else: "block drop"
    logging = if log == "1", do: " log", else: ""

    suffix =
      case {action, state} do
        {"pass", "keep"} -> " keep state"
        {"pass", "none"} -> " no state"
        {"block", _} -> ""
      end

    {{seq, device},
     "#{verb} in#{logging} quick on #{device} #{family}#{proto} from #{from} to #{to}#{suffix}\n"}
  end

  defp scalar(fields, key, default \\ "") do
    case Map.get(fields, key) do
      nil ->
        default

      %Config{attrs: attrs} = node when map_size(attrs) == 0 ->
        Config.text(node) || throw(:unsupported_rule)

      _ ->
        throw(:unsupported_rule)
    end
  end

  defp choice(value, values) do
    if value in values, do: value, else: throw(:unsupported_rule)
  end

  defp number(value, max) do
    unless Regex.match?(~r/\A[1-9][0-9]{0,5}\z/, value), do: throw(:unsupported_rule)
    n = String.to_integer(value)
    if n > max, do: throw(:unsupported_rule)
    n
  end

  defp interface(name, interfaces) do
    assignment = Map.get(interfaces, name) || throw(:invalid_interface)
    device = assignment["if"] || throw(:invalid_interface)

    unless assignment["enable"] in ["", "1"] and byte_size(device) <= 15 and
             Regex.match?(~r/\A[A-Za-z][A-Za-z0-9_]*[0-9]+(?:\.[0-9]+)?\z/, device),
           do: throw(:invalid_interface)

    {device, assignment}
  end

  defp routed?(assignment, "inet") do
    ip = assignment["ipaddr"]

    assignment["gateway"] not in [nil, ""] or
      (ip not in [nil, ""] and not match?({:ok, {_, _, _, _}}, FilterData.ip(ip)))
  end

  defp routed?(assignment, "inet6") do
    ip = assignment["ipaddrv6"]

    assignment["gatewayv6"] not in [nil, ""] or
      (ip not in [nil, "", "idassoc6"] and
         not match?({:ok, {_, _, _, _, _, _, _, _}}, FilterData.ip(ip)))
  end

  defp endpoint(fields, prefix, family, proto, interfaces) do
    network = scalar(fields, prefix <> "_net")

    address =
      cond do
        network == "any" ->
          "any"

        Map.has_key?(interfaces, network) ->
          {device, _} = interface(network, interfaces)

          if family == "inet6",
            do: "{ (#{device}:network) fe80::/10 }",
            else: "(#{device}:network)"

        true ->
          literal(network, family)
      end

    case scalar(fields, prefix <> "_port") do
      port when port in ["", "any"] -> address
      _ when proto == "" -> throw(:unsupported_rule)
      port -> address <> " port " <> Integer.to_string(number(port, 65_535))
    end
  end

  defp literal(value, family) when byte_size(value) <= 64 do
    [host | suffix] = String.split(value, "/", parts: 2)

    with {:ok, ip} <- FilterData.ip(host),
         true <-
           (family == "inet" and tuple_size(ip) == 4) or
             (family == "inet6" and tuple_size(ip) == 8) do
      host = to_string(:inet.ntoa(ip))

      case suffix do
        [] ->
          host

        [prefix] ->
          width = if family == "inet", do: 8, else: 16
          bits = width * tuple_size(ip)
          n = if prefix == "0", do: 0, else: number(prefix, bits)
          bytes = for part <- Tuple.to_list(ip), into: <<>>, do: <<part::size(width)>>
          <<_::size(n), rest::size(bits - n)>> = bytes
          if rest != 0, do: throw(:unsupported_rule)
          "#{host}/#{n}"
      end
    else
      _ -> throw(:unsupported_rule)
    end
  end

  defp literal(_, _), do: throw(:unsupported_rule)
end
