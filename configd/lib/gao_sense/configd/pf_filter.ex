defmodule GaoSense.Configd.PFFilter do
  @moduledoc false
  import GaoSense.Configd.PFPolicy.Fields
  alias GaoSense.Configd.{FilterData, PFAlias}

  @fields ~w(enabled sequence action quick interface direction ipprotocol protocol
             source_net source_port source_not destination_net destination_port destination_not
             log statetype disablereplyto description audit categories)
  @off ~w(interfacenot received-on-not allowopts nosync nopfsync tcpflags_any)
  @empty ~w(state-policy received-on icmptype icmp6type divert-to gateway replyto
            statetimeout udp-first udp-multiple udp-single max-src-nodes max-src-states
            max-src-conn max max-src-conn-rate max-src-conn-rates max-pkt-rate-number
            max-pkt-rate-seconds overload adaptivestart adaptiveend prio set-prio
            set-prio-low tag tagged tcpflags1 tcpflags2 sched tos shaper1 shaper2)

  def build(section, ctx) do
    rows = children(section)
    if rows == [], do: throw(:invalid_rules)
    result = ordered(rows, :filter, &render(&1, ctx))
    if result.count == 0, do: throw(:no_active_rules)
    result
  end

  defp render(fields, ctx) do
    validate(fields, @fields, @off, @empty)
    unless flag(fields, "quick"), do: throw(:unsupported_rule)
    direction = choice(scalar(fields, "direction"), if(ctx.preview, do: ["in"], else: ~w(in out)))

    action =
      choice(
        scalar(fields, "action"),
        if(ctx.preview, do: ~w(pass block), else: ~w(pass block reject))
      )

    state = choice(scalar(fields, "statetype", "keep"), ~w(keep none))
    log = if flag(fields, "log"), do: " log", else: ""
    reply_off = flag(fields, "disablereplyto")
    {device, assignment} = interface(ctx, scalar(fields, "interface"))

    families =
      case scalar(fields, "ipprotocol") do
        "inet46" when not ctx.preview -> ~w(inet inet6)
        value -> [choice(value, ~w(inet inet6))]
      end

    verb = %{"pass" => "pass", "block" => "block drop", "reject" => "block return"}[action]

    suffix =
      case {action, state} do
        {"pass", "keep"} -> " keep state"
        {"pass", "none"} -> " no state"
        _ -> ""
      end

    {lines, cost} =
      Enum.map_reduce(families, 0, fn family, acc ->
        # A gateway may cause OPNsense to synthesize reply-to from runtime state.
        if action == "pass" and direction == "in" and not reply_off and
             routed?(assignment, family),
           do: throw(:unsupported_rule)

        kind = if ctx.preview, do: :preview, else: :filter
        {match, count} = PFAlias.match(fields, family, kind, ctx)

        {"#{verb} #{direction}#{log} quick on #{device} #{family}#{match}#{suffix}\n",
         count + acc}
      end)

    {device, lines, cost}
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
end
