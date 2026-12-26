defmodule GaoSense.Configd.PFNat do
  @moduledoc false
  import GaoSense.Configd.PFPolicy.Fields
  alias GaoSense.Configd.{Config, PFAlias}

  @snat ~w(enabled sequence nonat interface ipprotocol protocol source_net source_not source_port
           destination_net destination_not destination_port target target_port staticnatport
           log categories description audit)
  @rdr ~w(sequence disabled interface ipprotocol protocol target local-port log category descr
          natreflection audit)

  def build(_, _, %{preview: true}) do
    empty = ordered([], :nat, &Function.identity/1)
    {empty, empty}
  end

  def build(tree, sections, ctx) do
    if children(sections["npt"]) != [] or children(sections["onetoone"]) != [],
      do: throw(:unsupported_nat)

    # DNat.xml is still mounted at /nat/rule+, while SNAT is an MVC
    # collection with its mode stored separately in /nat/outbound/mode.
    nat = one(tree, "nat", false)
    unless Enum.all?(children(nat), &(&1.tag in ~w(rule outbound))), do: throw(:unsupported_nat)
    outlet = if nat, do: one(nat, "outbound", false)
    outbound = fields(outlet)
    validate(outbound, ["mode"])
    mode = choice(scalar(outbound, "mode", "automatic"), ~w(advanced hybrid automatic disabled))
    general = fields(sections["general"])
    validate(general, ["snat_mode"])
    if scalar(general, "snat_mode", mode) != mode, do: throw(:unsupported_nat)

    snat = ordered(children(sections["snatrules"]), :nat, &source(&1, ctx))
    if snat.count > 0 and mode not in ["advanced", "hybrid"], do: throw(:unsupported_nat)
    rows = if nat, do: Config.select(nat, ["rule"]), else: []

    reflection_off =
      case Config.select(tree, ~w(system disablenatreflection)) do
        [node] -> Config.text(node) in ["yes", "1"]
        _ -> false
      end

    {snat, ordered(rows, :forward, &forward(&1, ctx, reflection_off))}
  end

  defp source(row, ctx) do
    validate(
      row,
      @snat,
      ~w(nosync endpoint-independent),
      ~w(poolopts poolopts_sourcehashkey tag tagged)
    )

    {device, _} = interface(ctx, scalar(row, "interface"))
    family = choice(scalar(row, "ipprotocol"), ~w(inet inet6))
    {match, cost} = PFAlias.match(row, family, :nat, ctx)
    log = if flag(row, "log"), do: " log", else: ""
    target = scalar(row, "target")
    port = scalar(row, "target_port")
    static = flag(row, "staticnatport")

    {verb, translation} =
      if flag(row, "nonat") do
        unless target == "" and port == "" and not static, do: throw(:unsupported_nat)
        {"no nat", ""}
      else
        address =
          if target == "", do: "(#{device}:0)", else: PFAlias.target(ctx, target, family, :nat)

        suffix =
          cond do
            static and port != "" -> throw(:unsupported_nat)
            static -> " static-port"
            port == "" -> " port 1024:65535"
            scalar(row, "protocol") == "any" -> throw(:unsupported_nat)
            true -> " port " <> PFAlias.translation_port(ctx, port, true)
          end

        {"nat", " -> " <> address <> suffix}
      end

    {device, "#{verb}#{log} on #{device} #{family}#{match}#{translation}\n", cost}
  end

  # Manual redirects are translations only. The caller must supply their
  # post-translation filter rule. Never synthesize a pass or reflection.
  defp forward(row, ctx, reflection_off) do
    validate(
      Map.drop(row, ~w(source destination)),
      @rdr,
      ~w(nordr nosync),
      ~w(tag tagged poolopts pass associated-rule-id)
    )

    unless scalar(row, "natreflection") == "disable" or
             (scalar(row, "natreflection") == "" and reflection_off),
           do: throw(:unsupported_nat)

    {device, _} = interface(ctx, scalar(row, "interface"))
    family = choice(scalar(row, "ipprotocol"), ~w(inet inet6))
    flat = row |> flatten("source") |> flatten("destination")
    # Only one-to-one destination port mappings. A range or multi-port
    # alias must not silently change meaning when translated.
    PFAlias.translation_port(ctx, scalar(flat, "destination_port"))
    {match, cost} = PFAlias.match(flat, family, :forward, ctx)
    target = PFAlias.target(ctx, scalar(row, "target"), family, :forward)
    port = PFAlias.translation_port(ctx, scalar(row, "local-port"))
    log = if flag(row, "log"), do: " log", else: ""
    {device, "rdr#{log} on #{device} #{family}#{match} -> #{target} port #{port}\n", cost}
  end

  defp flatten(row, key) do
    node = row[key] || throw(:unsupported_nat)
    if node.attrs != %{}, do: throw(:unsupported_nat)
    values = fields(node)
    validate(values, ~w(network address port not any))

    address =
      case Map.take(values, ~w(network address any)) |> Map.to_list() do
        [{"any", any}] ->
          unless Config.text(any) in ["", "1"], do: throw(:unsupported_nat)
          %Config{tag: "network", attrs: %{}, content: ["any"]}

        [{_, value}] ->
          value

        _ ->
          throw(:unsupported_nat)
      end

    row = Map.put(row, key <> "_net", address)

    Enum.reduce(~w(port not), row, fn field, acc ->
      if values[field], do: Map.put(acc, key <> "_" <> field, values[field]), else: acc
    end)
  end
end
