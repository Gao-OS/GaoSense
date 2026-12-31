defmodule GaoSense.Configd.PFPolicy.Fields do
  @moduledoc false
  alias GaoSense.Configd.Config

  def one(node, name, required \\ true) do
    case Config.select(node, [name]) do
      [child] -> child
      [] when not required -> nil
      _ -> throw(:invalid_rules)
    end
  end

  def children(nil), do: []

  def children(node) do
    Enum.reject(node.content, fn
      text when is_binary(text) ->
        unless String.trim(text) == "", do: throw(:invalid_rules)
        true

      _ ->
        false
    end)
  end

  # Model sections and simple fields are singletons. Never use a last-win
  # map for duplicated security-sensitive options.
  def fields(node, keys \\ :all) do
    Enum.reduce(children(node), %{}, fn child, acc ->
      if Map.has_key?(acc, child.tag), do: throw(:invalid_rules)
      if keys == :all or child.tag in keys, do: Map.put(acc, child.tag, child), else: acc
    end)
  end

  def version(nil, _), do: :ok

  def version(%Config{attrs: attrs}, expected) do
    unless attrs in [%{}, %{"version" => expected}], do: throw(:unsupported_version)
  end

  def validate(fields, supported, off \\ [], empty \\ []) do
    Enum.each(fields, fn {key, _} ->
      value = scalar(fields, key)

      unless key in supported or (key in off and value == "0") or (key in empty and value == ""),
        do: throw(:unsupported_rule)
    end)
  end

  def scalar(fields, key, default \\ "") do
    case Map.get(fields, key) do
      nil ->
        default

      %Config{attrs: attrs} = node when map_size(attrs) == 0 ->
        Config.text(node) || throw(:unsupported_rule)

      _ ->
        throw(:unsupported_rule)
    end
  end

  def choice(value, choices) do
    if value in choices, do: value, else: throw(:unsupported_rule)
  end

  def flag(fields, name), do: choice(scalar(fields, name, "0"), ~w(0 1)) == "1"

  def number(value, max) do
    unless Regex.match?(~r/\A[1-9][0-9]{0,5}\z/, value), do: throw(:unsupported_rule)
    n = String.to_integer(value)
    if n > max, do: throw(:unsupported_rule)
    n
  end

  def interface(ctx, name) do
    assignment = ctx.interfaces[name] || throw(:invalid_interface)
    device = assignment["if"] || throw(:invalid_interface)

    unless assignment["enable"] in ["", "1"] and byte_size(device) <= 15 and
             Regex.match?(~r/\A[A-Za-z][A-Za-z0-9_]*[0-9]+(?:\.[0-9]+)?\z/, device),
           do: throw(:invalid_interface)

    {device, assignment}
  end

  def protocol(row, family, kind) do
    case scalar(row, "protocol") do
      "any" when kind != :forward ->
        ""

      value when value in ["TCP", "tcp"] ->
        " proto tcp"

      value when value in ["UDP", "udp"] ->
        " proto udp"

      value when value in ["TCP/UDP", "tcp/udp"] ->
        " proto { tcp udp }"

      value when value in ["ICMP", "icmp"] and family == "inet" and kind == :filter ->
        " proto icmp"

      value when value in ["IPV6-ICMP", "ipv6-icmp"] and family == "inet6" and kind == :filter ->
        " proto ipv6-icmp"

      _ ->
        throw(:unsupported_rule)
    end
  end

  # A single bracketed PF rule can expand as a Cartesian product. Bound
  # both serialized bytes and the rule count before invoking pfctl.
  def ordered(rows, type, render) do
    if length(rows) > 4096, do: throw(:too_large)

    {lines, cost, bytes} =
      Enum.reduce(rows, {%{}, 0, 0}, fn node, {lines, cost, bytes} = acc ->
        unless node.tag == "rule" and Map.keys(node.attrs) -- ["uuid"] == [],
          do: throw(:invalid_rules)

        row = fields(node)

        enabled =
          if type == :forward,
            do: not flag(row, "disabled"),
            else: choice(scalar(row, "enabled"), ~w(0 1)) == "1"

        if enabled do
          seq = number(scalar(row, "sequence"), 999_999)
          {device, line, count} = render.(row)
          key = {seq, device}
          if Map.has_key?(lines, key), do: throw(:ambiguous_order)
          cost = cost + count
          bytes = bytes + IO.iodata_length(line)
          if cost > 16_384 or bytes > 262_144, do: throw(:too_large)
          {Map.put(lines, key, line), cost, bytes}
        else
          acc
        end
      end)

    %{
      lines: lines |> Enum.sort() |> Enum.map(&elem(&1, 1)),
      count: map_size(lines),
      disabled: length(rows) - map_size(lines),
      cost: cost,
      bytes: bytes
    }
  end
end

defmodule GaoSense.Configd.PFPolicy do
  @moduledoc """
  Compile the managed user rules of one OPNsense snapshot in PF order.
  Only this anchor is managed. OPNsense owns any automatic rules, NAT,
  anchors and plugin contributions outside the managed rule set.

  The source schema follows OPNsense core 48ca8f6e, Firewall Filter 1.0.6,
  Alias 1.0.2 and the DNat 1.0.0 mapping under nat/rule. A single invalid
  active row fails compilation. Identifiers and comments are never copied
  into PF syntax. Only validated operands and fixed directives are emitted.
  """

  import GaoSense.Configd.PFPolicy.Fields
  alias GaoSense.Configd.{Config, PFAlias, PFFilter, PFNat}

  @spec compile(binary()) ::
          {:ok,
           %{
             content: binary(),
             rules: pos_integer(),
             disabled: non_neg_integer(),
             aliases: non_neg_integer(),
             nat: non_neg_integer(),
             forwards: non_neg_integer()
           }}
          | {:error, atom()}
  def compile(xml), do: compile(xml, :managed)

  @doc false
  def compile(xml, mode) when mode in [:managed, :preview] do
    with {:ok, tree} <- Config.parse(xml), do: compile_tree(tree, mode)
  end

  @doc false
  def compile_tree(%Config{tag: "opnsense"} = tree, mode \\ :managed)
      when mode in [:managed, :preview] do
    unless Config.select(tree, ~w(filter rule)) == [], do: throw(:legacy_filter)
    interfaces = tree |> one("interfaces") |> assignments()
    fw = tree |> one("OPNsense") |> one("Firewall")
    filter = one(fw, "Filter")
    version(filter, "1.0.6")
    sections = fields(filter)

    unless Map.keys(sections) -- ~w(general rules snatrules npt onetoone) == [],
      do: throw(:invalid_rules)

    aliases =
      if mode == :preview, do: %{}, else: PFAlias.parse(one(fw, "Alias", false), interfaces)

    ctx = %{interfaces: interfaces, aliases: aliases, preview: mode == :preview}
    filters = PFFilter.build(sections["rules"], ctx)
    {nat, forwards} = PFNat.build(tree, sections, ctx)
    groups = [nat, forwards, filters]

    header =
      if ctx.preview,
        do: "# GaoSense preview only - MVC user filter rules, incomplete policy\n",
        else: "# GaoSense managed user rules only\n"

    if Enum.sum_by(groups, & &1.bytes) + byte_size(header) > 262_144 or
         Enum.sum_by(groups, & &1.cost) > 16_384,
       do: throw(:too_large)

    {:ok,
     %{
       content: IO.iodata_to_binary([header | Enum.map(groups, & &1.lines)]),
       rules: filters.count,
       nat: nat.count,
       forwards: forwards.count,
       aliases: map_size(aliases),
       disabled: Enum.sum_by(groups, & &1.disabled)
     }}
  catch
    :throw, reason when is_atom(reason) -> {:error, reason}
  end

  @doc false
  def assignments(node) do
    Map.new(fields(node), fn {name, child} ->
      data = fields(child, ~w(enable if ipaddr ipaddrv6 gateway gatewayv6))
      {name, Map.new(data, fn {key, _} -> {key, scalar(data, key)} end)}
    end)
  end
end
