defmodule GaoSense.Configd.PFPlan do
  @moduledoc """
  Bind a portable draft to the appliance interface assignments. Input never
  contains a device name, a path, PF syntax or an XML fragment. Both import
  paths share one policy compiler and use its final validation.
  """
  alias GaoSense.Configd.{Config, PFPolicy}
  alias GaoSense.FirewallPlan

  def compile(xml, nil), do: PFPolicy.compile(xml)

  def compile(xml, json) when is_binary(json) and byte_size(json) in 1..65_536 do
    with {:ok, plan} <- decode(json),
         {:ok, bound} <- FirewallPlan.bind(plan),
         {:ok, tree} <- Config.parse(xml),
         [interfaces] <- Config.select(tree, ["interfaces"]) do
      PFPolicy.compile_tree(document(interfaces, bound))
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_interface}
    end
  end

  def compile(_, _), do: {:error, :invalid_plan}

  @doc false
  def decode(bytes) do
    push = fn k, v, pairs ->
      if List.keymember?(pairs, k, 0), do: throw(:duplicate)
      [{k, v} | pairs]
    end

    {value, :ok, ""} = :json.decode(bytes, :ok, %{object_push: push, null: nil})
    {:ok, value}
  catch
    _, _ -> {:error, :invalid_plan}
  end

  defp document(interfaces, plan) do
    aliases =
      Enum.map(plan["aliases"], fn row ->
        node(
          "alias",
          leaves(
            enabled: "1",
            name: row["name"],
            type: row["type"],
            content: Enum.join(row["values"], "\n")
          )
        )
      end)

    filter =
      node("Filter", [
        node("rules", rows(plan["rules"], &filter/2)),
        node("snatrules", rows(plan["nat"], &nat/2))
      ])

    firewall = node("Firewall", [node("Alias", [node("aliases", aliases)]), filter])
    mode = node("outbound", leaves(mode: "advanced"))

    node("opnsense", [
      interfaces,
      node("nat", [mode | rows(plan["forwards"], &forward/2)]),
      node("OPNsense", [firewall])
    ])
  end

  defp rows(list, render) do
    Enum.with_index(list, 1)
    |> Enum.map(fn {row, i} -> node("rule", render.(row, Integer.to_string(i))) end)
  end

  defp filter(r, seq) do
    leaves(
      enabled: "1",
      sequence: seq,
      quick: "1",
      direction: "in",
      action: r["action"],
      interface: r["interface"],
      protocol: r["protocol"],
      ipprotocol: r["family"],
      disablereplyto: "1",
      source_net: r["source"],
      source_port: Map.get(r, "source_port", "any"),
      destination_net: r["destination"],
      destination_port: r["port"],
      statetype: "keep"
    )
  end

  defp nat(r, seq) do
    leaves(
      enabled: "1",
      sequence: seq,
      interface: r["interface"],
      ipprotocol: "inet",
      protocol: Map.get(r, "protocol", "any"),
      source_net: r["source"],
      source_port: Map.get(r, "source_port", "any"),
      destination_net: r["destination"],
      destination_port: Map.get(r, "port", "any"),
      staticnatport: if(r["port_mode"] == "static", do: "1", else: "0"),
      target: r["target"]
    )
  end

  defp forward(r, seq) do
    key =
      if r["source"] == "any" or Regex.match?(~r/\A(?:lan|wan|opt[0-9]+)(?:ip)?\z/, r["source"]),
        do: "network",
        else: "address"

    leaves(
      sequence: seq,
      interface: r["interface"],
      ipprotocol: "inet",
      protocol: r["protocol"],
      target: r["target"],
      "local-port": r["target_port"],
      natreflection: "disable"
    ) ++
      [
        node("source", [
          node(key, [r["source"]]),
          node("port", [Map.get(r, "source_port", "any")])
        ]),
        node("destination", leaves(network: r["interface"] <> "ip", port: r["port"]))
      ]
  end

  defp leaves(kv), do: for({k, v} <- kv, do: node(Atom.to_string(k), [v]))
  defp node(tag, children), do: %Config{tag: tag, attrs: %{}, content: children}
end
