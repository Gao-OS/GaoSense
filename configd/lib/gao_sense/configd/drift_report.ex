defmodule GaoSense.Configd.DriftReport do
  @moduledoc """
  A bounded projection of declared IPv4/IPv6 resources, owned PF rules and
  deployed service files. Probes never apply changes. Missing resources
  differ from failed observations. No raw XML or service bytes leave here.
  """
  alias GaoSense.Configd.{Config, Limited, NetworkAdapter, NetworkConfig, PFAnchor, ProfileDeploy}
  alias NetworkAdapter.{IPv6, Probe}
  @limit 128

  def sample(ctx), do: sample(ctx, &read/2)
  @doc false
  def sample(ctx, run) do
    rows =
      with {:ok, xml} <- NetworkConfig.snapshot(ctx.source),
           {:ok, tree} <- Config.parse(xml),
           network = network(tree, run),
           other = policy(ctx, run) ++ services(ctx.profiles),
           {:ok, ^xml} <- NetworkConfig.snapshot(ctx.source) do
        network ++ other
      else
        _ -> [unknown("config", "config.xml")]
      end

    report(rows, ctx.revision)
  end

  defp report(rows, rev) do
    sorted = Enum.sort_by(rows, fn item -> %{drift: 0, unknown: 1, ok: 2}[item.state] end)
    first = List.first(sorted, %{state: :unknown})

    %{
      revision: rev,
      checked_at: System.system_time(:second),
      status: first.state,
      truncated: length(rows) > @limit,
      items: Enum.take(sorted, @limit)
    }
  end

  # Only constant probe arguments reach this callback. Using the writer's
  # lockf here would let a slow status read prevent a timed rollback.
  defp read(path, args) do
    with {:unix, :freebsd} <- :os.type(),
         env = for({key, _} <- System.get_env(), do: {key, nil}),
         {output, 0} <-
           System.cmd("/bin/timeout", ["-k", "1", "2", path | args],
             env: env,
             cd: "/",
             stderr_to_stdout: true,
             into: %Limited{limit: 262_144}
           ) do
      {:ok, output}
    else
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  defp policy(%{policy: nil, policy_ready: true}, _), do: []
  defp policy(%{policy: nil}, _), do: [unknown("firewall", "gaosense")]

  defp policy(%{policy: op, policy_ready: ready}, run) do
    state = PFAnchor.observed(op, &run.("/sbin/pfctl", &1))
    result = if state == :ok and not ready, do: :unknown, else: state
    [observation("firewall", "gaosense", "Confirmed anchor", result)]
  end

  defp services(store) do
    for {name, state} <- ProfileDeploy.observed(store) do
      expected =
        if name in ~w(kea6 radvd), do: "Deployed files and live owner", else: "Deployed files"

      observation("service", name, expected, state)
    end
  end

  defp observation(kind, target, expected, :ok), do: row(kind, target, expected, expected)
  defp observation(kind, target, expected, :drift), do: row(kind, target, expected, "Changed")
  defp observation(kind, target, _, _), do: unknown(kind, target)

  defp row(kind, target, expected, actual) do
    state = if expected == actual, do: :ok, else: :drift
    %{kind: kind, target: target, expected: expected, actual: actual, state: state}
  end

  defp unknown(kind, target) do
    %{kind: kind, target: target, state: :unknown, expected: "", actual: "Unavailable"}
  end

  defp network(tree, run) do
    [section] = Config.select(tree, ["interfaces"])
    entries = for %Config{} = nic <- section.content, do: nic
    names = Map.new(entries, fn n -> {n.tag, field(n, "if")} end)
    true = map_size(names) == length(entries)
    nics = Probe.interfaces(run)

    primary =
      for entry <- entries,
          Config.select(entry, ["enable"]) != [],
          field(entry, "ipaddr") not in [nil, "", "dhcp", "pppoe", "none"],
          do: check("interface", fn -> primary(entry, nics) end)

    primary6 =
      for entry <- entries,
          Config.select(entry, ["enable"]) != [],
          String.contains?(field(entry, "ipaddrv6") || "", ":"),
          do: check("interface6", fn -> primary6(entry, nics) end)

    devices =
      for {kind, path} <- [
            {"loopback", ~w(OPNsense Interfaces loopbacks loopback)},
            {"vlan", ~w(vlans vlan)},
            {"bridge", ~w(bridges bridged)},
            {"lagg", ~w(laggs lagg)},
            {"vip", ~w(virtualip vip)}
          ],
          entry <- Config.select(tree, path),
          kind != "vip" or
            (field(entry, "mode") == "ipalias" and
               not String.contains?(field(entry, "subnet") || "", ":")),
          do: check(kind, fn -> device(kind, entry, names, nics) end)

    primary ++
      primary6 ++
      devices ++ routes(tree, names, run, "route") ++ routes(tree, names, run, "route6")
  rescue
    _ -> [unknown("config", "network")]
  end

  defp check(kind, fun) do
    fun.()
  rescue
    _ -> unknown(kind, "unresolved")
  end

  defp field(entry, key) do
    case Config.select(entry, [key]) do
      [] -> nil
      [node] -> node |> Config.text() |> String.trim()
    end
  end

  defp name(dev) do
    true = Regex.match?(~r/\A[A-Za-z0-9_.-]{1,15}\z/, dev)
    dev
  end

  defp cidr(ip, bits) do
    value = ip <> "/" <> bits
    true = NetworkAdapter.network(value) != nil
    value
  end

  defp compare(kind, target, expected, {:ok, nics}, observe) do
    case nics[target] do
      nil ->
        row(kind, target, expected, "Absent")

      nic ->
        case observe.(nic) do
          nil -> unknown(kind, target)
          actual -> row(kind, target, expected, actual)
        end
    end
  end

  defp compare(kind, target, _, _, _), do: unknown(kind, target)

  defp primary(nic, nics) do
    expected = cidr(field(nic, "ipaddr"), field(nic, "subnet"))

    compare("interface", name(field(nic, "if")), expected, nics, fn dev ->
      List.last(dev.addresses, "No IPv4")
    end)
  end

  defp primary6(nic, nics) do
    expected = field(nic, "ipaddrv6") <> "/" <> field(nic, "subnetv6")
    true = IPv6.static?(expected)

    compare("interface6", name(field(nic, "if")), expected, nics, fn dev ->
      case IPv6.addresses(dev) do
        [] ->
          "Absent"

        addresses ->
          if Enum.any?(addresses, fn {addr, _, flags} -> addr == expected and flags == [] end),
            do: expected,
            else: "Changed"
      end
    end)
  end

  defp device("loopback", entry, names, nics) do
    dev = "lo" <> field(entry, "deviceId")
    true = Regex.match?(~r/\Alo[1-9][0-9]{0,2}\z/, dev)
    assigned = dev in Map.values(names)
    expected = if assigned, do: "Assigned loopback", else: "Unassigned loopback"

    compare("loopback", dev, expected, nics, fn nic ->
      if Bitwise.band(nic.flags, 8) == 8, do: expected, else: "Different device"
    end)
  end

  defp device("vip", entry, names, nics) do
    dev = name(Map.fetch!(names, field(entry, "interface")))
    expected = cidr(field(entry, "subnet"), field(entry, "subnet_bits"))

    compare("vip", dev, expected, nics, fn nic ->
      if expected in nic.addresses, do: expected, else: "Absent"
    end)
  end

  defp device("vlan", entry, names, nics) do
    parent = field(entry, "if")
    dev = name(field(entry, "vlanif"))
    tag = field(entry, "tag")
    true = String.to_integer(tag) in 1..4094

    expected =
      vlan(
        name(Map.get(names, parent, parent)),
        tag,
        default(field(entry, "proto"), "802.1q"),
        default(field(entry, "pcp"), "0")
      )

    compare("vlan", dev, expected, nics, fn nic ->
      Enum.find_value(nic.lines, fn line ->
        case String.split(line) do
          ["vlan:", id, "vlanproto:", proto, "vlanpcp:", pcp, "parent", "interface:", nic] ->
            vlan(name(nic), id, proto, pcp)

          _ ->
            nil
        end
      end)
    end)
  end

  defp device(kind, entry, names, nics) do
    dev = name(field(entry, kind <> "if"))

    members =
      field(entry, "members")
      |> String.split(",")
      |> Enum.map(fn v ->
        name(Map.get(names, v, v))
      end)

    proto = field(entry, "proto")
    true = kind == "bridge" or proto == "failover"
    primary = if kind == "lagg", do: name(default(field(entry, "primary_member"), hd(members)))
    expected = links(members, primary)

    compare(kind, dev, expected, nics, fn nic ->
      ports = Probe.members(nic) |> Enum.map(&name/1)

      if kind == "lagg" do
        if Enum.any?(
             nic.lines,
             &(&1 == "laggproto failover" or String.starts_with?(&1, "laggproto failover "))
           ) do
          master =
            Enum.find_value(nic.lines, fn line ->
              case String.split(line, " ", parts: 3) do
                ["laggport:", port, flags] -> if String.contains?(flags, "MASTER"), do: name(port)
                _ -> nil
              end
            end)

          if master, do: links(ports, master)
        else
          "Not failover"
        end
      else
        links(ports, nil)
      end
    end)
  end

  defp default(v, fallback) when v in [nil, ""], do: fallback
  defp default(v, _), do: v

  defp links(ports, primary) do
    value = Enum.sort(ports) |> Enum.join(",")
    value = if primary, do: value <> " primary " <> primary, else: value
    true = byte_size(value) <= 128
    value
  end

  defp vlan(parent, tag, proto, pcp) do
    true = proto in ~w(802.1q 802.1ad) and pcp in ~w(0 1 2 3 4 5 6 7)
    true = Regex.match?(~r/\A[0-9]{1,4}\z/, tag)
    "#{parent} tag #{tag} #{proto} pcp #{pcp}"
  end

  defp routes(tree, names, run, kind) do
    configured =
      for r <- Config.select(tree, ~w(staticroutes route)),
          field(r, "enabled") != "0",
          String.contains?(field(r, "network") || "", ":") == (kind == "route6"),
          do: r

    gateways =
      Config.select(tree, ~w(OPNsense Gateways gateway_item)) ++
        Config.select(tree, ~w(gateways gateway_item))

    live =
      if configured != [],
        do: if(kind == "route6", do: Probe.routes6(run), else: Probe.routes(run))

    by_name = Enum.group_by(gateways, &field(&1, "name"))

    table =
      case live do
        {:ok, rows} -> Enum.group_by(rows, & &1.destination)
        _ -> nil
      end

    for r <- configured, do: check(kind, fn -> route(r, by_name, names, table, kind) end)
  end

  defp route(r, by_name, names, table, kind) do
    target = field(r, "network")

    {base, _, base, _} =
      if kind == "route6", do: IPv6.network(target), else: NetworkAdapter.network(target)

    [gw] = Map.get(by_name, field(r, "gateway"))
    true = field(gw, "disabled") in [nil, "", "0"]
    expected = hop(field(gw, "gateway"), Map.fetch!(names, field(gw, "interface")), kind)

    case table && Map.get(table, target, []) do
      nil ->
        unknown(kind, target)

      [] ->
        row(kind, target, expected, "Absent")

      [%{gateway: ip, netif: dev, flags: flags}] ->
        if String.contains?(flags, "G") and String.contains?(flags, "U") do
          row(kind, target, expected, hop(ip, dev, kind))
        else
          row(kind, target, expected, "Not an active gateway")
        end

      _ ->
        unknown(kind, target)
    end
  end

  defp hop(ip, dev, "route6") do
    true = IPv6.host?(ip)
    ip <> " via " <> name(dev)
  end

  defp hop(ip, dev, "route") do
    _ = cidr(ip, "32")
    ip <> " via " <> name(dev)
  end
end
