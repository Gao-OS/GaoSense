defmodule GaoSense.Configd.NetworkPreview do
  @moduledoc """
  Root-only dry runs against the current XML and the interface inventory.
  Compile typed desired state and missing dependencies. Existing unmanaged
  devices are never scheduled for deletion. No shell or apply path exists.
  """
  alias GaoSense.Configd.{Config, FilterData}

  @paths %{
    "interface.bridge.configure" => ~w(bridges bridged),
    "interface.lagg.configure" => ~w(laggs lagg),
    "interface.gre.configure" => ~w(gres gre),
    "interface.gif.configure" => ~w(gifs gif),
    "interface.wlan.configure" => ~w(wireless clone),
    "interface.vip.configure" => ~w(virtualip vip),
    "interface.pfsync.configure" => ~w(hasync),
    "interface.tap.configure" => ~w(OPNsense Interfaces taps tap),
    "interface.loopback.configure" => ~w(OPNsense Interfaces loopbacks loopback),
    "interface.vxlan.configure" => ~w(OPNsense Interfaces vxlans vxlan),
    "interface.neighbor.configure" => ~w(OPNsense Interfaces neighbors neighbor),
    "interface.monitor.configure" => ~w(OPNsense Gateways gateway_item),
    "interface.settings.configure" => ~w(OPNsense Interfaces settings),
    "dhcrelay.configure" => ~w(OPNsense DHCRelay relays),
    "radvd.configure" => ~w(OPNsense radvd entries)
  }

  def dispatch(name, [], probe) when is_map_key(@paths, name) do
    {:ok, tree} = Config.parse(probe.(:xml))
    nodes = Config.select(tree, @paths[name])
    if length(nodes) > 256, do: throw(:too_large)
    links = assignments(tree)
    env = %{links: links, live: probe.(:devices), tree: tree}

    steps = Enum.flat_map(nodes, &plan(name, &1, env))
    targets = Enum.map(steps, & &1.target)
    true = length(targets) == length(Enum.uniq(targets))

    missing =
      steps
      |> Enum.flat_map(& &1.requires)
      |> Enum.uniq()
      |> Enum.reject(&Map.has_key?(env.live, &1))
      |> Enum.sort()

    %{action: name, preview: true, steps: steps, missing_devices: missing}
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp assignments(tree) do
    rows =
      for group <- Config.select(tree, ["interfaces"]),
          %Config{tag: name} = row <- group.content,
          dev = field(row, "if"),
          do: {name, dev}

    if length(rows) > 256, do: throw(:too_large)
    index = Map.new(rows)
    true = map_size(index) == length(rows)
    index
  end

  defp plan("interface.bridge.configure", row, env) do
    dev = clone(row, "bridge")
    members = members(row, dev, env)
    stp = Enum.map(csv(row, "stp", []), &device(env, &1))
    true = stp -- members == []
    virtual(env, dev, members, %{members: members, spanning_tree: stp})
  end

  defp plan("interface.lagg.configure", row, env) do
    dev = clone(row, "lagg")
    members = members(row, dev, env)
    mode = option(row, "proto", ~w(lacp failover fec loadbalance roundrobin none))
    preferred = field(row, "primary_member")

    ports =
      if mode == "failover" and not is_nil(preferred) do
        primary = device(env, preferred)
        true = primary in members
        [primary | List.delete(members, primary)]
      else
        members
      end

    virtual(env, dev, ports, %{ports: ports, protocol: mode})
  end

  defp plan(action, row, env)
       when action in ~w(interface.gre.configure interface.gif.configure) do
    type = if action == "interface.gre.configure", do: "gre", else: "gif"
    target = clone(row, type)
    remote = address(field(row, "remote-addr"))

    {source, parent} =
      case field(row, "ipaddr") do
        nil ->
          via = device(env, field(row, "if"))
          local = Enum.find(Map.get(env.live, via, []), &(family(&1) == family(remote)))
          {local, [via]}

        ip ->
          local = address(ip)
          true = family(local) == family(remote)
          {local, []}
      end

    local = address(field(row, "tunnel-local-addr"))
    peer = address(field(row, "tunnel-remote-addr"))
    true = family(local) == family(peer) and local != peer
    prefix = number(row, "tunnel-remote-net", 1..width(peer), 32)

    virtual(env, target, parent, %{
      source: source,
      destination: remote,
      local: local,
      peer: peer,
      prefix: prefix
    })
  end

  defp plan("interface.vxlan.configure", row, env) do
    name = "vxlan#{number(row, "deviceId", 0..65535)}"
    id = number(row, "vxlanid", 0..16_777_215)
    via = if dev = field(row, "vxlandev"), do: [device(env, dev)], else: []

    {mode, endpoint} =
      case {field(row, "vxlanremote"), field(row, "vxlangroup")} do
        {nil, group} -> {:multicast, address(group)}
        {peer, nil} -> {:unicast, address(peer)}
      end

    local = address(field(row, "vxlanlocal"))
    true = family(local) == family(endpoint)

    virtual(env, name, via, %{
      vni: id,
      mode: mode,
      source: local,
      destination: endpoint,
      source_port: number(row, "vxlanlocalport", 1..65535, 4789),
      destination_port: number(row, "vxlanremoteport", 1..65535, 4789)
    })
  end

  defp plan("interface.loopback.configure", row, env),
    do: virtual(env, "lo#{number(row, "deviceId", 1..65535)}", [], %{})

  # OPNsense's Tap model derives its volatile name with a literal zero.
  defp plan("interface.tap.configure", row, env),
    do: virtual(env, "tap0#{number(row, "deviceId", 0..65535)}", [], %{})

  defp plan("interface.wlan.configure", row, env) do
    name = token(field(row, "cloneif"))
    parent = token(field(row, "if"))
    mode = option(row, "mode", ~w(bss adhoc hostap))
    virtual(env, name, [parent], %{radio: parent, mode: mode})
  end

  defp plan("interface.neighbor.configure", row, _) do
    mac = field(row, "etheraddr")
    true = Regex.match?(~r/\A[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\z/, mac)
    ip = address(field(row, "ipaddress"))

    step(ip, if(family(ip) == :inet, do: :set_arp, else: :set_ndp), [], %{
      mac: String.downcase(mac)
    })
  end

  defp plan("interface.vip.configure", row, env) do
    dev = device(env, field(row, "interface"))
    ip = address(field(row, "subnet"))
    bits = number(row, "subnet_bits", 0..width(ip))
    mode = option(row, "mode", ~w(ipalias carp proxyarp other))
    params = %{device: dev, address: ip, prefix: bits, mode: mode}

    case mode do
      "ipalias" ->
        op = if ip in Map.get(env.live, dev, []), do: :present, else: :add_alias
        step(ip, op, [dev], params)

      "carp" ->
        step(
          ip,
          :configure_carp,
          [dev],
          Map.merge(params, %{
            vhid: number(row, "vhid", 1..255),
            advbase: number(row, "advbase", 1..254, 1),
            advskew: number(row, "advskew", 0..254, 0)
          })
        )

      "proxyarp" ->
        step(ip, :proxy_arp, [dev], params)

      "other" ->
        []
    end
  end

  defp plan("interface.pfsync.configure", row, env) do
    if link = field(row, "pfsyncinterface") do
      dev = device(env, link)

      peer =
        if value = field(row, "pfsyncpeerip") do
          ip = address(value)
          :inet = family(ip)
          ip
        end

      step("pfsync0", :configure_sync, [dev], %{
        syncdev: dev,
        syncpeer: peer,
        defer: flag(row, "pfsyncdefer")
      })
    else
      []
    end
  end

  defp plan("interface.monitor.configure", row, env) do
    if flag(row, "disabled") or flag(row, "monitor_disable", "1") do
      []
    else
      dev = device(env, field(row, "interface"))
      name = token(field(row, "name"), 64)
      ip = address(field(row, "monitor") || field(row, "gateway"))
      true = (field(row, "ipprotocol") || "inet") == Atom.to_string(family(ip))

      step(name, :monitor, [dev], %{
        device: dev,
        target: ip,
        add_route: not flag(row, "monitor_noroute") and ip != field(row, "gateway")
      })
    end
  end

  defp plan("interface.settings.configure", row, env) do
    options = %{
      checksum: not flag(row, "disablechecksumoffloading", "1"),
      tso: not flag(row, "disablesegmentationoffloading", "1"),
      lro: not flag(row, "disablelargereceiveoffloading", "1"),
      vlan_filter:
        Map.fetch!(
          %{0 => true, 1 => false, 2 => :unchanged},
          number(row, "disablevlanhwfilter", 0..2, 2)
        )
    }

    env.links
    |> Map.values()
    |> Enum.uniq()
    |> Enum.sort()
    |> Enum.flat_map(fn dev ->
      step(token(dev), :offload, [dev], options)
    end)
  end

  defp plan("radvd.configure", row, env) do
    if flag(row, "enabled", "1") do
      dev = device(env, field(row, "interface"))
      mode = option(row, "mode", ~w(stateless router unmanaged managed assist))

      step(dev, :advertise, [dev], %{
        managed: mode in ["managed", "assist"],
        other_config: mode in ["managed", "assist", "stateless"],
        autonomous: mode in ["unmanaged", "assist", "stateless"],
        prefix: mode != "router"
      })
    else
      []
    end
  end

  defp plan("dhcrelay.configure", row, env) do
    if flag(row, "enabled") do
      dev = device(env, field(row, "interface"))
      destination = field(row, "destination")
      true = is_binary(destination)

      [target] =
        Enum.filter(
          Config.select(env.tree, ~w(OPNsense DHCRelay destinations)),
          &(Config.attribute(&1, "uuid") == destination)
        )

      servers = Enum.map(csv(target, "server"), &address/1)
      [family] = servers |> Enum.map(&family/1) |> Enum.uniq()

      step("#{dev}/#{family}", :relay, [dev], %{
        servers: servers,
        family: family,
        agent_info: flag(row, "agent_info")
      })
    else
      []
    end
  end

  defp step(target, op, deps, params),
    do: [%{target: target, operation: op, requires: deps, parameters: params}]

  defp virtual(env, dev, deps, params) do
    false = dev in deps

    op =
      cond do
        not Map.has_key?(env.live, dev) -> :create
        params == %{} -> :present
        true -> :configure
      end

    step(dev, op, deps, params)
  end

  defp members(row, name, env) do
    ports = Enum.map(csv(row, "members"), &device(env, &1))
    true = name not in ports and length(ports) == length(Enum.uniq(ports))
    ports
  end

  defp device(env, id), do: token(Map.get(env.links, id, id))

  defp token(value, limit \\ 15) do
    true =
      byte_size(value) in 1..limit and Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9_.-]*\z/, value)

    value
  end

  defp clone(row, type) do
    name = token(field(row, type <> "if"))

    true =
      String.starts_with?(name, type) and
        Regex.match?(~r/\A[0-9]+\z/, String.replace_prefix(name, type, ""))

    name
  end

  defp flag(row, key, default \\ "0") do
    case field(row, key) || default do
      "0" -> false
      "1" -> true
    end
  end

  defp option(row, key, [default | _] = options) do
    value = field(row, key) || default
    true = value in options
    value
  end

  defp number(row, key, range, default \\ nil) do
    result =
      case field(row, key) do
        nil -> default
        text when byte_size(text) <= 8 -> String.to_integer(text)
      end

    true = result in range
    result
  end

  defp csv(row, key, fallback \\ nil) do
    case field(row, key) do
      nil when is_list(fallback) ->
        fallback

      data when is_binary(data) ->
        values = String.split(data, ",")
        true = length(values) in 1..64
        values
    end
  end

  defp field(row, key) do
    case Config.select(row, [key]) do
      [] ->
        nil

      [item] ->
        case Config.text(item) do
          "" -> nil
          scalar when byte_size(scalar) <= 4096 -> scalar
        end
    end
  end

  defp address(value) do
    {:ok, ip} = FilterData.ip(value)
    to_string(:inet.ntoa(ip))
  end

  defp family(ip), do: if(String.contains?(ip, ":"), do: :inet6, else: :inet)
  defp width(ip), do: if(family(ip) == :inet, do: 32, else: 128)
end
