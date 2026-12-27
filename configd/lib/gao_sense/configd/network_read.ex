defmodule GaoSense.Configd.NetworkRead do
  @moduledoc """
  Fixed local reads for gateway measurements, tunnels and traffic accounting.
  No keys, identities from remote peers, flow contents or process arguments.
  """
  alias GaoSense.Configd.{Config, FilterData}

  def dispatch("auth.list.groups", [], probe) do
    {:ok, tree} = Config.parse(probe.(:xml))

    users =
      Map.new(Config.select(tree, ~w(system user)), fn user ->
        {field(user, "uid"), field(user, "name")}
      end)

    for group <- Config.select(tree, ~w(system group)) do
      members =
        for node <- Config.select(group, ["member"]),
            uid <- String.split(Config.text(node), ",", trim: true),
            member = users[String.trim(uid)],
            do: member

      %{gid: uint(field(group, "gid")), name: field(group, "name"), members: Enum.uniq(members)}
    end
  end

  def dispatch("interface.gateways.status", [], probe) do
    # Sample active dpinger sockets. Absence of a response does not
    # establish reachability of the configured gateway.
    for name <- probe.(:dpingers) do
      case probe.({:dpinger, name}) do
        :unavailable ->
          %{name: name, status: :unknown}

        payload ->
          [^name, delay, jitter, loss] = String.split(payload)
          pct = uint(loss)
          true = pct <= 100

          %{
            name: name,
            delay_ms: uint(delay) / 1000,
            stddev_ms: uint(jitter) / 1000,
            loss_percent: pct,
            status: if(pct == 100, do: :down, else: :sampled)
          }
      end
    end
  end

  def dispatch("ipsec.list.legacy_vti", [], probe) do
    {:ok, tree} = Config.parse(probe.(:xml))

    parents =
      for row <- Config.select(tree, ~w(ipsec phase1)),
          enabled?(row),
          into: %{},
          do: {field(row, "ikeid"), row}

    for child <- Config.select(tree, ~w(ipsec phase2)),
        enabled?(child),
        field(child, "mode") == "route-based",
        id = field(child, "ikeid"),
        parent = parents[id],
        reqid = field(child, "reqid"),
        reqid != "" do
      %{
        ikeid: uint(id),
        reqid: uint(reqid),
        interface: field(parent, "interface"),
        remote: field(parent, "remote-gateway"),
        tunnel_local: ip(field(child, "tunnel_local")),
        tunnel_remote: ip(field(child, "tunnel_remote"))
      }
    end
  end

  def dispatch(name, [], probe) when name in ["ipsec.list.pools", "ipsec.list.leases"] do
    source = if name == "ipsec.list.leases", do: :pool_leases, else: :pools

    {_, pools, leases} =
      Enum.reduce(lines(probe.(source)), {nil, [], []}, fn line, {current, pools, leases} ->
        case String.split(line) do
          [pool, net, online, "/", offline, "/", size] ->
            row = %{
              name: label(pool),
              net: ip(net),
              online: uint(online),
              offline: uint(offline),
              size: uint(size)
            }

            {pool, [row | pools], leases}

          [address, state | _]
          when source == :pool_leases and not is_nil(current) and state in ~w(online offline) ->
            row = %{pool: current, address: ip(address), online: state == "online"}
            {current, pools, [row | leases]}
        end
      end)

    result = %{pools: Enum.reverse(pools)}
    if source == :pool_leases, do: Map.put(result, :leases, Enum.reverse(leases)), else: result
  end

  def dispatch("ipsec.list.status", [], probe) do
    # Restrict to IKE SA headers, skipping local/remote identities and all
    # CHILD_SA and traffic selector details.
    data = lines(probe.(:sas))

    rows =
      for line <- data,
          [_, name, id, status, version] <-
            Regex.scan(~r/\A([A-Za-z0-9_.-]+): #(\d+), ([A-Z_]+), IKEv([12])(?:,|\z)/, line) do
        %{name: label(name), id: uint(id), status: label(status), version: uint(version)}
      end

    true = rows != [] or data == []
    rows
  end

  def dispatch("ipsec.list.spd", [], probe) do
    records = lines(probe.(:policies))

    rows =
      for [selector, policy] <- Enum.chunk_every(records, 2, 1, :discard),
          not String.starts_with?(selector, [" ", "\t"]),
          [src, dst, protocol | _] <- [String.split(selector)],
          [direction, type | _] <- [String.split(policy)],
          direction in ~w(in out fwd) do
        %{
          source: label(src),
          destination: label(dst),
          protocol: label(protocol),
          direction: direction,
          type: label(type)
        }
      end

    true = rows != [] or records in [[], ["No SPD entries."]]
    rows
  end

  def dispatch("wireguard.showconf", [], probe) do
    # "wg show all" might disclose keys depending on the environment.
    # Select each non-sensitive view separately.
    ports = interface_map(probe.(:wg_ports), &port/1)

    marks =
      interface_map(probe.(:wg_marks), fn value ->
        true = Regex.match?(~r/\A(?:off|0x[0-9a-fA-F]{1,8})\z/, value)
        value
      end)

    for {device, port} <- ports do
      %{interface: device, listen_port: port, fwmark: Map.fetch!(marks, device)}
    end
  end

  def dispatch("monit.check", [], probe) do
    :ok = probe.(:monit_check)
    %{valid: true}
  end

  def dispatch("shaper.stats", [], probe) do
    for line <- lines(probe.(:shaper)),
        [number, packets, bytes, epoch, kind, id | _] <- [String.split(line)],
        kind in ~w(pipe queue) do
      %{
        rule: uint(number),
        packets: uint(packets),
        bytes: uint(bytes),
        last_access: uint(epoch),
        kind: kind,
        target: uint(id)
      }
    end
  end

  def dispatch("netflow.cache.stats", args, probe) when args in [[], ["json"]] do
    nodes =
      for line <- lines(probe.(:netgraph)),
          [_, name] <-
            Regex.scan(~r/\bName:\s+(netflow_[A-Za-z0-9_.-]{1,32})\s+Type:\s+netflow\b/, line),
          do: name

    if length(nodes) > 16, do: throw(:too_large)

    for node <- nodes do
      {src, dst, count} =
        for row <- lines(probe.({:flowctl, node})),
            reduce: {MapSet.new(), MapSet.new(), 0} do
          {sources, targets, packets} = acc ->
            case String.split(row) do
              ["SrcIf" | _] ->
                acc

              [_, src, _, dst, _, _, _, pkts] ->
                {MapSet.put(sources, ip(src)), MapSet.put(targets, ip(dst)), packets + uint(pkts)}
            end
        end

      %{node: node, packets: count, sources: MapSet.size(src), destinations: MapSet.size(dst)}
    end
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp interface_map(data, convert) do
    Map.new(lines(data), fn row ->
      [device, value] = String.split(row)
      {label(device), convert.(value)}
    end)
  end

  defp port(value) do
    n = uint(value)
    true = n <= 65535
    n
  end

  defp enabled?(node), do: field(node, "disabled") in [nil, "", "0"]

  defp field(node, key) do
    case Config.select(node, [key]) do
      [] ->
        nil

      [leaf] ->
        text = Config.text(leaf)
        true = is_binary(text) and byte_size(text) <= 256
        text
    end
  end

  defp lines(data), do: String.split(data, "\n", trim: true)

  defp label(value) do
    true = byte_size(value) in 1..256 and String.printable?(value)
    value
  end

  defp ip(value) do
    {:ok, parsed} = FilterData.ip(value)
    to_string(:inet.ntoa(parsed))
  end

  defp uint(value) do
    true = Regex.match?(~r/\A[0-9]{1,20}\z/, value)
    String.to_integer(value)
  end
end
