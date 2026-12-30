defmodule GaoSense.Configd.InterfaceExtra do
  @moduledoc """
  Passive diagnostics for installed interfaces. User input only filters local
  data or selects a format. No active traffic is generated.
  """
  alias GaoSense.Configd.{Config, Interfaces, Probe}
  alias GaoSense.Configd.InterfaceExtra.Counters

  @sources %{
    "interface.list.assign-opts" => :media,
    "interface.list.media-opts" => :media,
    "interface.list.wlan-adapters" => :wlan,
    "interface.show.carp" => :carp,
    "interface.show.sockets" => :sockets,
    "interface.dump.sockstat" => :sockstat,
    "interface.show.netisr" => :netisr
  }

  # FreeBSD requires PRIV_NET_BPF even to read net.bpf.stats. Only the
  # local operator launcher and the optional gateway sampler use this entry point.
  def bpf, do: bpf(&Probe.run/1)

  @doc false
  def bpf(read) do
    with {:ok, bytes} <- read.(:bpf) do
      {:ok, Counters.parse(:bpf, bytes, :full)}
    end
  rescue
    _ -> {:error, :invalid_response}
  end

  def invoke(name, args, sample, config),
    do: invoke(name, args, sample, config, &probe/1, &Process.sleep/1)

  defp probe(:flow_hosts),
    do: {:ok, GaoSense.Configd.Inspection.read({:reporting, {:table, :flow_hosts}})}

  defp probe(key), do: Probe.run(key)

  @doc false
  def invoke(name, args, sample, config, read, wait) do
    case dispatch(name, args, sample, config, read, wait) do
      {:ok, value} = ok ->
        if byte_size(JSON.encode!(value)) <= 524_288, do: ok, else: {:error, :too_large}

      error ->
        error
    end
  rescue
    _ -> {:error, :invalid_response}
  catch
    code when code in [:unavailable, :too_large] -> {:error, code}
  end

  defp dispatch("interface.dump.sockstat", [], sample, _, read, _) do
    with {:ok, data} <- read.(:sockstat),
         {:ok, queues} <- read.(:listen_queues) do
      {:ok, Counters.sockets(:sockstat, data, sample.visibility, queues)}
    end
  end

  defp dispatch(name, [], sample, config, read, _) when is_map_key(@sources, name) do
    key = Map.fetch!(@sources, name)

    with {:ok, data} <- read.(key) do
      value =
        case key do
          :media when name == "interface.list.assign-opts" -> assignments(data, config)
          :media -> media(data)
          :wlan -> adapters(data)
          :carp -> carp(data, config)
          :sockets -> Counters.sockets(:sockets, data, sample.visibility, nil)
          key -> Counters.parse(key, data, sample.visibility)
        end

      {:ok, value}
    end
  end

  defp dispatch("interface.wlan.regdomain", [field], _, _, read, _)
       when field in ["domain", "country"] do
    with {:ok, data} <- read.(:regdomain) do
      {:ok, regulatory(data, field)}
    end
  end

  defp dispatch("interface.stream.traffic", args, sample, config, read, wait)
       when args in [[], ["1"], ["2"], ["3"]] do
    ms = String.to_integer(List.first(args, "1")) * 1_000
    Counters.traffic(sample, config, read, wait, ms)
  end

  defp dispatch("interface.show.top", ["--hosts" | args], sample, config, read, _)
       when length(args) <= 1 do
    with {:ok, selected} <- selected(args),
         true <- is_list(sample.traffic),
         {:ok, data} <- read.(:flow_hosts) do
      {:ok, Counters.top_hosts(data, config.interfaces, selected)}
    else
      false -> {:error, :unavailable}
      error -> error
    end
  end

  # Rank traffic on enabled assignments using kernel counters only. This
  # avoids opening a packet capture or performing reverse lookups.
  defp dispatch("interface.show.top", args, sample, config, read, wait) when length(args) <= 1 do
    with {:ok, selected} <- selected(args),
         {:ok, %{interfaces: interfaces, elapsed_ms: ms}} <-
           Counters.traffic(sample, config, read, wait) do
      rows =
        for {id, %{rx: rx, tx: tx, name: dev}} <- interfaces,
            selected == [] or id in selected or dev in selected,
            do: %{id: id, device: dev, rx_bytes: rx, tx_bytes: tx, total_bytes: rx + tx}

      ranked = rows |> Enum.sort_by(&{-&1.total_bytes, &1.id}) |> Enum.take(20)
      {:ok, %{elapsed_ms: ms, scope: "interfaces", ranked: ranked}}
    end
  end

  # Generation is a pure read contract. No dhcp6c state is installed.
  defp dispatch("interface.settings.gen_duid", [], _, config, read, _) do
    with {:ok, data} <- read.(:media) do
      devices = hardware(data)
      keys = for %{device: name, enabled: true} <- config.interfaces, do: name
      mac = Enum.find_value(keys ++ Enum.sort(Map.keys(devices)), &get_in(devices, [&1, :mac]))
      duid(mac)
    end
  end

  defp dispatch("interface.settings.gen_duid", [ip], sample, config, read, _) do
    with {:ok, _} <- :inet.parse_ipv4strict_address(String.to_charlist(ip)),
         {:ok, entries} <- Interfaces.numeric_neighbors(:arp, read) do
      # Duplicate addresses on separate interfaces are ambiguous.
      case Enum.uniq(for %{ip: ^ip, mac: mac} <- entries, do: mac) do
        [mac] -> duid(mac)
        [] -> dispatch("interface.settings.gen_duid", [], sample, config, read, nil)
        _ -> {:error, :unavailable}
      end
    else
      {:error, :einval} -> {:error, :invalid_parameters}
      error -> error
    end
  end

  defp dispatch(_, _, _, _, _, _), do: {:error, :invalid_parameters}

  defp selected([]), do: {:ok, []}

  defp selected([csv]) do
    ids = String.split(csv, ",")

    if length(ids) <= 16 and
         Enum.all?(ids, &Regex.match?(~r/\A[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}\z/, &1)),
       do: {:ok, ids},
       else: {:error, :invalid_parameters}
  end

  defp duid(mac) when is_binary(mac) do
    with true <- mac?(mac),
         {:ok, <<_::48>> = addr} <- Base.decode16(String.replace(mac, ":", ""), case: :mixed),
         seconds when seconds >= 0 <- System.system_time(:second) - 946_684_800 do
      {:ok,
       %{
         ll: hex(<<3::16, 1::16, addr::binary>>),
         llt: hex(<<1::16, 1::16, seconds::32, addr::binary>>),
         en: hex(<<2::16, 53869::32, :crypto.strong_rand_bytes(8)::binary>>),
         uuid: hex(<<4::16, :crypto.strong_rand_bytes(16)::binary>>)
       }}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp duid(_), do: {:error, :unavailable}

  defp hex(data), do: Enum.map_join(:binary.bin_to_list(data), ":", &Base.encode16(<<&1>>))

  defp mac?(mac),
    do:
      Regex.match?(~r/\A[0-9a-f][02468ace](?::[0-9a-f]{2}){5}\z/i, mac) and
        mac != "00:00:00:00:00:00"

  # Split only on actual device headers. Never return descriptions, key
  # material, address text or unrelated lines from ifconfig.
  defp blocks(data) do
    rows =
      Regex.scan(
        ~r/^([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}): flags=[0-9a-fA-F]+([^\n]*)((?:\n\t[^\n]*)*)/m,
        data
      )

    true = rows != []
    rows
  end

  # Runtime virtual interfaces can lack link-layer addresses. Members of a
  # link aggregation are reserved even when visible as ordinary Ethernet NICs.
  defp assignments(data, config) do
    devices = hardware(data)

    excluded =
      for [_, member] <- Regex.scan(~r/^\tlaggport:\s+([a-zA-Z0-9_.-]{1,63})\s/m, data),
          do: member

    assigned = Map.new(config.interfaces, &{&1.device, &1.id})

    for [_, name, flags, lines] <- blocks(data),
        name not in excluded,
        name != "lo0",
        group = category(name, lines),
        group != "hardware" or Map.has_key?(devices, name),
        into: %{} do
      observed =
        Map.get(devices, name, %{
          mac: nil,
          status: "unknown",
          up: Regex.match?(~r/(?:<|,)UP(?:,|>)/, flags)
        })

      {name, Map.merge(observed, %{group: group, assigned: assigned[name]})}
    end
  end

  defp category(name, lines) do
    cond do
      String.contains?(lines, "\tvlan: ") ->
        "vlan"

      String.contains?(lines, "\tlaggproto ") ->
        "lagg"

      true ->
        case Regex.run(
               ~r/\A(bridge|lagg|vlan|gif|gre|vxlan|lo|tun|tap|wg|pppoe|wlan|ovpns|ovpnc|ipsec|vtnet_vlan)\d+\z/,
               name
             ) do
          [_, type] -> type
          _ -> "hardware"
        end
    end
  end

  defp hardware(data) do
    for [_, name, flags, lines] <- blocks(data),
        [_, mac] <- Regex.scan(~r/^\tether (\S+)/m, lines),
        mac?(mac),
        into: %{} do
      status =
        case Regex.run(~r/^\tstatus: ([^\n]+)/m, lines) do
          [_, value] when value in ["active", "running"] -> "active"
          [_, "no carrier" <> _] -> "no carrier"
          _ -> "unknown"
        end

      {name, %{mac: mac, status: status, up: Regex.match?(~r/(?:<|,)UP(?:,|>)/, flags)}}
    end
  end

  defp media(data) do
    for [_, name, _, lines] <- blocks(data),
        not String.contains?(name, "_wlan"),
        [_, options] <- Regex.scan(~r/^\tsupported media:\n((?:\t\t[^\n]+\n?)+)/m, lines),
        [_, option] <- Regex.scan(~r/^\t\tmedia ([a-zA-Z0-9_.:, -]{1,192})$/m, options),
        reduce: %{} do
      acc ->
        Map.update(acc, option, %{value: option, ifs: [name]}, fn row ->
          %{row | ifs: Enum.uniq([name | row.ifs])}
        end)
    end
  end

  defp adapters(data) do
    Map.new(String.split(data), fn name ->
      true = Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}\z/, name)
      {name, name}
    end)
  end

  defp carp(data, config) do
    state = carp(data)

    case config do
      %{read_options: %{maintenance: maintenance, carp_vips: count}} ->
        status =
          cond do
            not state.available -> :unavailable
            not maintenance and state.demotion != 0 -> :demoted
            count == 0 -> :unconfigured
            maintenance -> :maintenance
            not state.allow -> :disabled
            true -> :enabled
          end

        Map.merge(state, %{maintenance: maintenance, carp_vips: count, status: status})

      _ ->
        state
    end
  end

  defp carp(data) do
    # sysctl -i ignores a missing module. Absence is different from allow=0.
    case String.split(data, "\n", trim: true) do
      [] ->
        %{available: false}

      ["net.inet.carp.allow: " <> allow, "net.inet.carp.demotion: " <> demotion]
      when allow in ["0", "1"] ->
        %{available: true, allow: allow == "1", demotion: String.to_integer(demotion)}
    end
  end

  defp regulatory(data, field) do
    # Reuse the isolated SAX parser's size, heap, timeout and entity limits.
    {:ok, tree} = Config.parse("<opnsense>" <> data <> "</opnsense>")
    [root] = Config.select(tree, ["regulatory-data"])
    domains = Map.new(Config.select(root, ~w(regulatory-domains rd)), &id_name/1)
    true = map_size(domains) > 0

    if field == "domain" do
      domains
    else
      countries =
        Map.new(Config.select(root, ~w(country-codes country)), fn entry ->
          {id, name} = id_name(entry)
          [rd] = Config.select(entry, ["rd"])
          ref = Config.attribute(rd, "ref")
          code = if Map.has_key?(domains, ref), do: "#{id} #{ref}", else: id
          {id, "#{name} (#{code})"}
        end)

      true = map_size(countries) > 0
      countries
    end
  end

  defp id_name(entry) do
    id = Config.attribute(entry, "id")
    [name] = Config.select(entry, ["name"])
    value = Config.text(name)

    true =
      is_binary(id) and byte_size(id) in 1..64 and is_binary(value) and byte_size(value) in 1..256

    {id, value}
  end
end
