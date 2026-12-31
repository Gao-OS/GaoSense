defmodule GaoSense.Configd.ServiceProfile do
  @moduledoc """
  Compile Unbound A and AAAA records and forwarding zones, or DHCPv4 pools and
  reservations with an optional Dnsmasq stateful DHCPv6 range. Unbound and dnsmasq consume
  include fragments. Kea v4, Kea v6 (with optional reservations and downstream delegation)
  and router advertisements each use a separate full configuration.

  Lists are complete replacements. The original single-host and single-pool
  wire formats still produce byte-identical files for existing revisions.

  Rendering is pure. The caller checks the result with the daemon's parser
  and rebuilds it from fresh XML before accepting a reviewed digest.
  """
  require EEx
  alias GaoSense.Configd.{Config, KeaReservations, NetworkAdapter}

  @templates Path.expand("../../../priv/templates", __DIR__)
  EEx.function_from_file(:defp, :unbound, Path.join(@templates, "service_unbound.eex"), [
    :hosts,
    :forwards,
    :blocked
  ])

  EEx.function_from_file(:defp, :dnsmasq, Path.join(@templates, "service_dnsmasq.eex"), [:pool])
  EEx.function_from_file(:defp, :kea, Path.join(@templates, "service_kea.eex"), [:pool])

  EEx.function_from_file(:defp, :kea6, Path.join(@templates, "service_kea6.eex"), [:pool])
  EEx.function_from_file(:defp, :radvd, Path.join(@templates, "service_radvd.eex"), [:ra])

  @spec render(binary(), map() | binary(), binary()) ::
          {:ok, %{service: binary(), content: binary(), sha256: binary()}}
          | {:error, :invalid_config | :invalid_parameters}
  def render(service, params, xml)
      when service in ~w(unbound dnsmasq kea kea6 radvd) and is_binary(xml) do
    with {:ok, fields} <- decode(params),
         {:ok, tree} <- Config.parse(xml) do
      # Omit blank EEx control lines, keeping the final LF of historical files.
      lines = String.split(compile(service, fields, tree), "\n", trim: true)
      content = Enum.join(lines, "\n") <> "\n"
      true = not is_map(params) or byte_size(JSON.encode!(params)) <= 4096
      digest = :crypto.hash(:sha256, [service, 0, xml, 0, content])
      {:ok, %{service: service, content: content, sha256: Base.encode16(digest, case: :lower)}}
    else
      {:error, :invalid_parameters} = error -> error
      _ -> {:error, :invalid_config}
    end
  rescue
    # Pattern failures on malformed or ambiguous XML can contain private values.
    _ -> {:error, :invalid_parameters}
  end

  def render(_, _, _), do: {:error, :invalid_parameters}

  # Each set of fields has already reproduced its private configuration.
  # Managed and assisted advertisements must describe the same link and
  # resolver as DHCP option 23. SLAAC-only advertisements need no provider.
  @doc false
  def compatible_group?(drafts) do
    case Map.new(drafts, &{&1.name, &1.fields}) do
      %{
        "kea6" => %{"interface" => id, "dhcp6" => [%{"dns" => dns}]},
        "radvd" => %{"interface" => id, "mode" => mode, "dns6" => dns6}
      } ->
        mode in ~w(managed assisted) and ipv6(dns) == ipv6(dns6)

      %{"radvd" => %{"mode" => "slaac"}} = fields ->
        not Map.has_key?(fields, "kea6")

      %{"radvd" => _} ->
        false

      _ ->
        true
    end
  end

  defp decode(bytes) when is_binary(bytes) and byte_size(bytes) in 1..4096 do
    push = fn key, value, pairs ->
      if List.keymember?(pairs, key, 0), do: throw(:duplicate)
      [{key, value} | pairs]
    end

    {params, :ok, ""} = :json.decode(bytes, :ok, %{object_push: push})
    true = is_map(params)
    decode(params)
  catch
    _, _ -> {:error, :invalid_parameters}
  end

  defp decode(params) when is_map(params) and map_size(params) in 2..7, do: {:ok, params}
  defp decode(_), do: {:error, :invalid_parameters}

  defp compile(
         "kea6",
         %{"interface" => id, "lease" => lease, "dhcp6" => [_], "delegation" => pd} = fields,
         tree
       )
       when map_size(fields) in 4..5 do
    true = Map.drop(fields, ~w(interface lease dhcp6 delegation reservations)) == %{}
    {nic, device} = assignment(tree, id)
    pool = dhcp6("kea6", fields, tree, nic)

    kea6(
      Map.merge(pool, %{
        device: device,
        network: network64(ipv6(pool.router)),
        lease: seconds(lease, 600..604_800),
        delegation: delegation(pd, tree, pool.dns),
        reservations: reservations6(Map.get(fields, "reservations", []), pool, tree)
      })
    )
  end

  defp compile("radvd", %{"interface" => id, "mode" => mode, "dns6" => dns} = fields, tree)
       when map_size(fields) == 3 and mode in ~w(managed assisted slaac) do
    {nic, device} = assignment(tree, id)
    "64" = field(nic, "subnetv6")
    router = ipv6(field(nic, "ipaddrv6"))
    true = host64(router) > 0
    if dnsmasq_possible?(tree), do: check_ra(tree)

    for entry <- Config.select(tree, ~w(OPNsense radvd entries)),
        field(entry, "interface") == id do
      "0" = field(entry, "enabled")
    end

    radvd(%{device: device, network: network64(router), mode: mode, dns: text6(ipv6(dns))})
  end

  defp compile("unbound", %{"domain" => _} = host, tree),
    do: compile("unbound", %{"hosts" => [host], "forwards" => []}, tree)

  defp compile("unbound", %{"hosts" => hosts, "forwards" => forwards} = fields, tree)
       when map_size(fields) in 2..3 and length(hosts) <= 16 and length(forwards) <= 8 and
              (hosts != [] or forwards != []) do
    true = Map.drop(fields, ~w(hosts forwards blocked)) == %{}
    hosts = Enum.map(hosts, &record/1)
    local = local_addresses(tree) ++ local_ipv6(tree)
    forwards = Enum.map(forwards, &forward(&1, local))
    true = distinct?(Enum.map(hosts, &{&1.domain, &1.type}))
    names = Enum.uniq(Enum.map(hosts, & &1.domain)) ++ Enum.map(forwards, & &1.domain)
    true = distinct?(names)
    false = registered?(tree, names)
    false = existing_zone?(tree, Enum.map(forwards, & &1.domain))

    blocked = blocklist(Map.get(fields, "blocked", []), names, tree)
    unbound(hosts, forwards, blocked)
  end

  defp compile(service, %{"start" => _, "end" => _} = fields, tree)
       when service in ~w(dnsmasq kea) and map_size(fields) in 5..6 do
    true = Map.drop(fields, ~w(interface start end lease dns domain)) == %{}
    {range, options} = Map.split(fields, ~w(start end))
    compile(service, Map.merge(options, %{"pools" => [range], "reservations" => []}), tree)
  end

  defp compile(
         service,
         %{
           "interface" => id,
           "lease" => lease,
           "dns" => dns,
           "pools" => pools,
           "reservations" => reservations
         } = fields,
         tree
       )
       when service in ~w(dnsmasq kea) and map_size(fields) in 5..7 and
              length(pools) in 1..8 and length(reservations) <= 16 do
    true = Map.drop(fields, ~w(interface lease dns pools reservations domain dhcp6)) == %{}
    suffix = if Map.has_key?(fields, "domain"), do: domain(fields["domain"])

    {nic, device} = assignment(tree, id)
    router = field(nic, "ipaddr")
    local = ipv4(router)

    {net, broadcast, ^local, width} =
      NetworkAdapter.network(router <> "/" <> field(nic, "subnet"))

    true = width in 8..30 and net < local and local < broadcast
    server = ipv4(dns)
    false = server in [net, broadcast]
    ranges = Enum.map(pools, &range/1)
    bindings = Enum.map(reservations, &reservation/1)
    check_addresses(service, tree, ranges, bindings, net, broadcast, server)
    check_identities(tree, bindings)
    if service == "dnsmasq", do: check_options(tree, id, suffix)

    pool = %{
      device: device,
      dhcp6: dhcp6(service, fields, tree, nic),
      network: format(net) <> "/" <> Integer.to_string(width),
      mask: format(0xFFFFFFFF - (broadcast - net)),
      ranges: ranges,
      reservations: bindings,
      router: router,
      dns: dns,
      domain: suffix,
      lease: seconds(lease, 600..604_800)
    }

    if service == "kea", do: kea(pool), else: dnsmasq(pool)
  end

  # Reject a policy which could shadow the appliance, a managed record,
  # an imported override or another domain in this same list.
  defp blocklist([], _, _), do: []

  defp blocklist(rows, names, tree) when length(rows) <= 16 do
    blocks =
      Enum.map(rows, fn %{"domain" => text} = row when map_size(row) == 1 ->
        domain(text)
      end)
      |> Enum.sort()

    zones =
      for path <- [
            ~w(system),
            ~w(OPNsense unboundplus hosts host),
            ~w(OPNsense unboundplus aliases alias),
            ~w(OPNsense unboundplus dots dot),
            ~w(OPNsense unboundplus domains domain)
          ],
          entry <- Config.select(tree, path),
          field(entry, "enabled") != "0",
          zone = field(entry, "domain"),
          zone not in [nil, "", "."],
          do: canonical(zone)

    protected = ~w(localhost local arpa onion) ++ names ++ zones

    Enum.reduce(blocks, protected, fn name, existing ->
      false =
        Enum.any?(existing, fn other ->
          name == other or String.ends_with?(name, "." <> other) or
            String.ends_with?(other, "." <> name)
        end)

      [name | existing]
    end)

    blocks
  end

  @label ~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/

  defp domain(text) when byte_size(text) in 1..254 do
    name = canonical(text)
    true = byte_size(name) <= 253
    [_, _ | _] = labels = String.split(name, ".")
    true = Enum.all?(labels, &Regex.match?(@label, &1))
    false = Regex.match?(~r/\A[0-9.]+\z/, name)
    name
  end

  defp record(%{"domain" => name, "address" => ip, "ttl" => ttl} = row)
       when map_size(row) == 3 do
    {type, address} = record_address(ip)
    %{domain: domain(name), type: type, address: address, ttl: seconds(ttl, 60..86_400)}
  end

  defp record_address(ip) when byte_size(ip) in 2..39 do
    if String.contains?(ip, ":") do
      {"AAAA", text6(ipv6(ip))}
    else
      ipv4(ip)
      {"A", ip}
    end
  end

  defp forward(%{"domain" => name, "address" => ip} = row, local) when map_size(row) == 2 do
    address = if String.contains?(ip, ":"), do: ipv6(ip), else: ipv4(ip)
    false = address in local
    %{domain: domain(name), address: if(is_tuple(address), do: text6(address), else: ip)}
  end

  defp dhcp6(_, fields, _, _) when not is_map_key(fields, "dhcp6"), do: nil

  defp dhcp6(service, %{"dhcp6" => [row], "interface" => id}, tree, nic)
       when service in ~w(dnsmasq kea6) and map_size(row) == 3 do
    %{"start" => first, "end" => last, "dns" => dns} = row
    "64" = field(nic, "subnetv6")
    router = ipv6(field(nic, "ipaddrv6"))
    low = ipv6(first)
    high = ipv6(last)
    resolver = ipv6(dns)
    prefix = prefix64(router)
    true = prefix == prefix64(low) and prefix == prefix64(high)
    true = host64(low) > 0 and host64(router) > 0
    true = low <= high and host64(high) - host64(low) < 65_536

    # Allow exactly one DHCPv6 provider. A competing constructor or RA
    # could claim this prefix even if no literal start address overlaps.
    true = Enum.all?(values(tree, [~w(OPNsense Kea dhcp6 general enabled)]), &(&1 == "0"))
    [] = Config.select(tree, ["dhcpdv6", id, "enable"])
    if service == "dnsmasq" or dnsmasq_possible?(tree), do: check_dnsmasq6(tree)

    for address <- [resolver | local_ipv6(tree)] ++ reserved6(tree) do
      false = address >= low and address <= high
      # A Dnsmasq binding like [::42] inherits the network prefix.
      false = prefix64(address) == {0, 0, 0, 0} and host64(address) in host64(low)..host64(high)
    end

    %{first: text6(low), last: text6(high), dns: text6(resolver), router: text6(router)}
  end

  defp reservations6([], _, _), do: []

  defp reservations6(rows, pool, tree) when length(rows) <= 16 do
    low = ipv6(pool.first)
    high = ipv6(pool.last)
    taken = [ipv6(pool.dns) | local_ipv6(tree)] ++ reserved6(tree)

    entries =
      Enum.map(rows, fn %{"duid" => duid, "address" => ip, "hostname" => host} = row
                        when map_size(row) == 3 ->
        true = KeaReservations.duid?(duid)
        host = hostname(host)
        address = ipv6(ip)
        true = prefix64(address) == prefix64(low) and host64(address) > 0
        false = address >= low and address <= high

        false =
          Enum.any?(taken, fn other ->
            address == other or
              (prefix64(other) == {0, 0, 0, 0} and host64(other) == host64(address))
          end)

        %{
          "duid" => String.downcase(duid, :ascii),
          "ip-addresses" => [text6(address)],
          "hostname" => host
        }
      end)

    for key <- ~w(duid ip-addresses hostname), do: true = distinct?(Enum.map(entries, & &1[key]))

    duids = Enum.map(entries, & &1["duid"])
    hosts = Enum.map(entries, & &1["hostname"])

    for duid <-
          values(tree, [
            ~w(OPNsense Kea dhcp6 reservations reservation duid),
            ~w(dnsmasq hosts client_id)
          ]) do
      id =
        duid
        |> String.downcase(:ascii)
        |> String.replace("-", ":")
        |> String.replace_prefix("id:", "")

      false = id in duids
    end

    for host <-
          values(tree, [
            ~w(system hostname),
            ~w(dnsmasq hosts host),
            ~w(OPNsense Kea dhcp6 reservations reservation hostname)
          ]) do
      false = (host |> canonical() |> String.split(".", parts: 2) |> hd()) in hosts
    end

    Enum.sort_by(entries, & &1["duid"])
  end

  # A disabled stock service retains its LAN constructor and RA defaults.
  # Only an explicit off switch makes them inert for the independent profiles.
  defp dnsmasq_possible?(tree) do
    case Config.select(tree, ["dnsmasq"]) do
      [section] -> field(section, "enable") != "0"
      _ -> true
    end
  end

  defp check_ra(tree) do
    true =
      Enum.all?(
        Config.select(tree, ~w(dnsmasq dhcp enable_ra)),
        &(String.trim(Config.text(&1)) == "0")
      )
  end

  defp check_dnsmasq6(tree) do
    check_ra(tree)

    for range <- Config.select(tree, ~w(dnsmasq dhcp_ranges)) do
      true = field(range, "constructor") in [nil, ""]
      false = String.contains?(field(range, "start_addr"), ":")
    end

    for option <- Config.select(tree, ~w(dnsmasq dhcp_options)),
        field(option, "type") == "set",
        field(option, "option6") == "23" do
      true = field(option, "tag") in [nil, ""] and field(option, "interface") in [nil, ""]
    end
  end

  defp network64({a, b, c, d, _, _, _, _}), do: text6({a, b, c, d, 0, 0, 0, 0})

  # PD is a separate routed aggregate. Test whole networks for intersection,
  # including the case where a directly connected subnet contains our pool.
  defp delegation([], _, _), do: []

  defp delegation([%{"prefix" => ip, "length" => length, "size" => size} = row], tree, dns)
       when map_size(row) == 3 do
    prefix = ipv6(ip)
    bits = seconds(length, 48..63)
    delegated = seconds(size, (bits + 1)..64)
    {base, last} = interval(prefix, bits)
    ^base = integer6(prefix)

    for {address, width} <- [{ipv6(dns), 128} | occupied6(tree)] do
      {first, stop} = interval(address, width)
      true = stop < base or first > last
    end

    [%{"prefix" => text6(prefix), "prefix-len" => bits, "delegated-len" => delegated}]
  end

  defp occupied6(tree) do
    [interfaces] = Config.select(tree, ["interfaces"])
    links = for %Config{} = nic <- interfaces.content, do: {nic, "ipaddrv6", "subnetv6"}
    vips = for vip <- Config.select(tree, ~w(virtualip vip)), do: {vip, "subnet", "subnet_bits"}

    connected =
      for {node, key, mask} <- links ++ vips,
          ip = field(node, key),
          is_binary(ip) and String.contains?(ip, ":") do
        {:ok, address} = :inet.parse_ipv6strict_address(String.to_charlist(ip))
        {address, seconds(field(node, mask) || "128", 1..128)}
      end

    routes =
      values(tree, [
        ~w(staticroutes route network),
        ~w(OPNsense Kea dhcp6 reservations reservation prefix),
        ~w(OPNsense Kea dhcp6 subnets subnet6 subnet)
      ])

    routed =
      for cidr <- routes, String.contains?(cidr, ":"), cidr != "::/0" do
        [ip, width] = String.split(cidr, "/")
        {ipv6(ip), seconds(width, 1..128)}
      end

    pools =
      for pool <- Config.select(tree, ~w(OPNsense Kea dhcp6 pd_pools pd_pool)) do
        {ipv6(field(pool, "prefix")), seconds(field(pool, "prefix_len"), 1..128)}
      end

    connected ++ routed ++ pools ++ Enum.map(reserved6(tree), &{&1, 128})
  end

  defp reserved6(tree) do
    values(tree, [
      ~w(dnsmasq hosts ip),
      ~w(OPNsense Kea dhcp6 reservations reservation ip_address),
      ~w(OPNsense Gateways gateway_item gateway),
      ~w(gateways gateway_item gateway)
    ])
    |> addresses6()
  end

  defp integer6(addr),
    do: :binary.decode_unsigned(for word <- Tuple.to_list(addr), into: <<>>, do: <<word::16>>)

  defp interval(address, bits) do
    width = Integer.pow(2, 128 - bits)
    base = div(integer6(address), width) * width
    {base, base + width - 1}
  end

  defp prefix64({a, b, c, d, _, _, _, _}), do: {a, b, c, d}

  defp host64({_, _, _, _, a, b, c, d}),
    do: :binary.decode_unsigned(<<a::16, b::16, c::16, d::16>>)

  # No zone identifiers, local scope, multicast or embedded IPv4.
  defp ipv6(ip) when byte_size(ip) in 2..39 do
    true = Regex.match?(~r/\A[0-9A-Fa-f:]+\z/, ip)

    {:ok, {first, _, _, _, _, _, _, _} = addr} =
      :inet.parse_ipv6strict_address(String.to_charlist(ip))

    true = first in 0x2000..0x3FFF or first in 0xFC00..0xFDFF
    addr
  end

  defp text6(addr), do: to_string(:inet.ntoa(addr))

  defp local_ipv6(tree) do
    assigned =
      for section <- Config.select(tree, ["interfaces"]),
          %Config{} = nic <- section.content,
          addr <- Config.select(nic, ["ipaddrv6"]),
          do: addr

    addresses6(values(assigned ++ Config.select(tree, ~w(virtualip vip subnet))))
  end

  defp addresses6(values) do
    for ip <- values,
        String.contains?(ip, ":"),
        {:ok, address} <- [:inet.parse_ipv6strict_address(String.to_charlist(ip))],
        do: address
  end

  defp range(%{"start" => first, "end" => last} = row) when map_size(row) == 2,
    do: %{first: first, last: last}

  defp reservation(%{"mac" => mac, "address" => ip, "hostname" => host} = row)
       when map_size(row) == 3 and byte_size(mac) == 17 and byte_size(host) in 1..63 do
    mac = String.downcase(mac, :ascii)
    true = Regex.match?(~r/\A[a-f0-9][02468ace](?::[a-f0-9]{2}){5}\z/, mac)
    false = mac == "00:00:00:00:00:00"
    %{mac: mac, address: ip, hostname: hostname(host)}
  end

  defp hostname(host) do
    host = String.downcase(host, :ascii)
    true = Regex.match?(@label, host)
    # These tokens are directives or lease durations in dnsmasq's dhcp-host syntax.
    false = host in ["ignore", "infinite", "wpad"] or Regex.match?(~r/\A[0-9]+[wdhms]?\z/, host)
    host
  end

  defp distinct?(items), do: length(items) == MapSet.size(MapSet.new(items))

  defp assignment(tree, id) when byte_size(id) in 3..8 do
    true = Regex.match?(~r/\A(?:lan|opt[1-9][0-9]{0,4})\z/, id)
    [interfaces] = Config.select(tree, ["interfaces"])
    [nic] = Config.select(interfaces, [id])
    true = field(nic, "enable") in ["", "1"] and field(nic, "virtual") in [nil, "", "0"]
    device = field(nic, "if")
    true = Regex.match?(~r/\A[a-z][a-z0-9_.-]{0,13}[0-9]\z/, device)
    false = String.starts_with?(device, ["lo", "ppp", "tun", "gif", "gre"])
    [^nic] = for %Config{} = item <- interfaces.content, field(item, "if") == device, do: item
    {nic, device}
  end

  defp canonical(name), do: name |> String.downcase(:ascii) |> String.replace_suffix(".", "")

  defp registered?(tree, names) do
    entries =
      Config.select(tree, ["system"]) ++
        Config.select(tree, ~w(OPNsense unboundplus hosts host)) ++
        Config.select(tree, ~w(OPNsense unboundplus aliases alias))

    Enum.any?(entries, fn node ->
      host = field(node, "hostname")
      zone = field(node, "domain") || ""
      fqdn = if host in [nil, ""], do: zone, else: host <> "." <> zone

      field(node, "enabled") != "0" and
        (canonical(fqdn) in names or
           (host == "*" and Enum.any?(names, &String.ends_with?(&1, "." <> canonical(zone)))))
    end)
  end

  defp existing_zone?(_, []), do: false

  defp existing_zone?(tree, names) do
    entries =
      Config.select(tree, ~w(OPNsense unboundplus dots dot)) ++
        Config.select(tree, ~w(OPNsense unboundplus domains domain))

    Enum.any?(entries, fn node ->
      field(node, "enabled") != "0" and canonical(field(node, "domain") || "") in names
    end)
  end

  # Check pools and single-address reservations together. Adjacent ranges are
  # valid, sharing even one endpoint would allow competing offers.
  defp check_addresses(service, tree, ranges, bindings, net, broadcast, dns) do
    intervals =
      Enum.map(ranges, &{ipv4(&1.first), ipv4(&1.last)}) ++
        Enum.map(bindings, fn %{address: ip} ->
          n = ipv4(ip)
          {n, n}
        end)

    reserved =
      [dns | local_addresses(tree)] ++
        addresses(
          values(tree, [
            ~w(dnsmasq hosts ip),
            ~w(OPNsense Kea dhcp4 reservations reservation ip_address),
            ~w(OPNsense Gateways gateway_item gateway)
          ])
        )

    Enum.reduce(Enum.sort(intervals), net, fn {low, high}, previous ->
      true = previous < low and low <= high and high < broadcast
      false = Enum.any?(reserved, &(&1 in low..high))
      high
    end)

    if service == "dnsmasq", do: check_ranges(tree, intervals)
  end

  defp check_identities(_, []), do: :ok

  defp check_identities(tree, bindings) do
    macs = Enum.map(bindings, & &1.mac)
    hosts = Enum.map(bindings, & &1.hostname)
    true = distinct?(macs) and distinct?(hosts)

    existing_macs =
      values(tree, [
        ~w(dnsmasq hosts hwaddr),
        ~w(OPNsense Kea dhcp4 reservations reservation hw_address)
      ])

    existing_hosts =
      values(tree, [
        ~w(system hostname),
        ~w(dnsmasq hosts host),
        ~w(OPNsense Kea dhcp4 reservations reservation hostname)
      ])

    false =
      Enum.any?(existing_macs, fn mac ->
        (mac |> String.downcase(:ascii) |> String.replace("-", ":")) in macs
      end)

    false =
      Enum.any?(existing_hosts, fn host ->
        (host |> canonical() |> String.split(".", parts: 2) |> hd()) in hosts
      end)
  end

  # In dnsmasq a tag derived from the interface or a host takes priority
  # over a range tag. Untagged defaults can coexist with our scoped options.
  defp check_options(tree, id, suffix) do
    codes = if suffix, do: ~w(3 6 15), else: ~w(3 6)

    Enum.each(Config.select(tree, ~w(dnsmasq dhcp_options)), fn option ->
      if field(option, "type") == "set" and field(option, "option") in codes do
        interface = field(option, "interface")
        tagged = field(option, "tag") not in [nil, ""]
        false = interface == id or (interface in [nil, ""] and tagged)
      end
    end)
  end

  # Dnsmasq loads all local fragments alongside the generated ranges. Kea
  # is a standalone replacement and never inherits those ranges.
  defp check_ranges(tree, intervals) do
    Enum.each(Config.select(tree, ~w(dnsmasq dhcp_ranges)), fn pool ->
      first = field(pool, "start_addr")

      unless String.contains?(first, ":") do
        left = ipv4(first)
        last = field(pool, "end_addr")
        right = if last in [nil, ""], do: left, else: ipv4(last)
        true = left <= right
        true = Enum.all?(intervals, fn {low, high} -> right < low or left > high end)
      end
    end)
  end

  defp local_addresses(tree) do
    assigned =
      for section <- Config.select(tree, ["interfaces"]),
          %Config{} = nic <- section.content,
          ip <- Config.select(nic, ["ipaddr"]),
          do: ip

    addresses(values(assigned ++ Config.select(tree, ~w(virtualip vip subnet))))
  end

  defp addresses(values) do
    for ip <- values,
        {_, _, n, 32} <- [NetworkAdapter.network(ip <> "/32")],
        do: n
  end

  defp values(tree, paths), do: values(Enum.flat_map(paths, &Config.select(tree, &1)))

  defp values(nodes) do
    for node <- nodes,
        value <- String.split(Config.text(node), ",", trim: true),
        do: String.trim(value)
  end

  defp field(tree, key) do
    case Config.select(tree, [key]) do
      [] -> nil
      [leaf] -> String.trim(Config.text(leaf))
    end
  end

  defp seconds(text, allowed) when byte_size(text) in 1..6 do
    true = Regex.match?(~r/\A[1-9][0-9]{0,5}\z/, text)
    n = String.to_integer(text)
    true = n in allowed
    n
  end

  defp ipv4(ip) when byte_size(ip) <= 15 do
    {_, _, n, 32} = NetworkAdapter.network(ip <> "/32")
    <<a, b, _, _>> = <<n::32>>
    true = a in 1..223 and a != 127 and {a, b} != {169, 254} and format(n) == ip
    n
  end

  defp format(n) do
    <<a, b, c, d>> = <<n::32>>
    :inet.ntoa({a, b, c, d}) |> to_string()
  end
end
