defmodule GaoSense.Configd.NetworkXML do
  @moduledoc """
  Project validated network edits onto an OPNsense config.xml in memory.
  Each step changes a static address or one owned network model row.
  The caller handles the runtime trial and conditional file commit.
  """
  alias GaoSense.Configd.{Config, NetworkAdapter}
  alias __MODULE__.Splice
  alias NetworkAdapter.IPv6

  @spec edit(binary(), map()) :: {:ok, binary()} | {:error, atom()}
  def edit(xml, op), do: edit_batch(xml, [op])

  # Bound full SAX parses to two even for the largest batch. Resolve
  # dependencies against the expected tree at each step and verify
  # that the final byte-level edits reproduce this tree exactly.
  @doc false
  def edit_batch(xml, ops) do
    with true <- Enum.all?(ops, &(validate(&1) == :ok)),
         {:ok, tree} <- Config.parse(xml),
         {candidate, expected} = Enum.reduce(ops, {xml, tree}, &splice/2),
         {:ok, ^expected} <- Config.parse(candidate) do
      {:ok, candidate}
    else
      false -> {:error, :invalid_parameters}
      {:error, reason} -> {:error, reason}
      _ -> {:error, :network_config_conflict}
    end
  rescue
    # Reject missing, repeated, unsupported and ambiguous XML. Never return
    # exception details: unmatched values can contain private configuration.
    _ -> {:error, :network_config_conflict}
  end

  # Only look up add arguments by the target shown on the drift report.
  # The caller must also verify the entire owned row against the live
  # adapter's device/primary address before using these arguments.
  @doc false
  def repair_input(tree, "vlan", target) do
    [row] =
      for item <- Config.select(tree, ~w(vlans vlan)), field(item, "vlanif") == target, do: item

    ["vlan-add", field(row, "if"), field(row, "tag")]
  end

  def repair_input(tree, "loopback", target) do
    [_] =
      for row <- Config.select(tree, ~w(OPNsense Interfaces loopbacks loopback)),
          "lo" <> field(row, "deviceId") == target,
          do: row

    ["loopback-add", target, "unassigned"]
  end

  def repair_input(tree, "bridge", target) do
    [row] =
      Enum.filter(Config.select(tree, ~w(bridges bridged)), &(field(&1, "bridgeif") == target))

    [a, b] = String.split(field(row, "members"), ",")

    ports =
      for id <- [a, b] do
        [nic] = Config.select(tree, ["interfaces", id])
        field(nic, "if")
      end

    ["bridge-add", target, Enum.join(ports, ",")]
  end

  def repair_input(tree, "lagg", target) do
    [row] = Enum.filter(Config.select(tree, ~w(laggs lagg)), &(field(&1, "laggif") == target))
    ["lagg-add", target, field(row, "members")]
  end

  def repair_input(tree, "vip", target) do
    nic = assigned(tree, target)

    [row] =
      for item <- Config.select(tree, ~w(virtualip vip)),
          field(item, "interface") == nic.tag,
          field(item, "mode") == "ipalias",
          not String.contains?(field(item, "subnet"), ":"),
          do: item

    ["vip-add", target, field(row, "subnet") <> "/" <> field(row, "subnet_bits")]
  end

  def repair_input(tree, "interface6", target) do
    nic = assigned(tree, target)
    ["address6-add", target, field(nic, "ipaddrv6") <> "/" <> field(nic, "subnetv6")]
  end

  def repair_input(tree, kind, target) when kind in ~w(route route6) do
    [route] =
      for item <- Config.select(tree, ~w(staticroutes route)),
          field(item, "network") == target,
          do: item

    gateway = field(route, "gateway")

    [row] =
      for item <- Config.select(tree, ~w(OPNsense Gateways gateway_item)),
          field(item, "name") == gateway,
          do: item

    [] =
      for item <- Config.select(tree, ~w(gateways gateway_item)),
          field(item, "name") == gateway,
          do: item

    true = field(row, "ipprotocol") == if(kind == "route6", do: "inet6", else: "inet")
    [kind <> "-add", target, field(row, "gateway")]
  end

  # Reuse the deletion planner's identity, dependency and conflict checks.
  # No splice or output file is produced. The inverse only exists in memory.
  @doc false
  def repairable?(tree, %{"action" => "loopback-add", "target" => name}) do
    path = ~w(OPNsense Interfaces loopbacks)
    [model] = Config.select(tree, path)
    %{"version" => "1.0.0"} = model.attrs
    rows = children(model)
    true = length(rows) in 1..256

    declared =
      for %Config{tag: "loopback", attrs: %{"uuid" => id}} = row <- rows do
        true = Regex.match?(~r/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/, id)
        unit = field(row, "deviceId")
        true = Regex.match?(~r/\A[1-9][0-9]{0,4}\z/, unit)
        true = String.to_integer(unit) <= 65535
        {"lo" <> unit, id, row}
      end

    true = length(declared) == length(rows)
    true = length(Enum.uniq_by(declared, &elem(&1, 0))) == length(rows)
    true = length(Enum.uniq_by(declared, &elem(&1, 1))) == length(rows)
    {^name, uuid, row} = List.keyfind(declared, name, 0)
    ["description", "deviceId"] = Enum.sort(Enum.map(children(row), & &1.tag))
    true = field(row, "description") not in [nil, ""]
    # Exclude the row itself, including its operator-supplied description.
    unused!(update(tree, path, &remove(&1, row)), [name, uuid])
    true
  rescue
    _ -> false
  end

  def repairable?(tree, %{"action" => "address6-add", "target" => dev, "address" => addr}) do
    # Primary addresses have no model UUID. Require the unique static pair
    # on this enabled NIC and the same dependency checks as a deletion.
    nic = assigned(tree, dev)
    [ip, "64"] = String.split(addr, "/")
    ^ip = field(nic, "ipaddrv6")
    "64" = field(nic, "subnetv6")
    check6!(tree, nic, addr, "delete")
    [leaf] = Config.select(nic, ["ipaddrv6"])
    unused!(update(tree, ["interfaces", nic.tag], &remove(&1, leaf)), [ip])
    true
  rescue
    _ -> false
  end

  def repairable?(tree, %{"action" => action} = op)
      when action in ~w(vlan-add vip-add route-add route6-add bridge-add lagg-add) do
    inverse = %{op | "action" => String.replace_suffix(action, "-add", "-delete")}
    {_, _, :delete, _} = plan(tree, inverse)
    true
  rescue
    _ -> false
  end

  defp splice(%{"action" => "address6-" <> verb, "address" => address} = op, {xml, tree}) do
    nic = assigned(tree, op["target"])
    path = ["interfaces", nic.tag]
    [ip, "64"] = String.split(address, "/")
    check6!(tree, nic, address, verb)

    case verb do
      "add" ->
        nil = field(nic, "ipaddrv6")
        nil = field(nic, "subnetv6")
        unused!(tree, [ip])

        Enum.reduce([{"ipaddrv6", ip}, {"subnetv6", "64"}], {xml, tree}, fn {key, value},
                                                                            {data, doc} ->
          {_, _, change, next} =
            append(doc, path, %Config{tag: key, attrs: %{}, content: [value]})

          {Splice.edit(data, path, 0, change), next}
        end)

      "set" ->
        [old, "64"] = String.split(op["previous"], "/")
        ^old = field(nic, "ipaddrv6")
        "64" = field(nic, "subnetv6")
        unused!(tree, [ip])
        leaf = path ++ ["ipaddrv6"]
        next = update(tree, leaf, &%{&1 | content: [ip]})
        unused!(next, [old])
        {Splice.edit(xml, leaf, 0, {:replace, old, ip}), next}

      "delete" ->
        ^ip = field(nic, "ipaddrv6")
        "64" = field(nic, "subnetv6")

        {data, next} =
          Enum.reduce(["ipaddrv6", "subnetv6"], {xml, tree}, fn key, {data, doc} ->
            [leaf] = Config.select(nic, [key])
            {Splice.edit(data, path ++ [key], 0, :delete), update(doc, path, &remove(&1, leaf))}
          end)

        unused!(next, [ip])
        {data, next}
    end
  end

  defp splice(op, {xml, tree}) do
    {path, index, patch, expected} = plan(tree, op)
    {Splice.edit(xml, path, index, patch), expected}
  end

  defp validate(op) do
    if NetworkAdapter.valid_gateway?(op), do: :ok, else: NetworkAdapter.validate(op)
  end

  defp plan(tree, %{"action" => "address-set"} = op) do
    nic = assigned(tree, op["target"])
    [old, prefix] = String.split(op["previous"], "/")
    [new, ^prefix] = String.split(op["address"], "/")
    ^old = field(nic, "ipaddr")
    ^prefix = field(nic, "subnet")
    false = directly_connected?(tree, range(op["address"]), nic)
    unused!(tree, [new])
    false = in_pool?(tree, new)
    path = ["interfaces", nic.tag, "ipaddr"]
    expected = update(tree, path, &%{&1 | content: [new]})
    {path, 0, {:replace, old, new}, expected}
  end

  defp plan(tree, %{"action" => action} = op)
       when action in ["bridge-add", "bridge-delete"] do
    %{"target" => name, "address" => pair} = op
    ports = String.split(pair, ",")

    # BridgeMemberField uses logical IDs. Never implicitly assign a port,
    # bridge WAN/LAN, move a numbered interface or share a member.
    members =
      Enum.map(ports, fn port ->
        nic = assigned(tree, port)
        true = Regex.match?(~r/\Aopt[1-9][0-9]{0,5}\z/, nic.tag)

        true =
          Enum.all?(
            ~w(ipaddr ipaddrv6 gateway gatewayv6 spoofmac),
            &(field(nic, &1) in [nil, "", "none"])
          )

        nic.tag
      end)

    fields = [
      {"bridgeif", name},
      {"members", Enum.join(members, ",")},
      {"linklocal", "0"},
      {"enablestp", "0"},
      {"proto", "rstp"},
      {"descr", "GaoSense"}
    ]

    conflict = fn item ->
      field(item, "bridgeif") == name or
        Enum.any?(String.split(field(item, "members"), ","), &(&1 in members)) or
        field(item, "span") in members
    end

    result = change_row(tree, op, {"bridges", "1.0.0", "bridged"}, fields, conflict, [name])
    # Only the member definitions themselves may refer to either port.
    # Check the tree without our row, also on deletion.
    without = if action == "bridge-add", do: tree, else: elem(result, 3)

    bare =
      update(without, ["interfaces"], fn section ->
        Enum.reduce(ports, section, fn port, node -> remove(node, assigned(tree, port)) end)
      end)

    unused!(bare, ports ++ members)
    result
  end

  defp plan(tree, %{"action" => action} = op)
       when action in ["lagg-add", "lagg-delete"] do
    %{"target" => name, "address" => pair} = op
    [primary, _] = ports = String.split(pair, ",")

    fields = [
      {"laggif", name},
      {"members", pair},
      {"primary_member", primary},
      {"proto", "failover"},
      {"lacp_fast_timeout", "0"},
      {"descr", "GaoSense"}
    ]

    # LaggInterfaceField, unlike BridgeMemberField, accepts only unassigned
    # physical names. Check the complete document for prior uses.
    change_row(tree, op, {"laggs", "1.0.0", "lagg"}, fields, &(field(&1, "laggif") == name), [
      name | ports
    ])
  end

  defp plan(tree, %{"action" => action} = op)
       when action in ["vip-add", "vip-delete"] do
    %{"target" => dev, "address" => addr, "previous" => primary} = op
    [ip, "32"] = String.split(addr, "/")
    nic = assigned(tree, dev)
    ^primary = field(nic, "ipaddr") <> "/" <> field(nic, "subnet")
    false = directly_connected?(tree, range(primary), nic)
    false = in_pool?(tree, ip) or in_kea_pool?(tree, ip)
    [] = Config.select(tree, ["dhcpd", nic.tag, "range"])

    fields = [
      {"interface", nic.tag},
      {"mode", "ipalias"},
      {"subnet", ip},
      {"subnet_bits", "32"},
      {"noexpand", "0"},
      {"nobind", "0"},
      {"advbase", "1"},
      {"advskew", "0"},
      {"nosync", "0"},
      {"descr", "GaoSense"}
    ]

    change_row(tree, op, {"virtualip", "1.0.1", "vip"}, fields, &(field(&1, "subnet") == ip), [ip])
  end

  defp plan(tree, %{"action" => action} = op)
       when action in ["vlan-add", "vlan-delete"] do
    %{"target" => parent, "address" => tag, "device" => device} = op
    assigned(tree, parent)
    false = String.contains?(parent, "vlan")

    fields = [
      {"if", parent},
      {"tag", tag},
      {"pcp", "0"},
      {"proto", "802.1q"},
      {"descr", "GaoSense"},
      {"vlanif", device}
    ]

    conflict = fn vlan ->
      field(vlan, "vlanif") == device or
        (field(vlan, "if") == parent and
           vlan_tag(vlan) == String.to_integer(tag))
    end

    # FreeBSD first creates parent.tag, then renames it to vlan0.tag.
    names = [device, parent <> "." <> tag]
    change_row(tree, op, {"vlans", "1.0.0", "vlan"}, fields, conflict, names)
  end

  defp plan(tree, %{"action" => action, "target" => name, "address" => ip} = op)
       when action in ~w(gateway-add gateway-delete gateway6-add gateway6-delete) do
    # Stock 26.7 falls back to legacy gateways when the MVC list is empty.
    # Do not hide or reactivate a legacy list by changing the MVC section.
    [] = Config.select(tree, ~w(gateways gateway_item))
    v6 = action in ~w(gateway6-add gateway6-delete)
    nic = if v6, do: next_hop6!(tree, ip), else: next_hop4!(tree, ip)
    device = field(nic, "if")

    fields = [
      {"disabled", "0"},
      {"name", name},
      {"descr", "GaoSense"},
      {"interface", nic.tag},
      {"ipprotocol", if(v6, do: "inet6", else: "inet")},
      {"gateway", ip},
      {"defaultgw", "0"},
      {"fargw", "0"},
      {"monitor_disable", "1"},
      {"priority", "255"},
      {"weight", "1"}
    ]

    conflict = fn item ->
      same_gateway?(field(item, "gateway"), ip) or
        String.upcase(field(item, "name"), :ascii) == name
    end

    change_row(
      tree,
      Map.put(op, "device", device),
      {~w(OPNsense Gateways), "1.0.0", "gateway_item"},
      fields,
      conflict,
      [name]
    )
  end

  defp plan(tree, %{"action" => action} = op)
       when action in ~w(route-add route-delete route6-add route6-delete) do
    %{"target" => network, "address" => ip, "device" => device} = op
    nic = assigned(tree, device)
    v6 = action in ~w(route6-add route6-delete)
    gateway = gateway_name(tree, nic, ip, v6)

    if v6 do
      no_overlap6!(tree, IPv6.network(network), nil)
    else
      false = directly_connected?(tree, range(network))
    end

    fields = [
      {"network", network},
      {"gateway", gateway},
      {"descr", "GaoSense"},
      {"enabled", "1"}
    ]

    conflict = fn route ->
      existing = field(route, "network")

      if v6 do
        String.contains?(existing, ":") and
          IPv6.overlap?(IPv6.network(existing), IPv6.network(network))
      else
        not String.contains?(existing, ":") and range(existing) == range(network)
      end
    end

    change_row(tree, op, {"staticroutes", "1.0.1", "route"}, fields, conflict, [])
  end

  defp next_hop4!(tree, ip) do
    [interfaces] = Config.select(tree, ["interfaces"])
    next_hop = ipv4(ip)

    [nic] =
      Enum.filter(children(interfaces), fn nic ->
        local = field(nic, "ipaddr")

        if is_binary(local) and String.contains?(local, ".") do
          {low, high} = range(local <> "/" <> field(nic, "subnet"))
          low < next_hop and next_hop < high
        end
      end)

    device = field(nic, "if")
    true = Regex.match?(~r/\A[a-z][a-z0-9_.-]{0,14}\z/, device)
    ^nic = assigned(tree, device)
    local = field(nic, "ipaddr")
    {low, high, own, bits} = NetworkAdapter.network(local <> "/" <> field(nic, "subnet"))
    true = bits in 8..30 and low < own and own < high and own != next_hop
    false = directly_connected?(tree, {low, high}, nic)
    false = in_pool?(tree, ip)
    false = Enum.any?(Config.select(tree, ~w(virtualip vip)), &(field(&1, "subnet") == ip))

    nic
  end

  defp ensure_ipv6!(tree) do
    for flag <- Config.select(tree, ~w(OPNsense Interfaces settings disableipv6)) do
      true = Config.text(flag) in ["", "0"]
    end
  end

  defp interfaces6(tree) do
    [section] = Config.select(tree, ["interfaces"])

    for nic <- children(section),
        local = field(nic, "ipaddrv6"),
        is_binary(local) and String.contains?(local, ":") do
      {_, _, _, _} = range = IPv6.network(local <> "/" <> field(nic, "subnetv6"))
      {nic, range}
    end
  end

  defp no_overlap6!(tree, net, except) do
    for {nic, range} <- interfaces6(tree), nic != except do
      false = IPv6.overlap?(net, range)
    end

    for vip <- Config.select(tree, ~w(virtualip vip)),
        addr = field(vip, "subnet"),
        String.contains?(addr, ":") do
      false = IPv6.overlap?(net, IPv6.network(addr <> "/" <> field(vip, "subnet_bits")))
    end
  end

  defp check6!(tree, nic, address, verb) do
    ensure_ipv6!(tree)
    {_, _, target, _} = net = IPv6.network(address)
    unreserved6!(tree, target)

    for row <- Config.select(tree, ~w(OPNsense radvd entries)), field(row, "enabled") != "0" do
      false = nic.tag in [field(row, "interface"), field(row, "Base6Interface")]
    end

    no_overlap6!(tree, net, nic)
    true = field(nic, "gatewayv6") in [nil, "", "none"]

    for key <- ~w(track6-interface track6-prefix-id) do
      true = field(nic, key) in [nil, ""]
    end

    [] = Config.select(tree, ["dhcpdv6", nic.tag])

    for row <- Config.select(tree, ~w(staticroutes route)),
        dest = field(row, "network"),
        String.contains?(dest, ":") do
      false = IPv6.overlap?(net, IPv6.network(dest))
    end

    for row <-
          Config.select(tree, ~w(OPNsense Gateways gateway_item)) ++
            Config.select(tree, ~w(gateways gateway_item)),
        field(row, "ipprotocol") == "inet6",
        field(row, "interface") == nic.tag do
      true = verb == "set"
      true = IPv6.host?(field(row, "gateway"))
    end

    for row <- Config.select(tree, ~w(dnsmasq dhcp_ranges)),
        String.contains?(field(row, "start_addr"), ":") do
      false = field(row, "constructor") == nic.tag or field(row, "interface") == nic.tag
      pool6!(row, net)
    end

    [] = Config.select(tree, ~w(OPNsense Kea dhcp6 subnets subnet6))
  end

  defp unreserved6!(tree, target) do
    for path <- [~w(dnsmasq hosts ip), ~w(OPNsense Kea dhcp6 reservations reservation ip_address)],
        node <- Config.select(tree, path),
        token <- String.split(Config.text(node), ",", trim: true),
        String.contains?(token, ":") do
      ip = token |> String.trim() |> String.trim_leading("[") |> String.trim_trailing("]")
      value = address_number6!(ip)
      false = value == target or value == rem(target, Integer.pow(2, 64))
    end
  end

  defp pool6!(pool, {lo, hi, _, _}) do
    first = address_number6!(field(pool, "start_addr"))
    last = address_number6!(field(pool, "end_addr") || field(pool, "start_addr"))
    true = is_integer(first) and is_integer(last) and first <= last
    true = hi < first or lo > last
  end

  # A constructor on an unrelated port can use a relative offset such
  # as ::1000. OTP prints these in mixed IPv4 notation on round trip.
  defp address_number6!(value) when byte_size(value) <= 39 do
    true = Regex.match?(~r/\A[0-9a-fA-F:]+\z/, value)
    {:ok, tuple} = :inet.parse_ipv6strict_address(String.to_charlist(value))
    Enum.reduce(Tuple.to_list(tuple), 0, fn x, n -> n * 65536 + x end)
  end

  defp next_hop6!(tree, ip) do
    ensure_ipv6!(tree)
    next = IPv6.number(ip)
    unreserved6!(tree, next)

    [{nic, {_, _, own, 64} = net}] =
      Enum.filter(interfaces6(tree), fn {_, {lo, hi, _, _}} -> next in lo..hi end)

    true = own != next
    ^nic = assigned(tree, field(nic, "if"))
    no_overlap6!(tree, net, nic)

    for pool <- Config.select(tree, ~w(dnsmasq dhcp_ranges)),
        String.contains?(field(pool, "start_addr"), ":") do
      false = field(pool, "constructor") == nic.tag
      pool6!(pool, IPv6.network(ip <> "/128"))
    end

    [] = Config.select(tree, ["dhcpdv6", nic.tag])
    [] = Config.select(tree, ~w(OPNsense Kea dhcp6 subnets subnet6))
    nic
  end

  defp vlan_tag(vlan) do
    tag = field(vlan, "tag")
    true = byte_size(tag) in 1..4
    String.to_integer(tag)
  end

  defp assigned(tree, device) do
    [section] = Config.select(tree, ["interfaces"])
    interfaces = children(section)
    [nic] = Enum.filter(interfaces, &(field(&1, "if") == device))
    [^nic] = Config.select(section, [nic.tag])
    true = field(nic, "enable") in ["", "1"]
    true = field(nic, "virtual") in [nil, "0", ""]
    nic
  end

  defp same_gateway?(other, ip) do
    other == ip or
      (is_binary(other) and String.contains?(other, ":") and
         String.contains?(ip, ":") and address_number6!(other) == IPv6.number(ip))
  end

  defp gateway_name(tree, nic, ip, v6) do
    [root] = Config.select(tree, ["OPNsense"])
    [gateways] = Config.select(root, ["Gateways"])
    "1.0.0" = Config.attribute(gateways, "version")
    items = Config.select(gateways, ["gateway_item"])
    [item] = Enum.filter(items, &same_gateway?(field(&1, "gateway"), ip))
    ^ip = field(item, "gateway")
    name = field(item, "name")
    true = Regex.match?(~r/\A[a-zA-Z0-9_-]{1,32}\z/, name)
    [^item] = Enum.filter(items, &(field(&1, "name") == name))
    true = field(item, "interface") == nic.tag
    true = field(item, "ipprotocol") == if(v6, do: "inet6", else: "inet")

    true = Enum.all?(~w(disabled fargw force_down), &(field(item, &1) in [nil, "", "0"]))

    if v6 do
      ^nic = next_hop6!(tree, ip)
    else
      local = field(nic, "ipaddr")
      {low, high} = range(local <> "/" <> field(nic, "subnet"))
      false = directly_connected?(tree, {low, high}, nic)
      gateway = ipv4(ip)
      true = ip != local and low < gateway and gateway < high
    end

    name
  end

  defp directly_connected?(tree, {first, last}, except \\ nil) do
    [section] = Config.select(tree, ["interfaces"])

    Enum.any?(List.delete(children(section), except), fn nic ->
      ip = field(nic, "ipaddr")

      if is_binary(ip) and String.contains?(ip, ".") do
        {low, high} = range(ip <> "/" <> field(nic, "subnet"))
        first <= high and low <= last
      else
        false
      end
    end)
  end

  defp in_pool?(tree, ip) do
    value = ipv4(ip)

    Enum.any?(Config.select(tree, ["dnsmasq", "dhcp_ranges"]), fn pool ->
      first = field(pool, "start_addr")
      last = field(pool, "end_addr")

      if String.contains?(first, ":") do
        false
      else
        left = ipv4(first)
        right = if last in [nil, ""], do: left, else: ipv4(last)
        true = left <= right
        value in left..right
      end
    end)
  end

  defp in_kea_pool?(tree, ip) do
    value = ipv4(ip)

    Enum.any?(Config.select(tree, ~w(OPNsense Kea dhcp4 subnets subnet4 pools)), fn node ->
      Enum.any?(String.split(Config.text(node), "\n", trim: true), fn line ->
        {lo, hi} =
          case String.split(line, "-") do
            [left, right] -> {ipv4(String.trim(left)), ipv4(String.trim(right))}
            [cidr] -> range(String.trim(cidr))
          end

        true = lo <= hi
        value in lo..hi
      end)
    end)
  end

  defp range(cidr) do
    {first, last, _, _} = NetworkAdapter.network(cidr)
    {first, last}
  end

  defp ipv4(ip) when byte_size(ip) <= 15 do
    {_, _, value, 32} = NetworkAdapter.network(ip <> "/32")
    value
  end

  # A deterministic UUID and the complete model row identify an owned
  # entry. A matching network or tag alone is never enough for deletion.
  defp change_row(tree, op, {section, version, tag}, fields, conflict, references) do
    adding = String.ends_with?(op["action"], "-add")
    row = row(tag, fields, op)
    uuid = row.attrs["uuid"]
    references = [uuid | references]

    path = List.wrap(section)
    parent = Enum.drop(path, -1)

    case Config.select(tree, path) do
      [] ->
        true = adding
        unused!(tree, references)
        node = %Config{tag: List.last(path), attrs: %{"version" => version}, content: [row]}

        case Config.select(tree, parent) do
          [_] ->
            append(tree, parent, node)

          [] when parent == ["OPNsense"] ->
            append(tree, [], %Config{tag: "OPNsense", attrs: %{}, content: [node]})
        end

      [container] ->
        ^version = Config.attribute(container, "version")
        rows = children(container)
        true = Enum.all?(rows, &(&1.tag == tag))
        matches = Enum.filter(rows, conflict)

        if adding do
          [] = matches
          unused!(tree, references)
          append(tree, path, row)
        else
          [owned] = matches
          ^row = %{owned | content: children(owned)}
          index = Enum.find_index(rows, &(&1 == owned))
          expected = update(tree, path, &remove(&1, owned))
          unused!(expected, references)
          {path ++ [tag], index, :delete, expected}
        end
    end
  end

  defp remove(section, row) do
    # Deleting an element can join the two adjacent whitespace text nodes.
    {left, [^row | right]} = Enum.split_while(section.content, &(&1 != row))

    content =
      case {Enum.reverse(left), right} do
        {[a | before], [b | rest]} when is_binary(a) and is_binary(b) ->
          Enum.reverse(before, [a <> b | rest])

        _ ->
          left ++ right
      end

    %{section | content: content}
  end

  defp append(tree, path, node) do
    expected = update(tree, path, &%{&1 | content: &1.content ++ [node]})
    {path, 0, {:append, render(node)}, expected}
  end

  defp row(tag, fields, op) do
    # ArrayField requires v4-shaped identifiers. Both planning and commit
    # must derive exactly the same one without persisting extra metadata.
    # Bind a route to the original next hop, even if its name is reused.
    identity = {"GaoSense", tag, fields, op["device"], op["address"]}
    digest = :crypto.hash(:sha256, :erlang.term_to_binary(identity))
    <<a::48, _::4, b::12, _::2, c::62, _::binary>> = digest
    id = Base.encode16(<<a::48, 4::4, b::12, 2::2, c::62>>, case: :lower)
    <<x::binary-8, y::binary-4, z::binary-4, w::binary-4, t::binary>> = id
    uuid = Enum.join([x, y, z, w, t], "-")

    content =
      for {key, value} <- fields do
        true = Regex.match?(~r/\A[A-Za-z0-9_.:\/-]+(?:,[A-Za-z0-9_.-]+)?\z/, value)
        %Config{tag: key, attrs: %{}, content: [value]}
      end

    %Config{tag: tag, attrs: %{"uuid" => uuid}, content: content}
  end

  # Render only the new row with constant tags and validated scalar values.
  defp render(%Config{tag: tag, attrs: attrs, content: content}) do
    attributes = for {key, value} <- attrs, do: [" ", key, "=\"", value, "\""]
    ["<", tag, attributes, ">", Enum.map(content, &render/1), "</", tag, ">"]
  end

  defp render(text) when is_binary(text), do: text

  defp unused!(tree, references) do
    # References may be comma-separated lists, attributes or leaf text
    # split across SAX events. Match complete tokens, e.g. vlan0.3 vs vlan0.37.
    choices = Enum.map_join(references, "|", &Regex.escape/1)
    pattern = Regex.compile!("(?<![A-Za-z0-9_.-])(?:#{choices})(?![A-Za-z0-9_.-])")
    false = referenced?(tree, pattern)
  end

  defp referenced?(%Config{} = node, pattern) do
    Regex.match?(pattern, node.tag) or
      Enum.any?(node.attrs, fn {_, text} -> Regex.match?(pattern, text) end) or
      case Config.text(node) do
        nil -> Enum.any?(node.content, &referenced?(&1, pattern))
        text -> Regex.match?(pattern, text)
      end
  end

  defp referenced?(text, pattern), do: Regex.match?(pattern, text)

  defp update(node, [], fun), do: fun.(node)

  defp update(node, [head | tail], fun) do
    [child] = Config.select(node, [head])

    %{
      node
      | content:
          Enum.map(node.content, fn
            ^child -> update(child, tail, fun)
            other -> other
          end)
    }
  end

  defp children(node) do
    Enum.reject(node.content, fn
      %Config{} ->
        false

      text ->
        true = Regex.match?(~r/\A[ \t\r\n]*\z/, text)
    end)
  end

  defp field(node, key) do
    case Config.select(node, [key]) do
      [] ->
        nil

      [%Config{attrs: attrs} = leaf] when map_size(attrs) == 0 ->
        value = Config.text(leaf)
        true = is_binary(value) and value == String.trim(value)
        value
    end
  end
end
