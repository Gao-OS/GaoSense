defmodule GaoSense.Configd.NetworkAdapter.Probe do
  @moduledoc false

  alias GaoSense.Configd.NetworkAdapter
  import Bitwise, only: [band: 2, bnot: 1]

  @drift {:error, :drift}
  @header ~r/\A([A-Za-z0-9_.-]{1,15}): flags=([a-fA-F0-9]{1,8})(?:<[^>]*>)? metric ([0-9]{1,10}) mtu ([0-9]{1,10})\z/
  @hwaddr ~r/\A(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\z/

  # Probe all families. A VLAN with no IPv4 address can have active IPv6
  # addresses, be a member of another device or be a parent itself.
  def interfaces(runner) do
    with {:ok, data} <- runner.("/sbin/ifconfig", ~w(-f inet:cidr -a)) do
      parse_interfaces(data)
    end
  end

  defp parse_interfaces(data) do
    lines = String.split(data, "\n", trim: true)

    {interfaces, _} =
      Enum.reduce(lines, {%{}, nil}, fn
        "\t" <> row, {map, name} when is_binary(name) ->
          {Map.update!(map, name, &add_line(&1, row)), name}

        header, {map, _} ->
          [_, name, flags, metric, mtu] = Regex.run(@header, header)
          false = Map.has_key?(map, name)

          nic = %{
            name: name,
            # Carrier and transmit-queue status can change during recovery.
            # FreeBSD 15 netlink also reports LOWER_UP on a down VLAN.
            flags: band(String.to_integer(flags, 16), bnot(0x1000400)),
            mtu: String.to_integer(mtu),
            metric: metric,
            lines: [],
            addresses: []
          }

          {Map.put(map, name, nic), name}
      end)

    if map_size(interfaces) > 0, do: {:ok, interfaces}, else: @drift
  rescue
    _ -> @drift
  end

  defp add_line(nic, row) do
    nic = %{nic | lines: [row | nic.lines]}

    case row do
      "inet " <> data ->
        [cidr | _] = :binary.split(data, " ")
        true = NetworkAdapter.network(cidr) != nil
        %{nic | addresses: [cidr | nic.addresses]}

      _ ->
        nic
    end
  end

  def ethernet(interfaces, name) do
    with %{flags: flags, lines: lines} = nic <- interfaces[name],
         # UP and BROADCAST, never LOOPBACK or POINTOPOINT.
         3 <- band(flags, 0x1B),
         false <-
           Enum.any?(lines, &String.starts_with?(&1, ["vlan:", "lagg", "member:", "carp:"])),
         [mac] <- for("ether " <> mac <- lines, do: mac),
         true <- Regex.match?(@hwaddr, mac),
         false <- member?(interfaces, name) do
      {:ok, Map.put(nic, :mac, mac)}
    else
      _ -> @drift
    end
  end

  def identity(nic) do
    options = for "options=" <> opts <- nic.lines, do: opts
    [nic.name, nic.mac, nic.flags, nic.metric, nic.mtu, options]
  end

  # FreeBSD prints bridge members and LAGG ports on separate lines. Preserve
  # display order, which is not necessarily the failover priority order.
  def members(nic) do
    for row <- Enum.reverse(nic.lines),
        [role, name | _] <- [String.split(row, " ", parts: 3)],
        role in ["member:", "laggport:"],
        do: name
  end

  def member?(interfaces, name) do
    Enum.any?(interfaces, fn {_, nic} ->
      Enum.any?(nic.lines, fn row ->
        case String.split(row, " ", parts: 3) do
          [role, ^name | _] when role in ["member:", "laggport:", "span:"] -> true
          _ -> false
        end
      end)
    end)
  end

  def plain_addresses(nic) do
    for "inet " <> row <- nic.lines do
      case String.split(row, " ") do
        [cidr] ->
          if String.ends_with?(cidr, "/32"), do: cidr

        [cidr, "broadcast", broadcast] ->
          with {_, last, _, _} <- NetworkAdapter.network(cidr),
               {_, _, ^last, _} <- NetworkAdapter.network(broadcast <> "/32") do
            cidr
          else
            _ -> nil
          end

        _ ->
          nil
      end
    end
  end

  def vlan(interfaces, parent, tag, name, tmp) do
    expected = "vlan: #{tag} vlanproto: 802.1q vlanpcp: 0 parent interface: #{parent.name}"

    # Reject both namespace and tag collisions, including a VLAN renamed
    # by another manager. A child or bridge membership blocks destruction.
    candidates =
      for {dev, nic} <- interfaces,
          dev in [name, tmp] or
            Enum.any?(nic.lines, fn line ->
              String.starts_with?(line, "vlan: #{tag} ") and
                String.ends_with?(line, " parent interface: " <> parent.name)
            end),
          do: nic

    case candidates do
      [] ->
        {:ok, :absent}

      [%{name: dev} = nic] when dev in [name, tmp] ->
        if idle_vlan?(nic, parent, expected) and not member?(interfaces, dev) and
             not parent?(interfaces, dev),
           do: {:ok, if(dev == name, do: :present, else: :partial)},
           else: @drift

      _ ->
        @drift
    end
  end

  def parent?(interfaces, dev) do
    Enum.any?(interfaces, fn {_, nic} ->
      Enum.any?(nic.lines, &String.ends_with?(&1, " parent interface: " <> dev))
    end)
  end

  defp idle_vlan?(nic, parent, expected) do
    full =
      Enum.any?(
        parent.lines,
        &(String.starts_with?(&1, "options=") and
            String.contains?(&1, "VLAN_MTU"))
      )

    # FreeBSD if_vlan reduces the default MTU by four on links lacking
    # IFCAP_VLAN_MTU. Reject non-default MTU, priority, protocol and MAC.
    nic.mtu == parent.mtu - if(full, do: 0, else: 4) and nic.metric == "0" and
      nic.flags in [0x8042, 0x8842] and
      Enum.filter(nic.lines, &String.starts_with?(&1, "ether ")) == ["ether " <> parent.mac] and
      Enum.filter(nic.lines, &String.starts_with?(&1, "vlan:")) == [expected] and
      Enum.all?(nic.lines, fn row ->
        row in ["groups: vlan", "pcp 0"] or
          String.starts_with?(row, [
            "options=",
            "ether ",
            "vlan:",
            "media:",
            "status:",
            "nd6 options="
          ])
      end)
  end

  def routes(runner) do
    with {:ok, bytes} <- runner.("/usr/bin/netstat", ~w(-rWn -f inet --libxo json)) do
      parse_routes(bytes, "Internet")
    end
  end

  def routes6(runner) do
    with {:ok, bytes} <- runner.("/usr/bin/netstat", ~w(-rWn -f inet6 --libxo json)) do
      parse_routes(bytes, "Internet6")
    end
  end

  def dynamic_routes6(runner) do
    with {:ok, bytes} <- runner.("/usr/bin/netstat", ~w(-rWn -f inet6 --libxo json)) do
      parse_routes(bytes, "Internet6", true)
    end
  end

  # Keep expiry and multipath metadata that the display projection omits.
  # A missing or malformed family cannot be interpreted as an empty FIB.
  defp parse_routes(bytes, family, dynamic \\ false) do
    %{
      "statistics" => %{
        "route-information" => %{
          "route-table" => %{
            "rt-family" => [%{"address-family" => ^family, "rt-entry" => rows}]
          }
        }
      }
    } = JSON.decode!(bytes)

    true = is_list(rows) and rows != []

    {:ok,
     Enum.map(rows, fn row ->
       parsed = route(row, family)

       if dynamic do
         group = Enum.any?(~w(nhg-kidx nhg-uidx nhop-uidx), &Map.has_key?(row, &1))
         Map.merge(parsed, %{multipath: group, remaining: row["expire-time"]})
       else
         parsed
       end
     end)}
  rescue
    _ -> @drift
  end

  defp route(row, family) do
    %{
      "destination" => destination,
      "gateway" => gateway,
      "flags" => flags,
      "interface-name" => device,
      "weight" => weight,
      "mtu" => mtu
    } = row

    true = is_binary(gateway) and is_binary(flags) and is_binary(device)
    true = is_integer(weight) and is_integer(mtu)
    special = Enum.any?(~w(expire-time nhg-kidx nhg-uidx nhop-uidx), &Map.has_key?(row, &1))

    %{
      destination: destination(destination, family),
      gateway: gateway,
      flags: flags,
      netif: device,
      weight: weight,
      mtu: mtu,
      special: special
    }
  end

  defp destination("default", _), do: "default"

  defp destination(value, "Internet6") do
    cidr = if String.contains?(value, "/"), do: value, else: value <> "/128"
    unscoped = Regex.replace(~r/%[a-zA-Z0-9_.-]+(?=\/)/, cidr, "")
    {base, _, base, _} = NetworkAdapter.IPv6.network(unscoped)
    true = unscoped == cidr or String.starts_with?(unscoped, ["fe80:", "ff01:", "ff02:"])
    unscoped
  end

  defp destination(value, "Internet") do
    cidr = if String.contains?(value, "/"), do: value, else: value <> "/32"
    {base, _, base, _} = NetworkAdapter.network(cidr)
    cidr
  end
end
