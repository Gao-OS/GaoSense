defmodule GaoSense.Configd.NetworkIPv6Test do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{NetworkAdapter, NetworkBatch, NetworkXML, GatewayJournal, DriftReport}
  alias NetworkAdapter.IPv6

  @xml """
  <opnsense><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>
  <OPNsense><Gateways version="1.0.0"></Gateways></OPNsense>
  <staticroutes version="1.0.1"></staticroutes><!-- independent --></opnsense>
  """
  @ip "2001:db8:1::1"
  @ip2 "2001:db8:1::9"
  @gw "2001:db8:1::2"
  @dest "2001:db8:2::/64"
  @gateway %{"action" => "gateway6-add", "target" => "GS_TEST6", "address" => @gw}
  @route %{"action" => "route6-add", "target" => @dest, "address" => @gw}
  @bundle [@gateway, @route]
  defp row(dest, hop, flags) do
    %{
      "destination" => dest,
      "interface-name" => "em0",
      "mtu" => 1500,
      "weight" => 1,
      "flags" => flags,
      "gateway" => hop
    }
  end

  defp run("/sbin/sysctl", ["-n", "net.inet6.ip6.dad_count"]), do: {:ok, Process.get(:dad, "1\n")}

  defp run("/sbin/ifconfig", ~w(-f inet:cidr -a)) do
    data =
      for {ip, flag} <- Process.get(:hosts, []),
          into: "",
          do: "\tinet6 #{ip} prefixlen 64#{flag}\n"

    {:ok,
     """
     em0: flags=8843<UP,BROADCAST> metric 0 mtu 1500
     \tether 02:01:02:03:04:05
     \tinet 192.0.2.1/24 broadcast 192.0.2.255
     \tinet6 fe80::123%em0 prefixlen 64 scopeid 0x2
     """ <> data <> Process.get(:extra, "")}
  end

  defp run("/sbin/ifconfig", ["-n", "em0", "inet6", ip, "prefixlen", "64", "alias"]) do
    Process.put(:hosts, [{ip, ""} | Process.get(:hosts, [])])
    if Process.get(:lost), do: {:error, :unavailable}, else: {:ok, ""}
  end

  defp run("/sbin/ifconfig", ["-n", "em0", "inet6", ip, "-alias"]) do
    Process.put(:hosts, List.keydelete(Process.get(:hosts), ip, 0))
    {:ok, ""}
  end

  defp run("/usr/bin/netstat", ~w(-rWn -f inet6 --libxo json)) do
    connected = row("2001:db8:1::/64", "link#2", "U")
    other = row("fe80::%em0/64", "link#2", "U")

    family = %{
      "address-family" => "Internet6",
      "rt-entry" => [connected, other] ++ Process.get(:routes, [])
    }

    {:ok,
     JSON.encode!(%{
       "statistics" => %{"route-information" => %{"route-table" => %{"rt-family" => [family]}}}
     })}
  end

  defp run("/sbin/route", ["-n", verb, "-inet6", @dest, @gw]) do
    Process.put(:routes, if(verb == "add", do: [row(@dest, @gw, "UGS")], else: []))
    {:ok, ""}
  end

  defp address(action, ip), do: NetworkAdapter.prepare([action, "em0", ip <> "/64"], &run/2)

  defp static do
    assert {:ok, op} = address("address6-add", @ip)
    assert {:ok, xml} = NetworkXML.edit(@xml, op)
    assert :ok = NetworkAdapter.change(op, :after, &run/2)
    xml
  end

  test "add, replace, cancel and remove a static /64 without affecting IPv4 or link-local" do
    xml = static()
    assert xml =~ "<ipaddrv6>#{@ip}</ipaddrv6><subnetv6>64</subnetv6>"
    assert {:ok, op} = address("address6-set", @ip2)
    assert :ok = NetworkAdapter.validate(op)
    assert {:error, _} = NetworkAdapter.validate(%{op | "previous" => "fd11::1/64"})
    assert {:ok, next} = NetworkXML.edit(xml, op)
    assert next == String.replace(xml, @ip, @ip2)
    assert :ok = NetworkAdapter.change(op, :after, &run/2)
    assert Process.get(:hosts) == [{@ip2, ""}]
    assert :ok = NetworkAdapter.change(op, :before, &run/2)
    assert Process.get(:hosts) == [{@ip, ""}]
    assert {:ok, drop} = address("address6-delete", @ip)
    assert :ok = NetworkAdapter.change(drop, :after, &run/2)
    assert [] = Process.get(:hosts)
    assert {:ok, @xml} = NetworkXML.edit(xml, drop)
    assert :ok = NetworkAdapter.change(drop, :before, &run/2)
    assert Process.get(:hosts) == [{@ip, ""}]
  end

  test "lost acknowledgement and incomplete DAD can only undo the new alias" do
    static()
    {:ok, op} = address("address6-set", @ip2)
    Process.put(:lost, true)
    assert {:error, _} = NetworkAdapter.change(op, :after, &run/2)
    assert {:error, :drift} = NetworkAdapter.state(op, &run/2)
    assert :ok = NetworkAdapter.change(op, :before, &run/2)

    for flag <- [" tentative", " duplicated"] do
      Process.put(:hosts, [{@ip2, flag}, {@ip, ""}])
      assert {:error, :drift} = NetworkAdapter.state(op, &run/2)
      assert :ok = NetworkAdapter.change(op, :before, &run/2)
      assert Process.get(:hosts) == [{@ip, ""}]
    end

    Process.put(:hosts, [{@ip2, ""}, {@ip, " tentative"}])
    assert {:error, :drift} = NetworkAdapter.change(op, :before, &run/2)
    assert length(Process.get(:hosts)) == 2
  end

  test "disabled DAD cannot displace an existing address" do
    static()
    {:ok, op} = address("address6-set", @ip2)
    Process.put(:dad, "0\n")
    assert {:error, :unconfirmed} = NetworkAdapter.change(op, :after, &run/2)
    Process.delete(:dad)
    Process.put(:extra, "\tnd6 options=101<PERFORMNUD,NO_DAD>\n")
    assert {:error, :unconfirmed} = NetworkAdapter.change(op, :after, &run/2)
    assert Process.get(:hosts) == [{@ip, ""}]
  end

  test "absolute and prefix-relative DHCP reservations and active advertisements block conflicts" do
    {:ok, op} = address("address6-add", @ip)

    for ip <- ["2001:0DB8:1:0::01", "::1", "[::1]"] do
      xml =
        String.replace(
          @xml,
          "</opnsense>",
          "<dnsmasq><hosts><ip>192.0.2.2,#{ip}</ip></hosts></dnsmasq></opnsense>"
        )

      assert {:error, :network_config_conflict} = NetworkXML.edit(xml, op)
    end

    xml = static()

    assert {:error, :network_config_conflict} =
             NetworkXML.edit(
               String.replace(
                 xml,
                 "</OPNsense>",
                 "<Kea><dhcp6><reservations><reservation><ip_address>::2</ip_address></reservation></reservations></dhcp6></Kea></OPNsense>"
               ),
               @gateway
             )

    {:ok, del} = address("address6-delete", @ip)

    assert {:error, :network_config_conflict} =
             NetworkXML.edit(
               String.replace(
                 xml,
                 "</OPNsense>",
                 "<radvd><entries><Base6Interface>lan</Base6Interface></entries></radvd></OPNsense>"
               ),
               del
             )
  end

  test "relative pool offsets are scoped to their own constructor" do
    {:ok, op} = address("address6-add", @ip)

    ranges =
      "<dnsmasq><dhcp_ranges><interface>opt1</interface><constructor>opt1</constructor><start_addr>::1000</start_addr><end_addr>::2000</end_addr></dhcp_ranges></dnsmasq>"

    xml = String.replace(@xml, "</opnsense>", ranges <> "</opnsense>")
    assert {:ok, _} = NetworkXML.edit(xml, op)

    assert {:error, :network_config_conflict} =
             NetworkXML.edit(String.replace(xml, "opt1", "lan"), op)
  end

  test "static only, canonical global or ULA hosts, no implicit scopes, zones or competing links" do
    for value <-
          ~w(::1/64 ::/0 2001:db8::/64 fd00::2/128 2001:DB8::1/64 fe80::1%em0/64 fe80::1/64 ff02::1/64 fc00::01/64 2001:db8::1/064 2001:db8::1/64junk) do
      refute IPv6.static?(value)
    end

    assert IPv6.static?("fd80::1/64")
    assert {:ok, op} = address("address6-add", @ip)

    for replacement <- [
          "<ipaddrv6>track6</ipaddrv6></lan>",
          "<ipaddrv6>slaac</ipaddrv6></lan>",
          "<track6-interface>wan</track6-interface></lan>",
          "</lan><opt1><ipaddrv6>#{@ip2}</ipaddrv6><subnetv6>64</subnetv6></opt1>"
        ] do
      assert {:error, :network_config_conflict} =
               NetworkXML.edit(String.replace(@xml, "</lan>", replacement), op)
    end

    for replacement <- [
          "<Interfaces><settings><disableipv6>1</disableipv6></settings></Interfaces>",
          "<Kea><dhcp6><subnets><subnet6/></subnets></dhcp6></Kea>"
        ] do
      assert {:error, :network_config_conflict} =
               NetworkXML.edit(
                 String.replace(@xml, "</OPNsense>", replacement <> "</OPNsense>"),
                 op
               )
    end

    Process.put(:extra, "em1: flags=8843<UP> metric 0 mtu 1500\n\tinet6 #{@ip2} prefixlen 64\n")
    assert {:error, :drift} = address("address6-add", @ip)
    Process.put(:extra, "\tnd6 options=29<PERFORMNUD,IFDISABLED>\n")
    assert {:error, :drift} = address("address6-add", @ip)
  end

  @tag :tmp_dir
  test "ordered dual-stack gateway and route changes, drift and exact restoration", %{
    tmp_dir: dir
  } do
    File.chmod!(dir, 0o700)
    xml = static()
    adapter = NetworkAdapter.for_batch(@bundle, &run/2)
    assert {:ok, ops, next} = NetworkBatch.prepare(adapter, @bundle, xml)
    assert next =~ "<ipprotocol>inet6</ipprotocol>"
    assert next =~ "<network>#{@dest}</network><gateway>GS_TEST6</gateway>"
    assert {:ok, ^ops, ^next} = NetworkBatch.prepare(adapter, Enum.reverse(@bundle), xml)
    {:ok, drop} = address("address6-delete", @ip)
    assert {:error, _} = NetworkXML.edit(next, drop)
    assert :ok = NetworkBatch.apply(adapter, ops)
    assert :after = NetworkBatch.state(adapter, ops)
    path = Path.join(dir, "config.xml")
    GaoSense.Configd.PrivateFiles.replace(path, next)

    ctx = %{
      source: %{uid: File.stat!(dir).uid, path: path},
      revision: 5,
      policy: nil,
      policy_ready: true,
      profiles: nil
    }

    assert %{status: :ok, items: rows} = DriftReport.sample(ctx, &run/2)
    assert Enum.sort(Enum.map(rows, & &1.kind)) == ~w(interface interface6 route6)

    remove = [
      %{@route | "action" => "route6-delete"},
      %{@gateway | "action" => "gateway6-delete"}
    ]

    assert {:ok, inverse, ^xml} = NetworkBatch.prepare(adapter, remove, next)

    assert {:error, _} =
             NetworkBatch.prepare(adapter, remove, String.replace(next, "GaoSense", "Other"))

    assert :ok = NetworkBatch.apply(adapter, inverse)

    assert %{status: :drift, items: [%{kind: "route6", actual: "Absent"} | _]} =
             DriftReport.sample(ctx, &run/2)

    assert :ok = NetworkBatch.rollback(adapter, inverse)
    assert :ok = NetworkBatch.rollback(adapter, ops)
  end

  test "no default or overlapping routes, off-link or duplicate gateways, or unmanaged next hops" do
    xml = static()
    adapter = NetworkAdapter.for_batch(@bundle, &run/2)

    for target <- ~w(::/0 2001:db8:2::1/64 fd00::/8 2001:db8:1::/64 2001:db8:2::/128) do
      assert {:error, _} =
               NetworkBatch.prepare(adapter, [@gateway, %{@route | "target" => target}], xml)
    end

    for ip <- ["2001:db8:3::1", "fe80::2", @ip] do
      assert {:error, _} =
               NetworkBatch.prepare(
                 adapter,
                 [%{@gateway | "address" => ip}, %{@route | "address" => ip}],
                 xml
               )
    end

    assert {:error, _} =
             NetworkBatch.prepare(
               adapter,
               @bundle ++ [%{@route | "target" => "2001:db8:2::/70"}],
               xml
             )

    assert {:ok, [_, op], _} = NetworkBatch.prepare(adapter, @bundle, xml)

    for net <- ["2001:db8:2::/80", "2001:db8:2::/48"] do
      Process.put(:routes, [row(net, @ip2, "UGS")])
      assert {:error, :drift} = NetworkBatch.prepare(adapter, @bundle, xml)
      assert {:error, :drift} = NetworkAdapter.state(op, &run/2)
    end

    Process.put(:routes, [row(@dest, @ip2, "UGS")])
    assert {:error, :drift} = NetworkBatch.prepare(adapter, @bundle, xml)
    Process.put(:routes, [row(@gw, "link#3", "UHS")])
    assert {:error, :drift} = NetworkBatch.prepare(adapter, @bundle, xml)
    refute GatewayJournal.validate(@route) == :ok
  end
end
