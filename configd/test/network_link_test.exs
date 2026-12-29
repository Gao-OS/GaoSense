defmodule GaoSense.Configd.NetworkLinkTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Config, NetworkAdapter, NetworkBatch, NetworkXML}
  alias GaoSense.Configd.NetworkAdapter.Probe

  @bridge %{"action" => "bridge-add", "target" => "bridge13", "address" => "igb1,igb2"}
  @lagg %{"action" => "lagg-add", "target" => "lagg13", "address" => "igb3,igb4"}
  @vip %{"action" => "vip-add", "target" => "igb0", "address" => "192.0.2.8/32"}
  @rows [@bridge, @lagg, @vip]
  @conflict {:error, :network_config_conflict}
  @drift {:error, :drift}

  @xml """
  <opnsense>
    <interfaces>
      <lan><if>igb0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><enable/></lan>
      <opt1><if>igb1</if><enable>1</enable></opt1>
      <opt2><if>igb2</if><enable/></opt2>
    </interfaces>
    <bridges version="1.0.0"></bridges>
    <laggs version="1.0.0"></laggs>
    <virtualip version="1.0.1"></virtualip>
    <system><private><![CDATA[keep <vip/>]]></private></system>
  </opnsense>
  """
  @bridge_row """
  bridge13: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
  \tdescription: GaoSense-bridge13-igb1-igb2
  \tether 02:01:02:03:04:15
  \tgroups: bridge
  \tid 00:00:00:00:00:00 priority 32768 hellotime 2 fwddelay 15
  \tmaxage 20 holdcnt 6 proto rstp maxaddr 2000 timeout 1200
  \troot id 00:00:00:00:00:00 priority 32768 ifcost 0 port 0
  \tbridge flags=0<>
  \tmember: igb2 flags=3<LEARNING,DISCOVER>
  \t        port 4 priority 128 path cost 20000 vlan protocol 802.1q
  \tmember: igb1 flags=3<LEARNING,DISCOVER>
  \t        port 3 priority 128 path cost 20000 vlan protocol 802.1q
  """
  @lagg_row """
  lagg13: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
  \tdescription: GaoSense-lagg13-igb3-igb4
  \tether 02:01:02:03:04:03
  \tgroups: lagg
  \tlaggproto failover lagghash l2,l3,l4
  \tlaggport: igb3 flags=1<MASTER>
  \tlaggport: igb4 flags=0<>
  """
  @vip_row "\tinet 192.0.2.8/32 broadcast 192.0.2.8\n"
  @lan """
  igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
  \tether 02:01:02:03:04:00
  \tinet 192.0.2.1/24 broadcast 192.0.2.255
  """
  @read ~w(-f inet:cidr -a)
  @create_bridge ~w(-n bridge13 create description GaoSense-bridge13-igb1-igb2 addm igb1 addm igb2)
  @create_lagg ~w(-n lagg13 create description GaoSense-lagg13-igb3-igb4 laggproto failover laggport igb3 laggport igb4)
  @create_vip ~w(-n igb0 inet 192.0.2.8/32 alias)
  @destroy_bridge ~w(-n bridge13 destroy)
  @destroy_lagg ~w(-n lagg13 destroy)
  @destroy_vip ~w(-n igb0 inet 192.0.2.8 -alias)

  defp snapshot(active) do
    members =
      for i <- 1..4 do
        flags =
          if (i == 1 and :bridge in active) or (i == 2 and :bridge in active),
            do: "8942",
            else: "8842"

        mac = if i == 4 and :lagg in active, do: "03\n\thwaddr 02:01:02:03:04:04", else: "0#{i}"

        """
        igb#{i}: flags=#{flags}<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
        \tether 02:01:02:03:04:#{mac}
        """
      end

    IO.iodata_to_binary([
      @lan,
      if(:vip in active, do: @vip_row, else: ""),
      members,
      if(:bridge in active, do: @bridge_row, else: ""),
      if(:lagg in active, do: @lagg_row, else: "")
    ])
  end

  defp run("/sbin/ifconfig", @read) do
    data = snapshot(Process.get(:active, []))
    {:ok, Process.get(:fixture, data)}
  end

  defp run("/sbin/ifconfig", argv) do
    send(self(), {:write, argv})
    active = Process.get(:active, [])

    next =
      case argv do
        @create_bridge -> [:bridge | active]
        @create_lagg -> [:lagg | active]
        @create_vip -> [:vip | active]
        @destroy_bridge -> List.delete(active, :bridge)
        @destroy_lagg -> List.delete(active, :lagg)
        @destroy_vip -> List.delete(active, :vip)
      end

    Process.put(:active, next)
    Process.delete(:fixture)
    if Process.get(:lost) == argv, do: {:error, :unavailable}, else: {:ok, ""}
  end

  defp device(rows \\ @rows), do: NetworkAdapter.for_batch(rows, &run/2)
  defp inverse(row), do: Map.update!(row, "action", &String.replace_suffix(&1, "-add", "-delete"))
  defp add(xml, node), do: String.replace(xml, "</opnsense>", node <> "</opnsense>")

  test "two link pairs and a persistent /32 commit and undo with exact XML and fixed argv" do
    assert {:ok, ops, xml} = NetworkBatch.prepare(device(), @rows, @xml)
    assert {:ok, ^xml} = NetworkBatch.edit(@xml, JSON.decode!(JSON.encode!(ops)))
    assert {:ok, tree} = Config.parse(xml)

    for path <- [~w(bridges bridged), ~w(laggs lagg), ~w(virtualip vip)] do
      assert [node] = Config.select(tree, path)
      assert Config.attribute(node, "uuid") =~ ~r/\A[a-f0-9-]{36}\z/
    end

    assert xml =~ "<bridgeif>bridge13</bridgeif><members>opt1,opt2</members>"

    assert xml =~
             "<members>igb3,igb4</members><primary_member>igb3</primary_member><proto>failover</proto>"

    assert xml =~
             "<interface>lan</interface><mode>ipalias</mode><subnet>192.0.2.8</subnet><subnet_bits>32</subnet_bits>"

    refute_received _
    assert :before = NetworkBatch.state(device(), ops)
    assert :ok = NetworkBatch.apply(device(), ops)
    assert :after = NetworkBatch.state(device(), ops)
    assert {:ok, nics} = Probe.interfaces(&run/2)
    assert Probe.members(nics["bridge13"]) == ["igb2", "igb1"]
    assert Probe.members(nics["lagg13"]) == ["igb3", "igb4"]

    remove = Enum.reverse(@rows) |> Enum.map(&inverse/1)
    assert {:ok, undo, @xml} = NetworkBatch.prepare(device(remove), remove, xml)
    assert :ok = NetworkBatch.apply(device(remove), undo)
    assert :before = NetworkBatch.state(device(), ops)

    for expected <- [
          @create_bridge,
          @create_lagg,
          @create_vip,
          @destroy_vip,
          @destroy_lagg,
          @destroy_bridge
        ] do
      assert_received {:write, ^expected}
    end

    refute_received _
    assert :ok = NetworkBatch.rollback(device(remove), undo)
    assert :after = NetworkBatch.state(device(), ops)
    assert :ok = NetworkBatch.rollback(device(), ops)
    assert [] = Process.get(:active)
  end

  test "lost acknowledgement restores original member identities and never touches the next target" do
    assert {:ok, ops, _} = NetworkBatch.prepare(device(), @rows, @xml)
    Process.put(:lost, @create_lagg)
    assert {:error, :unconfirmed} = NetworkBatch.apply(device(), ops)
    assert :ok = NetworkBatch.rollback(device(), ops, 2)
    assert :before = NetworkBatch.state(device(), ops)
    refute_received {:write, @create_vip}
    assert_received {:write, @destroy_lagg}
    assert_received {:write, @destroy_bridge}
  end

  test "an interrupted create can only destroy the marked prefix, never a foreign clone" do
    assert {:ok, [bridge], _} = NetworkBatch.prepare(device(), [@bridge], @xml)

    partial =
      snapshot([:bridge])
      |> String.replace("igb2: flags=8942", "igb2: flags=8842")
      |> String.replace(~r/\tmember: igb2 .*?\n\t +port .*?\n/, "")

    Process.put(:fixture, String.replace(partial, "GaoSense-", "other-"))
    assert @drift = NetworkAdapter.change(bridge, :before, &run/2)
    refute_received _
    Process.put(:fixture, partial)
    assert @drift = NetworkAdapter.change(bridge, :after, &run/2)
    assert :ok = NetworkAdapter.change(bridge, :before, &run/2)
    assert_received {:write, @destroy_bridge}
  end

  test "FreeBSD 15.1 default bridge flags are reversible, extra STP is not" do
    assert {:ok, [bridge], _} = NetworkBatch.prepare(device(), [@bridge], @xml)

    observed =
      snapshot([:bridge])
      |> String.replace(
        "flags=3<LEARNING,DISCOVER>",
        "flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>"
      )
      |> String.replace(
        "groups: bridge",
        "groups: bridge\n\tnd6 options=9<PERFORMNUD,IFDISABLED>"
      )

    Process.put(:fixture, String.replace(observed, "AUTOEDGE", "STP,AUTOEDGE"))
    assert @drift = NetworkAdapter.change(bridge, :before, &run/2)
    refute_received {:write, _}
    Process.put(:fixture, observed)
    assert :ok = NetworkAdapter.change(bridge, :before, &run/2)
    assert_received {:write, @destroy_bridge}
  end

  test "addressed, nested or shared ports and altered aggregates cannot be detached" do
    assert {:ok, [bridge, lagg, vip], _} = NetworkBatch.prepare(device(), @rows, @xml)
    full = snapshot([:bridge, :lagg, :vip])

    for {op, bad} <- [
          {bridge, String.replace(full, "groups: bridge", "inet6 fe80::1%bridge13/64")},
          {bridge, String.replace(full, "bridge13: flags=8802", "bridge13: flags=8803")},
          {bridge, String.replace(full, "member: igb1", "member: igb5")},
          {bridge, String.replace(full, "<LEARNING,DISCOVER>", "<LEARNING,DISCOVER,STP>")},
          {bridge, full <> "\tvlan: 24 parent interface: bridge13\n"},
          {lagg, String.replace(full, "failover", "lacp")},
          {lagg, String.replace(full, "MASTER", "ACTIVE")},
          {lagg, String.replace(full, "hwaddr 02", "hwaddr 04")},
          {lagg, String.replace(full, "igb4: flags=8842", "igb4: flags=8843")},
          {vip, String.replace(full, "broadcast 192.0.2.8", "vhid 10")},
          {vip, String.replace(full, @vip_row, @vip_row <> "\tinet 192.0.2.7/32\n")}
        ] do
      Process.put(:fixture, bad)
      assert @drift = NetworkAdapter.change(op, :before, &run/2)
    end

    refute_received _
  end

  test "admission rejects unsafe members, overlapping ownership, addresses and drifted XML" do
    for rows <- [
          [%{@bridge | "address" => "igb1,igb1"}],
          [%{@bridge | "address" => "igb1,igb2,igb3"}],
          [%{@bridge | "target" => "bridge01"}],
          [%{@lagg | "target" => "bridge1"}],
          [%{@lagg | "address" => "igb1,-g"}],
          [%{@vip | "address" => "192.0.2.8/24"}],
          [@bridge, %{@lagg | "address" => "igb2,igb3"}],
          [@vip, %{@vip | "address" => "192.0.2.9/32"}],
          [@vip, %{"action" => "gateway-add", "target" => "GS_A", "address" => "192.0.2.8"}],
          [@bridge, %{"action" => "vlan-add", "target" => "igb1", "address" => "23"}]
        ] do
      assert {:error, :invalid_parameters} = NetworkBatch.prepare(device(rows), rows, @xml)
    end

    for change <- [
          String.replace(@xml, "opt1", "wan"),
          String.replace(@xml, "<if>igb2</if>", "<if>igb2</if><ipaddr>dhcp</ipaddr>"),
          String.replace(@xml, "192.0.2.1", "192.0.2.10"),
          add(@xml, "<vlans><vlan><if>igb4</if></vlan></vlans>"),
          add(
            @xml,
            "<dnsmasq><dhcp_ranges><start_addr>192.0.2.5</start_addr><end_addr>192.0.2.11</end_addr></dhcp_ranges></dnsmasq>"
          ),
          add(@xml, "<dnsmasq><hosts><ip>192.0.2.8</ip></hosts></dnsmasq>"),
          add(
            @xml,
            "<OPNsense><Kea><dhcp4><subnets><subnet4><pools>192.0.2.0/26</pools></subnet4></subnets></dhcp4></Kea></OPNsense>"
          ),
          add(@xml, "<filter><rule><interface>opt2</interface></rule></filter>"),
          add(@xml, "<filter><rule><interface>bridge13</interface></rule></filter>")
        ] do
      assert @conflict = NetworkBatch.prepare(device(), @rows, change)
    end

    refute_received _
  end

  test "link deletion requires the original UUID, exact fields, and no new references" do
    assert {:ok, _, xml} = NetworkBatch.prepare(device(), @rows, @xml)
    Process.put(:active, [:bridge, :lagg, :vip])
    rows = Enum.map(@rows, &inverse/1)

    for changed <- [
          String.replace(xml, "GaoSense", "foreign"),
          String.replace(xml, "uuid=", "other="),
          String.replace(xml, "failover", "lacp"),
          String.replace(xml, "<noexpand>0", "<noexpand>1"),
          add(xml, "<assigned>lagg13</assigned>"),
          add(xml, "<gateway>192.0.2.8</gateway>")
        ] do
      assert @conflict = NetworkBatch.prepare(device(rows), rows, changed)
    end

    refute_received _
  end

  test "mixed operations preserve unrelated XML when adding absent model containers" do
    bare = String.replace(@xml, ~r/  <(?:bridges|laggs|virtualip) .*\n/, "")
    assert {:ok, ops, xml} = NetworkBatch.prepare(device(), @rows, bare)
    assert xml =~ "<virtualip version=\"1.0.1\"><vip uuid="
    assert xml =~ "<![CDATA[keep <vip/>]]>"

    assert {:error, :invalid_parameters} =
             NetworkXML.edit(bare, Map.put(hd(ops), "device", "lagg1"))
  end
end
