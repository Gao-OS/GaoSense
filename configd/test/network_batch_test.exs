defmodule GaoSense.Configd.NetworkBatchTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Config, NetworkAdapter, NetworkBatch, NetworkConfig}

  @gateway %{"action" => "gateway-add", "target" => "GS_LAN", "address" => "192.0.2.254"}
  @vlan %{"action" => "vlan-add", "target" => "em0", "address" => "120"}
  @vip %{"action" => "vip-add", "target" => "em0", "address" => "192.0.2.8/32"}
  @route %{"action" => "route-add", "target" => "198.51.100.0/24", "address" => "192.0.2.254"}
  @second %{@route | "target" => "203.0.113.0/24"}
  @inputs [@vlan, @gateway, @route, @second]
  @conflict {:error, :network_config_conflict}
  @invalid {:error, :invalid_parameters}
  @xml """
  <opnsense>
    <interfaces>
      <wan><if>em1</if><ipaddr>dhcp</ipaddr><enable>1</enable></wan>
      <lan><if>em0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
    </interfaces>
    <system><secret><![CDATA[private<gateway_item/>]]></secret></system>
    <OPNsense><Other/><Gateways version="1.0.0"/></OPNsense>
  </opnsense>
  """
  @em0 """
  em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
  \toptions=8<VLAN_MTU>
  \tether 02:01:02:03:04:05
  \tinet 192.0.2.1/24 broadcast 192.0.2.255
  """
  @tagged """
  vlan0.120: flags=1008842<BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
  \tether 02:01:02:03:04:05
  \tgroups: vlan
  \tvlan: 120 vlanproto: 802.1q vlanpcp: 0 parent interface: em0
  """
  @local %{
    "destination" => "192.0.2.0/24",
    "flags" => "U",
    "gateway" => "link#2",
    "mtu" => 1500,
    "weight" => 1,
    "interface-name" => "em0"
  }

  defp route(net, ip), do: %{@local | "destination" => net, "flags" => "UGS", "gateway" => ip}

  defp run("/sbin/ifconfig", ~w(-f inet:cidr -a)),
    do: {:ok, @em0 <> Process.get(:vip, "") <> Process.get(:vlan, "")}

  defp run("/sbin/ifconfig", ~w(-n em0 inet 192.0.2.8/32 alias)) do
    Process.put(:vip, "\tinet 192.0.2.8/32 broadcast 192.0.2.8\n")
    {:ok, ""}
  end

  defp run("/sbin/ifconfig", ~w(-n em0 inet 192.0.2.8 -alias)) do
    Process.delete(:vip)
    {:ok, ""}
  end

  defp run("/sbin/ifconfig", ~w(-n em0.120 create name vlan0.120)) do
    send(self(), :add_vlan)
    Process.put(:vlan, @tagged)
    {:ok, ""}
  end

  defp run("/sbin/ifconfig", ~w(-n vlan0.120 destroy)) do
    send(self(), :delete_vlan)
    Process.delete(:vlan)
    {:ok, ""}
  end

  defp run("/usr/bin/netstat", ~w(-rWn -f inet --libxo json)) do
    host = %{@local | "destination" => "192.0.2.8", "flags" => "UHS", "interface-name" => "lo0"}
    hosts = if Process.get(:vip), do: [host], else: []
    rows = [@local | hosts ++ Process.get(:routes, [])]
    family = %{"address-family" => "Internet", "rt-entry" => rows}

    {:ok,
     JSON.encode!(%{
       "statistics" => %{"route-information" => %{"route-table" => %{"rt-family" => [family]}}}
     })}
  end

  defp run("/sbin/route", ["-n", verb, "-net", net, ip]) do
    send(self(), {verb, net})
    rows = Process.get(:routes, [])
    row = route(net, ip)

    case verb do
      "add" -> Process.put(:routes, [row | rows])
      "delete" -> Process.put(:routes, List.delete(rows, row))
    end

    if Process.get(:lost) == net, do: {:error, :unavailable}, else: {:ok, ""}
  end

  defp device(inputs \\ @inputs), do: NetworkAdapter.for_batch(inputs, &run/2)

  defp delete(input),
    do: Map.update!(input, "action", &String.replace_suffix(&1, "-add", "-delete"))

  defp add(tree, row), do: String.replace(tree, "</opnsense>", row <> "</opnsense>")

  test "one ordered review projects VLAN, gateway and two routes deterministically" do
    assert {:ok, ops, xml} = NetworkBatch.prepare(device(), @inputs, @xml)
    assert {:ok, ^xml} = NetworkBatch.edit(@xml, JSON.decode!(JSON.encode!(ops)))
    assert {:ok, ^ops, ^xml} = NetworkBatch.prepare(device(), @inputs, @xml)
    assert xml =~ "<![CDATA[private<gateway_item/>]]>"
    refute_received _
    assert {:ok, tree} = Config.parse(xml)
    assert [gateway] = Config.select(tree, ~w(OPNsense Gateways gateway_item))
    assert Config.attribute(gateway, "uuid") =~ ~r/^[0-9a-f]{8}-[0-9a-f]{4}-4/
    assert xml =~ "<name>GS_LAN</name><descr>GaoSense</descr><interface>lan</interface>"

    assert xml =~
             "<ipprotocol>inet</ipprotocol><gateway>192.0.2.254</gateway><defaultgw>0</defaultgw>"

    assert xml =~ "<monitor_disable>1</monitor_disable><priority>255</priority><weight>1</weight>"
    assert length(Config.select(tree, ["staticroutes", "route"])) == 2
    assert xml =~ "<gateway>GS_LAN</gateway>"

    assert :before = NetworkBatch.state(device(), ops)
    assert :ok = NetworkBatch.apply(device(), ops)
    assert :after = NetworkBatch.state(device(), ops)
    assert_received :add_vlan
    assert_received {"add", "198.51.100.0/24"}
    assert_received {"add", "203.0.113.0/24"}
    assert {:error, :drift} = NetworkBatch.apply(device(), ops)
    assert @conflict = NetworkBatch.prepare(device(), [delete(@gateway)], xml)

    remove = Enum.map(Enum.reverse(@inputs), &delete/1)
    assert {:ok, inverse, cleaned} = NetworkBatch.prepare(device(remove), remove, xml)
    unordered = Enum.slide(remove, 2, 0)
    assert {:ok, ^inverse, ^cleaned} = NetworkBatch.prepare(device(unordered), unordered, xml)
    refute cleaned =~ "GS_LAN"
    refute cleaned =~ "GaoSense"
    assert :ok = NetworkBatch.apply(device(remove), inverse)
    assert :before = NetworkBatch.state(device(), ops)
    assert :ok = NetworkBatch.rollback(device(remove), inverse)
    assert :after = NetworkBatch.state(device(), ops)
    assert :ok = NetworkBatch.rollback(device(), ops)
    assert :ok = NetworkBatch.rollback(device(), ops)
    assert :before = NetworkBatch.state(device(), ops)
  end

  test "a lost acknowledgement permits only reverse restoration of the attempted prefix" do
    assert {:ok, ops, _} = NetworkBatch.prepare(device(), @inputs, @xml)
    Process.put(:lost, @route["target"])

    assert {:error, :unconfirmed} =
             NetworkBatch.apply(device(), ops, fn i ->
               send(self(), {:wal, i})
               :ok
             end)

    for expected <- [{:wal, 1}, :add_vlan, {:wal, 2}, {:wal, 3}, {"add", @route["target"]}] do
      assert_receive actual
      assert expected == actual
    end

    refute_received _
    assert :drift = NetworkBatch.state(device(), ops)

    # Another writer installs an identical but unattempted later target.
    Process.delete(:lost)
    external = route(@second["target"], @second["address"])
    Process.put(:routes, [external | Process.get(:routes)])
    assert :ok = NetworkBatch.rollback(device(), ops, 3)
    assert_receive first
    assert first == {"delete", @route["target"]}
    assert_received :delete_vlan
    refute_received _
    assert [^external] = Process.get(:routes)
  end

  test "sibling VIP route and alias changes do not mask other FIB or VLAN drift" do
    for rows <- [[@vip, @vlan, @gateway, @route], [@gateway, @route, @vlan, @vip]] do
      device = device(rows)
      assert {:ok, ops, _} = NetworkBatch.prepare(device, rows, @xml)
      assert :ok = NetworkBatch.apply(device, ops)
      assert :after = NetworkBatch.state(device, ops)
      routes = Process.get(:routes)
      Process.put(:routes, [route("192.0.2.8/32", "192.0.2.42") | routes])
      assert :drift = NetworkBatch.state(device, ops)
      Process.put(:routes, routes)
      assert :ok = NetworkBatch.rollback(device, ops)
      assert :before = NetworkBatch.state(device, ops)
    end
  end

  test "a late external edit cannot put an unattempted target on the undo stack" do
    assert {:ok, ops, _} = NetworkBatch.prepare(device(), @inputs, @xml)
    external = route(@route["target"], @route["address"])

    assert {:error, :drift} =
             NetworkBatch.apply(device(), ops, fn index ->
               Process.put(:progress, index)
               if index == 2, do: Process.put(:routes, [external])
               :ok
             end)

    assert Process.get(:progress) == 2
    assert :ok = NetworkBatch.rollback(device(), ops, 2)
    assert [^external] = Process.get(:routes)
    refute_received {"delete", _}
  end

  test "failed journal admission never sends the next command" do
    assert {:ok, ops, _} = NetworkBatch.prepare(device(), @inputs, @xml)

    assert {:error, :storage} =
             NetworkBatch.apply(device(), ops, fn
               3 -> {:error, :storage}
               _ -> :ok
             end)

    assert_received :add_vlan
    refute_received _
    assert :ok = NetworkBatch.rollback(device(), ops, 2)
    assert_received :delete_vlan
    assert :before = NetworkBatch.state(device(), ops)
  end

  test "drift in an unrelated FIB entry is still detected, and owned VLAN rollback continues" do
    assert {:ok, ops, _} = NetworkBatch.prepare(device(), @inputs, @xml)
    assert :ok = NetworkBatch.apply(device(), ops)
    ours = Process.get(:routes)
    Process.put(:routes, [route("10.0.0.0/24", "192.0.2.5") | ours])
    assert :drift = NetworkBatch.state(device(), ops)
    assert {:error, :unconfirmed} = NetworkBatch.rollback(device(), ops)
    assert_received :delete_vlan
    refute_received {"delete", _}
    Process.put(:routes, ours)
    assert :ok = NetworkBatch.rollback(device(), ops)
  end

  test "only exact, bounded, disjoint members can enter the journal" do
    for inputs <- [
          [],
          nil,
          [123],
          [@vlan, @vlan],
          [@gateway, delete(@gateway)],
          [@gateway, %{@gateway | "target" => "GS_DMZ"}],
          [@vlan, %{@vlan | "target" => "em1"}],
          [@route, %{@route | "target" => "198.51.100.0/25"}],
          [Map.put(@gateway, "defaultgw", "1")],
          [Map.put(@vlan, "extra", "x")],
          [Map.put(@route, "device", "em0")],
          [%{@route | "target" => "0.0.0.0/0"}],
          [%{@gateway | "action" => "address-set"}],
          Enum.map(1..9, &%{@vlan | "address" => to_string(&1)})
        ] do
      assert @invalid = NetworkBatch.prepare(device(), inputs, @xml)
      assert @invalid = NetworkBatch.validate(inputs)
    end

    for bad <- [
          "GS_",
          "GS_Bad",
          "GS_ABC-1",
          "GS_BAD\n",
          "GW_TEST",
          "GS_" <> String.duplicate("X", 30)
        ] do
      assert @invalid = NetworkBatch.prepare(device(), [%{@gateway | "target" => bad}], @xml)
    end

    assert {:ok, ops, _} = NetworkBatch.prepare(device(), @inputs, @xml)
    assert @invalid = NetworkBatch.rollback(device(), ops, 5)
    assert @invalid = NetworkBatch.rollback(device(), ops, -1)
    assert @invalid = NetworkBatch.validate(ops ++ ops)
    assert @invalid = NetworkBatch.validate([Map.put(hd(ops), "device", "em0")])
    refute_received _
  end

  test "gateway rows require an unambiguous directly connected static address" do
    for ip <- ["192.0.2.0", "192.0.2.1", "192.0.2.255", "198.51.100.2"] do
      assert @conflict = NetworkBatch.prepare(device(), [%{@gateway | "address" => ip}], @xml)
    end

    for edit <- [
          String.replace(@xml, "192.0.2.1", "dhcp"),
          String.replace(@xml, "192.0.2.1", "192.0.2.0"),
          String.replace(@xml, "<if>em0</if>", ""),
          add(@xml, "<virtualip><vip><subnet>192.0.2.254</subnet></vip></virtualip>"),
          String.replace(@xml, "<enable/>", "<enable>0</enable>"),
          String.replace(
            @xml,
            "<ipaddr>dhcp</ipaddr>",
            "<ipaddr>192.0.2.2</ipaddr><subnet>24</subnet>"
          ),
          add(@xml, "<gateways><gateway_item/></gateways>"),
          add(@xml, "<OPNsense/>"),
          add(
            @xml,
            "<dnsmasq><dhcp_ranges><start_addr>192.0.2.200</start_addr><end_addr>192.0.2.254</end_addr></dhcp_ranges></dnsmasq>"
          ),
          String.replace(@xml, "1.0.0", "1.1.0")
        ] do
      assert @conflict = NetworkBatch.prepare(device(), [@gateway], edit)
    end

    assert {:ok, [@gateway, _] = ops, _} =
             NetworkBatch.prepare(device(), [@route, @gateway], @xml)

    assert @invalid = NetworkBatch.validate(Enum.reverse(ops))
    assert @invalid = NetworkBatch.rollback(device(), Enum.reverse(ops), 1)
    assert @invalid = NetworkBatch.prepare(device(), [@route, delete(@gateway)], @xml)
    refute_received _
  end

  test "missing model containers expand on demand and only unused owned entries can be removed" do
    for section <- ["", "<OPNsense/>", "<OPNsense><Other/></OPNsense>"] do
      xml = String.replace(@xml, ~r/<OPNsense>.*<\/OPNsense>/, section)
      assert {:ok, ops, candidate} = NetworkBatch.prepare(device(), [@gateway], xml)
      assert :after = NetworkBatch.state(device(), ops)
      assert :ok = NetworkBatch.apply(device(), ops)
      assert :ok = NetworkBatch.rollback(device(), ops)
      refute_received _
      assert {:ok, _, cleaned} = NetworkBatch.prepare(device(), [delete(@gateway)], candidate)
      refute cleaned =~ "GS_LAN"

      for changed <- [
            add(
              candidate,
              "<gateways><gateway_group><item>GS_LAN|1</item></gateway_group></gateways>"
            ),
            add(candidate, "<filter><gateway>GS_<!--keep-->LAN</gateway></filter>"),
            String.replace(candidate, "GaoSense", "foreign"),
            String.replace(candidate, "<defaultgw>0", "<defaultgw>1"),
            String.replace(candidate, "<weight>1", "<weight>2"),
            String.replace(candidate, "uuid=", "other=")
          ] do
        assert @conflict = NetworkBatch.prepare(device(), [delete(@gateway)], changed)
      end

      assert @conflict =
               NetworkBatch.prepare(device(), [%{@gateway | "target" => "GS_DMZ"}], candidate)

      assert @conflict =
               NetworkBatch.prepare(device(), [%{@gateway | "address" => "192.0.2.2"}], candidate)
    end
  end

  @tag :tmp_dir
  test "one locked XML commit, one backup and a stable recovery decision", %{tmp_dir: dir} do
    path = Path.join(dir, "config.xml")
    File.write!(path, @xml)
    File.chmod!(path, 0o640)
    source = %{path: path, uid: File.stat!(path).uid, lock: fn ^path, f -> f.(fn -> true end) end}
    assert {:ok, @xml} = NetworkConfig.snapshot(source)
    assert {:ok, ops, next} = NetworkBatch.prepare(device(), @inputs, @xml)
    assert {:ok, trial} = NetworkConfig.prepare(source, ops)
    refute JSON.encode!(trial) =~ "private"
    assert :unpublished = NetworkConfig.outcome(source, trial)

    assert {:error, :config_changed} =
             NetworkConfig.publish(source, trial, fn -> :ok end, fn -> false end)

    refute File.exists?(Path.join(dir, ".gaosense"))
    assert :published = NetworkConfig.publish(source, trial, fn -> :ok end, fn -> true end)
    assert {:ok, ^next} = NetworkConfig.snapshot(source)
    assert :published = NetworkConfig.outcome(source, trial)
    [backup] = Path.wildcard(Path.join(dir, ".gaosense/config-*.xml"))
    assert File.read!(backup) == @xml
    File.write!(path, next <> "\n")
    assert :uncertain = NetworkConfig.outcome(source, trial)

    assert {:error, :config_changed} =
             NetworkConfig.publish(source, trial, fn -> :ok end, fn -> true end)

    assert File.read!(path) == next <> "\n"
  end
end
