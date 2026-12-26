defmodule GaoSense.Configd.NetworkXMLTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Config, NetworkXML}

  @gateway """
  <gateway_item uuid="26450000-0000-4000-8000-000000000000">
    <name>GW_TEST</name><interface>lan</interface><ipprotocol>inet</ipprotocol>
    <gateway>192.168.50.2</gateway><disabled>0</disabled>
  </gateway_item>
  """
  @xml """
  <?xml version="1.0"?>
  <opnsense>
    <system attr="foo /> bar"><secret><![CDATA[</opnsense><interfaces><lan><ipaddr>192.168.50.1</ipaddr>]]></secret></system>
    <!-- <interfaces><lan><ipaddr>192.168.50.1</ipaddr></lan></interfaces> -->
    <interfaces>
      <wan><enable>1</enable><if>igb1</if><ipaddr>dhcp</ipaddr></wan>
      <lan><enable/><if>igb0</if><ipaddr>192.168.50.1</ipaddr><subnet>24</subnet><descr>LAN &amp; DMZ</descr></lan>
    </interfaces>
    <OPNsense><Gateways version="1.0.0">#{@gateway}</Gateways></OPNsense>
  </opnsense>
  """
  @baseline String.duplicate("0", 64)
  @address %{
    "action" => "address-set",
    "target" => "igb0",
    "address" => "192.168.50.3/24",
    "previous" => "192.168.50.1/24",
    "baseline" => @baseline
  }
  @vlan %{
    "action" => "vlan-add",
    "target" => "igb0",
    "address" => "37",
    "device" => "vlan0.37",
    "baseline" => @baseline
  }
  @route %{
    "action" => "route-add",
    "target" => "198.51.100.0/24",
    "address" => "192.168.50.2",
    "device" => "igb0",
    "baseline" => @baseline
  }
  @conflict {:error, :network_config_conflict}

  defp add(xml, child), do: String.replace_suffix(xml, "</opnsense>\n", child <> "</opnsense>\n")

  defp deletion(op),
    do: %{op | "action" => String.replace_suffix(op["action"], "-add", "-delete")}

  test "address-set changes only the exact existing primary leaf and preserves all other bytes" do
    xml = "\uFEFF" <> String.replace(@xml, "\n", "\r\n")

    expected =
      String.replace(xml, "192.168.50.1</ipaddr><subnet>", "192.168.50.3</ipaddr><subnet>")

    assert {:ok, ^expected} = NetworkXML.edit(xml, @address)
    assert @conflict = NetworkXML.edit(expected, @address)
  end

  test "address-set rejects ambiguous, dynamic, decorated or conflicting assignments" do
    for {from, to} <- [
          {"<if>igb1</if>", "<if>igb0</if>"},
          {"<enable/>", "<enable>0</enable>"},
          {"<enable/>", ""},
          {"<if>igb0</if>", "<if>igb0</if><if>igb0</if>"},
          {"</interfaces>", "<lan/></interfaces>"},
          {"</interfaces>", "</interfaces><interfaces/>"},
          {"<subnet>24", "<subnet>25"},
          {"<subnet>24", "<ipaddr>192.168.50.1</ipaddr><subnet>24"},
          {"192.168.50.1</ipaddr><subnet>", "dhcp</ipaddr><subnet>"},
          {"192.168.50.1</ipaddr><subnet>", "<![CDATA[192.168.50.1]]></ipaddr><subnet>"},
          {"192.168.50.1</ipaddr><subnet>", "192.168.<!--keep-->50.1</ipaddr><subnet>"},
          {"<ipaddr>dhcp", "<ipaddr>192.168.50.3"},
          {"<ipaddr>dhcp</ipaddr>", "<ipaddr>192.168.50.65</ipaddr><subnet>26</subnet>"},
          {"<gateway>192.168.50.2", "<gateway>192.168.50.3"}
        ] do
      assert @conflict = NetworkXML.edit(String.replace(@xml, from, to), @address)
    end

    ranges =
      "<dnsmasq><dhcp_ranges><start_addr>192.168.50.2</start_addr><end_addr>192.168.50.9</end_addr></dhcp_ranges></dnsmasq>"

    assert @conflict = NetworkXML.edit(add(@xml, ranges), @address)
  end

  test "a new VLAN uses the pinned model fields and an existing empty section expands in place" do
    input = add(@xml, ~s(<vlans version="1.0.0"/>))
    assert {:ok, xml} = NetworkXML.edit(input, @vlan)
    assert {:ok, ^xml} = NetworkXML.edit(input, @vlan)

    assert xml =~
             ~r/<vlans version="1.0.0"><vlan uuid="[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}">/

    assert xml =~
             "<if>igb0</if><tag>37</tag><pcp>0</pcp><proto>802.1q</proto><descr>GaoSense</descr><vlanif>vlan0.37</vlanif>"

    assert @conflict = NetworkXML.edit(xml, @vlan)
    expected = add(@xml, ~s(<vlans version="1.0.0"></vlans>))
    assert {:ok, ^expected} = NetworkXML.edit(xml, deletion(@vlan))
  end

  test "refuses VLAN tag or device collisions, assigned or indirectly referenced VLANs" do
    assert {:ok, xml} = NetworkXML.edit(@xml, @vlan)
    assert @conflict = NetworkXML.edit(String.replace(xml, "vlan0.37", "other"), @vlan)
    assert @conflict = NetworkXML.edit(String.replace(xml, "<tag>37", "<tag>42"), @vlan)

    for reference <- [
          "<bridge><members>igb1,vlan0.37</members></bridge>",
          "<bridge><members>igb1,igb0.37</members></bridge>",
          "<child><if>vlan0.&#51;7</if></child>",
          "<child><if>vlan0.<!--keep-->37</if></child>",
          "<device name=\"vlan0.37\"/>"
        ] do
      assert @conflict = NetworkXML.edit(add(xml, reference), deletion(@vlan))
    end

    assigned = String.replace(xml, "<if>igb1", "<if>vlan0.37")
    assert @conflict = NetworkXML.edit(assigned, deletion(@vlan))
    assert @conflict = NetworkXML.edit(String.replace(@xml, "<if>igb0", "<if>igb2"), @vlan)
  end

  test "static routes use the existing gateway name and canonical prefix" do
    assert {:ok, xml} = NetworkXML.edit(@xml, @route)
    assert {:ok, ^xml} = NetworkXML.edit(@xml, @route)
    assert xml =~ ~s(<staticroutes version="1.0.1"><route uuid=")

    assert xml =~
             "<network>198.51.100.0/24</network><gateway>GW_TEST</gateway><descr>GaoSense</descr><enabled>1</enabled>"

    assert @conflict = NetworkXML.edit(xml, @route)

    assert @conflict =
             NetworkXML.edit(String.replace(xml, "198.51.100.0", "198.51.100.5"), @route)

    expected = add(@xml, ~s(<staticroutes version="1.0.1"></staticroutes>))
    assert {:ok, ^expected} = NetworkXML.edit(xml, deletion(@route))
  end

  test "requires exactly one enabled, named on-link IPv4 gateway on the correct assignment" do
    for replacement <- [
          "",
          @gateway <> @gateway,
          @gateway <> String.replace(@gateway, "50.2", "50.3"),
          String.replace(@gateway, "<name>GW_TEST", "<name>GW&amp;TEST"),
          String.replace(@gateway, "<interface>lan", "<interface>wan"),
          String.replace(@gateway, "<ipprotocol>inet", "<ipprotocol>inet6"),
          String.replace(@gateway, "<disabled>0", "<disabled>1"),
          String.replace(@gateway, "<name>", "<fargw>1</fargw><name>"),
          String.replace(@gateway, "<name>", "<force_down>1</force_down><name>")
        ] do
      assert @conflict = NetworkXML.edit(String.replace(@xml, @gateway, replacement), @route)
    end

    assert @conflict =
             NetworkXML.edit(String.replace(@xml, "192.168.50.1", "192.168.10.1"), @route)

    assert @conflict = NetworkXML.edit(@xml, %{@route | "device" => "igb1"})
    assert @conflict = NetworkXML.edit(@xml, %{@route | "target" => "192.168.50.128/25"})
  end

  test "delete does not follow a reused gateway name to a different address" do
    assert {:ok, xml} = NetworkXML.edit(@xml, @route)
    changed = String.replace(xml, "192.168.50.2", "192.168.50.4")
    assert @conflict = NetworkXML.edit(changed, deletion(%{@route | "address" => "192.168.50.4"}))
  end

  test "multiple managed entries may be removed independently with fresh trial digests" do
    sibling = %{@vlan | "device" => "vlan0.3", "address" => "3"}
    assert {:ok, first} = NetworkXML.edit(@xml, @vlan)
    assert {:ok, second} = NetworkXML.edit(@xml, sibling)
    assert {:ok, both} = NetworkXML.edit(first, sibling)
    assert {:ok, ^first} = NetworkXML.edit(both, deletion(sibling))
    fresh = %{@vlan | "baseline" => String.duplicate("1", 64)}
    assert {:ok, ^second} = NetworkXML.edit(both, deletion(fresh))
  end

  test "preserves adjacent foreign rows, comments, CDATA and indentation" do
    row = "<route><network>203.0.113.0/24</network><gateway>OTHER</gateway></route>"

    xml =
      add(@xml, ~s(<staticroutes version="1.0.1">\n<!-- <route/> -->\n#{row}\n</staticroutes>))

    assert {:ok, updated} = NetworkXML.edit(xml, @route)
    formatted = String.replace(updated, "><descr>GaoSense", ">\n    <descr>GaoSense")
    assert {:ok, ^xml} = NetworkXML.edit(formatted, deletion(@route))
  end

  test "delete requires the original complete row, known schema, identifier and no hidden edits" do
    for op <- [@route, @vlan] do
      assert {:ok, xml} = NetworkXML.edit(@xml, op)
      assert {:ok, tree} = Config.parse(xml)

      [row] =
        Config.select(tree, if(op == @route, do: ~w(staticroutes route), else: ~w(vlans vlan)))

      uuid = Config.attribute(row, "uuid")
      assert @conflict = NetworkXML.edit(add(@xml, ~s(<other uuid="#{uuid}"/>)), op)
      assert @conflict = NetworkXML.edit(@xml, deletion(op))

      for tampered <- [
            String.replace(xml, "GaoSense", "local"),
            String.replace(xml, uuid, "12345678-1234-4567-89ab-123456789012"),
            String.replace(xml, "<descr>", "<!--keep--><descr>"),
            String.replace(xml, "<descr>", "<custom/><descr>"),
            String.replace(xml, "<descr>", "<descr attr=\"keep\">"),
            String.replace(xml, "version=\"1.0.", "version=\"2.0."),
            add(xml, "<external>#{uuid}</external>")
          ] do
        assert @conflict = NetworkXML.edit(tampered, deletion(op))
      end
    end
  end

  test "rejects unsupported model versions, duplicate sections, malformed XML and unsafe operations" do
    assert @conflict = NetworkXML.edit(add(@xml, ~s(<vlans version="1.0.0"/><vlans/>)), @vlan)
    assert @conflict = NetworkXML.edit(add(@xml, ~s(<staticroutes version="1.0.0"/>)), @route)
    assert {:error, :invalid_config} = NetworkXML.edit("<opnsense>", @route)

    for op <- [
          %{@address | "address" => "192.168.50.3/25"},
          %{@route | "target" => "198.51.100.5/24"},
          %{@vlan | "device" => "vlan0.37</vlanif>"},
          Map.put(@route, "extra", "a"),
          %{}
        ] do
      assert {:error, :invalid_parameters} = NetworkXML.edit(@xml, op)
    end
  end
end
