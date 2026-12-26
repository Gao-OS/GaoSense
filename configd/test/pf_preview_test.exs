defmodule GaoSense.Configd.PFPreviewTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{PFPreview, PFPreviewCLI}

  defp xml(rules, device \\ "igb0") do
    """
    <opnsense>
      <system><secret>private</secret></system>
      <interfaces>
        <lan><enable>1</enable><if>#{device}</if><ipaddr>192.168.1.1</ipaddr></lan>
        <wan><enable/><if>igb1</if><ipaddr>dhcp</ipaddr></wan>
      </interfaces>
      <filter/>
      <OPNsense><Firewall><Filter version="1.0.6"><rules>#{rules}</rules></Filter></Firewall></OPNsense>
    </opnsense>
    """
  end

  defp rule(overrides \\ []) do
    fields =
      Keyword.merge(
        [
          enabled: 1,
          statetype: "keep",
          sequence: 1,
          action: "pass",
          quick: 1,
          interface: "lan",
          direction: "in",
          ipprotocol: "inet",
          protocol: "any",
          source_net: "lan",
          destination_net: "any",
          log: 0,
          description: "private\nblock all"
        ],
        overrides
      )

    contents = Enum.map_join(fields, fn {key, value} -> "<#{key}>#{value}</#{key}>" end)
    ~s(<rule uuid="private">#{contents}</rule>)
  end

  test "pinned sample shape preserves interface network semantics in both families" do
    v4 =
      rule(
        source_not: 0,
        source_port: "",
        interfacenot: 0,
        statetimeout: "",
        allowopts: 0,
        disablereplyto: 0,
        nosync: 0,
        nopfsync: 0,
        tcpflags_any: 0,
        "state-policy": ""
      )

    v6 = rule(sequence: 11, ipprotocol: "inet6", destination_not: 0)

    assert {:ok, %{content: data, rules: 2, disabled: 1}} =
             PFPreview.compile(xml(v6 <> rule(enabled: 0, action: "reject") <> v4, "mismatch0"))

    assert data == """
           # GaoSense preview only - MVC user filter rules, incomplete policy
           pass in quick on mismatch0 inet from (mismatch0:network) to any keep state
           pass in quick on mismatch0 inet6 from { (mismatch0:network) fe80::/10 } to any keep state
           """

    refute data =~ "private"
  end

  test "ordered TCP block, combined DNS rule and stateless UDP literals" do
    tcp =
      rule(
        sequence: 2,
        protocol: "TCP",
        action: "block",
        log: 1,
        source_net: "192.0.2.0/24",
        source_port: 65535,
        destination_net: "192.168.1.1",
        destination_port: 443
      )

    dns = rule(sequence: 12, protocol: "tcp/udp", destination_port: 53)

    udp =
      rule(
        sequence: 31,
        protocol: "UDP",
        statetype: "none",
        source_net: "2001:DB8::/32",
        ipprotocol: "inet6",
        destination_net: "2001:DB8:1::1",
        destination_port: 1
      )

    assert {:ok, %{content: out}} = PFPreview.compile(xml(udp <> dns <> tcp, "vlan0.321"))

    assert [
             _header,
             "block drop in log quick on vlan0.321 inet proto tcp from 192.0.2.0/24 port 65535 to 192.168.1.1 port 443",
             "pass in quick on vlan0.321 inet proto { tcp udp } from (vlan0.321:network) to any port 53 keep state",
             "pass in quick on vlan0.321 inet6 proto udp from 2001:db8::/32 to 2001:db8:1::1 port 1 no state"
           ] = String.split(out, "\n", trim: true)
  end

  test "never skip unrepresentable active rules, unknown fields or invalid ports" do
    for overrides <- [
          [action: "reject"],
          [quick: 0],
          [direction: "out"],
          [ipprotocol: "inet46"],
          [protocol: "ICMP"],
          [source_not: 1],
          [interfacenot: 1],
          [log: "1\npass all"],
          [gateway: "WAN"],
          [sched: "hours"],
          [new_field: ""],
          [new_field: "0"],
          [sequence: -1],
          [sequence: "1.0"],
          [destination_port: 443],
          [protocol: "TCP", source_port: 0],
          [protocol: "TCP", destination_port: 65536],
          [protocol: "TCP", destination_port: "1:2"],
          [statetype: "sloppy"],
          [source_net: "10.1.0.2/16"],
          [source_net: "192.0.2.0/33"],
          [source_net: "10.1"],
          [source_net: "10.0.0.0/-1"],
          [source_net: "2001:db8::1"],
          [ipprotocol: "inet6", source_net: "fe80::1%igb0"],
          [source_net: "any\npass all"],
          [destination_net: "$alias"],
          [source_net: "example.org"],
          [enabled: "false"],
          [protocol: "<name>TCP</name>"]
        ] do
      assert {:error, :unsupported_rule} =
               PFPreview.compile(xml(rule(sequence: 77) <> rule(overrides)))
    end
  end

  test "reject missing, disabled, unsafe or gateway-dependent interface mappings" do
    for name <- ["lo0\npass all", "em0:network", "!em0", "em0 #", "01234", "a123456789012345"] do
      assert {:error, :invalid_interface} = PFPreview.compile(xml(rule(), name))
    end

    assert {:error, :invalid_interface} = PFPreview.compile(xml(rule(interface: "lan,wan")))
    disabled = String.replace(xml(rule()), "<enable>1", "<enable>0")
    assert {:error, :invalid_interface} = PFPreview.compile(disabled)
    assert {:error, :unsupported_rule} = PFPreview.compile(xml(rule(interface: "wan")))
    assert {:ok, _} = PFPreview.compile(xml(rule(interface: "wan", disablereplyto: 1)))
  end

  test "reject empty or ambiguous input and mixed legacy configurations" do
    assert {:error, :no_active_rules} = PFPreview.compile(xml(rule(enabled: 0)))
    assert {:error, :ambiguous_order} = PFPreview.compile(xml(rule() <> rule(action: "block")))

    assert {:error, :legacy_filter} =
             PFPreview.compile(
               String.replace(xml(rule()), "<filter/>", "<filter><rule/></filter>")
             )

    assert {:error, :invalid_config} = PFPreview.compile("<opnsense>")

    for bad <- [
          xml(""),
          xml(rule() <> "oops"),
          xml(rule() <> "<legacy/>"),
          String.replace(xml(rule()), "<rules>", "<rules/><rules>"),
          String.replace(xml(rule()), "<enabled>", "<enabled>0</enabled><enabled>")
        ] do
      assert {:error, :invalid_rules} = PFPreview.compile(bad)
    end
  end

  @tag :tmp_dir
  test "check private temporary file before publish, preserve last good result on failure",
       %{tmp_dir: dir} do
    dest = Path.join(dir, "filter.preview")
    File.write!(dest, "previous")
    parent = self()

    check = fn path ->
      send(
        parent,
        {File.read!(dest), File.read!(path), Bitwise.band(File.stat!(path).mode, 0o777)}
      )

      :ok
    end

    assert {:ok, %{rules: 1, disabled: 0, syntax: "ok"}} =
             PFPreviewCLI.publish(xml(rule()), dir, check)

    assert_received {"previous", data, 0o600}
    assert File.read!(dest) == data

    for reject <- [
          fn _ -> :error end,
          fn _ -> raise "sensitive" end,
          fn _ -> throw(:too_large) end
        ] do
      assert {:error, :syntax} = PFPreviewCLI.publish(xml(rule(log: 1)), dir, reject)
      assert File.ls!(dir) == ["filter.preview"]
      assert File.read!(dest) == data
    end

    assert {:error, :unsupported_rule} =
             PFPreviewCLI.publish(xml(rule(action: "unknown")), dir, check)

    refute_received {_, _, _}
    assert File.read!(dest) == data
  end
end
