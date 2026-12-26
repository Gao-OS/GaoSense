defmodule GaoSense.Configd.PFPolicyTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Config, PFPolicy}

  @xml """
  <opnsense>
    <interfaces>
      <wan><enable>1</enable><if>em0</if><ipaddr>dhcp</ipaddr></wan>
      <lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr></lan>
    </interfaces>
    <nat>
      <outbound><mode>advanced</mode></outbound>
      <rule uuid="3ed55b6f-f392-4209-82aa-45a1b32f3a68">
        <sequence>1</sequence><disabled>0</disabled><interface>wan</interface>
        <ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
        <source><network>any</network></source>
        <destination><network>wanip</network><port>8443</port></destination>
        <target>Server</target><local-port>443</local-port><natreflection>disable</natreflection>
      </rule>
    </nat>
    <OPNsense><Firewall>
      <Alias version="1.0.2">
        <aliases>
          <alias><enabled>1</enabled><name>Server</name><type>host</type>
            <content>192.168.1.2</content><description>internal secret</description></alias>
          <alias><enabled>1</enabled><name>Networks</name><type>network</type>
            <content>192.168.1.0/24&#10;192.168.2.0/24&#10;2001:db8::/32</content></alias>
          <alias><enabled>1</enabled><name>WebPorts</name><type>port</type>
            <content>80&#10;443&#10;8000-8003</content></alias>
        </aliases>
      </Alias>
      <Filter version="1.0.6">
        <rules>
          <rule>
            <enabled>1</enabled><sequence>15</sequence><interface>wan</interface>
            <ipprotocol>inet</ipprotocol><protocol>TCP</protocol><action>pass</action>
            <quick>1</quick><direction>in</direction><disablereplyto>1</disablereplyto>
            <source_net>any</source_net><destination_net>Server</destination_net>
            <destination_port>443</destination_port>
          </rule>
          <rule>
            <enabled>1</enabled><sequence>2</sequence><interface>lan</interface>
            <ipprotocol>inet46</ipprotocol><protocol>tcp/udp</protocol><action>pass</action>
            <quick>1</quick><direction>in</direction><source_net>Networks</source_net>
            <destination_net>any</destination_net><destination_port>WebPorts</destination_port>
            <description>private comment&#10;pass all</description>
          </rule>
          <rule><enabled>0</enabled><unsupported/></rule>
        </rules>
        <snatrules>
          <rule>
            <enabled>1</enabled><sequence>5</sequence><interface>wan</interface>
            <ipprotocol>inet</ipprotocol><protocol>any</protocol>
            <source_net>Networks</source_net><destination_net>any</destination_net>
            <target>wanip</target>
          </rule>
        </snatrules>
        <npt/><onetoone/>
      </Filter>
    </Firewall></OPNsense>
  </opnsense>
  """

  defp edit(from, to) do
    assert String.contains?(@xml, from)
    String.replace(@xml, from, to)
  end

  test "both import paths emit the same NAT, redirect and filter phases in PF order" do
    assert {:ok, policy} = PFPolicy.compile(@xml)
    assert {:ok, tree} = Config.parse(@xml)
    assert {:ok, ^policy} = PFPolicy.compile_tree(tree)
    assert %{rules: 2, disabled: 1, aliases: 3, forwards: 1, nat: 1} = policy

    assert policy.content == """
           # GaoSense managed user rules only
           nat on em0 inet from { 192.168.1.0/24 192.168.2.0/24 } to any -> (em0:0) port 1024:65535
           rdr on em0 inet proto tcp from any to (em0) port 8443 -> 192.168.1.2 port 443
           pass in quick on em1 inet proto { tcp udp } from { 192.168.1.0/24 192.168.2.0/24 } to any port { 80 443 8000:8003 } keep state
           pass in quick on em1 inet6 proto { tcp udp } from 2001:db8::/32 to any port { 80 443 8000:8003 } keep state
           pass in quick on em0 inet proto tcp from any to 192.168.1.2 port 443 keep state
           """
  end

  test "single-address source NAT and manual redirects accept validated match variants" do
    xml =
      edit("<target>wanip</target>", "<target>192.0.2.1</target><staticnatport>1</staticnatport>")
      |> String.replace("<mode>advanced", "<mode>hybrid")
      |> String.replace(
        "<network>any</network>",
        "<address>198.51.100.9</address><port>1000:2000</port>"
      )
      |> String.replace("<protocol>tcp</protocol>", "<protocol>UDP</protocol>")
      |> String.replace("<target>Server</target>", "<target>192.168.1.3</target>")

    assert {:ok, %{content: pf}} = PFPolicy.compile(xml)
    assert pf =~ " -> 192.0.2.1 static-port\n"

    assert pf =~
             "rdr on em0 inet proto udp from 198.51.100.9 port 1000:2000 to (em0) port 8443 -> 192.168.1.3 port 443"

    refute pf =~ "rdr pass"
  end

  test "outgoing reject and ICMP match rules compile without pass state" do
    xml =
      edit("<protocol>TCP</protocol><action>pass", "<protocol>icmp</protocol><action>reject")
      |> String.replace("<destination_port>443</destination_port>", "")
      |> String.replace("<direction>in", "<direction>out")
      |> String.replace(
        "<source_net>any</source_net>",
        "<source_net>198.51.100.1</source_net><source_not>1</source_not>"
      )

    assert {:ok, %{content: pf}} = PFPolicy.compile(xml)

    assert pf =~
             "block return out quick on em0 inet proto icmp from ! 198.51.100.1 to 192.168.1.2\n"
  end

  test "disabled rules never turn into translations or broaden the policy" do
    xml =
      edit("<disabled>0</disabled>", "<disabled>1</disabled>")
      |> String.replace("<enabled>1</enabled><sequence>5", "<enabled>0</enabled><sequence>5")
      |> String.replace("<mode>advanced", "<mode>automatic")

    assert {:ok, %{disabled: 3, nat: 0, forwards: 0, content: content}} = PFPolicy.compile(xml)
    refute content =~ " -> "
  end

  test "no unsupported user policy is silently dropped" do
    for {from, to} <- [
          {"<mode>advanced", "<mode>automatic"},
          {"<outbound>", "<outbound><rule/>"},
          {"<npt/>", "<npt><rule/></npt>"},
          {"<onetoone/>", "<onetoone><rule/></onetoone>"},
          {"<nat>", "<nat><legacy/>"},
          {"<nat>", "<nat/><nat>"},
          {"<snatrules>", "<snatrules/><snatrules>"},
          {"<Filter version=\"1.0.6\">", "<Filter version=\"2.0.0\">"},
          {"<Alias version=\"1.0.2\">", "<Alias version=\"1.0.3\">"},
          {"<interfaces>", "<filter><rule/></filter><interfaces>"},
          {"<natreflection>disable", "<natreflection>purenat"},
          {"<disabled>0", "<disabled>true"},
          {"<sequence>5", "<sequence>+5"},
          {"<destination>", "<destination><address>192.0.2.2</address>"},
          {"<source>", "<source><unsupported/>"},
          {"<target>wanip", "<poolopts>random</poolopts><target>wanip"},
          {"<target>wanip", "<target>Networks"},
          {"<target>Server", "<pass>pass</pass><target>Server"},
          {"<target>Server", "<target>::1"},
          {"<target>Server", "<target>192.168.1.3&#10;pass all"},
          {"<network>wanip", "<network>wanip&#10;pass all"},
          {"<port>8443", "<port>8443:8444"},
          {"<local-port>443", "<local-port>WebPorts"},
          {"<local-port>443", "<local-port>65536"},
          {"<target>wanip", "<target>192.0.2.1/24"},
          {"<protocol>tcp</protocol>", "<protocol>any</protocol>"},
          {"<if>em0", "<if>em0&#10;pass all"},
          {"<disablereplyto>1", "<disablereplyto>0"}
        ] do
      assert {:error, reason} = PFPolicy.compile(edit(from, to)), "Accepted #{to}"
      assert is_atom(reason)
    end
  end

  test "alias content is typed, literal and bounded, without external resolvers or syntax" do
    for {from, to} <- [
          {"<name>WebPorts", "<name>Server"},
          {"<name>Server", "<name>wanip"},
          {"<name>Server", "<name>lan"},
          {"<name>Server", "<name>Server;"},
          {"<name>Server", "<name>__internal"},
          {"<type>host", "<type>urltable"},
          {"<type>host", "<type>port"},
          {"<content>192.168.1.2", "<content>Server"},
          {"<content>192.168.1.2", "<content>hostname.example"},
          {"<content>192.168.1.2", "<content>192.168.1.0/24"},
          {"<content>192.168.1.2", "<content>192.168.1.2&#10;pass all"},
          {"<content>192.168.1.2", "<content>192.168.1.2&#10;192.168.1.3"},
          {"<content>80", "<content>0"},
          {"<content>80", "<content>100-50"},
          {"<content>80", "<content>80 443"},
          {"<content>80", "<content>80:;"},
          {"<content>80", "<content>Networks"},
          {"<content>192.168.1.0/24", "<content>192.168.1.1/24"},
          {"<destination_net>Server", "<destination_net>WebPorts"},
          {"<destination_port>WebPorts", "<destination_port>Networks"},
          {"<enabled>1</enabled><name>Server", "<enabled>0</enabled><name>Server"},
          {"<source_net>Networks", "<source_not>1</source_not><source_net>Networks"},
          {"<source_net>Networks", "<source_net>Unknown"}
        ] do
      assert {:error, _} = PFPolicy.compile(edit(from, to)), "Accepted #{to}"
    end
  end

  test "bound the PF expansion product and reject excessive alias lists" do
    hosts = Enum.map_join(1..200, "\n", &"192.0.2.#{&1}")

    large =
      edit("192.168.1.0/24&#10;192.168.2.0/24", hosts)
      |> String.replace("<destination_net>any", "<destination_net>Networks")

    assert {:error, :too_large} = PFPolicy.compile(large)
    assert {:error, :too_large} = PFPolicy.compile(edit("80&#10;443", Enum.join(1..257, "\n")))
  end
end
