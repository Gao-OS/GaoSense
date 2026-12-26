defmodule GaoSense.Configd.ConfigTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.Config

  test "project legacy assignments by enable presence without exposing unrelated values" do
    xml = """
    <?xml version="1.0" encoding="UTF-8"?>
    <opnsense>
      <system>
        <hostname>OPNsense</hostname>
        <domain>internal</domain>
        <user><password>never-publish</password></user>
      </system>
      <interfaces>
        <wan><enable>1</enable><if>mismatch1</if><descr>never-publish</descr></wan>
        <lan><enable/><if>mismatch0</if></lan>
        <opt1><if>vlan0.123</if></opt1>
      </interfaces>
      <cert><prv>never-publish</prv></cert>
    </opnsense>
    """

    assert {:ok, tree} = Config.parse("\uFEFF" <> xml)

    assert Config.summary(tree) == %{
             hostname: "OPNsense",
             domain: "internal",
             interfaces: [
               %{id: "wan", device: "mismatch1", enabled: true},
               %{id: "lan", device: "mismatch0", enabled: true},
               %{id: "opt1", device: "vlan0.123", enabled: false}
             ],
             sections: 3
           }

    refute inspect(tree) =~ "never-publish"
    refute inspect(Config.select(tree, ~w(system user password))) =~ "never-publish"
  end

  test "repeated rules, UUIDs, empty leaves, mixed CDATA and case-sensitive plugin paths" do
    xml = """
    <opnsense>
      <filter/>
      <OPNsense>
        <Firewall version="1.1.0">
          <Filter><rules>
            <rule uuid="a55ddecf-f558-4e91-b306-c6b59e4907a3">
              <description>pré &amp; <![CDATA[<local> 内网]]> &#x2b; one</description>
              <source_port/>
            </rule>
            <!-- The next rule intentionally lacks source_port. -->
            <rule><description>two</description></rule>
          </rules></Filter>
        </Firewall>
      </OPNsense>
    </opnsense>
    """

    assert {:ok, tree} = Config.parse(xml)
    assert [firewall] = Config.select(tree, ~w(OPNsense Firewall))
    assert "1.1.0" == Config.attribute(firewall, "version")
    assert [] == Config.select(tree, ~w(opnsense Firewall))
    assert [one, two] = Config.select(firewall, ~w(Filter rules rule))
    assert Config.attribute(one, "uuid") == "a55ddecf-f558-4e91-b306-c6b59e4907a3"
    assert Config.attribute(two, "uuid") == nil
    assert [port] = Config.select(one, ~w(source_port))
    assert Config.text(port) == ""
    assert Config.select(two, ~w(source_port)) == []
    assert Config.text(one) == nil

    assert tree
           |> Config.select(~w(OPNsense Firewall Filter rules rule description))
           |> Enum.map(&Config.text/1) == ["pré & <local> 内网 + one", "two"]
  end

  test "ambiguous, nested, oversized and control-bearing fields stay out of the summary" do
    long = String.duplicate("a", 65)

    xml = """
    <opnsense>
      <system>
        <hostname>host1</hostname><hostname>host2</hostname>
        <domain>abc&#10;test</domain>
      </system>
      <interfaces>
        <wan><if><key>eth0</key></if></wan>
        <lan><if>#{long}</if></lan>
        <#{long}><if>ignored</if></#{long}>
      </interfaces>
    </opnsense>
    """

    assert {:ok, tree} = Config.parse(xml)

    assert %{
             domain: nil,
             hostname: nil,
             interfaces: [%{id: "wan", device: nil}, %{id: "lan", device: nil}]
           } =
             Config.summary(tree)
  end

  test "unrecognized element and attribute names remain binaries" do
    key = "plugin_" <> Base.encode16(:crypto.strong_rand_bytes(12))
    attr = "id_" <> key
    assert {:ok, tree} = Config.parse(~s(<opnsense><#{key} #{attr}="ok"/></opnsense>))
    assert [node] = Config.select(tree, [key])
    assert Config.attribute(node, attr) == "ok"

    for name <- [key, attr],
        do: assert_raise(ArgumentError, fn -> String.to_existing_atom(name) end)
  end

  test "rejects malformed documents, extra roots, alternate encodings and namespace confusion" do
    for bad <- [
          "",
          "<OPNsense/>",
          "<opnsense><secret></opnsense>",
          "<opnsense/>\n<opnsense/>",
          "<opnsense/>trailing",
          "<opnsense>&unknown;</opnsense>",
          "<opnsense>\xFF</opnsense>",
          "<opnsense>\0</opnsense>",
          ~s(<?xml version="1.0" encoding="ISO-8859-1"?><opnsense/>),
          ~s(<opnsense xmlns="unknown"/>),
          "<opnsense><p:system/></opnsense>",
          ~s(<opnsense><a id="one" id="two"/></opnsense>)
        ] do
      assert Config.parse(bad) == {:error, :invalid_config}
    end
  end

  test "rejects DTDs, internal and external entities, and processing instructions" do
    for bad <- [
          "<!DOCTYPE opnsense><opnsense/>",
          ~s(<!DOCTYPE opnsense SYSTEM "file:///missing"><opnsense/>),
          ~s(<!DOCTYPE opnsense [<!ENTITY a "one">]><opnsense>&a;</opnsense>),
          ~s(<!DOCTYPE opnsense [<!ENTITY a SYSTEM "file:///missing">]><opnsense>&a;</opnsense>),
          ~s(<?xml-stylesheet href="file:///missing"?><opnsense/>)
        ] do
      assert Config.parse(bad) == {:error, :invalid_config}
    end
  end

  test "a parser heap limit returns a sanitized error without killing the caller or leaking a reply" do
    xml = "<opnsense><password>" <> String.duplicate("PRIVATE", 4096) <> "</password></opnsense>"

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, :too_large} = Config.parse_bounded(xml, 8_192, 5_000)
      end)

    refute log =~ "PRIVATE"
    refute_received {:DOWN, _, :process, _, _}
    refute_received {_, {:ok, %Config{}}}
    assert {:ok, %Config{}} = Config.parse(xml)
  end

  test "the parser deadline is independent of the heap and can only be tightened" do
    xml = "<opnsense>" <> String.duplicate("<a/>", 25_000) <> "</opnsense>"
    assert {:error, :too_large} = Config.parse_bounded(xml, 8_388_608, 1)
    assert {:error, :invalid_config} = Config.parse_bounded(xml, 8_388_609, 1)
    assert {:ok, %Config{}} = Config.parse(xml)
  end

  test "bounds source bytes, nesting and element count independently" do
    assert Config.parse(String.duplicate(" ", Config.max_bytes() + 1)) == {:error, :too_large}
    nested = String.duplicate("<a>", 64) <> String.duplicate("</a>", 64)
    assert Config.parse("<opnsense>#{nested}</opnsense>") == {:error, :too_large}
    wide = String.duplicate("<a/>", 100_000)
    assert Config.parse("<opnsense>#{wide}</opnsense>") == {:error, :too_large}
  end
end
