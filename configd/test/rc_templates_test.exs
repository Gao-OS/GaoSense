defmodule GaoSense.Configd.RcTemplatesTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{Catalog, Config, Executor, Import, RcTemplates, Templates}

  @moduletag :tmp_dir
  @xml """
  <opnsense>
    <interfaces><lan><if>igb1</if></lan><wan><if>igb0</if></wan></interfaces>
    <OPNsense>
      <Hostwatch><general><enabled>1</enabled><interface>lan,missing,wan</interface>
        <expire4_interval>3600</expire4_interval><promisc>0</promisc></general></Hostwatch>
      <IDS><general><enabled>1</enabled><mode>pcap</mode>
        <verbosity>vv</verbosity><interfaces>wan,lan</interfaces></general></IDS>
    </OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)

    File.write!(Path.join(dir, "actions_template.conf"), """
    [reload]
    command:template.reload
    parameters:%s
    type:inline
    config:/conf/config.xml
    root_dir:/
    [cleanup]
    command:template.cleanup
    parameters:%s
    type:inline
    root_dir:/
    """)

    %{path: Path.join(dir, "compatibility.json")}
  end

  test "a validated import stages and removes both private targets as a group", %{
    tmp_dir: dir,
    path: path
  } do
    assert {:ok, projection} = Import.publish(@xml, dir, path)
    assert {:ok, ^projection} = Import.load(path)
    group = ["OPNsense.Hostdiscovery,OPNsense/IDS"]

    assert {:ok, %{value: %{outputs: [watch, ids]}}} =
             Executor.invoke(path, "template.reload", group)

    assert watch.content =~ ~s(hostwatch_interfaces="igb1 igb0")
    assert watch.content =~ "-E '3600'"
    assert ids.content =~ ~s(suricata_interface="igb0 igb1")
    assert ids.content =~ " -vv"
    assert watch.file == "rc.hostdiscovery.preview"
    assert ids.file == "rc.ids.preview"
    assert {:ok, %{value: %{outputs: removed}}} = Executor.invoke(path, "template.cleanup", group)
    assert Enum.all?(removed, & &1.removed)
    refute File.exists?(Path.join(dir, watch.file))
    refute File.exists?(Path.join(dir, ids.file))

    [1, data] = JSON.decode!(File.read!(path))

    for {field, value} <- [
          {"interfaces", ["igb2"]},
          {"interfaces", ["unsafe$"]},
          {"verbosity", "v;other"},
          {"listeners", 17},
          {"extra", true}
        ] do
      changed = put_in(data, ["config", "rc_options", "suricata", field], value)
      assert {:error, :invalid_import} = Catalog.decode(changed)
    end

    old = update_in(data, ["config"], &Map.delete(&1, "rc_options"))
    assert {:ok, %{config: config}} = Catalog.decode(old)
    assert {:error, :unavailable} = Templates.invoke("template.reload", group, config, dir)
    assert {:ok, _} = Templates.invoke("template.reload", ["OPNsense.Monit"], config, dir)
  end

  test "the root bundle alone can use Hostwatch exclusions and direct interface names", %{
    tmp_dir: dir,
    path: path
  } do
    xml =
      @xml
      |> String.replace(
        "<promisc>0",
        "<skip_nets>192.0.2.0/24,2001:db8::/48</skip_nets><promisc>0"
      )
      |> String.replace("wan,lan", "wan,igb2")

    assert {:ok, %{config: %{rc_options: %{"hostwatch" => nil, "suricata" => nil}}}} =
             Import.publish(xml, dir, path)

    refute String.contains?(File.read!(path), ["192.0.2.0", "2001:db8", "igb2"])
    assert {:error, :unavailable} = Executor.invoke(path, "template.reload", ["OPNsense.*"])
    refute File.exists?(Path.join(dir, "rc.monit.preview"))
    assert {:ok, tree} = Config.parse(xml)
    files = Map.new(Templates.bundle(tree, true), fn [name, bytes] -> {name, bytes} end)
    assert files["hostwatch"] =~ ~s(hostwatch_skip_nets="192.0.2.0/24 2001:db8::/48")
    assert files["suricata"] =~ ~s(suricata_interface="igb0 igb2")
    assert files["suricata"] =~ "rc_supervise -S USR2"
  end

  test "invalid variable options cannot enter rc files", %{tmp_dir: dir} do
    for {field, replacement} <- [
          {"3600", "3599"},
          {"3600", "$(unsafe)"},
          {">vv<", ">vv;unsafe<"},
          {">igb1<", ">igb1$<"},
          {"<mode>pcap</mode>", "<mode>divert</mode><divert_listeners>17</divert_listeners>"},
          {"<promisc>0", "<skip_nets>2001:db8::/999</skip_nets><promisc>0"}
        ] do
      assert {:ok, tree} = Config.parse(String.replace(@xml, field, replacement))
      config = %{templates: Templates.inputs(tree), rc_options: RcTemplates.inputs(tree)}

      assert {:error, :unavailable} =
               Templates.invoke("template.reload", ["OPNsense.*"], config, dir)

      assert_raise MatchError, fn -> Templates.bundle(tree, false) end
    end

    assert File.ls!(dir) == ["actions_template.conf"]
  end
end
