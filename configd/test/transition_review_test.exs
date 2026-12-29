defmodule GaoSense.Configd.TransitionReviewTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Actions, Executor, Filter, Import, TransitionRegistry}
  @moduletag :tmp_dir
  @id "19e8b8dc-e43a-4df2-9e67-efae7d9926d3"
  @key Base.encode64(<<0::256>>)
  @xml """
  <opnsense>
    <system><hostname>router</hostname><webgui><protocol>https</protocol><port>1234</port><interfaces>lan,wan</interfaces></webgui>
    <user><password>private</password></user></system>
    <interfaces><wan><if>em0</if><enable/></wan><lan><if>em1</if><enable/></lan></interfaces>
    <virtualip><vip><interface>wan</interface><vhid>7</vhid><mode>carp</mode></vip></virtualip>
    <hasync><synchronizetoip>private</synchronizetoip><syncitems>users,staticroutes,private</syncitems></hasync>
    <staticroutes><route><gateway>WAN</gateway></route><route><gateway>WAN</gateway><nosync/></route></staticroutes>
    <OPNsense>
      <Gateways><gateway_item><name>WAN</name></gateway_item></Gateways>
      <wireguard><general><enabled>1</enabled></general>
        <server><servers><server><instance>3</instance><peers>#{@id}</peers></server></servers></server>
        <client><clients><client uuid="#{@id}"><pubkey>#{@key}</pubkey><serveraddress>private</serveraddress></client></clients></client>
      </wireguard>
    </OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, :local, :transition, fields} <- TransitionRegistry.definitions() do
      [topic, action] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{action}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "exact signatures are CLI-only and invalid selectors never probe", %{
    tmp_dir: dir,
    defs: defs
  } do
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish(@xml, dir, path)
    assert map_size(defs) == 15
    no_probe = fn _ -> flunk("unexpected probe") end

    for {name, row} <- defs do
      assert :local == Actions.mode(name, row)
      assert {:error, :local_only} = Executor.invoke(path, name, [])
      assert {:error, :invalid_parameters} = Filter.invoke(name, ["../bad"], defs, no_probe)

      for field <- ~w(command parameters type allowed_groups) do
        changed = %{row | options: Map.put(row.options, field, "changed")}
        assert :catalog == Actions.mode(name, changed)
        assert {:error, :denied} = Filter.invoke(name, [], %{name => changed}, no_probe)
      end
    end

    for {name, arg} <- [
          {"webgui.restart", "301"},
          {"interface.carp", "256@em0:MASTER"},
          {"interface.routes.alarm", "WAN,WAN"},
          {"unbound.dnsblquick", @id <> ":allow:.*"}
        ] do
      assert {:error, :invalid_parameters} = Filter.invoke(name, [arg], defs, no_probe)
    end
  end

  test "read only the selected sources, calculate impact and remove private fields", %{defs: defs} do
    read = fn
      :xml ->
        @xml

      {:transition, :repos} ->
        3

      {:transition, :checks} ->
        5

      {:transition, :carp} ->
        2

      {:transition, :cache} ->
        1234

      {:unbound, "dump_cache"} ->
        "private. 10 IN A 192.0.2.2\n"

      :carp_counters ->
        "net.inet.carp.allow: 1\nnet.inet.carp.demotion: 1048581\n"

      :devices ->
        %{"em1" => []}

      :dpingers ->
        ["WAN"]

      {:dpinger, "WAN"} ->
        "WAN 10 2 100"

      :connections ->
        "branch: IKEv2, private\n  private: TUNNEL, private\nother: IKEv2, private\n  other: TUNNEL, private\n"

      :sas ->
        "branch: #10, ESTABLISHED, IKEv2, private\n"

      :handshakes ->
        "wg3\t#{@key}\t0"

      :dnsbl ->
        JSON.encode!(%{config: %{@id => %{passlist: "private|example.com"}}, data: %{}})
    end

    preview = fn name, args ->
      assert {:ok, %{preview: true, action: ^name} = value} =
               Filter.invoke(name, args, defs, read)

      refute String.contains?(JSON.encode!(value), ["private", @key])
      value
    end

    assert %{checks: 5, delta_if_healthy: -1_048_576} =
             preview.("interface.update.carp.service_status", [])

    assert %{carp_vips: 1, hooks: 2} = preview.("interface.carp", ["7@em0:MASTER"])

    assert %{enter_maintenance: true, demotion: 240} =
             preview.("interface.carp_set_status", ["maintenance"])

    assert %{allow: false, virtual_ips: 1} = preview.("interface.carp_set_status", ["disable"])
    assert %{assigned: 2, missing: 1} = preview.("interface.invoke.registration", [])

    assert %{configured: 1, direct_routes: 2, observed: %{down: 1}} =
             preview.("interface.routes.alarm", ["WAN"])

    assert %{require_master: false, selected_static_routes: 1, other_sections: 1} =
             preview.("filter.sync", [])

    assert %{require_master: true, restart_services: true} =
             preview.("system.ha_reconfigure_backup", [])

    assert %{repository_scripts: 3, users: 1, convert_config: true} =
             preview.("firmware.configure", [])

    assert %{repository_scripts: 3, convert_config: false} = preview.("firmware.reload", [])
    assert %{connections: 1, children_to_initiate: 1} = preview.("ipsec.connect", ["branch"])

    assert %{matching_ike_sas: 1, terminate_by_name: true} =
             preview.("ipsec.disconnect", ["branch"])

    assert %{stale_or_missing: 1, endpoint_bindings: 1} = preview.("wireguard.renew", [])

    assert %{regenerate_certificate: true, port: 1234, binding_count: 2} =
             preview.("webgui.restart", ["renew"])

    assert %{records: 1, replaces_archive: true} = preview.("unbound.cache", ["dump"])

    assert %{add_custom_entry: true, remove_literal: true} =
             preview.("unbound.dnsblquick", [@id <> ":block:example.com"])

    assert %{add_literal: false} = preview.("unbound.dnsblquick", [@id <> ":allow:example.com"])
  end
end
