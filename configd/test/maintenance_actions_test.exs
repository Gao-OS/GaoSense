defmodule GaoSense.Configd.MaintenanceActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    CatalogRead,
    EditControl,
    Filter,
    Import,
    MaintenanceRegistry,
    OperatorProbe,
    Protocol,
    Services
  }

  @moduletag :tmp_dir
  @package_plan %{
    api_version: "2",
    connection: "ok",
    repository: "ok",
    last_check: "Tue Dec 29 12:01:00 UTC 2026",
    needs_reboot: "1",
    upgrade_needs_reboot: "1",
    upgrade_major_version: "27.1",
    upgrade_major_message: "private",
    new_packages: [],
    downgrade_packages: [],
    reinstall_packages: [],
    remove_packages: [%{name: "orphan", version: "0.9"}],
    upgrade_packages: [
      %{name: "core", current_version: "1", new_version: "2", repository: "private"}
    ],
    upgrade_sets: [%{name: "kernel", current_version: "26.7", new_version: "27.1"}]
  }
  @xml """
  <opnsense><OPNsense>
    <wireguard>
      <general><enabled>1</enabled></general>
      <client><clients><client uuid="22bdc2c9-195b-460a-8213-bee40b418802"><enabled>1</enabled></client></clients></client>
      <server><servers><server>
        <instance>1</instance><port>51820</port><privkey>private</privkey>
        <peers>22bdc2c9-195b-460a-8213-bee40b418802,339c2fc0-31b1-44c5-af4a-d096897dfc8d</peers>
      </server></servers></server>
    </wireguard>
    <OpenVPN><Instances>
      <Instance><vpnid>2</vpnid><port>1194</port><role>client</role><remote>private</remote></Instance>
      <Instance><vpnid>3</vpnid><enabled>0</enabled></Instance>
    </Instances></OpenVPN>
  </OPNsense></opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, _, _, fields} <- MaintenanceRegistry.definitions() do
      [topic, section] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {key, value} -> "#{key}:#{value}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{section}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "all 30 additions reject command, permission, argument and source drift before access", %{
    tmp_dir: dir,
    defs: defs
  } do
    assert map_size(defs) == 30
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish("<opnsense/>", dir, path)
    no_probe = fn _ -> flunk("unexpected probe") end

    for {name, row} <- defs do
      cached = name in ~w(firmware.check firmware.connection firmware.probe)
      assert Actions.mode(name, row) == if(cached, do: :native, else: :local)
      assert Actions.mode(name, %{row | source: "actions_other.conf"}) == :catalog

      for field <- ~w(parameters command allowed_groups errors type extra cache_ttl) do
        changed = %{row | options: Map.put(row.options, field, "altered")}
        assert Actions.mode(name, changed) == :catalog
        assert {:error, :denied} = Filter.invoke(name, [], Map.put(defs, name, changed), no_probe)
      end

      {args, code} = if cached, do: {["apply"], "invalid_parameters"}, else: {[], "local_only"}

      assert [1, "error", ^code] =
               Protocol.handle(JSON.encode!([1, "compat.invoke", name, args]), path)
               |> JSON.decode!()

      for arg <- ["--help", "../x", "x\n", "a;b", String.duplicate("a", 258)] do
        assert {:error, reason} = Filter.invoke(name, [arg], defs, no_probe)
        assert reason in [:denied, :invalid_parameters]
      end
    end
  end

  test "two stock route arguments do not make altered or hybrid definitions executable" do
    name = "interface.route.del"

    raw = """
    [route.del]
    command: /usr/local/opnsense/scripts/routes/del_route.py
    parameters: --destination %s --gateway %s
    type: script_output
    """

    {:ok, %{^name => row} = defs} = Actions.parse("actions_interface.conf", raw)
    assert :local = Actions.mode(name, row)
    assert [summary] = Actions.summary(defs)
    assert ActionRegistry.valid?(summary)
    refute ActionRegistry.valid?(%{summary | support: "partial"})
    refute ActionRegistry.valid?(%{summary | type: "stream_output"})
    refute ActionRegistry.valid?(%{summary | parameterized: false})

    for opts <- [
          Map.put(row.options, "allowed_groups", "wheel,wwwonly"),
          %{row.options | "type" => "script"},
          %{row.options | "parameters" => "--family %s --destination %s --gateway %s"}
        ] do
      assert :catalog = Actions.mode(name, %{row | options: opts})
    end

    assert :catalog = Actions.mode(name, %{row | source: "actions_interface.user.conf"})
  end

  test "26.7 non-MVC query projects only legacy XML without evaluating plugins" do
    name = "filter.list.non_mvc_rules"

    {:ok, defs} =
      Actions.parse("actions_filter.conf", """
      [list.non_mvc_rules]
      command:/usr/local/opnsense/scripts/filter/list_non_mvc_rules.php
      type:script_output
      cache_ttl:60
      """)

    probe = fn :xml ->
      "<opnsense><filter><rule><type>pass</type><descr>private</descr></rule></filter></opnsense>"
    end

    assert {:ok, %{scope: :legacy_xml, rules: [%{action: "pass"}]}} =
             Filter.invoke(name, [], defs, probe)

    changed = put_in(defs, [name, Access.key!(:options), "cache_ttl"], "61")
    assert {:error, :denied} = Filter.invoke(name, [], changed, probe)
  end

  test "the five installed service operations are denied by default", %{tmp_dir: dir} do
    for {name, :local, :operator_service, _} <- MaintenanceRegistry.definitions() do
      [id, verb] = String.split(name, ".")
      fail = fn _ -> flunk("unexpected execution") end
      request = JSON.encode!([1, "operator", ["service", id, verb]])

      if name in GaoSense.Configd.ActionRegistry.web_grants() do
        reject = fn ["service", ^id, ^verb] -> {:error, :denied} end

        assert [1, "error", "denied"] =
                 EditControl.handle(request, fn _ -> true end, reject, fail) |> JSON.decode!()
      else
        assert [1, "error", "invalid_request"] =
                 EditControl.handle(request, fn _ -> true end, fail, fail) |> JSON.decode!()
      end

      deny = fn _, _ -> flunk("unexpected resolution") end
      assert {:error, :denied} = Services.manage(id, verb, dir, nil, :web, deny, deny)
      status = if verb == "stop", do: {:ok, 1, "not running"}, else: {:ok, 0, "OK"}

      assert {:ok, %{operation: ^verb}} =
               Services.manage(
                 id,
                 verb,
                 dir,
                 nil,
                 :local,
                 fn ^id, ^verb -> {:ok, :fixed, verb} end,
                 fn
                   :fixed, ^verb -> {:ok, 0, ""}
                   :fixed, "status" -> status
                 end
               )
    end
  end

  test "IPsec restart will not issue start unless the original instance is stopped" do
    call = fn "/usr/local/etc/rc.d/strongswan", [verb], _, status ->
      send(self(), verb)
      if status, do: {:ok, 1, "not running"}, else: {:ok, 0, ""}
    end

    assert {:ok, 0, _} = Services.ipsec("restart", call)
    assert_received "onestop"
    assert_received "onestatus"
    assert_received "onestart"

    assert :error =
             Services.ipsec("restart", fn _, [verb], _, _ ->
               refute verb == "onestart"
               {:ok, 0, ""}
             end)
  end

  defp read(:upgrade_plan), do: JSON.encode!(@package_plan)

  defp read(:packages),
    do: "core 1 opnsense/core 1 0\npkg 2 ports/pkg 0 0\nos-test 3 opnsense/test 0 0\n"

  defp read({:remote_packages, name}), do: "#{name} 3 opnsense/test\n"
  defp read({:annotations, name}), do: "#{name} product_tier 2\n"
  defp read({:pkg_info, name}), do: "#{name} 3 A package\n"
  defp read(:versions), do: ["os-test"]
  defp read(:reports), do: ["igb0-traffic"]
  defp read(:resolvers), do: "nameserver 192.0.2.1\nsearch private"
  defp read(:pools_zfs), do: "zroot\tONLINE\t100000\t50000\nbackup\tDEGRADED\t9000\t50\n"
  defp read(:rootfs), do: "Filesystem Type\nzroot/ROOT/default zfs\n"

  defp read(:boot_environments),
    do: "default\tNR\t/\t3G\t2026-01-01 00:00\nold\t-\t-\t1G\t2025-01-01 01:10\n"

  defp read(:xml), do: @xml
  defp read(:devices), do: %{"wg1" => [], "ovpns3" => []}

  defp read(:arp_cache),
    do:
      ~s({"arp":{"arp-cache":[{"ip-address":"192.0.2.8","interface":"em0","mac-address":"02:00:00:00:00:01"},{"ip-address":"192.0.2.1","interface":"em0","mac-address":"02:00:00:00:00:01","permanent":true}]}})

  defp read(~w(-v -s info)),
    do:
      "Status: Enabled\nHostid: 0xabf0abcd\nState Table\n current entries 23\nSource Tracking Table\n current entries 7\n"

  defp read(~w(-vv -s Tables)), do: "-pa----\ttest\n\tAddresses: 5\n"

  defp read(~w(-vv -s states)),
    do: """
    all tcp 192.0.2.7:1234 -> 198.51.100.10:443 ESTABLISHED:ESTABLISHED
       age 00:00:30, expires in 00:01:00, 1:2 pkts, 20:30 bytes, rule 1
       id: 123456789abcdef0 creatorid: abcdef12
    """

  defp run(defs, name, args \\ []) do
    assert {:ok, out} = Filter.invoke(name, args, defs, &read/1)
    refute JSON.encode!(out) =~ "private"
    out
  end

  test "firmware cache reports include the source and detect stale or locked packages", %{defs: d} do
    assert %{source: :cache, connection: "ok"} = run(d, "firmware.connection")
    assert %{reboot: true, counts: %{"upgrade_packages" => 1}} = run(d, "firmware.check")

    assert %{checked: 2, conflicts: [%{blocker: :locked}, %{blocker: :inventory_changed}]} =
             run(d, "firmware.probe")

    assert %{preview: true, changes: [%{target: "2"}, %{target: nil}]} = run(d, "firmware.update")

    assert %{preview: true, target: "27.1", sets: [%{name: "kernel"}]} =
             run(d, "firmware.upgrade")

    assert %{blocker: :already_installed} = run(d, "firmware.install", ["os-test"])
    assert %{blocker: nil} = run(d, "firmware.reinstall", ["os-test"])
    assert %{blocker: :protected_package} = run(d, "firmware.remove", ["pkg"])
    assert %{blocker: :locked} = run(d, "firmware.lock", ["core"])
    assert %{blocker: :already_unlocked} = run(d, "firmware.unlock", ["pkg"])

    assert {:error, :unavailable} =
             Filter.invoke("firmware.update", [], d, fn :upgrade_plan ->
               JSON.encode!(%{@package_plan | repository: "error"})
             end)
  end

  test "boot environment and pool preflights reject active, missing or occupied targets", %{
    defs: d
  } do
    assert %{free_bytes: 50000, blocker: nil} = run(d, "zfs.trim", ["zroot"])
    assert %{blocker: :pool_not_online} = run(d, "zfs.scrub", ["backup"])
    assert %{blocker: :active} = run(d, "zfs.snapshot.destroy", ["default"])
    assert %{blocker: :source_missing} = run(d, "zfs.snapshot.rename", ["missing:new"])
    assert %{blocker: :target_exists} = run(d, "zfs.snapshot.clone", ["old:default"])
    assert %{source: "default", blocker: nil} = run(d, "zfs.snapshot.create", ["before"])
    assert %{blocker: :already_selected} = run(d, "zfs.snapshot.activate", ["default"])
    assert {:error, :unavailable} = Filter.invoke("zfs.scrub", ["missing"], d, &read/1)
  end

  test "PF and ARP preflights count exact matches without disclosing flow endpoints", %{defs: d} do
    assert %{affected: 7} = run(d, "filter.flush.sources")
    assert %{affected: 23} = run(d, "filter.flush.states")
    assert %{addresses: 5} = run(d, "filter.kill.table", ["test"])
    assert %{present: false} = run(d, "filter.kill.table", ["deleted"])

    assert %{affected: 1, matches: [%{bytes: 50}]} =
             impact = run(d, "filter.kill.state", ["123456789abcdef0/abcdef12"])

    refute JSON.encode!(impact) =~ "192.0.2."
    assert %{affected: 0} = run(d, "filter.kill.state", ["123456789abcdef0/abcdefff"])

    assert %{dynamic_by_interface: %{"em0" => 1}, permanent: 1} =
             arp = run(d, "interface.flush.arp")

    refute JSON.encode!(arp) =~ "02:00:00:00:00:01"
    assert %{dynamic: 0, permanent: 1} = run(d, "interface.remove.arp", ["192.0.2.1"])

    assert {:error, :invalid_parameters} =
             Filter.invoke("interface.remove.arp", ["::1"], d, &read/1)
  end

  test "VPN plans find missing peer references and preserve unowned interfaces", %{defs: d} do
    assert %{steps: [%{device: "wg1", peers: 2, unavailable_peers: 1, operation: :configure}]} =
             run(d, "wireguard.configure")

    assert %{
             steps: [
               %{device: "ovpnc2", operation: :create},
               %{device: "ovpns3", operation: :review_disabled}
             ]
           } = run(d, "openvpn.configure")
  end

  test "public queries use only validated, offline package selectors and normalized fields" do
    assert {:ok, [%{topic: "traffic"}]} = CatalogRead.invoke("health.list", [], &read/1)
    assert {:ok, ["192.0.2.1"]} = CatalogRead.invoke("system.list.nameservers", [], &read/1)
    assert {:ok, %{installed: true}} = CatalogRead.invoke("firmware.plugin", ["os-test"], &read/1)

    assert {:ok, %{packages: [%{version: "3"}]}} =
             CatalogRead.invoke("firmware.remote", ["os-test"], &read/1)

    assert {:ok, [%{tier: 2}]} = CatalogRead.invoke("firmware.tiers", ["os-test"], &read/1)

    assert {:ok, [%{summary: "A package"}]} =
             CatalogRead.invoke("firmware.details", ["os-test"], &read/1)

    for name <- ~w(firmware.remote firmware.tiers firmware.details firmware.plugin) do
      assert {:error, :invalid_parameters} =
               CatalogRead.invoke(name, ["-U"], fn _ -> flunk("probe") end)
    end

    assert ["/usr/local/sbin/pkg", "rquery", "-U", "%n %v %o", "os-test"] =
             OperatorProbe.read({:remote_packages, "os-test"}, & &1, nil)
  end
end
