defmodule GaoSense.Configd.ImpactReviewTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{Actions, Filter, ImpactReviewRegistry, Import, Protocol}

  @moduletag :tmp_dir
  @xml """
  <opnsense>
    <system>
      <user><scope>automation</scope><name>private</name></user>
      <authserver><type>ldap</type><ldap_sync_create_local_users>1</ldap_sync_create_local_users></authserver>
    </system>
    <interfaces><wan><if>pppoe0</if></wan></interfaces>
    <ppps><ppp><if>pppoe0</if><ports>igb0</ports><password>private</password></ppp></ppps>
    <hasync><disconnectppps>1</disconnectppps><synchronizetoip>private</synchronizetoip><syncitems>users,groups</syncitems></hasync>
    <dnsmasq><enable>1</enable><dhcp_ranges><domain>private</domain></dhcp_ranges></dnsmasq>
    <OPNsense><Kea><dhcp6><general><enabled>1</enabled></general>
      <subnets><subnet6><subnet>private</subnet></subnet6></subnets>
    </dhcp6></Kea></OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, :local, :impact_review, opts} <- ImpactReviewRegistry.definitions() do
      [topic, section] = String.split(name, ".", parts: 2)
      fields = Enum.map_join(opts, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{section}]\n#{fields}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "all new previews require an exact definition and refuse socket calls", ctx do
    path = Path.join(ctx.tmp_dir, "import.json")
    assert {:ok, _} = Import.publish(@xml, ctx.tmp_dir, path)
    assert map_size(ctx.defs) == 15
    no_access = fn _ -> flunk("unexpected access") end

    for {name, row} <- ctx.defs do
      assert :local = Actions.mode(name, row)

      assert [1, "error", "local_only"] =
               Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
               |> JSON.decode!()

      assert {:error, :invalid_parameters} =
               Filter.invoke(name, ["../apply"], ctx.defs, no_access)

      for key <- ~w(command allowed_groups parameters environment type) do
        changed = %{row | options: Map.put(row.options, key, "changed")}
        assert :catalog = Actions.mode(name, changed)

        assert {:error, :denied} =
                 Filter.invoke(name, [], %{ctx.defs | name => changed}, no_access)
      end
    end
  end

  test "review provider and change hooks without reading credentials or calling them", ctx do
    assert %{automation_accounts: 1, sync_sources: 1, deletions: :unknown} =
             check(ctx, "auth.ldap.cleanup")

    assert %{kea: %{"dhcp6" => %{subnets: 1, enabled: true}}, ranges: 1} =
             check(ctx, "plugins.configure.dhcp")

    assert %{unbound: false, dnsmasq: true} = check(ctx, "plugins.configure.dns")
    assert %{carp_check: true, missing: 0} = check(ctx, "interface.ppp.configure", ["wan"])
    assert %{bound: false} = check(ctx, "interface.ppp.configure", ["lan"])
    assert %{pending: true, reload_pf: true} = check(ctx, "interface.legacy.apply")
    assert %{remove_error_marker: false} = check(ctx, "system.dismiss.status", ["firewall"])

    assert %{hooks: 3, backup_candidates: 1, newest: 52} =
             check(ctx, "system.event.config_changed")

    assert %{sections: 2, target_configured: true} = check(ctx, "system.ha.exec", ["exec_sync"])

    assert %{maximum_delay: 600, provider_candidates: 2} =
             check(ctx, "system.remote.backup", ["600"])
  end

  test "session impacts have bounded selection and no identifiers", ctx do
    assert %{matching_children: 1, installed: 1} = check(ctx, "ipsec.saddelete", ["7"])
    assert %{policies: 1, ipsec: 1} = check(ctx, "ipsec.spddelete", ["out"])
    assert %{connected: 1} = check(ctx, "openvpn.kill", ["server1"])
    assert %{blocker: :already_active} = check(ctx, "captiveportal.allow", ["3,2001:0db8::1"])
    assert %{matching: 1} = check(ctx, "captiveportal.disconnect", ["3,2001:db8::1"])

    assert %{blocker: :not_active} =
             check(ctx, "captiveportal.set.session_restrictions", ["3,2001:db8::3"])

    for arg <- ~w(3,hostname -1,::1 001,::1 3,::1,extra) do
      assert {:error, :invalid_parameters} =
               Filter.invoke("captiveportal.allow", [arg], ctx.defs, fn _ -> flunk() end)
    end
  end

  defp check(ctx, name, args \\ []) do
    assert {:ok, %{action: ^name, preview: true} = result} =
             Filter.invoke(name, args, ctx.defs, &read/1)

    refute String.contains?(JSON.encode!(result), ["private", "2001:db8"])
    result
  end

  defp read(:xml), do: @xml
  defp read(:devices), do: %{"igb0" => []}
  defp read({:review, :legacy}), do: 54
  defp read({:review, :firewall}), do: nil
  defp read({:review, :backups}), do: 2

  defp read({:retention, :backups}),
    do: [%{name: "config-1.1234.xml", modified: 52}, %{name: "private"}]

  defp read({:retention, :event}), do: []
  defp read({:transition, :config}), do: 3
  defp read(:sas), do: "  private: #7, reqid 12, INSTALLED, TUNNEL, ESP:private\n"
  defp read(:policies), do: "private private any\n  out ipsec\n"
  defp read({:reporting, :vpn}), do: [{"server1", "HEADER\tCLIENT_LIST\nCLIENT_LIST\tprivate\n"}]

  defp read({:reporting, {:table, :clients}}),
    do: ~s([{"zone":3,"address":"2001:db8::1","started":2,"user":"private"}])
end
