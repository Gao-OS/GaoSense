defmodule GaoSense.Configd.MaintenanceReviewTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    Filter,
    Import,
    Protocol,
    ReviewRegistry,
    Services
  }

  @moduletag :tmp_dir
  @xml """
  <opnsense>
    <system><firmware><plugins>os-removed,os-kept</plugins></firmware></system>
    <ca><refid>known</refid></ca>
    <crl><caref>missing</caref><cert><crt>private</crt></cert></crl>
    <crl><caref>known</caref><method>existing</method></crl>
    <OPNsense>
      <Syslog><general><maxpreserve>1</maxpreserve><maxfilesize>1</maxfilesize></general></Syslog>
      <cron><jobs>
        <job><command>firmware poll</command></job>
        <job><command>firmware poll</command><enabled>0</enabled></job>
        <job><command>firmware changelog cron</command><enabled>1</enabled></job>
      </jobs></cron>
    </OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, :local, :review, options} <- ReviewRegistry.definitions() do
      %{source: file} = ActionRegistry.lookup(name)
      [_, section] = String.split(name, ".", parts: 2)

      fields =
        Enum.map_join(options, "\n", fn {k, v} -> k <> ":" <> String.replace(v, "\n", "\n\t") end)

      File.write!(Path.join(dir, file), "[#{section}]\n#{fields}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "all 15 operators require exact metadata, stay local and reject arguments before probes",
       ctx do
    assert map_size(ctx.defs) == 15
    path = Path.join(ctx.tmp_dir, "compatibility.json")
    assert {:ok, _} = Import.publish(@xml, ctx.tmp_dir, path)

    for {name, row} <- ctx.defs do
      assert :local = Actions.mode(name, row)
      refute Services.authorized?(name, row)
      assert :catalog = Actions.mode(name, %{row | source: "actions_plugin.conf"})

      for k <- ~w(command parameters type errors allowed_groups cache_ttl) do
        changed = %{row | options: Map.put(row.options, k, "changed")}
        assert :catalog = Actions.mode(name, changed)
      end

      for args <- [["apply"], ["../log"], ["-f"], ["x\n"], ["system", "filter"]] do
        assert {:error, :invalid_parameters} =
                 Filter.invoke(name, args, ctx.defs, fn _ -> flunk("unexpected probe") end)
      end

      payload = JSON.encode!([1, "compat.invoke", name, []])
      assert [1, "error", "local_only"] = Protocol.handle(payload, path) |> JSON.decode!()
    end
  end

  test "compare configured, installed and locally indexed sets without running pkg install",
       ctx do
    assert %{register: ["os-added"], unregister: ["os-removed"]} = run(ctx, "firmware.resync")
    assert %{core_matches: true, install: ["os-removed"]} = run(ctx, "firmware.sync")

    assert %{core_matches: false, install: []} =
             run(ctx, "firmware.sync", [], fn
               :remote_packages -> "opnsense 26.7.9 core\nos-removed 1 ports/x\n"
               x -> probe(x)
             end)

    assert %{scheduled: 1, cache: %{connection: "ok"}} = run(ctx, "firmware.poll")

    assert %{reboot: true, packages: 1, removals: 1, blocked: [%{blocker: :locked}]} =
             run(ctx, "firmware.auto-update")

    assert %{archive: true, signature: false, missing: %{"txt" => 1}} =
             run(ctx, "firmware.changelog.fetch")

    assert %{scheduled: 1, replace: %{files: 2}, jitter_seconds: [600, 43800]} =
             run(ctx, "firmware.changelog.cron")
  end

  test "Suricata plans count overrides over the full effective ruleset and distinguish reload from update",
       ctx do
    assert %{rules: 9001, enabled: 9000, overrides: 2, actions: %{"alert" => 9000}} =
             run(ctx, "ids.install.rules")

    assert %{running: true, enabled: 9000} = run(ctx, "ids.reload")
    assert %{running: true, manifests: 1, available_files: 1} = run(ctx, "ids.update")
  end

  test "rotation preserves the latest log, excludes unrelated files and counts only the selected scope",
       ctx do
    assert %{core_logs: %{"filter" => %{expire: %{files: 1, bytes: 12}, rotate: true}}} =
             run(ctx, "syslog.archive")

    assert %{core_logs: %{"filter" => %{files: 2}, "dhcpd" => %{files: 1}}} =
             run(ctx, "syslog.reset")

    assert %{remove: %{files: 1, bytes: 23}, reload_dhcp: true} =
             run(ctx, "system.clear.log", ["dhcpd"])

    assert %{databases: %{files: 2}, logs: %{files: 1, bytes: 40}} = run(ctx, "netflow.flush")

    assert %{rules: 2, packets: 13, bytes: 300, queue_rules: 1, pipe_rules: 1} =
             run(ctx, "ipfw.flush")

    assert %{lists: 2, revoked: 1, external: 1, missing_ca: 1} = run(ctx, "system.trust.crl")

    assert {:error, :invalid_response} =
             Filter.invoke("syslog.archive", [], ctx.defs, fn :xml ->
               String.replace(@xml, ">1</maxpreserve>", ">-1</maxpreserve>")
             end)
  end

  defp run(ctx, name, args \\ [], read \\ &probe/1) do
    assert {:ok, %{preview: true, action: ^name} = output} =
             Filter.invoke(name, args, ctx.defs, read)

    refute JSON.encode!(output) =~ "private"
    output
  end

  defp probe(:xml), do: @xml
  defp probe(:product), do: ~s({"product_id":"opnsense","product_version":"26.7.1"})
  defp probe(:remote_packages), do: "opnsense 26.7.1 core\nos-removed 1 ports/x\n"
  defp probe(:packages), do: "os-kept 1 ports/k 1 0\nos-added 2 ports/a 0 0\n"

  defp probe(:upgrade_plan),
    do:
      JSON.encode!(%{
        api_version: "2",
        repository: "ok",
        connection: "ok",
        last_check: "fixture",
        needs_reboot: "1",
        new_packages: [],
        remove_packages: [%{name: "os-kept", version: "1"}],
        upgrade_packages: [],
        downgrade_packages: [],
        reinstall_packages: []
      })

  defp probe(:changelog_index), do: ~s([{"version":"26.7.1","date":"2026-08-01","series":"26.7"}])
  defp probe(:processes), do: "42 suricata\n"

  defp probe(:rulesets),
    do: [
      {"fixture.xml",
       ~s(<ruleset><location url="private"/><files><file>lab.rules</file></files></ruleset>)}
    ]

  defp probe({:reporting, {:table, :ids_plan}}),
    do:
      JSON.encode!([
        %{enabled: 1, action: "alert", count: 9000, overrides: 1},
        %{enabled: 0, action: "drop", count: 1, overrides: 1}
      ])

  defp probe(:shaper),
    do: "00100 10 200 10 pipe 4 private\n00200 3 100 11 queue 4 private\n65535 7 80 1 allow all\n"

  defp probe({:retention, :progress}), do: [%{modified: 123}]

  defp probe({:retention, :changelog}),
    do: [file("index.json"), file("26.7.1.htm"), file("changelog.txz")]

  defp probe({:retention, :flows}), do: [file("1.sqlite"), file("2.sqlite"), file("private")]

  defp probe({:retention, :logs}),
    do: [file("dhcpd.log", 23), file("flowd.log.1", 40), file("private")]

  defp probe({:retention, {:log, "filter"}}),
    do: [
      file("filter_20261201.log", 12),
      file("filter_20261202.log", 2_000_000),
      file("filter_private.log")
    ]

  defp probe({:retention, {:log, _}}), do: []
  defp file(name, size \\ 1), do: %{name: name, size: size}
end
