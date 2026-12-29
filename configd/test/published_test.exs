defmodule GaoSense.Configd.PublishedTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    Filter,
    Import,
    Passive,
    Published,
    Protocol,
    Services
  }

  @moduletag :tmp_dir
  @xml """
  <opnsense>
    <system><password>private</password></system>
    <filter><rule><interface>lan</interface><descr>private</descr><type>pass</type></rule></filter>
    <nat><outbound><rule><target>wanip</target></rule></outbound></nat>
    <OPNsense><Gateways><gateway_item><name>GW</name><monitor>private</monitor></gateway_item></Gateways></OPNsense>
  </opnsense>
  """
  @generation [1, 2, 3, 4, 5, 6]
  @id "123456789abcdef0123456789abcdef0"

  setup %{tmp_dir: dir} do
    names =
      for name <- ActionRegistry.names(),
          ActionRegistry.lookup(name).handler in [:published, :firmware_cache],
          do: name

    for name <- names do
      %{source: source, options: options} = ActionRegistry.lookup(name)
      [_, section] = String.split(name, ".", parts: 2)
      fields = Enum.map_join(options, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, source), "[#{section}]\n#{fields}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs, path: Path.join(dir, "compatibility.json")}
  end

  test "all 20 additions need exact signatures and never authorize publication or service operations",
       ctx do
    assert map_size(ctx.defs) == 20
    assert {:ok, projection} = Import.publish(@xml, ctx.tmp_dir, ctx.path)
    assert {:ok, ^projection} = Import.load(ctx.path)
    assert {:ok, ^projection, identity} = Import.load_for_dispatch(ctx.path)
    assert identity == Import.xml_id(@xml)
    refute Protocol.handle(JSON.encode!([1, "compat.snapshot"]), ctx.path) =~ identity
    refute File.read!(ctx.path) =~ "private"

    for {name, definition} <- ctx.defs do
      assert :native == Actions.mode(name, definition)
      refute Map.has_key?(definition.options, "allowed_groups")
      refute Services.authorized?(name, definition)

      for key <- ~w(type command parameters allowed_groups errors environment cache_ttl) do
        changed = %{definition | options: Map.put(definition.options, key, "altered")}
        assert Actions.mode(name, changed) == :catalog
      end

      payload = JSON.encode!([1, "compat.invoke", name, ["apply"]])

      assert [1, "error", "invalid_parameters"] =
               Protocol.handle(payload, ctx.path) |> JSON.decode!()
    end

    request = JSON.encode!([1, "compat.invoke", "publish", ["pf"]])
    assert [1, "error", "unknown_action"] = Protocol.handle(request, ctx.path) |> JSON.decode!()
    assert {:error, :denied} = Filter.invoke("publish", ["pf"], ctx.defs, &probe/1)
    assert {:error, :invalid_parameters} = Published.publish("../pf", ctx.defs, &probe/1)
  end

  test "three unprivileged firmware checks consume only local plan and package metadata" do
    read = fn
      :upgrade_plan ->
        JSON.encode!(%{
          api_version: "2",
          repository: "ok",
          connection: "ok",
          last_check: "fixture",
          needs_reboot: "1",
          new_packages: [],
          remove_packages: [],
          upgrade_packages: [
            %{name: "pkg", current_version: "1", new_version: "2", url: "private"}
          ],
          downgrade_packages: [],
          reinstall_packages: []
        })

      :packages ->
        "pkg 1 ports/pkg 1 0\n"
    end

    assert {:ok, %{source: :cache, repository: "ok"}} =
             Passive.invoke("firmware.connection", [], read)

    assert {:ok, %{reboot: true, counts: %{"upgrade_packages" => 1}}} =
             Passive.invoke("firmware.check", [], read)

    assert {:ok, %{checked: 1, conflicts: [%{blocker: :locked}]} = result} =
             Passive.invoke("firmware.probe", [], read)

    refute JSON.encode!(result) =~ "private"

    assert {:error, :unavailable} =
             Passive.invoke("firmware.check", [], fn :upgrade_plan -> throw(:unavailable) end)
  end

  test "three complete publications preserve sampling time and remove credentials and cache keys",
       ctx do
    assert %{
             "filter.diag.info" => %{"states" => 71},
             "filter.diag.state_size" => %{"used" => 71, "size" => 4000},
             "filter.diag.table_size" => %{"used" => 3},
             "filter.list.tables" => ["lan"],
             "filter.list.rule_ids" => [@id],
             "filter.rule.stats" => %{@id => %{"packets" => 23}},
             "filter.list.pfsync" => %{"nodes" => [%{"local" => true}]}
           } = report("pf", ctx)

    assert_received :info
    refute_received :info

    assert %{
             "filter.list.legacy_rules" => [%{"action" => "pass"}],
             "filter.list.legacy_outbound_nat" => [%{"target" => "wanip"}],
             "interface.gateways.list" => [%{"name" => "GW"}]
           } = report("policy", ctx)

    assert %{
             "unbound.stats" => %{"total.num.queries" => "73"},
             "unbound.check" => %{"valid" => true},
             "unbound.listinsecure" => ["lab.invalid."],
             "unbound.listlocalzones" => [%{"type" => "static"}],
             "unbound.listlocaldata" => [%{"rrtype" => "TXT"}],
             "unbound.dumpinfra" => %{"servers" => 1, "lame" => 1},
             "unbound.dumpcache" => %{"by_type" => %{"TXT" => 1}, "minimum_ttl" => 10}
           } = report("unbound", ctx)
  end

  test "stale and partial reports, changed XML and generation races fail closed", ctx do
    assert {:ok, body, 3} = Published.collect("policy", ctx.defs, &probe/1, fn -> @generation end)
    [1, group, at, gen, id, rows] = JSON.decode!(body)
    name = "interface.gateways.list"

    for {bytes, imported, digest, generation, now} <- [
          {body, 0, id, gen, at - 1},
          {body, 0, id, gen, at + 300_001},
          {body, at + 1, id, gen, at},
          {body, 0, Import.xml_id("<opnsense/>"), gen, at},
          {body, 0, id, [99], at},
          {"broken", 0, id, gen, at},
          {JSON.encode!([1, group, at, gen, id, Map.delete(rows, "filter.list.legacy_rules")]), 0,
           id, gen, at}
        ] do
      assert {:error, :unavailable} =
               Published.decode(bytes, name, imported, digest, generation, now)
    end

    assert {:error, :unavailable} =
             Published.collect(
               "policy",
               ctx.defs,
               fn :xml ->
                 if Process.put(:read, true), do: "<opnsense/>", else: @xml
               end,
               fn -> gen end
             )

    for {group, names} <- Published.groups(), action <- names do
      denied = Map.delete(ctx.defs, action)

      assert {:error, :denied} =
               Published.collect(group, denied, fn _ -> flunk("unexpected read") end, fn ->
                 gen
               end)
    end
  end

  test "oversized, unavailable and malformed sources never produce a partial group", ctx do
    for {expected, response} <- [
          {:too_large, fn -> String.duplicate("example.invalid. static\n", 13_000) end},
          {:invalid_response, fn -> "malformed entry with private information" end},
          {:unavailable, fn -> throw(:unavailable) end}
        ] do
      source = fn
        {:unbound, "list_local_zones"} -> response.()
        key -> probe(key)
      end

      assert {:error, ^expected} =
               Published.collect("unbound", ctx.defs, source, fn -> @generation end)
    end
  end

  defp report(group, ctx) do
    names = Map.fetch!(Published.groups(), group)
    assert {:ok, body, size} = Published.collect(group, ctx.defs, &probe/1, fn -> @generation end)
    assert length(names) == size
    refute body =~ "private"
    [1, ^group, at, @generation, id, _] = JSON.decode!(body)

    for name <- names, into: %{} do
      assert {:ok, %{sampled_at: ^at, value: value}} =
               Published.decode(body, name, at, id, @generation, at + 300_000)

      {name, value}
    end
  end

  defp probe(:xml), do: @xml
  defp probe(:checkconf), do: :ok
  defp probe({:unbound, "stats_noreset"}), do: "total.num.queries=73\n"
  defp probe({:unbound, "dump_cache"}), do: "private.invalid. 10 IN TXT private\n"
  defp probe({:unbound, "dump_infra"}), do: "192.0.2.1 private.invalid. ttl 77 lame\n"
  defp probe({:unbound, "list_local_data"}), do: "host.lab. 20 IN TXT private\n"
  defp probe({:unbound, "list_local_zones"}), do: "lab.invalid. static\n"
  defp probe({:unbound, "list_insecure"}), do: "lab.invalid.\n"

  defp probe(~w(-v -s info)) do
    send(self(), :info)
    "Status: Enabled\nHostid: 0xabc01234\nState Table\n  current entries   71\n"
  end

  defp probe(~w(-s memory)), do: "states hard limit 4000\ntable-entries hard limit 8000\n"
  defp probe(~w(-s creatorids)), do: "Creator IDs:\nabc01234\n"
  defp probe(~w(-s Tables)), do: "lan\n"
  defp probe(~w(-vv -s Tables)), do: "-pa---- lan\n\tAddresses: 3\n"

  defp probe(~w(-v -s rules)),
    do: ~s(pass label "#{@id}"\n [ Evaluations: 10 Packets: 23 Bytes: 100 States: 1 ]\n)
end
