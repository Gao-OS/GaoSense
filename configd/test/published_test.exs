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
    <ipsec>
      <phase1><ikeid>7</ikeid><interface>wan</interface><remote-gateway>private</remote-gateway></phase1>
      <phase2><ikeid>7</ikeid><reqid>12</reqid><mode>route-based</mode>
        <tunnel_local>192.0.2.10</tunnel_local><tunnel_remote>192.0.2.18</tunnel_remote>
      </phase2>
    </ipsec>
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

  test "all cache and report actions need exact signatures and never authorize publication or service operations",
       ctx do
    assert map_size(ctx.defs) == 62
    assert {:ok, projection} = Import.publish(@xml, ctx.tmp_dir, ctx.path)
    assert {:ok, ^projection} = Import.load(ctx.path)
    assert {:ok, ^projection, identity} = Import.load_for_dispatch(ctx.path)
    assert identity == Import.xml_id(@xml)
    refute Protocol.handle(JSON.encode!([1, "compat.snapshot"]), ctx.path) =~ identity
    refute File.read!(ctx.path) =~ "private"

    for {name, definition} <- ctx.defs do
      assert :native == Actions.mode(name, definition)

      if Map.has_key?(definition.options, "allowed_groups") do
        assert definition.options["allowed_groups"] == "wheel,wwwonly"

        assert GaoSense.Configd.ReportGroups.group(name) in ~w(queries activity events membership capture)

        refute GaoSense.Configd.ReportGroups.live?(name)

        assert :catalog =
                 Actions.mode(name, %{
                   definition
                   | options: Map.delete(definition.options, "allowed_groups")
                 })

        assert [1, "error", "unavailable"] =
                 Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), ctx.path)
                 |> JSON.decode!()
      end

      refute Services.authorized?(name, definition)

      for key <- ~w(type command parameters allowed_groups errors environment cache_ttl) do
        changed = %{definition | options: Map.put(definition.options, key, "altered")}
        assert Actions.mode(name, changed) == :catalog
      end

      payload = JSON.encode!([1, "compat.invoke", name, ["--apply"]])

      assert [1, "error", "invalid_parameters"] =
               Protocol.handle(payload, ctx.path) |> JSON.decode!()
    end

    request = JSON.encode!([1, "compat.invoke", "publish", ["pf"]])
    assert [1, "error", "unknown_action"] = Protocol.handle(request, ctx.path) |> JSON.decode!()
    assert {:error, :denied} = Filter.invoke("publish", ["pf"], ctx.defs, &probe/1)
    assert {:error, :invalid_parameters} = Published.publish("../pf", ctx.defs, &probe/1)
  end

  test "the opt-in membership report counts resolved members without exposing names", ctx do
    xml = """
    <opnsense><system>
    <user><uid>0</uid><name>private-user</name></user>
    <group><name>private-group</name><gid>100</gid><member>0,0,99</member></group>
    <group><name>other</name><gid>102</gid></group>
    </system></opnsense>
    """

    assert {:ok, body, 1} =
             Published.collect(
               "membership",
               ctx.defs,
               fn :xml -> xml end,
               fn -> @generation end,
               "sampler"
             )

    refute body =~ "private"
    [2, "sampler", "membership", _, _, _, reports] = JSON.decode!(body)

    assert reports["auth.list.groups"] == [
             %{"gid" => 100, "members" => 1},
             %{"gid" => 102, "members" => 0}
           ]
  end

  test "only root selects DNS names and capture jobs, never a sampler, socket or Live request",
       ctx do
    job = "22bdc2c9-195b-460a-8213-bee40b418802"
    pcap = <<0xA1B2C3D4::32, 0::160, 0::64, 7::32, 12::32, "private">>

    dnsbl = %{
      "config" => %{"general" => %{"has_wildcards" => true}, "1" => %{}},
      "data" => %{"example.test" => [%{"idx" => 1, "wildcard" => true}]}
    }

    domain = "test.example.test"

    source = fn
      :xml -> @xml
      {:dns, ^domain, :a} -> ["192.0.2.1"]
      {:dns, ^domain, :aaaa} -> ["2001:db8::1"]
      :dnsbl -> JSON.encode!(dnsbl)
      {:reporting, {:capture, ^job}} -> [{"em0", pcap}]
    end

    assert {:ok, _} = Import.publish(@xml, ctx.tmp_dir, ctx.path)

    for {group, name, selected, expected} <- [
          {"dns", "dns.query", domain,
           %{"domain" => domain, "a" => ["192.0.2.1"], "aaaa" => ["2001:db8::1"]}},
          {"dnsbl", "unbound.domain.test", domain,
           %{
             "domain" => domain,
             "match" => "example.test",
             "source" => "127.0.0.1",
             "action" => "block"
           }},
          {"capture", "interface.capture.view", job,
           %{
             "job" => job,
             "interfaces" => [
               %{"device" => "em0", "captured_bytes" => 7, "packets" => 1, "wire_bytes" => 12}
             ]
           }}
        ] do
      no_read = fn _ -> flunk("no privileged reads permitted") end
      gen = fn -> @generation end
      assert {:error, :denied} = Published.collect(group, ctx.defs, no_read, gen, "sampler")

      assert {:error, :denied} =
               Published.live(name, fn -> [group] end, fn -> {:ok, ctx.defs} end, no_read)

      assert [1, "error", "invalid_parameters"] =
               Protocol.handle(JSON.encode!([1, "compat.invoke", name, [selected]]), ctx.path)
               |> JSON.decode!()

      bad = fn
        :xml -> @xml
        :selection -> "../invalid"
        _ -> flunk("selected before validation")
      end

      assert {:error, :invalid_parameters} = Published.collect(group, ctx.defs, bad, gen)

      probe = fn
        :selection -> selected
        key -> source.(key)
      end

      assert {:ok, body, 1} = Published.collect(group, ctx.defs, probe, gen)
      refute body =~ "private"
      [2, "operator", ^group, at, @generation, id, rows] = JSON.decode!(body)

      assert {:ok, %{origin: "operator", value: ^expected}} =
               Published.decode(body, name, at, id, @generation, at + 30_000)

      assert {:error, :unavailable} =
               Published.decode(body, name, at, id, @generation, at + 30_001)

      forged = JSON.encode!([2, "sampler", group, at, @generation, id, rows])
      assert {:error, :unavailable} = Published.decode(forged, name, at, id, @generation, at)
    end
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

  test "one live projection reads current data and never discloses unselected rows", ctx do
    enabled = fn -> ~w(pf policy unbound) end
    inventory = fn -> {:ok, ctx.defs} end

    for group <- enabled.(), name <- Published.groups()[group] do
      assert {:ok, %{name: ^name, origin: "live", sampled_at: time, value: value}} =
               Published.live(name, enabled, inventory, &probe/1)

      assert is_integer(time)
      refute JSON.encode!(value) =~ "private"
    end

    for count <- [21, 22] do
      read = fn {:unbound, "stats_noreset"} -> "total.num.queries=#{count}\n" end

      assert {:ok, %{value: %{"total.num.queries" => n}}} =
               Published.live("unbound.stats", enabled, inventory, read)

      assert n == to_string(count)
    end
  end

  test "live probes require matching group and installed definition before and after each read",
       ctx do
    name = "filter.list.tables"
    enabled = fn -> ["pf"] end
    inventory = fn -> {:ok, ctx.defs} end
    denied = fn -> {:ok, Map.delete(ctx.defs, name)} end
    none = fn -> [] end
    reject = fn _ -> flunk("must not read") end

    for {action, marker, defs} <- [
          {name, none, inventory},
          {name, enabled, denied},
          {"filter.flush.states", enabled, inventory},
          {"wireguard.show", fn -> ["wireguard"] end, inventory}
        ] do
      assert {:error, :denied} = Published.live(action, marker, defs, reject)
    end

    revoked = fn -> if Process.put(:mark, true), do: none.(), else: enabled.() end
    changed = fn -> if Process.put(:defs, true), do: denied.(), else: inventory.() end
    assert {:error, :denied} = Published.live(name, revoked, inventory, &probe/1)
    assert {:error, :denied} = Published.live(name, enabled, changed, &probe/1)
  end

  test "all new groups publish bounded projections, identify the sampler and expire after 30 seconds",
       ctx do
    key = Base.encode64(<<42::256>>)

    read = fn
      :xml ->
        @xml

      :bpf ->
        {:ok, ""}

      :dpingers ->
        ["WAN"]

      {:dpinger, "WAN"} ->
        "WAN 5 0 2\n"

      :sas ->
        "test: #41, ESTABLISHED, IKEv2, private\n child: #7, reqid 5, INSTALLED, TUNNEL, ESP\n"

      :policies ->
        "192.0.2.1[any] 192.0.2.2[any] any\n\tout ipsec\n\tesp/tunnel/private\n"

      :pools ->
        "v4 192.0.2.0 1 / 1 / 254"

      :pool_leases ->
        "v4 192.0.2.0 1 / 1 / 254\n   192.0.2.18 online 'private'"

      {:reporting, :swan} ->
        "connections {\n  private {\n  }\n}\n"

      :wg_ports ->
        "wg0 51820\n"

      :wg_marks ->
        "wg0 off\n"

      :transfers ->
        "wg0\t#{key}\t12\t34"

      :handshakes ->
        "wg0\t#{key}\t0"

      {:reporting, :vpn} ->
        [{"server1", "HEADER\tCLIENT_LIST\nCLIENT_LIST\tprivate\n"}]

      :monit_check ->
        :ok

      {:reporting, :monit} ->
        "System 'box'\n status OK\n address private"

      :netgraph ->
        "Name: netflow_igb0 Type: netflow ID: 00000012"

      {:flowctl, "netflow_igb0"} ->
        "SrcIf SrcIPaddress DstIf DstIPaddress Pr SrcP DstP Pkts\n2 192.0.2.18 3 192.0.2.11 6 22 31 10"

      :shaper ->
        "00010 1012 4141 8765432 queue 42 ip from private"

      :syslog ->
        "Source;SourceId;SourceInstance;State;Type;Number\nsource;private;private;a;processed;55\n"

      :boot_environments ->
        "default\tNR\t/\t3G\t2026-01-01 00:00\n"
    end

    groups =
      Map.drop(
        Published.groups(),
        ~w(pf policy unbound states fingerprints internal tables activity events queries traffic membership capture dns dnsbl feed ha probe trace)
      )

    results =
      for {group, names} <- groups, reduce: %{} do
        acc ->
          assert {:ok, body, size} =
                   Published.collect(group, ctx.defs, read, fn -> @generation end, "sampler")

          assert length(names) == size
          refute String.contains?(body, ["192.0.2.18", "private", key])
          [2, "sampler", ^group, at, @generation, id, rows] = JSON.decode!(body)

          for name <- names do
            assert {:ok, %{origin: "sampler", sampled_at: ^at}} =
                     Published.decode(body, name, 0, id, @generation, at + 30_000)

            assert {:error, :unavailable} =
                     Published.decode(body, name, 0, id, @generation, at + 30_001)
          end

          Map.merge(acc, rows)
      end

    assert map_size(results) == 19

    assert results["ipsec.list.spd"] == [
             %{"direction" => "out", "protocol" => "any", "type" => "ipsec"}
           ]

    assert results["ipsec.list.legacy_vti"] == [
             %{"interface" => "wan", "ikeid" => 7, "reqid" => 12}
           ]

    assert results["wireguard.show"]["wg0"] == %{"peers" => 1, "rx" => 12, "tx" => 34}
    assert results["wireguard.showhandshake"]["wg0"]["never"] == 1
    assert results["ipsec.list.leases"]["v4"] == %{"total" => 1, "online" => 1}

    assert results["openvpn.connections"] == [
             %{"clients" => 1, "name" => "server1", "role" => "server"}
           ]
  end

  test "the new PF reports read a single state table and live queries use the same projections",
       ctx do
    assert %{
             "filter.list.states" => %{"total" => 1},
             "filter.diag.top" => %{"details" => [%{"bytes" => 100}]}
           } = report("states", ctx)

    assert_received :states
    refute_received :states

    for group <- ~w(states fingerprints internal), {name, expected} <- report(group, ctx) do
      assert {:ok, %{origin: "live", value: value}} =
               Published.live(name, fn -> [group] end, fn -> {:ok, ctx.defs} end, &probe/1)

      assert value |> JSON.encode!() |> JSON.decode!() == expected
    end
  end

  test "published table references apply longest-prefix exclusions separately for IPv4 and IPv6",
       ctx do
    alias GaoSense.Configd.ReportProjection
    reports = report("tables", ctx)
    action = "filter.find_table_references"

    assert {:ok, %{value: %{"items" => [_, _, _, _]}}} =
             ReportProjection.select("filter.list.table", ["lan"], %{
               value: reports["filter.list.table"]
             })

    for {ip, names} <- [
          {"192.0.2.4", ["lan"]},
          {"192.0.2.140", []},
          {"192.0.2.201", ["lan"]},
          {"2001:0db8::1", ["lan"]},
          {"2001:db9::1", []}
        ] do
      assert {:ok, %{value: %{"matches" => ^names}}} =
               ReportProjection.select(action, [ip], %{value: reports[action]})
    end

    refute ReportProjection.valid?(action, ["127.1"])
    refute ReportProjection.valid?("filter.list.table", ["-t"])

    for reply <- [Enum.join(1..17, "\n"), "foo\nfoo\n", "/tmp/inject\n"] do
      assert {:error, code} =
               Published.collect(
                 "tables",
                 ctx.defs,
                 fn
                   :xml -> @xml
                   ~w(-s Tables) -> reply
                 end,
                 fn -> @generation end
               )

      assert code in [:too_large, :unavailable]
    end
  end

  test "all nine restricted projections are identifier-free and never live", ctx do
    for group <- ~w(queries events activity) do
      for name <- Published.groups()[group] do
        assert {:error, :denied} =
                 Published.live(name, fn -> [group] end, fn -> {:ok, ctx.defs} end, fn _ ->
                   flunk()
                 end)
      end
    end

    assert %{"system.diag.activity" => [%{"rank" => 1, "rss_kib" => 988}] = rows} =
             report("activity", ctx)

    refute Map.has_key?(hd(rows), "pid")

    assert %{
             "system.diag.log" => %{
               "counts" => [%{"facility" => 4, "severity" => 2, "count" => 1}]
             },
             "system.diag.log_live" => %{"interval_ms" => 1000},
             "system.diag.log_stream" => %{"text" => "4\t2\t1"}
           } = report("events", ctx)

    queries = report("queries", ctx)
    assert_received :queries
    refute_received :queries
    refute JSON.encode!(queries) =~ "192.0.2"
    assert queries["unbound.qstats.totals"]["data"]["total"] == 2
    assert [%{"busiest" => [2], "distinct" => 1}] = queries["unbound.qstats.clients"]["data"]
    assert [%{"rank" => 1, "blocked" => 1}] = queries["unbound.qstats.query"]["data"]
    assert [%{"total" => 2}] = queries["unbound.qstats.rolling"]["data"]
    assert length(queries["unbound.qstats.details"]["data"]) == 2
  end

  test "stale and partial reports, changed XML and generation races fail closed", ctx do
    assert {:ok, body, 3} = Published.collect("policy", ctx.defs, &probe/1, fn -> @generation end)
    [2, "operator", group, at, gen, id, rows] = JSON.decode!(body)
    name = "interface.gateways.list"

    for {bytes, imported, digest, generation, now} <- [
          {body, 0, id, gen, at - 1},
          {body, 0, id, gen, at + 300_001},
          {body, at + 1, id, gen, at},
          {body, 0, Import.xml_id("<opnsense/>"), gen, at},
          {body, 0, id, [99], at},
          {"broken", 0, id, gen, at},
          {JSON.encode!([
             2,
             "operator",
             group,
             at,
             gen,
             id,
             Map.delete(rows, "filter.list.legacy_rules")
           ]), 0, id, gen, at}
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
    [2, "operator", ^group, at, @generation, id, _] = JSON.decode!(body)

    for name <- names, into: %{} do
      assert {:ok, %{sampled_at: ^at, value: value}} =
               Published.decode(
                 body,
                 name,
                 at,
                 id,
                 @generation,
                 at + GaoSense.Configd.ReportGroups.age_limit(group) * 1000
               )

      {name, value}
    end
  end

  defp probe({:reporting, :queries}) do
    send(self(), :queries)

    """
    uuid,time,client,family,type,domain,action,source,blocklist,rcode,resolve_time_ms,dnssec_status,ttl
    a,1,192.0.2.1,4,A,private.example,1,0,private,3,5,1,0
    b,10,192.0.2.1,4,A,"private,example",0,1,,0,11,0,10
    """
  end

  defp probe({:log, :system, _}), do: "<34>1 2026-12-29T23:52:13Z gw private - private\n"
  defp probe(:activity), do: "7 2.0  988 private\n"

  defp probe(~w(-t lan -T show)),
    do: "192.0.2.0/24\n!192.0.2.128/25\n192.0.2.201\n2001:db8::/64\n"

  defp probe(~w(-v -s states)) do
    send(self(), :states)
    "all tcp private -> private\n   age 00:01:10, expires in 00:00:10, 3:2 pkts, 60:40 bytes\n"
  end

  defp probe(~w(-s osfp)), do: "Class\nVersion\nFreeBSD\t15\n"
  defp probe(:internal), do: ~s({"filter":[{"type":"pass","token":"private"}]})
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
