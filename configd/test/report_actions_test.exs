defmodule GaoSense.Configd.ReportActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    CatalogRead,
    Filter,
    Import,
    Protocol,
    ReportRegistry,
    ReportTables
  }

  @moduletag :tmp_dir
  @job "19e8b8dc-e43a-4df2-9e67-efae7d9926d3"

  setup %{tmp_dir: dir} do
    for {name, _, _, fields} <- ReportRegistry.definitions() do
      [topic, action] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{action}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "every reporting signature is pinned and private reports never reach the socket",
       %{defs: defs, tmp_dir: dir} do
    path = Path.join(dir, "compatibility.json")
    xml = "<opnsense><system><hostname>lab</hostname></system></opnsense>"
    assert {:ok, _} = Import.publish(xml, dir, path)
    assert map_size(defs) == 27
    no_read = fn _ -> flunk("unexpected probe") end

    for {name, row} <- defs do
      mode = ActionRegistry.lookup(name).mode
      assert Actions.mode(name, row) == mode
      assert Actions.mode(name, %{row | source: "actions_other.conf"}) == :catalog

      for key <- ~w(type command parameters allowed_groups errors environment cache_ttl) do
        edited = %{row | options: Map.put(row.options, key, "changed")}
        assert Actions.mode(name, edited) == :catalog
        assert {:error, :denied} = Filter.invoke(name, [], Map.put(defs, name, edited), no_read)
      end

      if mode == :local do
        assert [1, "error", "local_only"] =
                 Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
                 |> JSON.decode!()

        for arg <- ["--reset", "../etc/passwd", "foo\nbar", "bad;arg", String.duplicate("a", 260)] do
          assert {:error, :invalid_parameters} = Filter.invoke(name, [arg], defs, no_read)
        end
      else
        if GaoSense.Configd.ActionRegistry.lookup(name).handler in [
             :observation,
             :passive,
             :published
           ] do
          assert {:error, :invalid_parameters} = Filter.invoke(name, ["--reset"], defs, no_read)
        else
          assert {:error, :denied} = Filter.invoke(name, [], defs, no_read)
        end
      end
    end
  end

  test "operator top validates all assignments against the kernel before any sample", %{
    defs: defs
  } do
    name = "interface.show.top"

    xml = """
    <opnsense><interfaces>
    <wan><if>em0</if><enable/></wan><lan><if>em1</if><enable/></lan>
    <opt1><if>em2</if></opt1><opt2><if>em3</if><enable/></opt2>
    </interfaces></opnsense>
    """

    parent = self()

    read = fn
      :xml -> xml
      :devices -> %{"em0" => ["10.0.0.1"], "em1" => [], "em2" => []}
      {:iftop, name} -> send(parent, {:sampled, name})
    end

    no_read = fn _ -> send(parent, :unexpected) end

    for arg <- ["", "-i", "../em0", "wan,wan;exit", "wan,lan,em0,em1,em2"] do
      assert {:error, :invalid_parameters} = Filter.invoke(name, [arg], defs, no_read)
    end

    for arg <- ["opt1", "em2", "wan,opt2", "wan,em0", "em1,em1", "lan,unknown"] do
      assert {:error, :invalid_parameters} = Filter.invoke(name, [arg], defs, read)
    end

    changed = put_in(defs[name].options["command"], "other")
    assert {:error, :denied} = Filter.invoke(name, ["wan"], changed, no_read)
    refute_received :unexpected
    refute_received {:sampled, _}
  end

  test "local operator top aggregates paired numeric counters without forwarding raw rows", %{
    defs: defs
  } do
    read = fn
      :xml ->
        """
        <opnsense><interfaces>
          <wan><if>em0</if><enable/></wan>
          <lan><if>em1</if><enable/></lan>
        </interfaces></opnsense>
        """

      :devices ->
        %{"em0" => ["10.0.0.1"], "em1" => []}

      {:iftop, "em1"} ->
        :timeout

      {:iftop, "em0"} ->
        {:ok,
         """
         iftop diagnostics
         1 10.0.0.1 => 2.5Kb 0b 0b 1KB
         10.0.0.2 <= 3Mb 0b 0b 10B
         2 10.0.0.3 => 5b 0b 0b 1B
         10.0.0.2 <= 3b 0b 0b 1B
         3 fd00::1 => 4.3Gb 1b 2b 1MB
         fd00::2 <= 1b 2b 3b 1.2KB
         4 10.0.0.1 => 5b 0b 0b 3B
         truncated <= 999
         10.0.0.2 <= 10Mb 0b 0b 9MB
         5 private.example => 12b 0b 0b 1B
         10.0.0.2 <= 3b 0b 0b 1B
         """}
    end

    assert {:ok,
            %{
              "em0" => %{status: :ok, records: [first, second]},
              "em1" => %{status: :timeout, records: []}
            } = data} = Filter.invoke("interface.show.top", ["wan,em1"], defs, read)

    assert %{address: "fd00::2", rate_bits: 4_300_000_001, cumulative_bytes: 1_001_200} = first

    assert %{
             address: "10.0.0.2",
             rate_bits: 3_002_508,
             rate_bits_in: 2505,
             rate_bits_out: 3_000_003,
             cumulative_bytes: 1012,
             tags: [:private],
             details: [%{address: "10.0.0.1", tags: [:local, :private]}, _]
           } = second

    refute String.contains?(JSON.encode!(data), ["private.example", "diagnostics", "truncated"])
  end

  test "traffic publication is explicit, time-bound and excludes peer pairs", %{defs: defs} do
    alias GaoSense.Configd.{Published, ReportGroups}

    xml = "<opnsense><interfaces><wan><if>em0</if><enable/></wan></interfaces></opnsense>"

    read = fn
      :xml -> xml
      :devices -> %{"em0" => ["10.0.0.1"]}
      :traffic_selection -> "wan"
      {:iftop, "em0"} -> {:ok, "1 10.0.0.1 => 2.5Kb 0b 0b 1KB\n10.0.0.2 <= 3Mb 0b 0b 10B"}
    end

    action = "interface.show.top"
    refute ReportGroups.live?(action)
    gen = [1, 2, 3, 4, 5, 6]

    assert {:error, :denied} =
             Published.collect(
               "traffic",
               defs,
               fn _ -> flunk("no capture") end,
               fn -> gen end,
               "sampler"
             )

    failed = fn
      {:iftop, _} -> :timeout
      key -> read.(key)
    end

    assert {:error, :unavailable} = Published.collect("traffic", defs, failed, fn -> gen end)
    assert {:ok, body, 1} = Published.collect("traffic", defs, read, fn -> gen end)
    refute body =~ "10.0.0.1"
    refute body =~ "details"
    [2, "operator", "traffic", at, ^gen, id, _] = JSON.decode!(body)

    assert {:ok,
            %{
              value: %{
                "devices" => %{
                  "em0" => %{"records" => [%{"address" => "10.0.0.2", "rate_bits" => 3_002_500}]}
                }
              }
            }} =
             Published.decode(body, action, 0, id, gen, at + 30000)

    spoofed = String.replace(body, "operator", "sampler")
    assert {:error, :unavailable} = Published.decode(spoofed, action, 0, id, gen, at)
    assert {:error, :unavailable} = Published.decode(body, action, 0, id, gen, at + 30001)

    assert {:error, :unavailable} =
             Published.decode(body, action, 0, String.duplicate("f", 64), gen, at)
  end

  test "trust inventory reads the fixed public certificate source once and never returns PEM or paths" do
    options = [key: {:namedCurve, :secp256r1}, digest: :sha256]
    identity = :public_key.pkix_test_data(%{root: options, intermediates: [], peer: options})
    der = identity[:cert]
    pem = :public_key.pem_encode([{:Certificate, der, :not_encrypted}])
    config = "[location]\nbase=/usr/local/md/domains\npattern=pubcert.pem\ndescription=private"
    other = "[location]\nbase=/other\npattern=.*"
    malformed = config <> "\nbase=/other"

    read = fn
      :trust_sources -> [{"corp.conf", config}, {"other.conf", other}, {"bad.conf", malformed}]
      :public_certificates -> [pem, pem]
    end

    assert {:ok, ["corp", "other"]} = CatalogRead.invoke("system.trust.ext_sources", [], read)

    assert {:ok, %{sources: ["corp"], restricted: ["other"], certificates: [item]} = result} =
             CatalogRead.invoke("system.trust.ext_sources", ["inventory"], read)

    sha = item.sha256
    assert [%{sources: ["corp"], sha256: [^sha]}] = result.memberships
    assert {:ok, first, 0} = DateTime.from_iso8601(item.not_before)
    assert {:ok, last, 0} = DateTime.from_iso8601(item.not_after)
    assert DateTime.compare(first, last) == :lt
    assert item.validity in [:in_period, :expired, :not_yet_valid]
    assert item.sha256 == Base.encode16(:crypto.hash(:sha256, der), case: :lower)
    refute String.contains?(JSON.encode!(result), ["private", "/other", "BEGIN"])

    local = "[location]\nbase=/usr/local/etc/ssl/certs\npattern="

    read_local = fn
      :trust_sources ->
        [
          {"first.conf", local <> ".*\\.pem$"},
          {"also.conf", local <> "^.*\\.pem$"},
          {"second.conf", local <> ".*\\.crt$"},
          {"wild.conf", local <> ".*"}
        ]

      :local_pem ->
        [pem]

      :local_crt ->
        [pem]
    end

    assert {:ok,
            %{sources: ["first", "also", "second"], restricted: ["wild"], certificates: [^item]} =
              inventory} =
             CatalogRead.invoke("system.trust.ext_sources", ["inventory"], read_local)

    assert [%{sources: ["second"], sha256: [^sha]}, %{sources: ["first", "also"], sha256: [^sha]}] =
             inventory.memberships

    oversized = fn
      :trust_sources -> [{"first.conf", local <> ".*\\.pem$"}]
      :local_pem -> List.duplicate(pem, 33)
    end

    assert {:error, :too_large} =
             CatalogRead.invoke("system.trust.ext_sources", ["inventory"], oversized)

    for invalid <- [
          "not a certificate",
          pem <> "-----BEGIN PRIVATE KEY-----",
          String.duplicate(pem, 9)
        ] do
      bad = fn
        :trust_sources -> [{"corp.conf", config}]
        :public_certificates -> [invalid]
      end

      assert {:error, :invalid_response} =
               CatalogRead.invoke("system.trust.ext_sources", ["inventory"], bad)
    end

    restricted = fn :trust_sources -> [{"other.conf", other}] end

    assert {:ok, %{sources: [], restricted: ["other"], certificates: []}} =
             CatalogRead.invoke("system.trust.ext_sources", ["inventory"], restricted)

    for arg <- ["/other", "inventory/../", "raw"] do
      assert {:error, :invalid_parameters} =
               CatalogRead.invoke("system.trust.ext_sources", [arg], fn _ -> flunk() end)
    end
  end

  test "the operator export preserves external certificate rows, text-mode IDs and descriptions",
       %{defs: defs} do
    name = "system.trust.ext_sources"
    options = [key: {:namedCurve, :secp256r1}, digest: :sha256]
    identity = :public_key.pkix_test_data(%{root: options, intermediates: [], peer: options})
    pem = :public_key.pem_encode([{:Certificate, identity[:cert], :not_encrypted}])
    crlf = String.replace(pem, "\n", "\r\n")
    conf = "[location]\nbase = /usr/local/md/domains\npattern = pubcert.pem\n"

    read = fn
      :trust_sources ->
        [{"alpha.conf", conf <> "description = Lab certificate"}, {"beta.conf", conf}]

      :public_certificates ->
        send(self(), :read)
        [crlf, pem <> pem]
    end

    assert {:ok, [first, bundle, another, _]} = CatalogRead.trust_export(defs[name], read)
    assert_received :read
    refute_received :read

    assert first == %{
             cert: pem,
             id: Base.encode16(:erlang.md5(pem), case: :lower),
             descr: "Lab certificate"
           }

    assert another == %{first | descr: "beta"}
    assert bundle.id == Base.encode16(:erlang.md5(pem <> pem), case: :lower)
    assert bundle.cert == pem <> pem

    deny = fn _ -> flunk("unexpected read") end

    assert {:error, :denied} =
             CatalogRead.trust_export(%{defs[name] | source: "actions_other.conf"}, deny)

    assert {:error, :invalid_parameters} = CatalogRead.invoke(name, ["opnsense"], deny)
    assert {:error, :denied} = Filter.invoke(name, ["opnsense"], defs, deny)

    assert {:error, :denied} =
             CatalogRead.trust_export(defs[name], fn :trust_sources ->
               [{"alpha.conf", conf}, {"other.conf", "[location]\nbase=/other\npattern=.*"}]
             end)

    extra =
      :public_key.pem_encode([{:Certificate, identity[:cert] <> "trailing", :not_encrypted}])

    for body <- [pem <> "-----BEGIN PRIVATE KEY-----", extra, String.duplicate(pem, 9)] do
      assert {:error, :invalid_response} =
               CatalogRead.trust_export(defs[name], fn
                 :trust_sources -> [{"alpha.conf", conf}]
                 :public_certificates -> [body]
               end)
    end
  end

  test "public catalogs select only reviewed fields, never paths, credentials or other environment variables" do
    read = fn
      {:environment, "LANG"} ->
        "zh_CN.UTF-8"

      {:environment, "LC_CTYPE"} ->
        "private"

      {:environment, "http_proxy"} ->
        "https://secret:private@example.invalid"

      {:environment, "LC_TIME"} ->
        "C.UTF-8"

      {:environment, _} ->
        nil

      :action_environment ->
        :inherited

      :opendns ->
        false

      :trust_sources ->
        [
          {"corp.conf", "[location]\nbase=/private\npattern=private\n"},
          {"empty.conf", "[location]\n"}
        ]

      :syslog ->
        [{"pf.conf", ~S|filter f_log { program("filterlog"); }; destination private;|}]

      :product ->
        JSON.encode!(%{product_version: "26.7.1_2", key: "private"})
    end

    assert {:ok, %{"LANG" => "zh_CN.UTF-8"} = locale} =
             CatalogRead.invoke("configd.environment", [], read)

    values = %{"LANG" => "zh_CN.UTF-8", "LC_TIME" => "C.UTF-8", "http_proxy" => true}
    assert locale == Map.put(values, "action_environment", %{source: :inherited, values: values})

    assert {:ok, %{"certs" => "Certificates and Authorities"}} =
             CatalogRead.invoke("system.ha.options", [], read)

    assert {:ok, ["corp"]} = CatalogRead.invoke("system.trust.ext_sources", [], read)

    assert {:ok, programs} = CatalogRead.invoke("syslog.list.applications", [], read)

    assert [%{facility: "filter", program: "filterlog"}] =
             Enum.filter(programs, &(&1.program == "filterlog"))

    assert %{facility: "kea", program: "kea-dhcp-ddns"} in programs

    assert {:ok, product} = CatalogRead.invoke("firmware.product", [], read)
    assert product == %{"product_version" => "26.7.1_2"}

    assert {:error, :invalid_parameters} =
             CatalogRead.invoke("firmware.license", ["../opnsense"], read)
  end

  test "downloadable IDS files skip dependencies, retired rules, data and invalid names" do
    xml = """
    <?xml version="1.0"?>
    <ruleset><location url="private"/><properties><property name="lab.token" default="private"/></properties>
    <files>
      <file required="true">required.rules</file>
      <file deprecated="True">retired.rules</file>
      <file type="dataset">skip</file>
      <file>../private</file>
      <file>ok.rules</file>
    </files></ruleset>
    """

    read = fn :rulesets -> [{"first.xml", xml}, {"last.xml", xml}] end

    assert {:ok,
            %{
              count: 1,
              properties: ["lab.token"],
              items: [%{file: "ok.rules", manifest: "last.xml"}]
            }} =
             CatalogRead.invoke("ids.list.installablerulesets", [], read)

    assert {:error, :invalid_response} =
             CatalogRead.invoke("ids.list.installablerulesets", [], fn :rulesets ->
               [{"bad.xml", "<!DOCTYPE x>"}]
             end)
  end

  test "IDS, captive portal and flow queries accept a fixed projection and ignore extra fields",
       %{defs: defs} do
    read = fn {:reporting, {:table, key}} ->
      rows =
        case key do
          :clients ->
            [
              %{zone: 1, address: "192.0.2.1", started: 12, session: "private"},
              %{zone: 2, address: "192.0.2.2", started: 56}
            ]

          :ids_list ->
            [%{sid: 1, rev: 2, source: "x.rules", payload: "private"}]

          :ids_histogram ->
            [%{property: "severity", value: "high", count: 9}]

          :ids_query ->
            for id <- 1..3, do: %{sid: id, rev: 2, source: "x.rules", enabled: 1, action: "alert"}

          :flows ->
            [
              %{time: 300, device: "igb0", direction: "in", bytes: 16.0, packets: 1.0},
              %{time: 300, device: "igb0", direction: "out", bytes: 24.0, packets: 2.0}
            ]

          :flow_meta ->
            [%{last_sync: "1970-01-01 00:05:00"}]
        end

      JSON.encode!(rows)
    end

    invoke = &Filter.invoke(&1, &2, defs, read)

    assert {:ok, [%{"address" => "192.0.2.1"} = client]} =
             invoke.("captiveportal.list_clients", ["1"])

    refute Map.has_key?(client, "session")
    assert {:ok, [%{"sid" => 1} = rule]} = invoke.("ids.list.rules", [])
    refute Map.has_key?(rule, "payload")
    assert {:ok, [%{"count" => 9}]} = invoke.("ids.list.rulemetadata", [])
    assert {:ok, [%{"enabled" => true}]} = invoke.("ids.query.rules", ["1"])
    assert {:ok, %{last_sync: 300}} = invoke.("netflow.aggregate.metadata", [])
    assert {:ok, [%{bytes: 24}, %{bytes: 16}]} = invoke.("netflow.aggregate.top", [])

    assert {:ok, %{samples: [%{incoming: %{bytes: 16}, outgoing: %{packets: 2}}]}} =
             invoke.("netflow.aggregate.fetch", ["FlowInterfaceTotals"])

    assert {:ok, %{format: "json", rows: [_, _]}} = invoke.("netflow.aggregate.export", [])

    assert {:error, :invalid_response} =
             Filter.invoke("captiveportal.list_clients", [], defs, fn _ ->
               ~s|[{"zone":1,"started":2,"address":"invalid"}]|
             end)

    assert catch_throw(ReportTables.rows(:flows, JSON.encode!(List.duplicate(%{}, 2001)))) ==
             :too_large
  end

  test "firmware status uses package metadata and open handles, portal template stays in memory",
       %{defs: defs} do
    read = fn
      :product -> ~s|{"product_version":"26.7"}|
      :packages -> "opnsense 26.7 opnsense/opnsense 1 0\n"
      {:reporting, :progress_users} -> "USER CMD PID FD\nroot opnsense 1 0\n"
      {:reporting, :portal} -> [{~c"index.html", "<html></html>"}]
    end

    assert {:ok, %{version_matches: true, locked: ["opnsense"]}} =
             Filter.invoke("firmware.health", [], defs, read)

    assert {:ok, %{busy: true, count: 1}} = Filter.invoke("firmware.running", [], defs, read)

    assert {:ok, %{busy: false}} =
             Filter.invoke("firmware.running", [], defs, fn _ -> :absent end)

    assert {:ok, %{payload: payload, size: n}} =
             Filter.invoke("captiveportal.fetch_template", ["default"], defs, read)

    assert n == byte_size(payload)

    assert {:ok, [{~c"index.html", "<html></html>"}]} =
             :zip.extract(Base.decode64!(payload), [:memory])
  end

  test "VPNs and monitors omit VPN identities, key material and status message text", %{
    defs: defs
  } do
    read = fn
      {:reporting, :monit} ->
        "Process 'ntpd'\n  status   Running\nSystem 'lab'\n  status  Failed: private\n"

      :sas ->
        "  private: #11, reqid 301, INSTALLED, TUNNEL, ESP:AES_CBC-128\n"

      {:reporting, :swan} ->
        "connections {\n  private {\n    children {\n      private {\n      }\n    }\n  }\n}\npools {\n}\nsecrets { private }\n"

      {:reporting, :vpn} ->
        [
          {"server1", "HEADER\tCLIENT_LIST\tName\nCLIENT_LIST\tprivate\nEND\n"},
          {"client2", "TCP/UDP read bytes,9\nTCP/UDP write bytes,11\nEND\n"}
        ]
    end

    invoke = &Filter.invoke(&1, [], defs, read)
    assert {:ok, [%{ok: true}, %{ok: false}]} = invoke.("monit.fetch")
    assert {:ok, [%{reqid: 301, protocol: "ESP"}]} = invoke.("ipsec.list.sad")
    assert {:ok, %{connections: 1, pools: 0, children: 1}} = invoke.("ipsec.get.swanctl")
    assert {:ok, [%{clients: 1}, %{rx_bytes: 9, tx_bytes: 11}]} = invoke.("openvpn.connections")

    for action <- ~w(monit.fetch ipsec.list.sad ipsec.get.swanctl openvpn.connections),
        do: refute(inspect(invoke.(action)) =~ "private")
  end

  test "classic packet file lengths use the indicated byte order without returning payload", %{
    defs: defs
  } do
    big = <<0xA1B2C3D4::32, 0::224, 7::32, 15::32, "private">>
    little = <<0xA1B23C4D::little-32, 0::224, 7::little-32, 14::little-32, "private">>

    run = fn data ->
      Filter.invoke("interface.capture.view", [@job], defs, fn {:reporting, {:capture, @job}} ->
        data
      end)
    end

    assert {:ok, [%{wire_bytes: 15, captured_bytes: 7}, %{wire_bytes: 14, packets: 1}] = result} =
             run.([{"igb0", big}, {"igb1", little}])

    refute inspect(result) =~ "private"
    assert {:error, :invalid_response} = run.([{"igb0", big <> "!"}])
  end

  test "five offline DNS views share a bounded, domain-free projection of a DuckDB export", %{
    defs: defs
  } do
    csv = """
    uuid,time,client,family,type,domain,action,source,blocklist,rcode,resolve_time_ms,dnssec_status,ttl
    a,1,192.0.2.1,4,A,private.example,1,0,private,3,5,1,0
    b,4100,192.0.2.2,4,A,"private,example",0,1,,0,11,0,10
    c,4101,2001:db8::1,6,AAAA,private.example,2,2,,,,,
    """

    run = fn kind, args ->
      Filter.invoke("unbound.qstats." <> kind, args, defs, fn {:reporting, :queries} -> csv end)
    end

    assert {:ok, %{newest: 4101, data: %{total: 3, passed: 1, cached: 1, blocked: 1, dropped: 1}}} =
             run.("totals", [])

    assert {:ok, %{data: [%{start: 3900, total: 2}]}} = run.("rolling", [])
    assert {:ok, %{data: [%{clients: [_, _]}]}} = run.("clients", [])
    assert {:ok, %{data: [%{time: 4101}]}} = run.("details", ["1"])
    assert {:ok, %{data: [%{client: "192.0.2.2"}]} = result} = run.("query", ["192.0.2.2"])
    refute inspect(result) =~ "private"
    assert {:error, :invalid_parameters} = run.("details", ["201"])
    assert {:error, :invalid_parameters} = run.("details", ["+7"])

    assert {:ok, %{newest: nil, data: %{total: 0}}} =
             Filter.invoke("unbound.qstats.totals", [], defs, fn _ ->
               hd(String.split(csv, "\n"))
             end)

    assert {:error, :invalid_response} =
             Filter.invoke("unbound.qstats.totals", [], defs, fn _ -> "malformed" end)
  end
end
