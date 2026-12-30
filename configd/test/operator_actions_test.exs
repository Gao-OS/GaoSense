defmodule GaoSense.Configd.OperatorActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    Filter,
    Import,
    Lookup,
    OperatorProbe,
    OperatorRegistry,
    Protocol,
    SystemInfo
  }

  @moduletag :tmp_dir
  @job "19e8b8dc-e43a-4df2-9e67-efae7d9926d3"
  @time "2026-12-18T13:33:06.315+00:00"
  @system "<13>1 #{@time} router cron 202 - - private"
  @filter "<134>1 #{@time} router filterlog 126 - - 58,,,private,igb0,match,pass,out,4,0x0,private"
  @xml """
  <opnsense>
    <system>
      <user><uid>0</uid><name>root</name><password>private</password></user>
      <user><uid>222</uid><name>second</name></user>
      <group><name>admins</name><gid>1999</gid><member>0,222</member><member>99</member><priv>private</priv></group>
    </system>
    <ipsec>
      <phase1><ikeid>1</ikeid><interface>wan</interface><remote-gateway>192.0.2.4</remote-gateway><psk>private</psk></phase1>
      <phase2><ikeid>1</ikeid><mode>route-based</mode><reqid>301</reqid>
        <tunnel_local>192.0.2.10</tunnel_local><tunnel_remote>192.0.2.11</tunnel_remote></phase2>
      <phase2><ikeid>1</ikeid><mode>tunnel</mode><reqid>401</reqid></phase2>
    </ipsec>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, _, _, fields} <- OperatorRegistry.definitions() do
      [topic, action] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{action}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "every signature requires the reviewed source and options, privileged actions stay off the socket",
       %{defs: defs, tmp_dir: dir} do
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish(@xml, dir, path)
    assert map_size(defs) == 41
    no_probe = fn _ -> flunk("unexpected probe") end

    for {name, row} <- defs do
      mode = ActionRegistry.lookup(name).mode
      assert Actions.mode(name, row) == mode
      assert Actions.mode(name, %{row | source: "actions_other.conf"}) == :catalog

      for key <- ~w(type command parameters allowed_groups errors environment cache_ttl) do
        edited = %{row | options: Map.put(row.options, key, "changed")}
        assert Actions.mode(name, edited) == :catalog
        assert {:error, :denied} = Filter.invoke(name, [], Map.put(defs, name, edited), no_probe)
      end

      if mode == :local do
        assert [1, "error", "local_only"] =
                 Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
                 |> JSON.decode!()

        for arg <- [
              "--reset",
              "../../../etc/passwd",
              "foo\nbar",
              "bad;arg",
              String.duplicate("a", 260)
            ] do
          assert {:error, :invalid_parameters} = Filter.invoke(name, [arg], defs, no_probe)
        end
      else
        unless ActionRegistry.lookup(name).handler in [
                 :published,
                 :firmware_public,
                 :system_public,
                 :observation,
                 :passive
               ] do
          assert {:error, :denied} = Filter.invoke(name, [], defs, no_probe)
        end
      end
    end
  end

  test "26.7 alert query permits only the reviewed equal-sign change", %{defs: defs} do
    row = defs["ids.query.alerts"]

    variant =
      Map.update!(row.options, "parameters", &String.replace(&1, "--filter=", "--filter "))

    assert :native = Actions.mode(row.name, %{row | options: variant})

    assert :catalog =
             Actions.mode(row.name, %{row | options: Map.put(variant, "allowed_groups", "wheel")})

    for name <- ~w(system.diag.log system.diag.log_stream system.diag.log_live) do
      old = defs[name]

      assert :catalog =
               Actions.mode(name, %{old | options: Map.delete(old.options, "allowed_groups")})
    end
  end

  test "system.status respects root disk thresholds including reserved space" do
    for {used, free, reserved, result} <- [
          {36, 4, 0, :error},
          {33, 7, 0, :warning},
          {65, 35, 0, :ok},
          {988, 12, 0, :ok},
          {994, 6, 0, :warning},
          {32, 4, 4, :error}
        ] do
      fs = %{
        "mounted-on" => "/",
        "type" => "ufs",
        "name" => "/dev/root",
        "used-percent" => 80,
        "used-blocks" => used * 2_097_152,
        "available-blocks" => free * 2_097_152,
        "total-blocks" => (used + free + reserved) * 2_097_152
      }

      probe = fn :disk ->
        {:ok, JSON.encode!(%{"storage-system-information" => %{"filesystem" => [fs]}})}
      end

      assert {:ok, %{scope: "diskspace", severity: ^result}} =
               SystemInfo.read("system.status", [], probe, nil)

      if reserved > 0 do
        assert {:ok, %{severity: :warning}} = SystemInfo.read("system.status", [], probe, true)
      end
    end

    config = %{read_options: %{ipv6: true, share_forward: false}}
    assert {:ok, defaults} = SystemInfo.invoke("system.sysctl.defaults", [], nil, config)
    assert map_size(defaults) == 58
    assert defaults["net.inet.ip.forwarding"] == %{default: "1"}
    assert defaults["net.pf.share_forward"] == %{default: "0"}

    assert {:error, :invalid_response} =
             SystemInfo.read("system.status", [], fn :disk -> {:ok, "{}"} end, nil)
  end

  test "OpenSSH lists all five fixed categories and fails closed on diagnostic text" do
    read = fn {:ssh, name} -> {:ok, "#{name}-test@example.org\n"} end
    assert {:ok, result} = Lookup.invoke("openssh.query", [], read)
    assert map_size(result) == 5
    assert result["key-sig"] == ["key-sig-test@example.org"]

    assert {:error, :invalid_response} =
             Lookup.invoke("openssh.query", [], fn _ -> {:ok, "warning: unexpected"} end)

    assert {:error, :unavailable} =
             Lookup.invoke("openssh.query", [], fn _ -> {:error, :unavailable} end)

    assert {:error, :invalid_parameters} =
             Lookup.invoke("openssh.query", ["-V"], fn _ -> flunk() end)
  end

  test "release notes come from the same cached series, with numeric ordering, patch suffixes and RCs",
       %{defs: defs} do
    read = fn
      :product ->
        ~s({"product_version":"26.7.2_1","product_series":"26.7","product_license":"private","CORE_PACKAGESITE":"private"})

      :changelog_index ->
        JSON.encode!([
          %{version: "26.7.9", series: "26.7", date: "2026-10-01", body: "private"},
          %{version: "26.7.10", series: "26.7", date: "2026-11-01"},
          %{version: "26.7.r3", series: "26.7", date: "2026-06-01"},
          %{version: "27.1", series: "27.1", date: "2027-01-01"}
        ])

      {:changelog, "26.7.10", "txt"} ->
        "release"

      {:changelog, "26.7.10", "htm"} ->
        "<p>release</p>"
    end

    assert %{"product_series" => "26.7"} = invoke(defs, "firmware.product", read)
    assert "26.7.2" = invoke(defs, "firmware.changelog.current", read)
    assert "26.7.10" = invoke(defs, "firmware.changelog.latest", read)
    assert [%{version: "26.7.9"} | _] = invoke(defs, "firmware.changelog.list", read)
    assert "2026-11-01" = invoke(defs, "firmware.changelog.date", read, ["26.7.10"])

    assert %{format: "html", content: "<p>release</p>"} =
             invoke(defs, "firmware.changelog.html", read, ["26.7.10"])

    assert %{format: "text", content: "release"} =
             invoke(defs, "firmware.changelog.text", read, ["26.7.10"])

    assert {:error, :unavailable} = Filter.invoke("firmware.changelog.text", ["25.7"], defs, read)
  end

  test "installed inventories and cached pkg reads avoid refresh, lock, install and raw progress data",
       %{defs: defs} do
    read = fn
      :versions -> ["gaosense"]
      :licenses -> "os-gaosense 0.10.0 MIT, BSD\nother 1 private"
      {:license, "os-gaosense-0.10.0", id} -> id <> " license"
      {:pkg_info, "os-gaosense"} -> "os-gaosense 0.10.0 GaoSense plugin\n"
      :remote_packages -> "os-gaosense 0.10.0 sysutils/gaosense"
      :annotations -> "os-gaosense product_tier 2\nother source private"
      :upgrade_progress -> "***GOT REQUEST TO private***\nFetching private\npkg: private"
      :upgrade_log -> "Currently running private\nprivate\n***DONE***\n"
    end

    assert %{installed: true} = invoke(defs, "firmware.plugin", read, ["gaosense"])

    assert [%{text: "MIT license"}, %{text: "BSD license"}] =
             invoke(defs, "firmware.license", read, ["os-gaosense"])

    assert [%{summary: "GaoSense plugin"}] =
             invoke(defs, "firmware.details", read, ["os-gaosense"])

    assert %{source: :cache, packages: [%{name: "os-gaosense"}]} =
             invoke(defs, "firmware.remote", read)

    assert [%{tier: 2}] = invoke(defs, "firmware.tiers", read)

    assert %{events: [:request, :fetch, :package_diagnostic]} =
             invoke(defs, "firmware.status", read)

    assert %{events: [:version, :done]} = invoke(defs, "firmware.log.show", read)

    for source <- [:remote_packages, :annotations, {:pkg_info, "os-gaosense"}] do
      assert ["/usr/local/sbin/pkg", "rquery", "-U" | _] =
               OperatorProbe.read(source, &Function.identity/1, nil)
    end
  end

  test "gateways, portal, groups and legacy tunnels expose explicit fields only", %{defs: defs} do
    read = fn
      :xml -> @xml
      :portal_pid -> "2\n"
      :processes -> "1 init\n2 lighttpd\n"
      :dpingers -> ["WAN", "WAN6"]
      {:dpinger, "WAN"} -> "WAN 3456 257 5\n"
      {:dpinger, "WAN6"} -> :unavailable
    end

    assert [%{gid: 1999, members: ["root", "second"]}] = invoke(defs, "auth.list.groups", read)
    assert %{status: :running} = invoke(defs, "captiveportal.status", read)

    assert [%{reqid: 301, tunnel_remote: "192.0.2.11"}] =
             invoke(defs, "ipsec.list.legacy_vti", read)

    assert [%{status: :sampled, delay_ms: 3.456, loss_percent: 5}, %{status: :unknown}] =
             invoke(defs, "interface.gateways.status", read)
  end

  test "VPN status, policies and leases exclude remote identities and key material", %{defs: defs} do
    read = fn
      :pools ->
        "v6 fe80::1 0 / 1 / 3"

      :pool_leases ->
        "v4 192.0.2.0 1 / 1 / 254\n   192.0.2.15 online 'private'\n   192.0.2.16 offline 'private'"

      :sas ->
        "branch-1: #41, ESTABLISHED, IKEv2, private\n  local private\n"

      :policies ->
        "192.0.2.1[any] 192.0.2.2[any] any\n\tout ipsec\n\tesp/tunnel/private\n"

      :wg_ports ->
        "wg0 51820\n"

      :wg_marks ->
        "wg0 off\n"
    end

    assert %{pools: [%{name: "v6", size: 3}]} = invoke(defs, "ipsec.list.pools", read)

    assert %{leases: [%{online: true}, %{online: false}]} =
             invoke(defs, "ipsec.list.leases", read)

    assert [%{id: 41, version: 2, status: "ESTABLISHED"}] =
             invoke(defs, "ipsec.list.status", read)

    assert [%{direction: "out", type: "ipsec"}] = invoke(defs, "ipsec.list.spd", read)
    assert [%{interface: "wg0", listen_port: 51820}] = invoke(defs, "wireguard.showconf", read)

    assert {:error, :invalid_response} =
             Filter.invoke("ipsec.list.leases", [], defs, fn _ -> "foo online 'private'" end)

    for id <- [:wg_ports, :wg_marks] do
      assert ["/usr/bin/wg", "show", "all", arg] =
               OperatorProbe.read(id, &Function.identity/1, nil)

      assert arg in ["listen-port", "fwmark"]
    end
  end

  test "NetFlow and IPFW return counters only, Monit checks without running setup", %{defs: defs} do
    read = fn
      :netgraph ->
        " Name: netflow_igb0 Type: netflow ID: 00000012\nName: private Type: vlan"

      {:flowctl, "netflow_igb0"} ->
        """
        SrcIf SrcIPaddress DstIf DstIPaddress Pr SrcP DstP Pkts
        2 192.0.2.1 3 192.0.2.11 6 22 31 10
        2 192.0.2.1 3 192.0.2.12 6 22 34 15
        """

      :shaper ->
        "00010 1012 4141 8765432 queue 42 ip from private\n00020 0 0 0 allow ip"

      :monit_check ->
        :ok
    end

    assert [%{packets: 25, sources: 1, destinations: 2}] =
             invoke(defs, "netflow.cache.stats", read)

    assert [%{packets: 1012, bytes: 4141, target: 42}] = invoke(defs, "shaper.stats", read)
    assert %{valid: true} = invoke(defs, "monit.check", read)

    assert :ok =
             OperatorProbe.read(
               :monit_check,
               fn argv ->
                 assert argv == ~w(/usr/local/bin/monit -t -c /usr/local/etc/monitrc)
               end,
               nil
             )
  end

  test "RFC 5424 headers, bounded text and one live interval never return messages", %{defs: defs} do
    read = fn
      {:log, :system, :last} -> @system <> "\n" <> @system
      {:log, :system, :live} -> @system
      {:log, :filter, _} -> @system <> "\n" <> @filter
    end

    assert %{rows: [%{process: "cron", severity: 5}]} =
             invoke(defs, "system.diag.log", read, ["1"])

    assert %{text: text} = invoke(defs, "system.diag.log_stream", read)
    assert String.contains?(text, "\t5\tcron")

    assert %{interval_ms: 1000, rows: [%{severity: 5}]} =
             invoke(defs, "system.diag.log_live", read)

    assert %{rows: [%{device: "igb0", rule: 58, action: "pass"}]} =
             invoke(defs, "filter.read.log", read)

    assert %{interval_ms: 1000, rows: [%{direction: "out"}]} =
             invoke(defs, "filter.stream.log", read)

    for n <- ["0", "201", "12345", "1x"] do
      assert {:error, :invalid_parameters} =
               Filter.invoke("system.diag.log", [n], defs, fn _ -> flunk() end)
    end
  end

  test "IDS lists alert files and projects numeric classifications without labels or packets", %{
    defs: defs
  } do
    read = fn
      :alert_files ->
        [%{filename: "eve.json", bytes: 900, modified: 1_000}]

      :alerts ->
        JSON.encode!(%{
          timestamp: @time,
          alert: %{signature_id: 22, severity: 2, signature: "private", action: "blocked"},
          payload: "private"
        })
    end

    assert [%{filename: "eve.json"}] = invoke(defs, "ids.list.alertlogs", read)
    assert %{rows: [%{sid: 22, action: "blocked"}]} = invoke(defs, "ids.query.alerts", read)

    assert {:error, :invalid_response} =
             Filter.invoke("ids.query.alerts", [], defs, fn _ -> "malformed" end)
  end

  test "passive job summaries never invoke ping or a packet capture", %{defs: defs} do
    read = fn
      {:jobs, kind} when kind in [:ping, :capture] ->
        [%{id: @job, bytes: 120}]

      {:ping_result, @job} ->
        "2/3 packets received, private\n5 packets transmitted, 4 packets received, 20% packet loss"
    end

    assert %{jobs: [%{id: @job}]} = invoke(defs, "interface.ping.list", read)
    assert %{jobs: [%{id: @job}]} = invoke(defs, "interface.capture.list", read)

    assert %{samples: [%{loss_percent: 33.33}, %{received: 4, loss_percent: 20.0}]} =
             invoke(defs, "interface.ping.view", read, [@job])
  end

  test "RRD fetch bounds one hour, retains unknowns and rejects a column count mismatch", %{
    defs: defs
  } do
    read = fn
      :reports -> ["igb0-traffic", "system-processor"]
      {:report, "igb0-traffic"} -> "  in out\n\n1700000000: 1.2000e+02 -nan\n"
    end

    assert [%{topic: "traffic"}, %{topic: "system"}] = invoke(defs, "health.list", read)

    assert %{window_seconds: 3600, samples: [%{values: [120.0, nil]}]} =
             invoke(defs, "health.fetch", read, ["igb0-traffic.rrd"])

    assert {:error, :invalid_response} =
             Filter.invoke("health.fetch", ["igb0-traffic"], defs, fn _ ->
               "in out\n1700000000: 1\n"
             end)
  end

  defp invoke(defs, name, read, args \\ []) do
    assert {:ok, value} = Filter.invoke(name, args, defs, read)
    refute JSON.encode!(value) =~ "private"
    value
  end
end
