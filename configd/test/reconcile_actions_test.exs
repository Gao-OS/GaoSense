defmodule GaoSense.Configd.ReconcileActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    CatalogRead,
    EditControl,
    Filter,
    Import,
    Protocol,
    ReconcileRegistry,
    Services
  }

  @moduletag :tmp_dir

  @xml """
  <opnsense>
    <interfaces>
      <wan><if>igb0</if></wan><lan><if>igb1</if></lan><opt1><if>igb2</if></opt1>
    </interfaces>
    <hasync><pfsyncinterface>lan</pfsyncinterface><pfsyncpeerip>192.0.2.9</pfsyncpeerip>
      <pfsyncdefer>1</pfsyncdefer><password>secret</password></hasync>
    <bridges><bridged><bridgeif>bridge0</bridgeif><members>lan,opt1</members><stp>lan</stp></bridged></bridges>
    <laggs><lagg><laggif>lagg1</laggif><proto>failover</proto><members>ix0,ix1</members>
      <primary_member>ix1</primary_member></lagg></laggs>
    <gres><gre><greif>gre0</greif><if>wan</if><remote-addr>203.0.113.1</remote-addr>
      <tunnel-local-addr>192.0.2.2</tunnel-local-addr><tunnel-remote-addr>192.0.2.1</tunnel-remote-addr></gre></gres>
    <gifs><gif><gifif>gif0</gifif><ipaddr>2001:db8:2::9</ipaddr><remote-addr>2001:db8:2::1</remote-addr>
      <tunnel-local-addr>192.0.2.3</tunnel-local-addr><tunnel-remote-addr>192.0.2.4</tunnel-remote-addr></gif></gifs>
    <wireless><clone><if>iwm0</if><cloneif>iwm0_wlan0</cloneif><mode>hostap</mode>
      <auth_server_shared_secret>secret</auth_server_shared_secret></clone></wireless>
    <virtualip><vip><mode>ipalias</mode><interface>wan</interface><subnet>198.51.100.3</subnet><subnet_bits>32</subnet_bits></vip>
      <vip><mode>carp</mode><interface>lan</interface><subnet>192.0.2.99</subnet><subnet_bits>24</subnet_bits>
        <password>secret</password><vhid>9</vhid></vip></virtualip>
    <OPNsense>
      <Interfaces>
        <loopbacks><loopback><deviceId>1</deviceId></loopback><loopback><deviceId>7</deviceId></loopback></loopbacks>
        <taps><tap><deviceId>4</deviceId></tap></taps>
        <vxlans><vxlan><deviceId>0</deviceId><vxlanid>307</vxlanid><vxlanlocal>198.51.100.3</vxlanlocal>
          <vxlanremote>198.51.100.10</vxlanremote><vxlandev>wan</vxlandev></vxlan></vxlans>
        <neighbors><neighbor><etheraddr>02:00:00:00:00:0A</etheraddr><ipaddress>192.0.2.9</ipaddress></neighbor>
          <neighbor><etheraddr>02:00:00:00:00:0B</etheraddr><ipaddress>2001:db8::9</ipaddress></neighbor></neighbors>
        <settings><disablechecksumoffloading>0</disablechecksumoffloading><dhcp6_duid>secret</dhcp6_duid></settings>
      </Interfaces>
      <Gateways><gateway_item><name>GW</name><interface>wan</interface><gateway>198.51.100.1</gateway>
        <monitor_disable>0</monitor_disable><monitor>203.0.113.9</monitor></gateway_item>
        <gateway_item><disabled>1</disabled></gateway_item></Gateways>
      <DHCRelay><relays><enabled>1</enabled><interface>lan</interface><destination>target</destination>
        <agent_info>1</agent_info><circuit_id>secret</circuit_id></relays>
        <destinations uuid="target"><server>203.0.113.2,203.0.113.3</server></destinations></DHCRelay>
      <radvd><entries><interface>lan</interface><mode>managed</mode></entries>
        <entries><enabled>0</enabled></entries></radvd>
    </OPNsense>
  </opnsense>
  """
  @devices %{"igb0" => ["198.51.100.3"], "igb1" => ["192.0.2.1"], "lo1" => [], "bridge0" => []}

  setup %{tmp_dir: dir} do
    for {name, _, _, fields} <- ReconcileRegistry.definitions() do
      [topic, section] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{section}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "all new names require exact definitions and each local action is blocked on the normal socket",
       %{tmp_dir: dir, defs: defs} do
    assert map_size(defs) == 30
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish("<opnsense/>", dir, path)
    no_read = fn _ -> flunk("unexpected probe") end

    for {name, definition} <- defs do
      %{mode: mode, handler: handler} = ActionRegistry.lookup(name)
      assert Actions.mode(name, definition) == mode
      assert :catalog = Actions.mode(name, %{definition | source: "actions_altered.conf"})

      for key <- ~w(command type parameters allowed_groups cache_ttl environment root_dir) do
        edited = %{definition | options: Map.put(definition.options, key, "changed")}
        assert Actions.mode(name, edited) == :catalog
        assert {:error, :denied} = Filter.invoke(name, [], Map.put(defs, name, edited), no_read)
      end

      if mode == :local do
        assert [1, "error", "local_only"] =
                 Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
                 |> JSON.decode!()
      end

      reason =
        if handler in [:network_preview, :published], do: :invalid_parameters, else: :denied

      assert {:error, ^reason} = Filter.invoke(name, ["../apply"], defs, no_read)
    end
  end

  test "13 lifecycle additions need a matching grant or local CLI", %{tmp_dir: dir} do
    services =
      for {name, :local, :operator_service, _} <- ReconcileRegistry.definitions(), do: name

    assert length(services) == 13

    for name <- services do
      [verb | parts] = name |> String.split(".") |> Enum.reverse()
      id = parts |> Enum.reverse() |> Enum.join(".")
      request = JSON.encode!([1, "valid", ["service", id, verb]])
      fail = fn _ -> flunk("unexpected web execution") end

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

      resolve = fn ^id, ^verb -> {:ok, :fixed, verb} end

      run = fn
        :fixed, ^verb ->
          send(self(), :changed)
          {:ok, 0, ""}

        :fixed, "status" ->
          if verb == "stop", do: {:ok, 1, "not running"}, else: {:ok, 0, "running"}
      end

      assert {:ok, %{operation: ^verb}} =
               Services.manage(id, verb, dir, nil, :local, resolve, run)

      assert_received :changed
      refute_received :changed
    end
  end

  test "portal status pins the dispatcher PID even with other lighttpd zones" do
    call = fn "/bin/pgrep", ["-x", "lighttpd"], "2", true -> {:ok, 0, "31\n45\n"} end
    assert {:ok, 0, "45"} = Services.portal_status(call, fn :portal_pid -> "45\n" end)
    assert {:ok, 1, _} = Services.portal_status(call, fn :portal_pid -> nil end)
    assert :error = Services.portal_status(call, fn :portal_pid -> "5" end)

    assert :error =
             Services.portal_status(call, fn :portal_pid ->
               if Process.put(:pid_probe, true), do: "31", else: "45"
             end)
  end

  test "portal stop waits for the original dispatcher to exit despite pidfile removal" do
    call = fn
      "/bin/pgrep", ["-x", "lighttpd"], _, true ->
        n = Process.get(:probes, 0)
        Process.put(:probes, n + 1)
        {:ok, 0, if(n < 2, do: "31\n45\n", else: "31\n")}

      "/usr/local/etc/rc.d/captiveportal", ["onestop"], _, false ->
        refute Process.put(:stopped, true)
        {:ok, 0, ""}
    end

    read = fn :portal_pid -> unless Process.get(:stopped), do: "45" end
    assert {:ok, 0, _} = Services.portal_change("stop", call, read)
    assert Process.get(:probes) == 3
    assert :error = Services.portal_change("stop", call, read)
  end

  test "radvd checks the generated config and refuses a mismatched process or concurrent edit" do
    Process.put(:active, true)
    config = "/var/etc/radvd.conf"
    pid = "/var/run/radvd.pid"

    read = fn
      ^config -> "fixture"
      ^pid -> "31\n"
    end

    call = fn
      "/bin/pgrep", ["-x", "radvd"], _, true ->
        if Process.get(:active), do: {:ok, 0, "31\n"}, else: {:ok, 1, ""}

      "/usr/local/sbin/radvd", ["-c", "-C", ^config], _, true ->
        send(self(), :checked)
        {:ok, 0, ""}

      "/bin/pkill", ["-TERM", "-x", "-F", ^pid, "radvd"], _, true ->
        assert_received :checked
        Process.put(:active, false)
        {:ok, 0, ""}

      "/usr/local/sbin/radvd", ["-d1", "-p", ^pid, "-C", ^config, "-m", "syslog"], _, false ->
        refute Process.get(:active)
        Process.put(:active, true)
        {:ok, 0, ""}
    end

    assert {:ok, 0, _} = Services.radvd("restart", call, read)
    assert :error = Services.radvd("stop", call, fn ^pid -> "99" end)

    assert :error =
             Services.radvd("restart", call, fn ^config ->
               if Process.put(:seen, true), do: "edited", else: "first"
             end)

    assert_received :checked
    assert Process.get(:active)
  end

  defp probe(:xml), do: @xml
  defp probe(:devices), do: @devices

  defp steps(defs, name) do
    assert {:ok, %{preview: true, steps: rows} = data} = Filter.invoke(name, [], defs, &probe/1)
    refute JSON.encode!(data) =~ "secret"
    rows
  end

  test "link plans resolve logical members, handle failover precedence and show unavailable devices",
       %{defs: d} do
    assert {:ok,
            %{
              missing_devices: ["igb2"],
              steps: [
                %{
                  target: "bridge0",
                  operation: :configure,
                  parameters: %{members: ["igb1", "igb2"], spanning_tree: ["igb1"]}
                }
              ]
            }} =
             Filter.invoke("interface.bridge.configure", [], d, &probe/1)

    assert [%{parameters: %{ports: ["ix1", "ix0"]}}] = steps(d, "interface.lagg.configure")

    assert [%{target: "lo1", operation: :present}, %{target: "lo7", operation: :create}] =
             steps(d, "interface.loopback.configure")

    assert [%{target: "tap04"}] = steps(d, "interface.tap.configure")

    assert [%{target: "iwm0_wlan0", parameters: %{mode: "hostap"}}] =
             steps(d, "interface.wlan.configure")

    assert [%{parameters: %{checksum: true, tso: false, vlan_filter: :unchanged}} | _] =
             steps(d, "interface.settings.configure")
  end

  test "GRE, GIF and VXLAN derive distinct inner and outer family settings", %{defs: d} do
    assert [
             %{
               parameters: %{
                 source: "198.51.100.3",
                 destination: "203.0.113.1",
                 peer: "192.0.2.1"
               }
             }
           ] = steps(d, "interface.gre.configure")

    assert [
             %{
               parameters: %{
                 source: "2001:db8:2::9",
                 destination: "2001:db8:2::1",
                 peer: "192.0.2.4"
               }
             }
           ] = steps(d, "interface.gif.configure")

    assert [%{target: "vxlan0", parameters: %{vni: 307, destination_port: 4789}}] =
             steps(d, "interface.vxlan.configure")
  end

  test "VIP, gateway, PFSync, relay, RA and neighbor plans project selected fields only", %{
    defs: d
  } do
    assert [%{operation: :present}, %{operation: :configure_carp, parameters: %{vhid: 9}}] =
             steps(d, "interface.vip.configure")

    assert [%{operation: :monitor, parameters: %{add_route: true, target: "203.0.113.9"}}] =
             steps(d, "interface.monitor.configure")

    assert [%{operation: :configure_sync, parameters: %{syncdev: "igb1", defer: true}}] =
             steps(d, "interface.pfsync.configure")

    assert [
             %{
               operation: :relay,
               parameters: %{servers: ["203.0.113.2", "203.0.113.3"], family: :inet}
             }
           ] = steps(d, "dhcrelay.configure")

    assert [%{operation: :advertise, parameters: %{managed: true, autonomous: false}}] =
             steps(d, "radvd.configure")

    assert [
             %{operation: :set_arp, parameters: %{mac: "02:00:00:00:00:0a"}},
             %{operation: :set_ndp}
           ] = steps(d, "interface.neighbor.configure")
  end

  test "malformed, duplicate, out of range, or mixed-family models cannot produce valid plans", %{
    defs: d
  } do
    for {name, old, replacement} <- [
          {"interface.bridge.configure", "lan,opt1", "lan,igb1"},
          {"interface.loopback.configure", ">7</deviceId>", ">1</deviceId>"},
          {"interface.vxlan.configure", ">307<", ">16777216<"},
          {"interface.gre.configure", ">192.0.2.1<", ">2001:db8::1<"},
          {"interface.wlan.configure", "iwm0_wlan0", "../passwd"},
          {"dhcrelay.configure", "203.0.113.2,203.0.113.3", "203.0.113.2,2001:db8::1"}
        ] do
      bad = fn
        :xml -> String.replace(@xml, old, replacement)
        :devices -> @devices
      end

      assert {:error, :invalid_response} = Filter.invoke(name, [], d, bad)
    end
  end

  test "offline blocklist matching respects policy order, source prefix and wildcard boundaries",
       %{defs: d} do
    data = %{
      "config" => %{
        "general" => %{"has_wildcards" => true},
        "1" => %{"source_nets" => ["192.0.2.0/24", "::1/128"]},
        "2" => %{"source_nets" => ["127.0.0.0/8"]}
      },
      "data" => %{
        "example.org" => [
          %{"idx" => "1", "wildcard" => true},
          %{"idx" => "2", "wildcard" => true}
        ],
        "exact.net" => [%{"idx" => "2"}],
        "other.net" => [%{"idx" => "1"}]
      }
    }

    invoke = fn domain, json ->
      Filter.invoke("unbound.domain.test", [domain], d, fn :dnsbl -> JSON.encode!(json) end)
    end

    assert {:ok, %{action: :block, match: "example.org"}} = invoke.("A.Example.Org.", data)
    assert {:ok, %{action: :block}} = invoke.("exact.net", data)

    for domain <- ["other.net", "otherexample.org", "abc.exact.net"] do
      assert {:ok, %{action: :pass}} = invoke.(domain, data)
    end

    assert {:error, :invalid_parameters} = invoke.("example.org,abc.net", data)

    assert {:error, :unavailable} =
             invoke.("exact.net", put_in(data, ["config", "2", "passlist"], ".*"))
  end

  test "promoted system and release reads return normalized values and reject unindexed documents" do
    read = fn
      :rootfs -> "Filesystem Type\n/dev/ada0 ufs\n"
      :formats -> "dev.cpu.3.temperature: IK\n"
      :changelog_index -> ~s([{"version":"26.7.2","series":"26.7","date":"2026-09-01"}])
      {:changelog, "26.7.2", "htm"} -> "<p>release</p>"
      {:changelog, "26.7.2", "txt"} -> "release"
    end

    assert {:ok, %{supported: false}} = CatalogRead.invoke("zfs.snapshot.supported", [], read)
    assert {:ok, ["dev.cpu.3.temperature"]} = CatalogRead.invoke("system.sensors", [], read)

    assert {:ok, %{content: "release"}} =
             CatalogRead.invoke("firmware.changelog.text", ["26.7.2"], read)

    assert {:ok, %{content: "<p>release</p>"}} =
             CatalogRead.invoke("firmware.changelog.html", ["26.7.2"], read)

    assert {:error, :unavailable} =
             CatalogRead.invoke("firmware.changelog.html", ["26.7.3"], read)

    assert {:error, :invalid_parameters} =
             CatalogRead.invoke("firmware.changelog.text", ["../passwd"], read)
  end
end
