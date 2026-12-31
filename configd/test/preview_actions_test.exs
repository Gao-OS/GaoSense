defmodule GaoSense.Configd.PreviewActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    Filter,
    Import,
    Observation,
    PreviewRegistry,
    Protocol,
    Services
  }

  @moduletag :tmp_dir
  @id "22bdc2c9-195b-460a-8213-bee40b418802"
  @xml """
  <opnsense>
  <system>
    <user><uid>0</uid><name>root</name><password>private</password></user>
    <user><uid>2001</uid><name>alice</name><shell>/bin/sh</shell></user>
    <group><gid>2000</gid><name>ops</name><member>2001,2020</member></group>
    <ssh><enabled/><port>2222</port></ssh>
  </system>
  <OPNsense>
    <OpenVPN><Instances><Instance uuid="#{@id}">
      <vpnid>2</vpnid><role>client</role><remote>private</remote>
    </Instance></Instances></OpenVPN>
    <wireguard><general><enabled>1</enabled></general><server><servers>
      <server uuid="#{@id}"><instance>7</instance><privkey>private</privkey></server>
    </servers></server></wireguard>
  </OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, _, _, fields} <- PreviewRegistry.definitions() do
      [topic, section] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {key, value} -> "#{key}:#{value}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{section}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "all 25 previews stay local and only OpenSSH has a separate service path", %{
    defs: defs,
    tmp_dir: dir
  } do
    assert map_size(defs) == 25
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish("<opnsense/>", dir, path)
    no_probe = fn _ -> flunk("unexpected access") end

    for {name, row} <- defs do
      assert Actions.mode(name, row) == :local
      assert Services.authorized?(name, row) == String.starts_with?(name, "openssh.")
      assert Actions.mode(name, %{row | source: "actions_mine.conf"}) == :catalog

      for field <- ~w(command parameters type allowed_groups errors cache_ttl) do
        changed = %{row | options: Map.put(row.options, field, "other")}
        assert Actions.mode(name, changed) == :catalog
        assert {:error, :denied} = Filter.invoke(name, [], Map.put(defs, name, changed), no_probe)
      end

      assert [1, "error", "local_only"] =
               Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
               |> JSON.decode!()

      for args <- [["../outside"], ["x\n"], ["--apply"], ["*", "extra"]] do
        assert {:error, :invalid_parameters} = Filter.invoke(name, args, defs, no_probe)
      end

      assert {:error, :invalid_parameters} = Observation.invoke(name, [], :full, no_probe)
    end
  end

  test "VPN operations select one UUID, infer steps from device state and omit private fields", %{
    defs: defs
  } do
    read = fn
      :xml -> @xml
      :devices -> %{"wg7" => []}
    end

    for {topic, device, cases} <- [
          {"wireguard", "wg7",
           [
             {"start", [], :already_present},
             {"stop", [:stop], nil},
             {"restart", [:stop, :start], nil}
           ]},
          {"openvpn", "ovpnc2",
           [{"start", [:start], nil}, {"stop", [], :device_absent}, {"restart", [:start], nil}]}
        ],
        {verb, steps, blocker} <- cases do
      action = topic <> "." <> verb

      assert {:ok,
              %{preview: true, target: %{device: ^device}, steps: ^steps, blocker: ^blocker} =
                response} =
               Filter.invoke(action, [@id], defs, read)

      refute JSON.encode!(response) =~ "private"

      assert {:error, :unavailable} =
               Filter.invoke(action, [String.replace(@id, "22b", "33b")], defs, read)
    end
  end

  test "account previews compare local records, never return passwords or invoke hooks", %{
    defs: defs
  } do
    read = fn
      :xml -> @xml
      :passwd -> "root:*:0:0:root:/root:/bin/sh\nbob:*:2000:2000:private:/home:/bin/sh\n"
      :groups -> "ops:*:2000:private\n"
      :processes -> " 5 sshd\n 7 sshd-session\n"
    end

    preview = fn action, args ->
      assert {:ok, %{preview: true} = result} = Filter.invoke(action, args, defs, read)
      refute JSON.encode!(result) =~ "private"
      result
    end

    assert %{free_uid: 2002} = preview.("auth.add.user", ["agent"])
    assert %{blocker: :already_exists} = preview.("auth.add.user", ["bob"])
    assert %{operation: :protected} = preview.("auth.sync.user", ["root"])
    assert %{operation: :create} = preview.("auth.sync.user", ["alice"])
    assert %{operation: :remove} = preview.("auth.sync.user", ["bob"])
    assert %{operation: :update, members: 2, unresolved: 1} = preview.("auth.sync.group", ["ops"])
    assert %{group_count: 1, local: false} = preview.("auth.user.changed", ["alice"])
    assert %{blocker: :already_running} = preview.("openssh.start", [])

    for action <- ~w(openssh.stop openssh.restart) do
      assert %{disconnect_risk: true, processes: 2, port: 2222} = preview.(action, [])
    end
  end

  test "retention reports count only the requested files with no names or contents", %{defs: defs} do
    read = fn {:retention, key} ->
      names =
        case key do
          :backups -> ["private.xml", "private-old.xml"]
          :packages -> ["cache.pkg", "cache.txz", "ignore"]
          :changelog -> ["index.json", "26.7.htm", "changelog.txz", "changelog.txz.sig"]
          :health -> ["system.rrd", "other.rrd"]
          :alerts -> ["eve.json", "eve.json.1"]
          :ping -> [@id <> ".json", @id <> ".log", "other.log"]
          :capture -> [@id <> ".json", @id <> "_em0.pcap", @id <> ".zip", "other.zip"]
          other when other in [:queries, :event, :progress, :update_log] -> ["private"]
        end

      for name <- names, do: %{name: name, size: 5, modified: 1}
    end

    for {name, args, files, operation} <- [
          {"health.flush", ["system.rrd"], 1, :remove},
          {"ids.drop.alertlog", ["eve.json"], 1, :truncate},
          {"ids.drop.alertlog", ["eve.json.1"], 1, :remove},
          {"interface.capture.remove", [@id], 3, :remove},
          {"interface.capture.archive", [@id], 2, :archive},
          {"interface.ping.remove", [@id], 2, :remove},
          {"firmware.changelog.remove", [], 2, :reset_index},
          {"firmware.log.clear", [], 1, :remove},
          {"firmware.flush", [], 1, :remove},
          {"firmware.cleanup", [], 2, :package_cache},
          {"system.flush.config_history", [], 3, :remove},
          {"unbound.qstats.reset", [], 1, :restart_required}
        ] do
      assert {:ok, %{preview: true, files: ^files, operation: ^operation, bytes: n} = result} =
               Filter.invoke(name, args, defs, read)

      assert n == files * 5
      refute JSON.encode!(result) =~ "private"
    end

    assert {:error, :invalid_parameters} = Filter.invoke("health.flush", ["*"], defs, read)
    assert {:error, :unavailable} = Filter.invoke("ids.drop.alertlog", ["eve.json.9"], defs, read)
  end

  test "Kea previews match exact addresses through the existing read-only API", %{defs: defs} do
    for {family, ip} <- [{:kea4, "192.0.2.1"}, {:kea6, "2001:db8::1"}] do
      lease = %{
        "ip-address" => ip,
        "valid-lft" => 300,
        "cltt" => 100,
        "subnet-id" => 2,
        "hostname" => "private"
      }

      for {leases, blocker} <- [{[], :not_found}, {[lease], nil}, {[lease, lease], :ambiguous}] do
        read = fn ^family -> JSON.encode!(%{result: 0, arguments: %{leases: leases}}) end

        assert {:ok, %{preview: true, blocker: ^blocker} = result} =
                 Filter.invoke("kea.delete.lease", [ip], defs, read)

        refute JSON.encode!(result) =~ "private"
      end
    end
  end

  test "the 13 public reads reject arbitrary arguments before accessing any data" do
    names =
      for name <- ActionRegistry.names(),
          ActionRegistry.lookup(name).handler == :observation,
          do: name

    assert length(names) == 13

    for name <- names do
      assert ActionRegistry.lookup(name).mode == :native

      assert {:error, :invalid_parameters} =
               Observation.invoke(name, ["../x"], :full, fn _ -> flunk() end)
    end
  end

  test "every public observation projects its own source and withholds process and log data" do
    read = fn
      :processes ->
        "1 charon\n2 lighttpd\n3 unbound\n4 radvd\n5 python3.11\n6 private\n"

      :charon_pid ->
        "1"

      :portal_pid ->
        "2"

      :unbound_pid ->
        "3"

      :radvd_pid ->
        "4"

      :flowd_pid ->
        "5"

      :alerts ->
        flunk("must not read alerts")

      :alert_files ->
        [%{filename: "eve.json", modified: 100, bytes: 2}]

      {:report, "lan-traffic"} ->
        "rx tx\n100: nan 2.5"

      :ntpd ->
        "remote refid st t when poll reach delay offset jitter\n===\n*192.0.2.1 .GPS. 2 u 1 64 377 1.0 2.1 0.1"

      :packages ->
        "opnsense 26.7 opnsense/core 1 0\n"

      :product ->
        ~s({"product_version":"26.7","token":"private"})

      {:reporting, :progress_users} ->
        "USER CMD PID FD\nroot private 1 2"

      :upgrade_progress ->
        "***GOT REQUEST TO private\n***DONE***"

      :upgrade_log ->
        "Installing private\n"
    end

    observe = fn name, args ->
      assert {:ok, value} = Observation.invoke(name, args, :full, read)
      refute JSON.encode!(value) =~ "private"
      value
    end

    for name <-
          ~w(unbound.status ipsec.status radvd.status captiveportal.status netflow.aggregate.status) do
      assert %{status: :running} = observe.(name, [])
    end

    assert [%{filename: "eve.json"}] = observe.("ids.list.alertlogs", [])
    assert %{samples: [%{values: [nil, 2.5]}]} = observe.("health.fetch", ["lan-traffic"])
    assert %{ntpq_servers: [%{stratum: 2}]} = observe.("ntpd.status", [])
    assert [%{name: "opnsense"}] = observe.("firmware.local", [])
    assert %{version_matches: true} = observe.("firmware.health", [])
    assert %{busy: true} = observe.("firmware.running", [])
    assert %{events: [:request, :done]} = observe.("firmware.status", [])
    assert %{events: [:install]} = observe.("firmware.log.show", [])

    assert {:error, :too_large} =
             Observation.invoke("ids.list.alertlogs", [], :full, fn :alert_files ->
               List.duplicate(%{filename: String.duplicate("a", 128)}, 4_096)
             end)

    assert {:error, :unavailable} =
             Observation.invoke("firmware.log.show", [], :full, fn _ -> throw(:unavailable) end)
  end

  test "visibility limits never report a hidden process as stopped or idle" do
    read = fn
      :unbound_pid -> "99"
      :processes -> "22 sshd\n"
      {:reporting, :progress_users} -> "USER CMD PID FD\n"
    end

    assert {:ok, %{status: :unknown}} =
             Observation.invoke("unbound.status", [], :restricted, read)

    assert {:ok, %{status: :stopped}} = Observation.invoke("unbound.status", [], :full, read)
    assert {:ok, %{busy: nil}} = Observation.invoke("firmware.running", [], :restricted, read)
    assert {:ok, %{busy: false}} = Observation.invoke("firmware.running", [], :full, read)
  end
end
