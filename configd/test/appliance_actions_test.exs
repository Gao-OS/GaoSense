defmodule GaoSense.Configd.ApplianceActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    ApplianceRegistry,
    Filter,
    Import,
    Lookup,
    Protocol,
    SystemInfo
  }

  @moduletag :tmp_dir
  @service_actions ~w(kea.status hostwatch.status unbound.start unbound.stop unbound.restart
                    dnsmasq.start dnsmasq.stop dnsmasq.restart)

  setup %{tmp_dir: dir} do
    reads = for {name, _, _, _} <- ApplianceRegistry.definitions(), do: name

    for name <- @service_actions ++ reads do
      %{source: source, options: opts} = ActionRegistry.lookup(name)
      [_, verb] = String.split(name, ".", parts: 2)
      raw = Enum.map_join(opts, "\n", fn {key, value} -> "#{key}:#{value}" end)
      File.write!(Path.join(dir, source), "[#{verb}]\n#{raw}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "every new action requires its own exact definition and every local action is socket-denied",
       %{tmp_dir: dir, defs: defs} do
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish("<opnsense/>", dir, path)
    assert map_size(defs) == 36

    for {name, defn} <- defs do
      %{mode: mode} = ActionRegistry.lookup(name)
      assert Actions.mode(name, defn) == mode
      assert :catalog = Actions.mode(name, %{defn | source: "actions_edited.conf"})

      for key <- ~w(command parameters type allowed_groups errors cache_ttl environment) do
        altered = %{defn | options: Map.put(defn.options, key, "altered")}
        assert :catalog = Actions.mode(name, altered)
      end

      if mode == :local do
        assert [1, "error", "local_only"] =
                 Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
                 |> JSON.decode!()

        reason =
          if ActionRegistry.lookup(name).handler == :service,
            do: :denied,
            else: :invalid_parameters

        assert {:error, ^reason} =
                 Filter.invoke(name, ["--reset"], defs, fn _ -> flunk("unexpected command") end)
      end
    end
  end

  test "approved 26.7 differences cannot relax access groups", %{defs: defs} do
    for name <-
          ~w(kea.list.dhcp_options kea.list.dhcp_options6 system.sensors system.sysctl.gather) do
      expected = defs[name]

      options =
        if name == "system.sysctl.gather",
          do: Map.delete(expected.options, "ttl"),
          else: Map.replace!(expected.options, "cache_ttl", "86400")

      assert Actions.mode(name, %{expected | options: options}) ==
               ActionRegistry.lookup(name).mode

      assert Actions.mode(name, %{expected | options: Map.put(options, "allowed_groups", "wheel")}) ==
               :catalog
    end

    for name <- ~w(dnsmasq.stop unbound.stop system.diag.activity) do
      definition = defs[name]

      assert :catalog =
               Actions.mode(name, %{
                 definition
                 | options: Map.delete(definition.options, "allowed_groups")
               })
    end
  end

  test "Kea option catalogs are independent of dnsmasq binaries and skip giant unassigned IPv6 ranges" do
    read = fn
      :dhcp4 -> {:ok, "0,Pad\n3,Router\n5-6,Unassigned\n255,End"}
      :dhcp6 -> {:ok, "23,DNS\n24-65535,Unassigned"}
    end

    assert {:ok, %{"Assigned" => %{"3" => "router [3]"}, "Unassigned" => v4}} =
             Lookup.invoke("kea.list.dhcp_options", [], read)

    assert map_size(v4) == 2

    assert {:ok, %{"Assigned" => %{"23" => "dns [23]"}, "Unassigned" => v6}} =
             Lookup.invoke("kea.list.dhcp_options6", [], read)

    assert v6 == %{}

    assert {:error, :too_large} =
             Lookup.invoke("kea.list.dhcp_options6", [], fn _ -> {:ok, "5-65535,assigned"} end)
  end

  test "lease projection validates both families and removes wire-controlled strings", %{
    defs: defs
  } do
    payload = fn ip, data ->
      lease =
        Map.merge(
          %{
            "ip-address" => ip,
            "cltt" => 1000,
            "valid-lft" => 60,
            "subnet-id" => 2,
            "hostname" => "private",
            "client-id" => "private",
            "duid" => "private"
          },
          data
        )

      JSON.encode!(%{result: 0, arguments: %{leases: [lease]}})
    end

    read = fn
      :kea4 -> payload.("192.0.2.7", %{})
      :kea6 -> payload.("2001:db8::", %{"prefix-len" => 56})
    end

    assert {:ok, %{records: [%{expire: 1060, prefix_len: 32}]} = v4} =
             Filter.invoke("kea.list.leases4", [], defs, read)

    assert {:ok, %{records: [%{expire: 1060, prefix_len: 56}]} = v6} =
             Filter.invoke("kea.list.leases6", [], defs, read)

    refute JSON.encode!([v4, v6]) =~ "private"

    for bad <- [
          payload.("192.0.2.2", %{}),
          payload.("2001:db8::2", %{"prefix-len" => 129}),
          payload.("2001:db8::2", %{"valid-lft" => -1}),
          "malformed"
        ] do
      assert {:error, :invalid_response} =
               Filter.invoke("kea.list.leases6", [], defs, fn _ -> bad end)
    end

    assert {:ok, %{records: []}} =
             Filter.invoke("kea.list.leases6", [], defs, fn _ -> ~s({"result":3}) end)

    assert {:error, :unavailable} =
             Filter.invoke("kea.list.leases6", [], defs, fn _ -> ~s({"result":1}) end)
  end

  test "resolver uses only the reviewed host with no nameserver override", %{defs: defs} do
    read = fn
      :resolvers ->
        "search local\nnameserver 192.0.2.3 # primary\nnameserver ::1\nnameserver invalid\nnameserver 192.0.2.3"

      {:dns, "example.test", :a} ->
        ["192.0.2.8"]

      {:dns, "example.test", :aaaa} ->
        []
    end

    assert {:ok, ["192.0.2.3", "::1"]} = Filter.invoke("system.list.nameservers", [], defs, read)

    assert {:ok, %{a: ["192.0.2.8"], aaaa: []}} =
             Filter.invoke("dns.query", ["example.test"], defs, read)

    for args <- [
          [],
          ["--help"],
          [".."],
          ["example.test", "127.0.0.1"],
          ["a\nb"],
          [String.duplicate("a", 64)]
        ] do
      assert {:error, :invalid_parameters} =
               Filter.invoke("dns.query", args, defs, fn _ -> flunk() end)
    end
  end

  test "passive neighbor views include vendor only for the full view" do
    read = fn
      :hostwatch ->
        {:ok, false}

      :arp ->
        {:ok,
         ~s({"arp":{"arp-cache":[{"mac-address":"AA:BB:CC:00:11:22","ip-address":"192.0.2.5","interface":"igb0"}]}})}

      :ndp ->
        {:ok,
         ~s({"ndp":{"neighbor-cache":[{"mac-address":"00:00:00:00:00:01","address":"fe80::1%igb0","interface":"igb0"}]}})}

      :oui ->
        {:ok, "MA-L,AABBCC,Acme,private"}
    end

    assert {:ok, [%{ifname: "igb0"} = row, _]} = Lookup.invoke("hostwatch.dump", [], read)
    refute Map.has_key?(row, :vendor)

    assert {:ok, [%{vendor: "Acme"}, %{vendor: nil}]} =
             Lookup.invoke("hostwatch.dump_full", [], read)
  end

  test "OS catalogs filter non-shell entries, metadata, and inventory-only values" do
    read = fn
      :shells ->
        {:ok, "# System\n/bin/sh\n/usr/local/bin/opnsense-shell\n/a/../b"}

      :zone_table ->
        {:ok, "CN\t+3114+12128\tAsia/Shanghai\n"}

      key when key in [:tunables, :descriptions, :boot_tunables, :writable] ->
        {:ok, ""}

      :zones ->
        {:ok,
         "/usr/share/zoneinfo/zone.tab\n/usr/share/zoneinfo/Asia/Shanghai\n/usr/share/zoneinfo/right/Asia/Shanghai"}

      :system_stats ->
        {:ok, "hw.ncpu: 4\nkern.ostype: FreeBSD\n"}
    end

    assert {:ok, shells} = Lookup.invoke("system.list.shells", [], read)
    assert shells == %{"/bin/sh" => "/bin/sh"}
    assert {:ok, zones} = Lookup.invoke("system.list.timezones", [], read)
    assert zones == %{"Asia/Shanghai" => "Asia/Shanghai"}

    assert {:ok, %{"zh_CN" => "Chinese (Simplified)"}} =
             Lookup.invoke("system.list.locales", [], read)

    assert {:ok, %{"hw.ncpu" => %{value: "4"}}} =
             SystemInfo.read("system.sysctl.gather", [], read, nil)

    assert {:error, :invalid_response} =
             SystemInfo.read(
               "system.sysctl.gather",
               [],
               fn _ -> {:ok, "kern.env: secret"} end,
               nil
             )
  end

  test "local TLS catalogs only accept supported version filters" do
    read = fn
      :openssl ->
        {:error, :unavailable}

      :openssl_base ->
        {:ok, "OpenSSL 3.5.0 other fields"}

      :suites ->
        {:ok, ~s("0xC0,0x2C",TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,Y,Y)}

      :curves ->
        {:ok, "  secp384r1 : label\n  prime256v1: label"}

      :ciphers ->
        {:ok,
         "  0x13,0x02 - TLS_AES_256_GCM_SHA384 TLSv1.3 Kx=any\n  0xC0,0x2C - ECDHE-ECDSA-AES256-GCM-SHA384 TLSv1.2 Kx=ECDH"}
    end

    assert {:ok, "OpenSSL 3.5.0"} = Lookup.invoke("system.openssl.version", [], read)
    assert {:ok, %{"secp384r1" => "secp384r1"}} = Lookup.invoke("system.tls.groups", [], read)
    assert {:ok, entries} = Lookup.invoke("system.ssl.ciphers", [], read)
    assert map_size(entries) == 2

    assert %{"Kx" => "ECDH", description: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"} =
             entries["ECDHE-ECDSA-AES256-GCM-SHA384"]

    assert {:ok, %{"X25519" => "X25519", "ffdhe4096" => "ffdhe4096"}} =
             Lookup.invoke("system.tls.groups", [], read)

    for {filter, match} <- [
          {"TLSv1.3", "TLS_AES_256_GCM_SHA384"},
          {"pre-TLSv1.3", "ECDHE-ECDSA-AES256-GCM-SHA384"}
        ] do
      assert {:ok, names} = Lookup.invoke("system.ssl.ciphers-keyval", [filter], read)
      assert Map.keys(names) == [match]
    end

    assert {:error, :invalid_parameters} =
             Lookup.invoke("system.ssl.ciphers-keyval", ["-V"], fn _ -> flunk() end)
  end

  test "process statuses require matching PID and process identity", %{defs: defs} do
    read = fn
      :processes -> "  7 charon\n  8 python3.11\n"
      :flowd_pid -> "8\n"
      :charon_pid -> "7"
      :radvd_pid -> "7"
      :activity -> " 7 2.0  100 charon\n 8 12.8 120 python3.11"
    end

    assert {:ok, %{status: :running}} = Filter.invoke("ipsec.status", [], defs, read)
    assert {:ok, %{status: :running}} = Filter.invoke("netflow.aggregate.status", [], defs, read)
    assert {:ok, %{status: :unknown}} = Filter.invoke("radvd.status", [], defs, read)
    assert {:ok, %{status: :stopped}} = Filter.invoke("radvd.status", [], defs, fn _ -> nil end)
    assert {:ok, [%{pid: 8}, %{pid: 7}]} = Filter.invoke("system.diag.activity", [], defs, read)
  end

  test "service counters, NTP times, packages and boot environments omit extraneous data", %{
    defs: defs
  } do
    read = fn
      :ntpd ->
        "remote refid st t when poll reach delay offset jitter\n========================\n*192.0.2.3 10.2.0.1 2 u 1 64 377 1.2 2.1 0.23"

      :syslog ->
        "Source;SourceId;SourceInstance;State;Type;Number\nsource;private;private;a;processed;55\n"

      :formats ->
        "dev.cpu.0.tjmax: IK\ndev.cpu.0.temperature: IK1\nhw.a: IU"

      :packages ->
        "os-gaosense 0.9.0 sysutils/gaosense 0 0\n"

      :rootfs ->
        "Filesystem Type\nzroot/ROOT/default zfs 12 34 56\n"

      :boot_environments ->
        "default\tNR\t/\t3G\t2026-01-01 00:00\n"
    end

    assert {:ok, %{ntpq_servers: [%{stratum: 2, status: "*"}]}} =
             Filter.invoke("ntpd.status", [], defs, read)

    assert {:ok, [%{count: 55}] = stats} = Filter.invoke("syslog.stats", [], defs, read)
    refute JSON.encode!(stats) =~ "private"
    assert {:ok, ["dev.cpu.0.temperature"]} = Filter.invoke("system.sensors", [], defs, read)

    assert {:ok, [%{name: "os-gaosense", locked: false}]} =
             Filter.invoke("firmware.local", [], defs, read)

    assert {:ok, %{supported: true}} = Filter.invoke("zfs.snapshot.supported", [], defs, read)
    assert {:ok, [%{name: "default"}]} = Filter.invoke("zfs.snapshot.list", [], defs, read)
  end

  test "WireGuard uses specific readouts and rejects rows with extra columns", %{defs: defs} do
    key = Base.encode64(:binary.copy(<<1>>, 32))

    read = fn
      :transfers -> "wg0\t#{key}\t55\t6"
      :handshakes -> "wg0\t#{key}\t741"
    end

    assert {:ok, %{records: [%{rx: 55, tx: 6}]}} = Filter.invoke("wireguard.show", [], defs, read)

    assert {:ok, [%{latest_handshake: 741}]} =
             Filter.invoke("wireguard.showhandshake", [], defs, read)

    assert {:error, :invalid_response} =
             Filter.invoke("wireguard.show", [], defs, fn _ -> "wg0 private extra 2 3" end)
  end
end
