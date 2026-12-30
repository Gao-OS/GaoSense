defmodule GaoSense.Configd.NativeReadsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Catalog,
    CatalogRead,
    Config,
    Executor,
    Import,
    InterfaceExtra,
    Interfaces,
    Lookup,
    ReportTables,
    SystemInfo
  }

  @xml """
  <opnsense>
    <system><pf_share_forward>1</pf_share_forward><password>private</password></system>
    <OPNsense><Interfaces><settings><disableipv6>1</disableipv6></settings></Interfaces></OPNsense>
    <virtualip_carp_maintenancemode>1</virtualip_carp_maintenancemode>
    <virtualip><vip><mode>carp</mode><password>private</password></vip><vip><mode>ipalias</mode></vip></virtualip>
  </opnsense>
  """
  @sample %{visibility: :restricted}
  @config %{interfaces: [%{id: "wan", device: "em0", enabled: true}]}
  defp read(data), do: fn id -> {:ok, Map.fetch!(data, id)} end

  defp extra(name, data, config \\ @config) do
    InterfaceExtra.invoke("interface." <> name, [], @sample, config, read(data), nil)
  end

  @tag :tmp_dir
  test "import yields bounded CARP and defaults inputs, discards descriptions and preserves prior generation on bad policy",
       %{tmp_dir: dir} do
    File.write!(Path.join(dir, "actions_configd.conf"), """
    [actions]
    command:configd.actions
    type:inline
    parameters:%s
    message:private
    description:private
    """)

    path = Path.join(dir, "snapshot")
    assert {:ok, %{config: config, imported_at: time} = import} = Import.publish(@xml, dir, path)

    assert config.read_options == %{
             ipv6: false,
             share_forward: true,
             hostwatch_enabled: true,
             stock_system_267: false,
             development: false,
             no_root: false,
             ikev1: false,
             legacy_ikev1: false,
             maintenance: true,
             carp_vips: 1
           }

    refute File.read!(path) =~ "private"

    assert {:ok, %{value: [entry], sampled_at: ^time}} =
             Executor.invoke(path, "configd.actions", ["json"])

    assert entry.mode == :native
    assert entry.action == "configd actions"
    refute inspect(entry) =~ "private"
    assert {:error, :invalid_parameters} = Executor.invoke(path, "configd.actions", ["raw"])

    assert {:ok, defaults} = SystemInfo.invoke("system.sysctl.defaults", [], nil, config)
    assert map_size(defaults) == 58
    assert defaults["net.pf.share_forward6"].default == "1"
    assert defaults["net.pf.share_forward"].default == "1"
    assert defaults["net.inet6.ip6.rfc6204w3"].default == "0"
    assert {:error, :unavailable} = SystemInfo.invoke("system.sysctl.defaults", [], nil, %{})

    data = %{carp: "net.inet.carp.allow: 1\nnet.inet.carp.demotion: 10\n"}

    assert {:ok, %{carp_vips: 1, maintenance: true, status: :maintenance}} =
             extra("show.carp", data, config)

    assert {:ok, %{status: :demoted}} =
             extra("show.carp", data, put_in(config.read_options.maintenance, false))

    raw = import |> JSON.encode!() |> JSON.decode!()

    assert {:error, :invalid_import} =
             Catalog.decode(put_in(raw, ["config", "read_options", "maintenance"], "1"))

    assert {:error, :invalid_import} =
             Catalog.decode(put_in(raw, ["config", "read_options", "carp_vips"], -1))

    duplicate =
      String.replace(@xml, "</system>", "<pf_share_forward>1</pf_share_forward></system>")

    assert {:error, :invalid_config} = Import.publish(duplicate, dir, path)
    assert {:ok, ^import} = Import.load(path)
  end

  test "empty configuration reproduces stock defaults and CARP absence" do
    assert {:ok, tree} = Config.parse("<opnsense/>")
    assert {:ok, opts} = Config.read_options(tree)
    assert opts.ipv6 and not opts.share_forward

    assert {:ok, %{status: :unavailable, carp_vips: 0}} =
             extra("show.carp", %{carp: ""}, %{read_options: opts})
  end

  test "sysctl joins permitted values and metadata and never passes caller OIDs to a probe" do
    data = %{
      system_stats: "hw.ncpu: 2\n",
      tunables: "net.inet.ip.forwarding: 1\nnet.route.multipath: 0\n",
      descriptions: "hw.ncpu: Number of CPUs\nnet.inet.ip.forwarding: Forward: IPv4\n",
      writable: "net.inet.ip.forwarding\n",
      boot_tunables: "net.route.multipath\nnet.inet.ip.forwarding\n"
    }

    assert {:ok, items} = SystemInfo.read("system.sysctl.gather", [], read(data), nil)
    assert items["hw.ncpu"].type == "r"
    assert items["net.route.multipath"].type == "t"
    assert %{type: "w", description: "Forward: IPv4"} = items["net.inet.ip.forwarding"]

    assert {:ok, %{"hw.ncpu" => "2", "net.route.multipath" => "0"} = pair} =
             SystemInfo.read(
               "system.sysctl.values",
               ["hw.ncpu,net.route.multipath"],
               read(data),
               nil
             )

    assert map_size(pair) == 2

    assert {:error, :invalid_parameters} =
             SystemInfo.read("system.sysctl.values", ["kern.env"], fn _ -> flunk() end, nil)

    for {source, invalid} <- [
          tunables: "net.route.multipath: unknown",
          descriptions: "secret: leak",
          writable: "kern.env"
        ] do
      assert {:error, :invalid_response} =
               SystemInfo.read(
                 "system.sysctl.gather",
                 [],
                 read(Map.put(data, source, invalid)),
                 nil
               )
    end
  end

  test "catalogs use plugin IDs, avoid duplicates and ignore timezone aliases" do
    assert {:ok, opts} = CatalogRead.invoke("system.ha.options", [], fn :opendns -> false end)
    assert map_size(opts) == 32
    assert opts["syslog"] == "Netflow / Insight"
    assert opts["syslog-ng"] == "System logging"

    assert {:ok, %{"opendns" => "OpenDNS"}} =
             CatalogRead.invoke("system.ha.options", [], fn :opendns -> true end)

    assert {:ok, apps} =
             CatalogRead.invoke("syslog.list.applications", [], fn :syslog ->
               [{"plugin.conf", ~S|# program("private")
       program("filterlog") or program("custom")|}]
             end)

    assert %{facility: "plugin", program: "custom"} in apps
    refute inspect(apps) =~ "private"
    assert Enum.uniq_by(apps, & &1.program) == apps

    assert {:ok, zones} =
             Lookup.invoke(
               "system.list.timezones",
               [],
               read(%{
                 zones:
                   "/usr/share/zoneinfo/Etc/UTC\n/usr/share/zoneinfo/Asia/Shanghai\n/usr/share/zoneinfo/Asia/Chongqing",
                 zone_table: "# index\nCN\t+3114+12128\tAsia/Shanghai\tChina\n"
               })
             )

    assert zones == %{"Etc/UTC" => "Etc/UTC", "Asia/Shanghai" => "Asia/Shanghai"}
  end

  test "enabled discovery is authoritative, full rows contain UTC times, and unavailable data cannot fall back" do
    row = %{
      device: "em0",
      ether: "00:AA:BB:00:00:01",
      address: "2001:db8::1",
      protocol: "inet6",
      vendor: "Example",
      first_seen: "2026-01-01 00:00:00",
      last_seen: "2026-01-01 00:30:00",
      notes: "private"
    }

    data = JSON.encode!([row])

    assert {:ok, [basic]} =
             Lookup.invoke("hostwatch.dump", [], read(%{hostwatch: true, hosts: data}))

    assert basic == %{
             source: "discovery",
             ether: "00:aa:bb:00:00:01",
             ip_address: "2001:db8::1",
             ifname: "em0"
           }

    assert {:ok, [full]} =
             Lookup.invoke("hostwatch.dump_full", [], read(%{hostwatch: true, hosts_full: data}))

    assert full.vendor == "Example"
    assert full.last_seen == "2026-01-01T00:30:00Z"
    refute inspect(full) =~ "private"

    for bad <- [
          %{row | protocol: "inet"},
          %{row | first_seen: "2027-01-01 00:00:00"},
          %{row | ether: "bad"}
        ] do
      assert {:error, :invalid_response} =
               Lookup.invoke(
                 "hostwatch.dump_full",
                 [],
                 read(%{hostwatch: true, hosts_full: JSON.encode!([bad])})
               )
    end

    assert {:error, :unavailable} =
             Lookup.invoke("hostwatch.dump", [], fn
               :hostwatch -> {:ok, true}
               :hosts -> {:error, :unavailable}
             end)

    assert {:error, :too_large} =
             Lookup.invoke(
               "hostwatch.dump",
               [],
               read(%{hostwatch: true, hosts: JSON.encode!(List.duplicate(%{}, 2001))})
             )

    {_, sql, _} = ReportTables.query(:hosts)
    refute sql =~ "organization_name"
    assert sql =~ "ORDER BY last_seen DESC"
    assert sql =~ "LIMIT 2001"
  end

  test "adjacency views use only static hosts and vendor prefixes, preserving NDP scope" do
    data = %{
      arp:
        JSON.encode!(%{
          "arp" => %{
            "arp-cache" => [
              %{
                "ip-address" => "192.0.2.1",
                "interface" => "em0",
                "mac-address" => "aa:bb:cc:00:00:01"
              }
            ]
          }
        }),
      ndp:
        JSON.encode!(%{
          "ndp" => %{
            "neighbor-cache" => [
              %{
                "address" => "fe80::1%em0",
                "interface" => "em0",
                "mac-address" => "AA:BB:CC:00:00:02",
                "neighbor-state" => "R"
              }
            ]
          }
        }),
      hosts_file: "192.0.2.1 router # private\n",
      oui: "MA-L,AABBCC,Example,private"
    }

    assert {:ok, [%{manufacturer: "Example", hostname: "router"}]} =
             Interfaces.invoke("interface.list.arp", ["json", "-r"], nil, nil, read(data))

    assert {:ok, [%{manufacturer: "Example", state: "R", ip: "fe80::1%em0"}]} =
             Interfaces.invoke("interface.list.ndp", [], nil, nil, read(data))

    assert {:error, :invalid_parameters} =
             Interfaces.invoke("interface.list.arp", ["-r", "-r"], nil, nil, fn _ -> flunk() end)
  end

  test "kernel inventory reports link-layer metadata and maps assignments, ignoring reserved LAGG ports" do
    rows = [
      {~c"em0",
       [
         flags: [:up, :running],
         hwaddr: [0, 1, 2, 3, 4, 5],
         addr: {169, 254, 0, 1},
         addr: {192, 0, 2, 1},
         netmask: {255, 255, 255, 0},
         broadaddr: {192, 0, 2, 255}
       ]}
    ]

    input = read(%{addresses: rows})

    assert {:ok, [%{mac: "00:01:02:03:04:05", flags: ["up", "running"]}]} =
             Interfaces.invoke("interface.list.ifconfig", ["wan"], nil, @config, input)

    assert {:ok, %{"wan" => [%{address: "192.0.2.1", broadcast: "192.0.2.255"}, _]}} =
             Interfaces.invoke("interface.address", [], nil, @config, input)

    media = """
    em0: flags=1<UP>
    \tether 00:01:02:03:04:05
    em1: flags=1<UP>
    \tether 00:01:02:03:04:06
    lagg0: flags=1<UP>
    \tlaggport: em1 flags=0<>
    wg0: flags=1<UP>
    """

    assert {:ok, options} = extra("list.assign-opts", %{media: media})
    assert options["em0"].assigned == "wan"
    refute options["em1"]
    assert options["wg0"].group == "wg"
    assert options["lagg0"].group == "lagg"
  end

  test "kernel socket queues and descriptor backlog are joined without emitting endpoints" do
    data = %{
      sockets:
        JSON.encode!(%{
          statistics: %{
            socket: [
              %{
                "protocol" => "tcp4",
                "tcp-state" => "ESTABLISHED",
                "receive-bytes-waiting" => 42,
                "send-bytes-waiting" => 7,
                "remote" => "private"
              }
            ]
          }
        }),
      sockstat:
        JSON.encode!(%{
          sockstat: %{
            socket: [%{proto: "tcp4", local: %{address: "192.0.2.1", port: 80}, user: "private"}]
          }
        }),
      listen_queues:
        JSON.encode!(%{
          statistics: %{
            socket: [
              %{
                "protocol" => "tcp4",
                "local" => %{"address" => "192.0.2.1", "port" => "80"},
                "listen-queue-sizes" => String.pad_trailing("3/2/128", 32)
              }
            ]
          }
        })
    }

    assert {:ok, %{entries: [%{state: "ESTABLISHED", rx_queue: 42, tx_queue: 7}]}} =
             extra("show.sockets", data)

    assert {:ok, %{entries: [%{listen: %{pending: 3, incomplete: 2, limit: 128}}]} = output} =
             extra("dump.sockstat", data)

    refute inspect(output) =~ "192.0.2"
    refute inspect(output) =~ "private"
    assert {:error, :invalid_response} = extra("dump.sockstat", %{data | listen_queues: "bad"})
  end

  test "new watchdog gates never change CLI definitions into runnable reads" do
    for name <- ~w(interface.loopback.configure plugins.configure.dns plugins.configure.dhcp) do
      assert ActionRegistry.trial_gate?(name)
      assert %{mode: :local} = ActionRegistry.lookup(name)
    end
  end
end
