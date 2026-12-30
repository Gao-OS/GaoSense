defmodule GaoSense.Configd.InterfaceExtraTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{ActionRegistry, InterfaceExtra, InterfaceRegistry}

  @sample %{visibility: :restricted, traffic: []}
  @config %{
    interfaces: [
      %{id: "lan", device: "igb1", enabled: true},
      %{id: "wan", device: "igb0", enabled: false}
    ]
  }
  @media """
  igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
  \tdescription: private
  \tether 00:11:22:33:44:55
  \tstatus: active
  \tsupported media:
  \t\tmedia autoselect
  \t\tmedia 100baseTX mediaopt full-duplex
  igb1: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500
  \tether 02:01:ab:cd:01:ab
  \tstatus: no carrier (private)
  \tsupported media:
  \t\tmedia autoselect
  lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384
  \tinet 127.0.0.1 netmask 0xff000000
  """

  defp call(action, input, args \\ []) do
    InterfaceExtra.invoke(
      "interface." <> action,
      args,
      @sample,
      @config,
      fn key -> {:ok, Map.fetch!(input, key)} end,
      fn 1000 -> :ok end
    )
  end

  test "compiled handlers require all upstream parameters and metadata" do
    for {name, mode, :interface_extra, opts} <- InterfaceRegistry.definitions() do
      assert mode == ActionRegistry.match_definition(name, "actions_interface.conf", opts)

      assert :catalog ==
               ActionRegistry.match_definition(name, "actions_interface.local.conf", opts)

      assert :catalog ==
               ActionRegistry.match_definition(
                 name,
                 "actions_interface.conf",
                 Map.put(opts, "allowed_groups", "wheel")
               )

      assert :catalog ==
               ActionRegistry.match_definition(
                 name,
                 "actions_interface.conf",
                 Map.put(opts, "parameters", "--bad")
               )
    end
  end

  test "invalid request arguments never reach a probe" do
    for {name, _, _, _} <- InterfaceRegistry.definitions(), args <- [["--raw"], ["1", "2"]] do
      read = fn key -> send(self(), {:read, key}) end

      assert {:error, :invalid_parameters} =
               InterfaceExtra.invoke(name, args, @sample, @config, read, &Process.sleep/1)

      refute_received {:read, _}
    end
  end

  test "hardware options distinguish administrative state and carrier and omit private details" do
    assert {:ok, options} = call("list.assign-opts", %{media: @media})

    assert Map.new(options, fn {k, v} -> {k, Map.take(v, [:mac, :up, :status])} end) == %{
             "igb0" => %{mac: "00:11:22:33:44:55", up: true, status: "active"},
             "igb1" => %{mac: "02:01:ab:cd:01:ab", up: false, status: "no carrier"}
           }

    assert {:ok, media} = call("list.media-opts", %{media: @media})
    assert Enum.sort(media["autoselect"].ifs) == ["igb0", "igb1"]
    assert media["100baseTX mediaopt full-duplex"].ifs == ["igb0"]
    assert map_size(media) == 2
    assert {:error, :invalid_response} = call("list.media-opts", %{media: "unrecognized"})
  end

  test "wireless inventory and CARP distinguish missing modules from errors" do
    assert {:ok, %{}} = call("list.wlan-adapters", %{wlan: ""})

    assert {:ok, %{"iwm0" => "iwm0", "ath1" => "ath1"}} =
             call("list.wlan-adapters", %{wlan: "iwm0 ath1 \n"})

    assert {:error, :invalid_response} = call("list.wlan-adapters", %{wlan: "sysctl: error"})
    assert {:ok, %{available: false}} = call("show.carp", %{carp: ""})

    assert {:ok, %{available: true, allow: false, demotion: -5}} =
             call("show.carp", %{carp: "net.inet.carp.allow: 0\nnet.inet.carp.demotion: -5\n"})

    assert {:error, :invalid_response} = call("show.carp", %{carp: "net.inet.carp.allow: 1\n"})
  end

  test "the bounded XML parser projects only country names and regulatory domains" do
    data = """
    <regulatory-data>
      <regulatory-domains><rd id="fcc"><name>FCC</name></rd></regulatory-domains>
      <country-codes>
        <country id="US"><name>United States</name><rd ref="fcc"/></country>
        <country id="ZZ"><name>Other</name><rd ref="unknown"/></country>
      </country-codes>
    </regulatory-data>
    """

    assert {:ok, %{"fcc" => "FCC"}} = call("wlan.regdomain", %{regdomain: data}, ["domain"])

    assert {:ok, %{"US" => "United States (US fcc)", "ZZ" => "Other (ZZ)"}} =
             call("wlan.regdomain", %{regdomain: data}, ["country"])

    assert {:error, :invalid_response} =
             call("wlan.regdomain", %{regdomain: "<!DOCTYPE foo>" <> data}, ["domain"])
  end

  test "DUIDs prefer the enabled assignment or an exact unambiguous neighbor" do
    assert {:ok, data} = call("settings.gen_duid", %{media: @media})
    assert data.ll == "00:03:00:01:02:01:AB:CD:01:AB"
    assert data.llt =~ ~r/^00:01:00:01(:[0-9A-F]{2}){4}:02:01:AB:CD:01:AB$/
    assert data.en =~ ~r/^00:02:00:00:D2:6D(:[0-9A-F]{2}){8}$/
    assert data.uuid =~ ~r/^00:04(:[0-9A-F]{2}){16}$/

    row = %{
      "ip-address" => "192.0.2.1",
      "mac-address" => "02:01:02:03:04:05",
      "interface" => "igb1"
    }

    table = fn rows -> %{arp: JSON.encode!(%{"arp" => %{"arp-cache" => rows}})} end

    assert {:ok, %{ll: "00:03:00:01:02:01:02:03:04:05"}} =
             call("settings.gen_duid", table.([row]), ["192.0.2.1"])

    assert {:ok, %{ll: "00:03:00:01:02:01:AB:CD:01:AB"}} =
             call("settings.gen_duid", Map.put(table.([row]), :media, @media), ["192.0.2.11"])

    other = Map.put(row, "mac-address", "02:01:02:03:04:06")
    assert {:error, :unavailable} = call("settings.gen_duid", table.([row, other]), ["192.0.2.1"])
  end

  test "socket rows and counts omit peer, process, and unrecognized protocol data" do
    for {action, key, container, field} <- [
          {"show.sockets", :sockets, "statistics", "protocol"},
          {"dump.sockstat", :sockstat, "sockstat", "proto"}
        ] do
      sockets =
        for proto <- ["tcp4", "tcp4", "private"],
            do: %{field => proto, "pid" => 42, "remote" => "private"}

      data = %{
        key => JSON.encode!(%{container => %{"socket" => sockets}}),
        listen_queues: JSON.encode!(%{statistics: %{socket: []}})
      }

      assert {:ok, result} = call(action, data)

      refute inspect(result) =~ "private"
      assert length(result.entries) == 3

      assert Map.delete(result, :entries) == %{
               protocols: %{"tcp4" => 2, "other" => 1},
               visibility: :restricted,
               total: 3
             }

      assert {:error, :invalid_response} = call(action, Map.put(data, key, "bad"))
    end
  end

  test "a restricted UNIX-only listener table needs no Internet sockets, headings or addresses" do
    path = "/var/run/private test.sock"

    sockstat =
      JSON.encode!(%{
        sockstat: %{
          socket: [
            %{proto: "stream", local: %{path: path}, user: "private", pid: 42},
            %{proto: "dgram", foreign: %{path: path}},
            %{proto: "seqpacket"}
          ]
        }
      })

    queue = %{"queue-length" => 2, "incomplete-queue-length" => 1, "queue-limit" => 30}
    rows = [%{}, queue, Map.put(queue, "path", path), %{}]
    data = %{sockstat: sockstat, listen_queues: JSON.encode!(%{statistics: %{socket: rows}})}

    assert {:ok,
            %{
              protocols: %{"unix" => 3},
              entries: [
                %{listen: %{pending: 2, incomplete: 1, limit: 30}},
                %{listen: nil},
                %{listen: nil}
              ]
            } = result} =
             call("dump.sockstat", data)

    refute JSON.encode!(result) =~ "private"

    for bad <- [
          %{},
          %{statistics: %{socket: "bad"}},
          %{statistics: %{socket: [%{"queue-limit" => 2}]}},
          %{statistics: %{socket: [Map.put(queue, "queue-length", -1)]}},
          %{
            statistics: %{
              socket: [
                %{
                  "protocol" => "tcp4",
                  "listen-queue-sizes" => "1/2",
                  "local" => %{"address" => "192.0.2.1", "port" => "80"}
                }
              ]
            }
          }
        ] do
      assert {:error, :invalid_response} =
               call("dump.sockstat", %{data | listen_queues: JSON.encode!(bad)})
    end
  end

  test "BPF and netisr return projected counters without process data" do
    assert {:error, :invalid_parameters} = call("show.bpf", %{bpf: ""})
    assert {:ok, []} = InterfaceExtra.bpf(fn :bpf -> {:ok, ""} end)

    rows = [
      %{
        "received-packets" => 12,
        "dropped-packets" => 1,
        "filter-packets" => 6,
        "store-buffer-length" => 10,
        "hold-buffer-length" => 11,
        "interface-name" => "igb0",
        "process" => "private"
      }
    ]

    data = JSON.encode!(%{"bpf-statistics" => %{"bpf-entry" => rows}})

    assert {:ok, [%{received: 12, dropped: 1, interface: "igb0"}] = result} =
             InterfaceExtra.bpf(fn :bpf -> {:ok, data} end)

    refute JSON.encode!(result) =~ "private"

    w = %{
      "cpu" => 0,
      "workstream" => 0,
      "name" => "ip",
      "length" => 1,
      "watermark" => 2,
      "dispatched" => 3,
      "hybrid-dispatched" => 4,
      "queue-drops" => 5,
      "queued" => 6,
      "handled" => 7
    }

    proto = %{"name" => "ip", "protocol" => 1, "queue-limit" => 256}
    data = JSON.encode!(%{"netisr" => %{protocol: [proto], workstream: [%{work: [w]}]}})

    assert {:ok, %{protocols: [%{limit: 256}], work: [%{dropped: 5, handled: 7}]}} =
             call("show.netisr", %{netisr: data})

    assert {:error, :invalid_response} = call("show.netisr", %{netisr: "{}"})
  end

  test "host rankings join both directions on enabled devices and ignore disabled or unselected links" do
    row = %{
      device: "igb1",
      address: "192.0.2.1",
      direction: "in",
      bytes: 99,
      time: 600,
      detail: "private"
    }

    rows = [
      row,
      %{row | direction: "out", bytes: 201},
      %{row | address: "2001:db8::1", bytes: 101},
      %{row | device: "igb0", bytes: 1000}
    ]

    for args <- [["--hosts"], ["--hosts", "lan"], ["--hosts", "igb1"]] do
      assert {:ok,
              %{
                scope: "hosts",
                source: "netflow",
                window_start: 600,
                window_seconds: 300,
                ranked: [
                  %{rx_bytes: 99, tx_bytes: 201, total_bytes: 300, mean_bits_per_second: 8},
                  %{address: "2001:db8::1"}
                ]
              } = result} =
               call("show.top", %{flow_hosts: JSON.encode!(rows)}, args)

      refute JSON.encode!(result) =~ "private"
    end

    assert {:ok, %{ranked: []}} =
             call("show.top", %{flow_hosts: JSON.encode!(rows)}, ["--hosts", "wan"])

    for invalid <- [[row, row], [%{row | address: "bad"}], [row, %{row | time: 900}]] do
      assert {:error, :invalid_response} =
               call("show.top", %{flow_hosts: JSON.encode!(invalid)}, ["--hosts"])
    end

    deny = fn _ -> flunk("unexpected probe") end

    assert {:error, :unavailable} =
             InterfaceExtra.invoke(
               "interface.show.top",
               ["--hosts"],
               %{@sample | traffic: nil},
               @config,
               deny,
               nil
             )

    assert {:error, :invalid_parameters} =
             InterfaceExtra.invoke(
               "interface.show.top",
               ["--hosts", "lan/other"],
               @sample,
               @config,
               deny,
               nil
             )

    assert {:error, :too_large} =
             InterfaceExtra.invoke(
               "interface.show.top",
               ["--hosts"],
               @sample,
               @config,
               fn :flow_hosts -> throw(:too_large) end,
               nil
             )
  end

  test "one traffic interval reports only enabled assignments and flags counter reset" do
    read = fn :ifstats ->
      receive do
        {:sample, n} ->
          rows =
            for name <- ~w(igb0 igb1) do
              %{
                "name" => name,
                "network" => "<Link#1>",
                "received-bytes" => n,
                "sent-bytes" => n + 1,
                "received-packets" => 2,
                "sent-packets" => 3,
                "received-errors" => 0,
                "send-errors" => 0,
                "collisions" => 0,
                "dropped-packets" => 1
              }
            end

          {:ok, JSON.encode!(%{"statistics" => %{"interface" => rows}})}
      after
        0 -> flunk("unexpected sample")
      end
    end

    traffic = fn sample ->
      InterfaceExtra.invoke("interface.stream.traffic", ["1"], sample, @config, read, fn 1000 ->
        :ok
      end)
    end

    assert {:error, :unavailable} = traffic.(%{@sample | traffic: nil})
    for n <- [10, 17, 12, 2], do: send(self(), {:sample, n})
    assert {:ok, %{interfaces: links}} = traffic.(@sample)
    assert Map.keys(links) == ["lan"]
    assert %{name: "igb1", rx: 7, tx: 7} = links["lan"]
    assert {:ok, %{interfaces: %{"lan" => %{reset: true}}}} = traffic.(@sample)

    for n <- [10, 20], do: send(self(), {:sample, n})

    assert {:ok, %{interfaces: %{"lan" => %{rx: 10}}}} =
             InterfaceExtra.invoke(
               "interface.stream.traffic",
               ["3"],
               @sample,
               @config,
               read,
               fn 3000 -> :ok end
             )

    for n <- [20, 25], do: send(self(), {:sample, n})

    assert {:ok, %{scope: "interfaces", ranked: [%{id: "lan", total_bytes: 10}]}} =
             InterfaceExtra.invoke(
               "interface.show.top",
               ["lan,igb1"],
               @sample,
               @config,
               read,
               fn 1000 -> :ok end
             )

    assert {:error, :invalid_parameters} =
             InterfaceExtra.invoke(
               "interface.show.top",
               ["../../../"],
               @sample,
               @config,
               read,
               fn 1000 -> :ok end
             )
  end
end
