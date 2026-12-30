defmodule GaoSense.Configd.InterfacesTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.Interfaces

  @config %{
    interfaces: [
      %{id: "wan", device: "igb0", enabled: true},
      %{id: "lan", device: "igb1", enabled: false},
      %{id: "opt1", device: nil, enabled: true}
    ]
  }
  @sample %{traffic: [%{name: "igb0", rx: 10, tx: 20}]}
  @addresses [
    {~c"igb1", [flags: [:broadcast], addr: {192, 0, 2, 31}, netmask: {255, 0, 255, 0}]},
    {~c"igb0",
     [
       flags: [:up, :running],
       addr: {192, 0, 2, 27},
       netmask: {255, 255, 255, 248},
       addr: {192, 0, 2, 30},
       netmask: {255, 255, 255, 255},
       addr: {0xFE80, 0, 0, 0, 0, 0, 0, 1},
       netmask: {65535, 65535, 65535, 65535, 0, 0, 0, 0},
       addr: {0x2001, 0xDB8, 1, 2, 3, 4, 5, 6},
       netmask: {65535, 65535, 65535, 65535, 0, 0, 0, 0}
     ]},
    {~c"lo0", [flags: [:up], addr: {127, 0, 0, 1}, netmask: {255, 0, 0, 0}]}
  ]

  @link %{
    "name" => "igb0",
    "network" => "<Link#1>",
    "received-bytes" => 10,
    "sent-bytes" => 20,
    "received-packets" => 3,
    "sent-packets" => 7,
    "received-errors" => 0,
    "send-errors" => 2,
    "collisions" => 1,
    "dropped-packets" => 4
  }

  defp invoke(action, args, read) do
    Interfaces.invoke("interface." <> action, args, @sample, @config, read)
  end

  defp response(key, data) do
    fn
      ^key -> {:ok, JSON.encode!(data)}
      :oui -> {:error, :unavailable}
    end
  end

  test "interface details preserve all addresses, family, subnet and administrative state" do
    read = fn :addresses -> {:ok, @addresses} end

    assert {:ok,
            [
              %{name: "igb0", status: "running", addresses: addresses},
              %{name: "igb1", status: "stopped", details: [%{network: nil, bits: nil}]},
              %{name: "lo0"}
            ]} = invoke("list.ifconfig", [], read)

    assert addresses == ["192.0.2.27", "192.0.2.30", "fe80::1", "2001:db8:1:2:3:4:5:6"]
    assert {:ok, [%{name: "igb0"}]} = invoke("list.ifconfig", ["wan"], read)
    assert {:error, :unavailable} = invoke("list.ifconfig", ["missing"], read)
    assert {:error, :unavailable} = invoke("list.ifconfig", ["opt1"], read)
  end

  test "address uses the first IPv4 and non-link-local IPv6 and accepts an explicit device" do
    read = fn :addresses -> {:ok, @addresses} end

    assert {:ok,
            %{
              "wan" => [
                %{
                  interface: "wan",
                  device: "igb0",
                  family: "inet",
                  address: "192.0.2.27",
                  network: "192.0.2.24/29",
                  bits: 29
                },
                %{
                  family: "inet6",
                  address: "2001:db8:1:2:3:4:5:6",
                  network: "2001:db8:1:2::/64",
                  bits: 64
                }
              ]
            } = rows} = invoke("address", [], read)

    assert Map.keys(rows) |> Enum.sort() == ["lan", "wan"]

    assert {:ok, %{"lo0" => [%{network: "127.0.0.0/8"}, %{address: nil, family: "inet6"}]}} =
             invoke("address", ["lo0"], read)
  end

  test "stats select AF_LINK totals once and traffic follows enabled device assignments" do
    read =
      response(:ifstats, %{
        statistics: %{
          interface: [
            @link,
            %{@link | "name" => "igb1", "network" => "<Link#2>"},
            %{@link | "network" => "192.0.2.0/24", "received-bytes" => 999}
          ]
        }
      })

    assert {:ok, [%{name: "igb0", index: 1, rx: 10, tx: 20, tx_errors: 2, rx_drops: 4} = row]} =
             invoke("list.stats", ["wan"], read)

    assert {:ok, %{time: time, interfaces: traffic}} = invoke("show.traffic", [], read)
    assert traffic == %{"wan" => row}
    assert is_float(time)
    assert {:ok, [^row, %{name: "igb1"}]} = invoke("list.stats", [], read)
  end

  test "disabled traffic monitoring does not run the probe" do
    for action <- ~w(interface.list.stats interface.show.traffic) do
      assert {:error, :unavailable} =
               Interfaces.invoke(action, [], %{traffic: nil}, @config, fn _ ->
                 flunk("probe called")
               end)
    end
  end

  test "routes preserve equal-cost paths and scoped IPv6 addresses" do
    base = %{
      "destination" => "default",
      "gateway" => "192.0.2.1",
      "flags" => "UGS",
      "interface-name" => "igb0",
      "weight" => 1,
      "mtu" => 1500
    }

    read =
      response(:routes, %{
        "statistics" => %{
          "route-information" => %{
            "route-table" => %{
              "rt-family" => [
                %{
                  "address-family" => "Internet",
                  "rt-entry" => [base, %{base | "gateway" => "192.0.2.2"}]
                },
                %{
                  "address-family" => "Internet6",
                  "rt-entry" => [%{base | "gateway" => "fe80::1%igb0"}]
                },
                %{"address-family" => "Link"}
              ]
            }
          }
        }
      })

    assert {:ok,
            [
              %{proto: "ipv4", destination: "default", gateway: "192.0.2.1", netif: "igb0"},
              %{proto: "ipv4", destination: "default", gateway: "192.0.2.2"},
              %{proto: "ipv6", destination: "default", gateway: "fe80::1%igb0"}
            ]} = invoke("routes.list", ["-n"], read)

    assert {:ok, [%{proto: "ipv4", _children: [_, _]}, %{proto: "ipv6", gateway: "fe80::1%igb0"}]} =
             invoke("routes.list", [], read)

    assert {:ok, [_, _, _]} = invoke("routes.list", ["-n", "json"], read)
  end

  test "ARP and NDP include only complete neighbors and never consult DNS or DHCP" do
    read =
      response(:arp, %{
        "arp" => %{
          "arp-cache" => [
            %{
              "ip-address" => "192.0.2.1",
              "mac-address" => "02:00:00:00:00:01",
              "interface" => "igb0",
              "hostname" => "omitted",
              "expires" => 8
            },
            %{"incomplete" => true}
          ]
        }
      })

    assert {:ok, [%{ip: "192.0.2.1", expires: 8, intf: "igb0"} = neighbor]} =
             invoke("list.arp", ["json"], read)

    refute inspect(neighbor) =~ "omitted"

    read =
      response(:ndp, %{
        "ndp" => %{
          "neighbor-cache" => [
            %{
              "address" => "fe80::1%igb0",
              "mac-address" => "02:00:00:00:00:01",
              "interface" => "igb0",
              "permanent" => true
            },
            %{"mac-address" => "(incomplete)"},
            %{"neighbor-state" => "I"}
          ]
        }
      })

    assert {:ok, [%{ip: "fe80::1%igb0", intf: "igb0", permanent: true}]} =
             invoke("list.ndp", ["json"], read)

    assert {:ok, []} = invoke("list.arp", [], response(:arp, %{arp: %{}}))

    assert {:ok, []} =
             invoke("list.ndp", [], response(:ndp, %{"ndp" => %{"neighbor-cache" => []}}))
  end

  test "protocol statistics expose top-level counters and no arbitrary text" do
    read =
      response(:protocol, %{statistics: %{tcp: %{sent: 13, note: "omitted"}, udp: %{sent: 0}}})

    assert {:ok, %{"tcp" => %{"sent" => 13}, "udp" => %{"sent" => 0}}} =
             invoke("show.protocol", [], read)
  end

  test "unsupported parameters never reach a probe" do
    for {action, bad} <- [
          {"list.arp", ["json", "-rr"]},
          {"list.ndp", ["-d"]},
          {"routes.list", ["host"]},
          {"list.stats", ["-n"]},
          {"list.ifconfig", ["igb0", "igb1"]},
          {"address", ["../lan"]},
          {"show.protocol", ["tcp"]},
          {"show.traffic", ["1"]}
        ] do
      assert {:error, :invalid_parameters} =
               invoke(action, bad, fn _ -> flunk("probe called") end)
    end

    assert {:error, :unsupported} = invoke("flush.arp", [], fn _ -> flunk("probe called") end)
  end

  test "failed or malformed probes do not turn into fabricated counters or empty tables" do
    for rows <- [
          [],
          [@link, @link],
          [Map.delete(@link, "received-bytes")],
          [%{@link | "sent-bytes" => -1}]
        ] do
      assert {:error, :invalid_response} =
               invoke("list.stats", [], response(:ifstats, %{statistics: %{interface: rows}}))
    end

    for action <- ~w(routes.list list.arp list.ndp list.stats show.protocol) do
      assert {:error, :invalid_response} = invoke(action, [], fn _ -> {:ok, "malformed"} end)
      assert {:error, :invalid_response} = invoke(action, [], fn _ -> {:ok, "{}"} end)
      assert {:error, :too_large} = invoke(action, [], fn _ -> {:error, :too_large} end)
    end
  end
end
