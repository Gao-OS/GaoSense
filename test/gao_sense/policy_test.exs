defmodule GaoSense.PolicyTest do
  use ExUnit.Case, async: true

  alias GaoSense.Policy

  @lab %{
    wan: "em0",
    lan: "em1",
    lan_cidr: "192.168.50.0/24",
    management_ip: "192.168.50.2",
    management_port: 443
  }

  test "the complete candidate only permits management and tagged LAN transit" do
    assert {:ok, text} = Policy.render(@lab)

    assert text == """
           set state-policy if-bound
           nat on em0 inet from 192.168.50.0/24 to any tagged GAOSENSE_LAN -> (em0:0)
           block all
           block in quick on em1 inet from self to any
           block in quick on em1 inet from { 192.168.50.0, 192.168.50.255 } to any
           pass in quick on em1 inet proto tcp from 192.168.50.2 to (em1:0) port 443 flags S/SA keep state
           block in quick on em1 inet from any to self
           block in quick on em1 inet from any to { 192.168.50.0/24, (em0:broadcast), 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 }
           pass in quick on em1 inet from 192.168.50.0/24 to any tag GAOSENSE_LAN keep state
           pass out quick on em0 inet from (em0:0) to any tagged GAOSENSE_LAN keep state
           """
  end

  test "all RFC 1918 blocks, non-octet boundaries and both management port limits" do
    for {cidr, host, broadcast} <- [
          {"10.0.0.0/8", "10.0.0.1", "10.255.255.255"},
          {"172.16.0.0/12", "172.31.255.254", "172.31.255.255"},
          {"192.168.0.0/16", "192.168.0.1", "192.168.255.255"},
          {"172.30.128.0/17", "172.30.255.254", "172.30.255.255"},
          {"192.168.1.252/30", "192.168.1.254", "192.168.1.255"}
        ],
        port <- [1, 65_535] do
      config = %{
        wan: "vtnet0",
        lan: "igb1",
        lan_cidr: cidr,
        management_ip: host,
        management_port: port
      }

      assert {:ok, text} = Policy.render(config)
      assert text =~ "nat on vtnet0 inet from #{cidr}"
      assert text =~ "#{broadcast} } to any"
      assert text =~ "from #{host} to (igb1:0) port #{port} flags S/SA keep state"
      assert text =~ "pass out quick on vtnet0 inet from (vtnet0:0)"
    end
  end

  test "requires exactly the expected atom keys" do
    for invalid <- [nil, [], 1, "config", %{}, Map.put(@lab, :extra, true)] do
      assert {:error, :invalid_config} = Policy.render(invalid)
    end

    for {key, value} <- @lab do
      missing = Map.delete(@lab, key)
      assert {:error, :invalid_config} = Policy.render(missing)

      assert {:error, :invalid_config} =
               Policy.render(Map.put(missing, Atom.to_string(key), value))
    end
  end

  test "rejects duplicate interfaces, groups, reserved devices and PF expressions" do
    assert {:error, :invalid_interfaces} = Policy.render(%{@lab | wan: @lab.lan})

    for key <- [:wan, :lan],
        name <- [
          nil,
          1,
          "",
          "0",
          "em",
          "lo0",
          "pflog0",
          "pfsync0",
          "enc0",
          "123abc0",
          "abcdefghijklmno1",
          "em0:0",
          "(em0)",
          "em0 ",
          "em0\n",
          "em0\npass all",
          "em0,em1",
          "em0#",
          <<"em", 255, "0">>
        ] do
      assert {:error, :invalid_interfaces} = Policy.render(Map.put(@lab, key, name))
    end
  end

  test "CIDRs must be canonical, usable and wholly within a single RFC 1918 network" do
    for cidr <- [
          nil,
          24,
          "0.0.0.0/0",
          "127.0.0.0/8",
          "100.64.0.0/10",
          "10.0.0.0/7",
          "172.0.0.0/11",
          "172.15.0.0/16",
          "172.32.0.0/16",
          "192.168.0.0/15",
          "192.168.50.1/24",
          "192.168.50.0/31",
          "192.168.50.0/32",
          "192.168.50.0/33",
          "192.168.50.0/-1",
          "192.168.50.0/024",
          "192.168.50.0/+24",
          "192.168.050.0/24",
          "192.168.50.0/24\n",
          "192.168.50.0/24/1",
          "192.168.50.0",
          "10.0.0.0/8\npass all",
          "fd00::/64",
          <<"10.0.0.0/", 255>>
        ] do
      assert {:error, :invalid_lan_cidr} = Policy.render(%{@lab | lan_cidr: cidr})
    end
  end

  test "management must be one canonical IPv4 host inside the LAN" do
    for ip <- [
          nil,
          :any,
          {192, 168, 50, 2},
          "192.168.50.0",
          "192.168.50.255",
          "192.168.51.2",
          "192.168.50.256",
          "192.168.50.002",
          "192.168.12802",
          "192.168.50.2/32",
          "192.168.50.2\n",
          "192.168.50.2\x00",
          "192.168.50.2 #",
          "::ffff:192.168.50.2",
          "any",
          <<"192.168.50.", 255>>
        ] do
      assert {:error, :invalid_management_ip} = Policy.render(%{@lab | management_ip: ip})
    end
  end

  test "management port must be an integer in the TCP port range" do
    for port <- [nil, false, 0, -1, 65_536, 443.0, "443", "443\npass all"] do
      assert {:error, :invalid_management_port} = Policy.render(%{@lab | management_port: port})
    end
  end
end
