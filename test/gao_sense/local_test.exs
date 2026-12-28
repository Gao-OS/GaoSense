defmodule GaoSense.LocalTest do
  use ExUnit.Case, async: true

  alias GaoSense.Local

  @freebsd {:unix, :freebsd}
  @metadata ~s({"product_name":"OPNsense","product_version":"26.7.1_2","CORE_VERSION":"26.7"})
  @interfaces [
    {~c"lo0", [flags: [:up, :loopback], addr: {127, 0, 0, 1}]},
    {~c"igc0",
     [
       flags: [:up],
       addr: {192, 0, 2, 1},
       addr: {192, 0, 2, 1},
       netmask: {255, 255, 255, 0},
       hwaddr: [1, 2, 3, 4, 5, 6],
       flags: [:up, :multicast],
       addr: {0x2001, 0xDB8, 0, 0, 0, 0, 0, 1}
     ]},
    {~c"igc1", [flags: [:running]]}
  ]
  @init %{"pid" => "1", "state" => "Is", "accounting-name" => "init"}

  defp ps(rows) do
    {:ok, JSON.encode!(%{"process-information" => %{"process" => rows}})}
  end

  defp sample(overrides) do
    inputs = %{
      metadata: {:ok, @metadata},
      interfaces: {:ok, @interfaces},
      processes: ps([@init]),
      visibility: {:ok, "1\n1\n"}
    }

    values = Map.merge(inputs, overrides)
    Local.snapshot(@freebsd, &Map.fetch!(values, &1))
  end

  defp status(snapshot, name), do: Enum.find(snapshot.services, &(&1.name == name)).status

  test "other operating systems do not start any reads" do
    assert Local.snapshot({:unix, :linux}, fn _ -> flunk("unexpected read") end) ==
             {:error, :unsupported}
  end

  test "reads the product package version and only addresses and administrative state" do
    assert {:ok, snapshot} = sample(%{})
    assert snapshot.version == "26.7.1_2"

    assert snapshot.interfaces == [
             %{name: "igc0", description: "192.0.2.1, 2001:db8::1", status: :running},
             %{name: "igc1", description: "No addresses", status: :stopped},
             %{name: "lo0", description: "127.0.0.1", status: :running}
           ]
  end

  test "inconsistent or missing flags do not invent an interface state" do
    devices = [{~c"em0", []}, {~c"em1", [flags: [:up], flags: []]}]
    assert {:ok, snapshot} = sample(%{interfaces: {:ok, devices}})
    assert Enum.all?(snapshot.interfaces, &(&1.status == :unknown))
  end

  test "missing core metadata or inaccessible interfaces invalidate the snapshot" do
    assert sample(%{metadata: {:error, :enoent}}) == {:error, :unavailable}
    assert sample(%{interfaces: {:error, :eperm}}) == {:error, :unavailable}
    assert sample(%{interfaces: {:ok, []}}) == {:error, :unavailable}
  end

  test "malformed, unrelated or oversized metadata fails closed" do
    for data <- [
          :eof,
          "{",
          ~s({"product_name":"Other","product_version":"26.7"}),
          ~s({"product_name":"OPNsense","product_version":"not a version"}),
          @metadata <> String.duplicate(" ", 65_536)
        ] do
      assert sample(%{metadata: {:ok, data}}) == {:error, :invalid_response}
    end
  end

  test "process names match exactly and no observation enables a command" do
    rows = [
      @init,
      %{"pid" => "10", "state" => "Z", "accounting-name" => "ntpd"},
      %{"pid" => "11", "state" => "Is", "accounting-name" => "ntpd"},
      %{"pid" => "12", "state" => "R", "accounting-name" => "sshd-session"},
      %{"pid" => "13", "state" => "SE", "accounting-name" => "unbound"},
      %{"pid" => "14", "state" => "T", "accounting-name" => "dpinger"},
      %{"pid" => "15", "state" => "Z", "accounting-name" => "dnsmasq"},
      %{"pid" => "16", "state" => "S", "accounting-name" => "kea-dhcp4"}
    ]

    assert {:ok, snapshot} = sample(%{processes: ps(rows)})
    assert snapshot.visibility == :full
    assert status(snapshot, "ntpd") == :running
    assert status(snapshot, "sshd") == :stopped
    assert status(snapshot, "unbound") == :unknown
    assert status(snapshot, "dpinger") == :unknown
    assert status(snapshot, "kea-dhcp4") == :running
    assert status(snapshot, "dnsmasq") == :unknown
    assert Enum.all?(snapshot.services, & &1.locked)
    refute inspect(snapshot) =~ "sshd-session"
  end

  test "hardened visibility never turns a missing daemon into a negative observation" do
    ntp = %{"pid" => "10", "state" => "S", "accounting-name" => "ntpd"}

    for {rows, flags} <- [
          {[@init, ntp], {:ok, "1\n0\n"}},
          {[@init, ntp], {:ok, "0\n1\n"}},
          {[@init, ntp], :error},
          {[ntp], {:ok, "1\n1\n"}}
        ] do
      assert {:ok, snapshot} = sample(%{processes: ps(rows), visibility: flags})
      assert snapshot.visibility == :restricted
      assert status(snapshot, "ntpd") == :running
      assert status(snapshot, "sshd") == :unknown
    end
  end

  test "failed or malformed ps data cannot hide interfaces or produce a stopped list" do
    for result <- [:error, {:ok, "invalid"}, ps([]), ps([@init, %{}])] do
      assert {:ok, snapshot} = sample(%{processes: result})
      assert snapshot.visibility == :restricted
      assert length(snapshot.interfaces) == 3
      assert Enum.all?(snapshot.services, &(&1.status == :unknown))
    end
  end
end
