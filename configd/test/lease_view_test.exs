defmodule GaoSense.Configd.LeaseViewTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.LeaseView

  test "only active DHCP records, safe names and normalized MACs leave the watchdog" do
    rows = """
    1700000001 02:ab:CD:00:ef:42 192.168.1.42 printer.test. secret-client-id
    0 * 192.168.1.43 <script> private
    1700000000 * 192.168.1.44 expired *
    duid 00:01:12
    1700000002 345 fd00::1 v6 secret-duid
    1700000002 345 fe80::1 link-local secret-duid
    1700000000 345 fd00::2 expired secret-duid
    """

    assert {:ok, %{leases: [first, second, third], truncated: false}} =
             LeaseView.read("dnsmasq", fn :leases -> rows end, 1_700_000_000)

    assert first == %{
             address: "192.168.1.42",
             hostname: "printer.test",
             mac: "02:ab:cd:00:ef:42",
             expires: 1_700_000_001
           }

    assert third == %{address: "fd00::1", hostname: "v6", mac: "", expires: 1_700_000_002}
    assert second == %{address: "192.168.1.43", hostname: "", mac: "", expires: 0}
  end

  test "Kea does not expose declined, reclaimed or expired rows or client metadata" do
    row = %{
      "ip-address" => "192.168.1.10",
      "hw-address" => "02:00:00:00:aa:10",
      "cltt" => 200,
      "valid-lft" => 900,
      "user-context" => "private"
    }

    entries = [
      row,
      Map.put(row, "state", 1),
      Map.put(row, "state", 2),
      %{row | "valid-lft" => 1},
      %{row | "valid-lft" => 0xFFFFFFFF}
    ]

    data = JSON.encode!(%{result: 0, arguments: %{leases: entries}})

    assert {:ok, %{leases: [%{expires: 1100}, %{expires: 0}]} = reply} =
             LeaseView.read("kea", fn :kea4 -> data end, 300)

    refute JSON.encode!(reply) =~ "private"
    assert {:ok, %{leases: []}} = LeaseView.read("kea", fn :kea4 -> ~s({"result":3}) end)
    assert {:error, :unavailable} = LeaseView.read("kea", fn :kea4 -> "{}" end)
    assert {:error, :unavailable} = LeaseView.read("dnsmasq", fn _ -> throw(:unavailable) end)
  end

  test "large snapshots have a visible cap" do
    data = String.duplicate("0 * 192.0.2.3 printer *\n", 129)
    assert {:ok, %{leases: list, truncated: true}} = LeaseView.read("dnsmasq", fn _ -> data end)
    assert length(list) == 128
  end
end
