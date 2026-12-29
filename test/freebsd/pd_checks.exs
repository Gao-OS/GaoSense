# Installed BEAM release, inside the two-port VNET lab only.
alias GaoSense.Configd.DelegatedRoutes
store = %{DelegatedRoutes.store() | file: "/var/run/gaosense-gateway/test-pd.json"}

row = fn seconds ->
  %{
    "device" => "gsl0",
    "via" => "2001:db8:1::2",
    "prefix" => "2001:db8:2::/64",
    "expires" => System.system_time(:second) + seconds
  }
end

peer = {0x2001, 0xDB8, 2, 0, 0, 0, 0, 16}

connect = fn ->
  case :gen_tcp.connect(peer, 8444, [:inet6, active: false], 1500) do
    {:ok, sock} -> :gen_tcp.close(sock)
    {:error, _} -> :unreachable
  end
end

{:ok, %{changes: 1}} = DelegatedRoutes.sync(store, [row.(45)])
:ok = connect.()
{:ok, %{changes: 1}} = DelegatedRoutes.sync(store, [row.(120)])
:ok = connect.()
{:ok, %{changes: 1, routes: []}} = DelegatedRoutes.sync(store, [])
:unreachable = connect.()
{:ok, %{changes: 1}} = DelegatedRoutes.sync(store, [row.(10)])
:ok = connect.()
# No refresh or user space cleanup during this interval.
true =
  Enum.any?(1..20, fn _ ->
    Process.sleep(1_000)
    connect.() == :unreachable
  end)

{:ok, %{changes: 0, routes: []}} = DelegatedRoutes.sync(store, [])

IO.puts(
  "Verified delegated IPv6 route addition, renewal, withdrawal and autonomous kernel expiry over TCP"
)
