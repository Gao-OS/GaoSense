defmodule GaoSense.Configd.KeaSocketTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.ResolverRead

  setup do
    # Keep the temporary path below FreeBSD's Unix socket name limit.
    path = Path.join(System.tmp_dir!(), "gs-kea-" <> Base.encode16(:crypto.strong_rand_bytes(8)))
    on_exit(fn -> File.rm(path) end)

    {:ok, listener} =
      :gen_tcp.listen(0, [:binary, ifaddr: {:local, path}, active: false, packet: :line])

    %{path: path, listener: listener}
  end

  test "the PD poller selects one client on the fixed Kea6 socket", ctx do
    duid = "00:03:00:01:02:00:00:01:02:03"

    server =
      Task.async(fn ->
        {:ok, sock} = :gen_tcp.accept(ctx.listener, 5_000)
        {:ok, request} = :gen_tcp.recv(sock, 0, 3_000)

        assert JSON.decode!(request) == %{
                 "command" => "lease6-get-by-duid",
                 "arguments" => %{"duid" => duid}
               }

        :ok = :gen_tcp.send(sock, ~s({"result":3}))
        :gen_tcp.close(sock)
      end)

    response =
      ResolverRead.delegations(duid, fn {:local, "/var/run/kea/kea6-ctrl-socket"},
                                        0,
                                        options,
                                        timeout ->
        :gen_tcp.connect({:local, ctx.path}, 0, options, timeout)
      end)

    assert :ok = Task.await(server)
    assert JSON.decode!(response) == %{"result" => 3}
  end

  test "a fixed operation on each control socket reconstructs a split response", ctx do
    for {family, path, command} <- [
          {:inet, "/var/run/kea/kea4-ctrl-socket", "lease4-get-all"},
          {:inet6, "/var/run/kea/kea6-ctrl-socket", "lease6-get-all"}
        ] do
      server =
        Task.async(fn ->
          {:ok, sock} = :gen_tcp.accept(ctx.listener, 5_000)
          {:ok, request} = :gen_tcp.recv(sock, 0, 3_000)
          assert JSON.decode!(request) == %{"command" => command}
          :ok = :gen_tcp.send(sock, ~s({"result":0,))
          :ok = :gen_tcp.send(sock, ~s("arguments":{"leases":[]}}))
          :gen_tcp.close(sock)
        end)

      response =
        ResolverRead.request(family, fn {:local, ^path}, 0, options, timeout ->
          :gen_tcp.connect({:local, ctx.path}, 0, options, timeout)
        end)

      assert :ok = Task.await(server)
      assert %{records: []} == ResolverRead.leases(family, response)
    end
  end
end
