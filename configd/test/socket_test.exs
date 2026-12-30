defmodule GaoSense.Configd.SocketTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Client, Socket}

  setup do
    # UNIX socket paths have a small, OS-specific length limit.
    dir = Path.join(System.tmp_dir!(), "gs-" <> Base.encode16(:crypto.strong_rand_bytes(8)))
    File.mkdir!(dir)
    File.chmod!(dir, 0o750)
    on_exit(fn -> File.rm_rf!(dir) end)
    %{dir: dir, path: Path.join(dir, "configd.sock")}
  end

  defp listen(path, handler \\ &Function.identity/1) do
    start_supervised!({Socket, path: path, handler: handler})
  end

  defp refused(path) do
    # Let the test supervisor contain the expected startup failure.
    assert {:error, _} =
             start_supervised({Socket, path: path, handler: &Function.identity/1}, id: make_ref())
  end

  defp connect(path, packet \\ 4) do
    {:ok, client} =
      :gen_tcp.connect({:local, path}, 0, [:binary, active: false, packet: packet], 1_000)

    client
  end

  defp closed(client, timeout \\ 1_000) do
    assert {:error, reason} = :gen_tcp.recv(client, 0, timeout)
    assert reason in [:closed, :econnreset]
    :gen_tcp.close(client)
  end

  defp request(path, message, response) do
    client = connect(path)
    :ok = :gen_tcp.send(client, message)
    assert {:ok, ^response} = :gen_tcp.recv(client, 0, 2_000)
    closed(client)
  end

  test "demand controls each sample, with no prefetch or retries", %{path: path} do
    owner = self()
    {:ok, index} = start_supervised({Agent, fn -> 0 end})

    listen(path, fn payload ->
      send(owner, {:read, JSON.decode!(payload)})
      n = Agent.get_and_update(index, &{&1 + 1, &1 + 1})

      if n < 5,
        do: JSON.encode!([1, "ok", %{value: %{total: n}, sampled_at: n}]),
        else: JSON.encode!([1, "error", "unavailable"])
    end)

    {:ok, cpu} = Client.stream("system.cpu.stream", 2, 2, path)
    {:ok, traffic} = Client.stream("interface.stream.traffic", 3, 3, path)
    refute_received {:read, _}
    assert [{:ok, %{value: %{"total" => 1}}}] = Enum.take(cpu, 1)
    assert [{:ok, _}, {:ok, _}] = Enum.to_list(cpu)
    assert [{:ok, _}, {:error, :unavailable}] = Enum.to_list(traffic)
    for _ <- 1..3, do: assert_received({:read, [1, "compat.invoke", "system.cpu.stream", ["2"]]})

    for _ <- 1..2,
        do: assert_received({:read, [1, "compat.invoke", "interface.stream.traffic", ["3"]]})

    refute_received {:read, _}
  end

  test "socket has the directory's group, mode 0660 and one framed reply", %{path: path, dir: dir} do
    listen(path, fn payload -> "ok " <> payload end)
    stat = File.lstat!(path)
    assert Bitwise.band(stat.mode, 0o777) == 0o660
    assert stat.gid == File.stat!(dir).gid
    request(path, "hello", "ok hello")
  end

  test "rejects unsafe parents and leaves foreign entries untouched", %{dir: dir, path: path} do
    for mode <- [0o755, 0o770] do
      File.chmod!(dir, mode)
      refused(path)
      assert {:error, :enoent} = File.lstat(path)
    end

    File.chmod!(dir, 0o700)
    File.write!(path, "keep")
    refused(path)
    assert File.read!(path) == "keep"
    File.rm!(path)
    File.ln_s!("missing", path)
    refused(path)
    assert File.read_link!(path) == "missing"
  end

  test "preserves a live listener and recovers a stale socket", %{path: path} do
    {:ok, old} = :gen_tcp.listen(0, ifaddr: {:local, path}, active: false)
    inode = File.lstat!(path).inode
    refused(path)
    assert File.lstat!(path).inode == inode
    :gen_tcp.close(old)

    listen(path)
    request(path, "ping", "ping")
    assert :ok = stop_supervised(Socket)
    listen(path)
    request(path, "again", "again")
  end

  test "a listener that closes during the first probe can be replaced", %{path: path} do
    {:ok, old} = :gen_tcp.listen(0, ifaddr: {:local, path}, active: false)

    closing =
      Task.async(fn ->
        {:ok, probe} = :gen_tcp.accept(old, 1_000)
        :ok = :gen_tcp.close(old)
        :ok = :gen_tcp.close(probe)
      end)

    listen(path)
    assert :ok = Task.await(closing)
    request(path, "ready", "ready")
  end

  test "malformed frames never reach the handler and a partial frame times out", %{path: path} do
    test_pid = self()

    listen(path, fn message ->
      send(test_pid, {:handled, message})
      "ok"
    end)

    for bytes <- [<<4097::32>>, <<0::32>>] do
      client = connect(path, 0)
      :ok = :gen_tcp.send(client, bytes)
      closed(client)
    end

    slow = connect(path, 0)
    :ok = :gen_tcp.send(slow, <<10::32, 1>>)
    request(path, "independent", "ok")
    assert_received {:handled, "independent"}
    closed(slow, 4_000)
    refute_received {:handled, _}
  end

  test "handler failures and excess output close only the caller's socket", %{path: path} do
    supervisor =
      listen(path, fn
        "throw" -> throw(:bad_input)
        "raise" -> raise "invalid request"
        "exit" -> exit(:invalid_request)
        "bad" -> :not_a_binary
        "oversize" -> :binary.copy("a", 1_048_577)
        "max" -> :binary.copy("b", 1_048_576)
        payload -> payload
      end)

    assert %{active: 8} = Supervisor.count_children(supervisor)
    original = MapSet.new(Supervisor.which_children(supervisor))

    for message <- ~w(throw raise exit bad oversize) do
      client = connect(path)
      :ok = :gen_tcp.send(client, message)
      closed(client)
    end

    payload = :binary.copy("x", 4096)
    request(path, payload, payload)
    request(path, "max", :binary.copy("b", 1_048_576))
    assert MapSet.new(Supervisor.which_children(supervisor)) == original
  end
end
