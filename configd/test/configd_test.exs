defmodule GaoSense.ConfigdTest do
  use ExUnit.Case, async: false
  alias GaoSense.Configd
  alias GaoSense.Configd.{Client, Protocol, Settings, Monitor}

  @sample %{
    version: "26.7",
    visibility: :restricted,
    interfaces: [%{name: "lo0", description: "127.0.0.1", status: :running}],
    services: [%{name: "ntpd", description: "Time", status: :unknown, locked: true}],
    traffic: [%{name: "lo0", rx: 4000, tx: 4000}],
    mbuf: nil
  }

  setup do
    tmp = Path.join(System.tmp_dir!(), "gsd-" <> Base.encode16(:crypto.strong_rand_bytes(8)))
    File.mkdir!(tmp)
    File.chmod!(tmp, 0o700)
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{socket: Path.join(tmp, "test.sock"), path: Path.join(tmp, "settings")}
  end

  defp eventually(f, attempts \\ 100)
  defp eventually(f, 0), do: assert(f.())

  defp eventually(f, n) do
    if !f.() do
      Process.sleep(20)
      eventually(f, n - 1)
    end
  end

  test "only versioned actions with exact argument types and arity reach a handler" do
    for input <- [
          "",
          "not json",
          "{}",
          "[1, \"exec\", \"sensitive\"]",
          "[2, \"monitor.refresh\"]",
          "[1, \"interface.show.interfaces\", \"em0\"]",
          "[1, \"settings.stage\", 0, \"5\"]",
          "[1, \"settings.confirm\", null]"
        ] do
      assert [1, "error", "invalid_request"] == JSON.decode!(Protocol.handle(input))
    end
  end

  test "concurrent reads use the same sample and failed refresh cannot masquerade as a new reading",
       ctx do
    parent = self()

    read = fn ->
      send(parent, {:reading, self()})

      receive do
        {:sample, result} -> result
      end
    end

    start_supervised!({Settings, name: Settings, path: ctx.path})
    start_supervised!({Task.Supervisor, name: Configd.Tasks})
    start_supervised!({Monitor, name: Monitor, settings: Settings, read: read})
    assert_receive {:reading, first}, 1500
    for _ <- 1..8, do: assert(:ok == Monitor.refresh())
    assert {:error, :starting} == Monitor.current()
    refute_received {:reading, _}
    send(first, {:sample, {:ok, @sample}})
    eventually(fn -> match?({:ok, %{sampled_at: _}}, Monitor.current()) end)
    assert {:ok, original} = Monitor.current()
    assert {:ok, ^original} = Monitor.current()

    assert [1, "ok", %{"value" => [%{"rx" => 4000}]}] =
             Protocol.handle(~s([1,"interface.show.interfaces"])) |> JSON.decode!()

    assert [1, "error", "unavailable"] =
             Protocol.handle(~s([1,"system.show.mbuf"])) |> JSON.decode!()

    assert :ok = Monitor.refresh()
    assert_receive {:reading, second}, 1500
    send(second, {:sample, {:error, :unexpected}})
    eventually(fn -> Monitor.current() == {:error, :unavailable} end)
  end

  test "a sampler restart retires its active probe before replacing it and preserves the trial",
       ctx do
    parent = self()

    read = fn ->
      send(parent, {:reading, self()})

      receive do
        :finish -> {:ok, @sample}
      end
    end

    settings = start_supervised!({Settings, name: Settings, path: ctx.path})
    {:ok, ticket} = Settings.stage(settings, 0, 10)
    start_supervised!({Configd.SamplingSupervisor, name: Monitor, settings: Settings, read: read})
    assert_receive {:reading, first}, 1500
    ref = Process.monitor(first)
    old_monitor = Process.whereis(Monitor)
    Process.exit(old_monitor, :kill)
    assert_receive {:DOWN, ^ref, :process, ^first, _}, 2000
    assert_receive {:reading, second}, 2000
    refute Process.alive?(first)
    refute old_monitor == Process.whereis(Monitor)
    assert [^second] = Task.Supervisor.children(Configd.Tasks)
    assert %{interval: 10, pending: true} = Settings.status(settings)
    send(second, :finish)
    eventually(fn -> match?({:ok, %{sampled_at: _}}, Monitor.current()) end)
    assert :ok = Settings.cancel(settings, ticket)
  end

  @tag :unix
  test "operate over the real socket, bound a trial and restore only confirmed settings after restart",
       ctx do
    options = [socket: ctx.socket, path: ctx.path, read: fn -> {:ok, @sample} end]
    start_supervised!({Configd, options})
    path = ctx.socket
    eventually(fn -> match?({:ok, %{version: "26.7"}}, Client.snapshot(path)) end)

    assert {:ok,
            %{
              visibility: :restricted,
              mbuf: nil,
              traffic: [%{rx: 4000}],
              services: [%{locked: true}],
              settings: %{revision: 0}
            }} = Client.snapshot(path)

    assert :ok = Client.refresh(path)
    assert {:error, :invalid_interval} = Client.stage(0, 7, path)
    assert {:ok, ticket} = Client.stage(0, 5, path)
    assert {:error, :busy} = Client.stage(0, 10, path)
    assert {:ok, %{interval: 5, pending: true, confirmed: 30} = pending} = Client.status(path)
    refute inspect(pending) =~ ticket
    assert :ok = Client.confirm(ticket, path)
    assert {:error, :invalid_ticket} = Client.confirm(ticket, path)
    assert {:error, :stale_revision} = Client.stage(0, 15, path)
    assert {:ok, rolled_back} = Client.stage(1, 60, path)
    assert :ok = Client.cancel(rolled_back, path)
    assert {:ok, pending_on_restart} = Client.stage(1, 10, path)
    assert :ok = stop_supervised(Configd)
    assert {:error, :unavailable} = Client.status(path)
    start_supervised!({Configd, options})
    assert {:ok, %{revision: 1, interval: 5, pending: false}} = Client.status(path)
    assert {:error, :invalid_ticket} = Client.confirm(pending_on_restart, path)
  end

  @tag :unix
  test "expiration rolls back the active sampler with no web or client traffic", ctx do
    parent = self()

    read = fn ->
      send(parent, :sample)
      {:ok, @sample}
    end

    start_supervised!({Configd, socket: ctx.socket, path: ctx.path, timeout_ms: 500, read: read})
    assert_receive :sample, 1500
    eventually(fn -> match?({:ok, _}, Monitor.current()) end)
    assert {:ok, _ticket} = Client.stage(0, 5, ctx.socket)
    assert_receive :sample, 1000
    assert_receive :sample, 2000
    assert {:ok, %{revision: 0, interval: 30, pending: false}} = Client.status(ctx.socket)
  end
end
