defmodule GaoSenseWeb.PollerTest do
  use ExUnit.Case, async: true

  alias GaoSenseWeb.Poller

  @snapshot %{
    version: "26.7.2",
    services: [%{name: "unbound", description: "Resolver", status: :running}]
  }

  setup context do
    parent = self()
    topic = "poller-test:#{System.unique_integer([:positive, :monotonic])}"
    :ok = Phoenix.PubSub.subscribe(GaoSenseWeb.PubSub, topic)

    fetch = fn ->
      send(parent, {:fetch, self()})

      receive do
        {:reply, result} -> result
        {:throw, value} -> throw(value)
      after
        5_000 -> {:error, :unavailable}
      end
    end

    opts = [fetch: fetch, topic: topic, interval: 60_000, timeout: context[:deadline] || 4_000]
    pid = start_supervised!({Poller, opts})
    %{poller: pid, worker: started()}
  end

  test "concurrent refreshes share the in-flight request", %{poller: pid, worker: worker} do
    readers =
      for _ <- 1..12 do
        Task.async(fn ->
          :ok = Poller.refresh(pid)
          # A call from the same process follows its cast in the mailbox.
          Poller.current(pid)
        end)
      end

    for reader <- readers do
      assert %{refreshing: true, snapshot: nil, history: []} = Task.await(reader)
    end

    refute_received {:gateway, _}
    refute_received {:fetch, _}
    send(worker, {:reply, {:ok, @snapshot}})
    assert %{snapshot: @snapshot, history: [{_, nil}]} = complete(pid)
    refute_received {:fetch, _}
  end

  test "reading the same Configd sample updates settings without inventing observations", %{
    poller: pid,
    worker: worker
  } do
    at = ~U[2026-01-01 00:00:00.025Z]
    sample = Map.merge(@snapshot, %{sampled_at: at, settings: %{pending: false}})
    send(worker, {:reply, {:ok, sample}})
    assert %{checked_at: ^at, history: [{^at, nil}]} = complete(pid)

    :ok = Poller.refresh(pid)
    pending = %{sample | settings: %{pending: true}}
    send(started(), {:reply, {:ok, pending}})
    assert %{snapshot: ^pending, checked_at: ^at, history: [{^at, nil}]} = complete(pid)

    :ok = Poller.refresh(pid)
    later = DateTime.add(at, 5, :second)
    send(started(), {:reply, {:ok, %{pending | sampled_at: later}}})
    assert %{checked_at: ^later, history: [{^later, nil}, {^at, nil}]} = complete(pid)
  end

  test "failed refresh preserves the last good snapshot and its timestamp", %{
    poller: pid,
    worker: worker
  } do
    send(worker, {:reply, {:ok, @snapshot}})
    assert %{snapshot: @snapshot, checked_at: %DateTime{} = checked_at} = complete(pid)

    :ok = Poller.refresh(pid)
    next = started()
    assert %{refreshing: true, snapshot: @snapshot} = Poller.current(pid)
    send(next, {:reply, {:error, :forbidden}})

    assert %{
             snapshot: @snapshot,
             checked_at: ^checked_at,
             error: :forbidden,
             history: [{_, :forbidden}, {^checked_at, nil}]
           } = complete(pid)
  end

  @tag deadline: 500
  test "the deadline stops a hung request and a fresh request can recover", %{
    poller: pid,
    worker: worker
  } do
    ref = Process.monitor(worker)
    assert %{error: :timeout, checked_at: nil, snapshot: nil} = complete(pid)
    assert_receive {:DOWN, ^ref, :process, ^worker, _}, 1_000
    :ok = Poller.refresh(pid)
    next = started()
    refute next == worker
    send(next, {:reply, {:ok, @snapshot}})

    assert %{snapshot: @snapshot, error: nil, history: [{_, nil}, {_, :timeout}]} =
             complete(pid)
  end

  test "throws and unrecognized errors are sanitized in broadcasts, state and history", %{
    poller: pid,
    worker: worker
  } do
    send(worker, {:throw, "sensitive upstream detail"})
    assert %{error: :unavailable, history: [{_, :unavailable}]} = data = complete(pid)
    refute inspect(data) =~ "sensitive"

    for _ <- 1..12 do
      :ok = Poller.refresh(pid)
      send(started(), {:reply, {:error, {:unexpected, "sensitive response"}}})
      assert %{error: :unavailable, checked_at: nil, snapshot: nil} = data = complete(pid)
      refute inspect(data) =~ "sensitive"
    end

    history = Poller.current(pid).history
    assert length(history) == 12
    assert Enum.all?(history, &match?({%DateTime{}, :unavailable}, &1))
  end

  defp started do
    assert_receive {:gateway, %{refreshing: true}}, 2_000
    assert_receive {:fetch, worker}, 2_000
    worker
  end

  defp complete(pid) do
    assert_receive {:gateway, %{refreshing: false} = data}, 2_000
    assert Poller.current(pid) == data
    data
  end
end
