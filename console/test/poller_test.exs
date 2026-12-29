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

    events =
      if context[:events] do
        fn ->
          send(parent, {:events, self()})

          receive do
            {:rows, rows} -> {:ok, rows}
            :unavailable -> throw("private error")
          after
            1_000 -> {:error, :timeout}
          end
        end
      end

    opts = [
      fetch: fetch,
      events: events,
      topic: topic,
      interval: 60_000,
      timeout: context[:deadline] || 4_000
    ]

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

  test "shared observations skip cached samples and restart after a failure", %{
    poller: pid,
    worker: worker
  } do
    sample =
      Map.merge(@snapshot, %{
        sampled_at: ~U[2026-01-01 00:00:00Z],
        traffic: [%{name: "igb0", rx: 100, tx: 99}]
      })

    send(worker, {:reply, {:ok, sample}})
    assert %{observations: [point]} = complete(pid)

    for result <- [{:ok, sample}, {:error, :timeout}] do
      :ok = Poller.refresh(pid)
      send(started(), {:reply, result})
      assert %{observations: [^point]} = complete(pid)
    end

    :ok = Poller.refresh(pid)
    later = DateTime.add(sample.sampled_at, 30)
    send(started(), {:reply, {:ok, %{sample | sampled_at: later}}})
    assert %{observations: [%{at: ^later}]} = complete(pid)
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

  @tag events: true
  test "a single shared feed can change between samples and fail independently", %{
    poller: pid,
    worker: worker
  } do
    sample = Map.put(@snapshot, :sampled_at, ~U[2026-03-01 12:00:00Z])
    for _ <- 1..5, do: Poller.refresh(pid)
    Poller.current(pid)
    send(worker, {:reply, {:ok, sample}})
    assert_receive {:events, ^worker}
    send(worker, {:rows, [%{seq: 1}]})
    assert %{events: [%{seq: 1}], history: previous} = complete(pid)
    refute_received {:events, _}

    Poller.refresh(pid)
    next = started()
    send(next, {:reply, {:ok, sample}})
    assert_receive {:events, ^next}
    send(next, {:rows, [%{seq: 2}]})
    assert %{events: [%{seq: 2}], history: ^previous} = complete(pid)

    Poller.refresh(pid)
    failed = started()
    send(failed, {:reply, {:ok, sample}})
    assert_receive {:events, ^failed}
    send(failed, :unavailable)
    assert %{events: :unavailable, snapshot: ^sample, error: nil} = data = complete(pid)
    refute inspect(data) =~ "private"

    Poller.refresh(pid)
    recovered = started()
    send(recovered, {:reply, {:error, :timeout}})
    assert_receive {:events, ^recovered}
    send(recovered, {:rows, [%{seq: 3}]})
    assert %{events: [%{seq: 3}], error: :timeout} = complete(pid)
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
