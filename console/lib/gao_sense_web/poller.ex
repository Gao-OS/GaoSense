defmodule GaoSenseWeb.Poller do
  @moduledoc """
  Single-flight polling for one appliance. A complete previous snapshot remains
  visible and explicitly stale when a later request fails. No upstream bodies
  or credentials enter the published state or bounded in-memory history.
  """
  use GenServer

  @topic "gateway:updates"
  @errors ~w(starting unsupported invalid_config unauthorized forbidden timeout invalid_response unavailable)a

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  def subscribe, do: Phoenix.PubSub.subscribe(GaoSenseWeb.PubSub, @topic)
  def current(pid \\ __MODULE__), do: GenServer.call(pid, :current)
  def refresh(pid \\ __MODULE__), do: GenServer.cast(pid, :refresh)

  @impl true
  def init(opts) do
    state = %{
      fetch: Keyword.fetch!(opts, :fetch),
      interval: Keyword.get(opts, :interval, 30_000),
      topic: Keyword.get(opts, :topic, @topic),
      timeout: Keyword.get(opts, :timeout, 8_000),
      task: nil,
      timer: nil,
      expiry: nil,
      data: %{snapshot: nil, checked_at: nil, error: nil, refreshing: false, history: []}
    }

    {:ok, start_poll(state)}
  end

  @impl true
  def handle_call(:current, _, state), do: {:reply, state.data, state}

  @impl true
  def handle_cast(:refresh, state), do: {:noreply, start_poll(state)}

  @impl true
  def handle_info({:timeout, ref, :poll}, %{timer: ref} = state) do
    {:noreply, start_poll(%{state | timer: nil})}
  end

  def handle_info({ref, result}, %{task: %Task{ref: ref}} = state) do
    Process.demonitor(ref, [:flush])
    {:noreply, finish(state, result)}
  end

  def handle_info({:DOWN, ref, :process, _, _}, %{task: %Task{ref: ref}} = state) do
    {:noreply, finish(state, {:error, :unavailable})}
  end

  def handle_info({:timeout, ref, :deadline}, %{expiry: ref} = state) when is_reference(ref) do
    Task.shutdown(state.task, :brutal_kill)
    {:noreply, finish(state, {:error, :timeout})}
  end

  def handle_info(_, state), do: {:noreply, state}

  defp start_poll(%{task: %Task{}} = state), do: state

  defp start_poll(state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    fetch = state.fetch

    task =
      Task.Supervisor.async_nolink(GaoSenseWeb.Tasks, fn ->
        try do
          fetch.()
        catch
          _, _ -> {:error, :unavailable}
        end
      end)

    deadline = :erlang.start_timer(state.timeout, self(), :deadline)
    notify(%{state | task: task, expiry: deadline, timer: nil}, %{state.data | refreshing: true})
  end

  defp finish(state, result) do
    Process.cancel_timer(state.expiry)
    timer = :erlang.start_timer(state.interval, self(), :poll)
    now = DateTime.utc_now(:second)

    data =
      case result do
        {:ok, %{version: _, services: _} = snapshot} ->
          %{
            state.data
            | snapshot: snapshot,
              checked_at: Map.get(snapshot, :sampled_at, now),
              error: nil
          }

        {:error, reason} when reason in @errors ->
          %{state.data | error: reason}

        _ ->
          %{state.data | error: :unavailable}
      end

    history =
      cond do
        data.error ->
          Enum.take([{now, data.error} | data.history], 12)

        data.checked_at == state.data.checked_at and is_nil(state.data.error) and
            Map.has_key?(data.snapshot, :sampled_at) ->
          data.history

        true ->
          Enum.take([{data.checked_at, nil} | data.history], 12)
      end

    notify(%{state | timer: timer, task: nil, expiry: nil}, %{
      data
      | refreshing: false,
        history: history
    })
  end

  defp notify(state, data) do
    Phoenix.PubSub.broadcast(GaoSenseWeb.PubSub, state.topic, {:gateway, data})
    %{state | data: data}
  end
end
