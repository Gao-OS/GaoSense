defmodule GaoSense.Configd.Monitor do
  @moduledoc "Supervised sampler. Socket readers share one observation, including its original timestamp."
  use GenServer
  alias GaoSense.Configd.Settings

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  def current(server \\ __MODULE__), do: GenServer.call(server, :current)
  def refresh(server \\ __MODULE__), do: GenServer.call(server, :refresh)

  @impl true
  def init(opts) do
    state = %{
      settings: Keyword.fetch!(opts, :settings),
      read: Keyword.fetch!(opts, :read),
      timer: nil,
      task: nil,
      resample: false,
      deadline: nil,
      result: {:error, :starting}
    }

    {:ok, collect(state)}
  end

  @impl true
  def handle_call(:current, _, state), do: {:reply, state.result, state}
  def handle_call(:refresh, _, state), do: {:reply, :ok, collect(state)}

  @impl true
  def handle_info({:timeout, ref, :poll}, %{timer: ref} = state) when is_reference(ref),
    do: {:noreply, collect(%{state | timer: nil})}

  def handle_info(:settings_changed, %{task: %Task{}} = state),
    do: {:noreply, %{state | resample: true}}

  def handle_info(:settings_changed, state), do: {:noreply, collect(state)}

  def handle_info({:timeout, ref, :deadline}, %{deadline: ref} = state) when is_reference(ref) do
    Task.shutdown(state.task, :brutal_kill)
    {:noreply, finish(state, {:error, :timeout})}
  end

  def handle_info({ref, result}, %{task: %Task{ref: ref}} = state) do
    Process.demonitor(ref, [:flush])
    {:noreply, finish(state, result)}
  end

  def handle_info({:DOWN, ref, :process, _, _}, %{task: %Task{ref: ref}} = state),
    do: {:noreply, finish(state, {:error, :unavailable})}

  def handle_info(_, state), do: {:noreply, state}

  defp collect(%{task: %Task{}} = state), do: state

  defp collect(state) do
    if state.timer, do: Process.cancel_timer(state.timer)
    read = state.read

    task =
      Task.Supervisor.async_nolink(GaoSense.Configd.Tasks, fn ->
        try do
          case read.() do
            {:ok, snapshot} when is_map(snapshot) ->
              {:ok, Map.put(snapshot, :sampled_at, System.system_time(:millisecond))}

            {:error, code} when code in [:unavailable, :unsupported, :invalid_response] ->
              {:error, code}

            _ ->
              {:error, :unavailable}
          end
        catch
          _, _ -> {:error, :unavailable}
        end
      end)

    %{state | task: task, timer: nil, deadline: :erlang.start_timer(10_000, self(), :deadline)}
  end

  # A policy change during collection invalidates the in-flight sample.
  defp finish(%{resample: true} = state, _) do
    Process.cancel_timer(state.deadline)
    collect(%{state | task: nil, deadline: nil, resample: false})
  end

  defp finish(state, result) do
    Process.cancel_timer(state.deadline)
    interval = Settings.status(state.settings).interval
    timer = :erlang.start_timer(interval * 1000, self(), :poll)
    %{state | result: result, task: nil, deadline: nil, timer: timer}
  end
end
