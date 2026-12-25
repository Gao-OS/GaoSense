defmodule GaoSense.Trial do
  @moduledoc """
  A single-writer rehearsal of commit-confirmed configuration changes.

  Start under a supervisor with a checkpoint created by `GaoSense.Checkpoint.create/2`.
  Only the confirmed revision survives a restart. Previews live in this process
  and expire against a monotonic deadline even if a timer message arrives late.
  A reference identifies one trial inside this VM. It is not an authentication
  credential. No operating system state is ever applied here.
  """
  use GenServer

  alias GaoSense.{Checkpoint, Policy}

  def start_link(opts) do
    GenServer.start_link(__MODULE__, Keyword.fetch!(opts, :path), Keyword.take(opts, [:name]))
  end

  @doc "Inspect the effective lab configuration and the last confirmed revision."
  def status(server), do: GenServer.call(server, :status)

  @doc "Stage one candidate based on the current revision for up to five minutes."
  def stage(server, revision, config, timeout_ms) do
    GenServer.call(server, {:stage, revision, config, timeout_ms}, :infinity)
  end

  @doc "Publish a still-live candidate to the checkpoint."
  def confirm(server, ticket), do: GenServer.call(server, {:confirm, ticket}, :infinity)

  @doc "Immediately discard a pending candidate."
  def cancel(server, ticket), do: GenServer.call(server, {:cancel, ticket}, :infinity)

  @impl true
  def init(path) do
    case Checkpoint.read(path) do
      {:ok, revision, config} ->
        {:ok, %{path: path, revision: revision, confirmed: config, pending: nil}}

      {:error, reason} ->
        {:stop, {:checkpoint_unavailable, reason}}
    end
  end

  @impl true
  def handle_call(request, _from, state) do
    dispatch(request, expire(state))
  end

  @impl true
  def handle_info({:expire, ticket}, %{pending: %{ticket: ticket}} = state) do
    {:noreply, expire(state)}
  end

  def handle_info(_message, state), do: {:noreply, state}

  defp dispatch(:status, state) do
    status = %{
      revision: state.revision,
      confirmed: state.confirmed,
      effective: if(state.pending, do: state.pending.config, else: state.confirmed),
      pending?: state.pending != nil
    }

    {:reply, status, state}
  end

  defp dispatch({:stage, revision, config, timeout}, state) do
    cond do
      state.pending != nil -> {:reply, {:error, :busy}, state}
      revision !== state.revision -> {:reply, {:error, :stale_revision}, state}
      timeout not in 1..300_000 -> {:reply, {:error, :invalid_timeout}, state}
      true -> stage_policy(state, config, timeout)
    end
  end

  defp dispatch({:cancel, ticket}, %{pending: %{ticket: ticket}} = state) do
    {:reply, :ok, discard(state)}
  end

  defp dispatch({:confirm, ticket}, %{pending: %{ticket: ticket}} = state) do
    config = state.pending.config
    revision = state.revision + 1

    case Checkpoint.replace(state.path, revision, config) do
      :ok ->
        {:reply, {:ok, revision}, %{discard(state) | confirmed: config, revision: revision}}

      {:error, reason} ->
        {:reply, {:error, {:checkpoint_failed, reason}}, discard(state)}
    end
  end

  defp dispatch({op, _ticket}, state) when op in [:cancel, :confirm] do
    {:reply, {:error, :no_matching_trial}, state}
  end

  defp stage_policy(state, config, timeout) do
    case Policy.render(config) do
      {:ok, _candidate} ->
        ticket = make_ref()
        deadline = System.monotonic_time(:millisecond) + timeout
        timer = Process.send_after(self(), {:expire, ticket}, timeout)
        pending = %{ticket: ticket, timer: timer, deadline: deadline, config: config}
        {:reply, {:ok, ticket}, %{state | pending: pending}}

      {:error, _reason} = error ->
        {:reply, error, state}
    end
  end

  defp expire(%{pending: nil} = state), do: state

  defp expire(state) do
    if System.monotonic_time(:millisecond) >= state.pending.deadline,
      do: discard(state),
      else: state
  end

  defp discard(state) do
    Process.cancel_timer(state.pending.timer)
    %{state | pending: nil}
  end
end
