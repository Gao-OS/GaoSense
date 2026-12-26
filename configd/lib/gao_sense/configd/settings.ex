defmodule GaoSense.Configd.Settings do
  @moduledoc """
  Single writer for the native monitor's poll interval in seconds.

  Only confirmation advances the revision. The effective candidate, ticket
  digest and monotonic deadline are volatile. A restart restores the last
  published revision from a private file in a trusted daemon-owned directory.
  """
  use GenServer

  require Logger
  import Bitwise, only: [band: 2]

  @intervals [5, 10, 15, 30, 60]
  @initial {0, 30}
  @max_revision 0xFFFF_FFFF_FFFF_FFFF

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  def status(pid), do: GenServer.call(pid, :status)
  def stage(pid, revision, interval), do: GenServer.call(pid, {:stage, revision, interval})
  def confirm(pid, ticket), do: finish(pid, :confirm, ticket)
  def cancel(pid, ticket), do: finish(pid, :cancel, ticket)

  # Keep the bearer ticket out of the server's state, mailbox and crash reports.
  defp finish(pid, op, ticket) when is_binary(ticket) and byte_size(ticket) == 43 do
    GenServer.call(pid, {op, :crypto.hash(:sha256, ticket)}, :infinity)
  end

  defp finish(_, _, _), do: {:error, :invalid_ticket}

  @impl true
  def init(opts) do
    path = Keyword.fetch!(opts, :path)
    timeout = Keyword.get(opts, :timeout_ms, 60_000)
    on_change = Keyword.get(opts, :on_change, fn -> :ok end)

    with true <- timeout in 1..4_294_967_295 and is_function(on_change, 0),
         {:ok, {revision, confirmed}} <- load(path) do
      Logger.info("configd settings loaded revision=#{revision} interval=#{confirmed}")

      {:ok,
       %{
         path: path,
         revision: revision,
         confirmed: confirmed,
         timeout: timeout,
         pending: nil,
         on_change: on_change
       }}
    else
      _ ->
        Logger.error("configd settings unavailable")
        {:stop, :storage}
    end
  end

  @impl true
  def handle_call(request, _from, state) do
    now = System.monotonic_time(:millisecond)

    case state.pending do
      %{deadline: deadline} when deadline <= now ->
        dispatch(request, rollback(state, :expired), now)

      _ ->
        dispatch(request, state, now)
    end
  end

  @impl true
  def handle_info({:timeout, ref, :rollback}, %{pending: %{timer: ref}} = state),
    do: {:noreply, rollback(state, :expired)}

  def handle_info(_, state), do: {:noreply, state}

  defp dispatch(:status, state, now) do
    trial = state.pending

    status = %{
      revision: state.revision,
      confirmed: state.confirmed,
      interval: if(trial, do: trial.interval, else: state.confirmed),
      pending: trial != nil,
      remaining_ms: if(trial, do: trial.deadline - now, else: 0)
    }

    {:reply, status, state}
  end

  defp dispatch({:stage, revision, interval}, state, now) do
    cond do
      state.pending != nil ->
        {:reply, {:error, :busy}, state}

      revision !== state.revision ->
        {:reply, {:error, :stale_revision}, state}

      interval not in @intervals ->
        {:reply, {:error, :invalid_interval}, state}

      interval == state.confirmed ->
        {:reply, {:error, :unchanged}, state}

      true ->
        ticket = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
        deadline = now + state.timeout
        timer = :erlang.start_timer(deadline, self(), :rollback, abs: true)

        trial = %{
          interval: interval,
          digest: :crypto.hash(:sha256, ticket),
          timer: timer,
          deadline: deadline
        }

        Logger.info("configd settings staged revision=#{revision} interval=#{interval}")
        notify(state)
        {:reply, {:ok, ticket}, %{state | pending: trial}}
    end
  end

  defp dispatch({op, digest}, state, _) when op in [:confirm, :cancel] do
    if state.pending && is_binary(digest) && byte_size(digest) == 32 &&
         :crypto.hash_equals(state.pending.digest, digest) do
      apply_decision(op, state)
    else
      {:reply, {:error, :invalid_ticket}, state}
    end
  end

  defp apply_decision(:cancel, state), do: {:reply, :ok, rollback(state, :cancelled)}

  defp apply_decision(:confirm, state) do
    previous = {state.revision, state.confirmed}
    next = {state.revision + 1, state.pending.interval}

    install = fn temp, path ->
      # Refuse to overwrite a missing, damaged or externally replaced revision.
      case read_record(path) do
        {:ok, ^previous} ->
          if System.monotonic_time(:millisecond) < state.pending.deadline,
            do: File.rename(temp, path),
            else: :expired

        _ ->
          :error
      end
    end

    case publish(state.path, next, install) do
      :ok ->
        {revision, interval} = next
        Logger.info("configd settings confirmed revision=#{revision} interval=#{interval}")
        {:reply, :ok, clear(%{state | revision: revision, confirmed: interval})}

      :expired ->
        {:reply, {:error, :invalid_ticket}, rollback(state, :expired)}

      _ ->
        Logger.error("configd settings write failed revision=#{state.revision}")
        {:reply, {:error, :storage}, rollback(state, :storage_failure)}
    end
  end

  defp rollback(state, reason) do
    Logger.info("configd settings reverted revision=#{state.revision} reason=#{reason}")
    clear(state)
  end

  defp clear(state) do
    :erlang.cancel_timer(state.pending.timer)
    notify(state)
    %{state | pending: nil}
  end

  defp notify(state) do
    state.on_change.()
  catch
    _, _ -> Logger.warning("configd settings notification failed")
  end

  defp load(path) do
    case read_record(path) do
      {:error, :enoent} ->
        with :ok <- publish(path, @initial, &File.ln/2), do: {:ok, @initial}

      result ->
        result
    end
  end

  # The versioned 45-byte record includes a checksum for accidental corruption.
  defp read_record(path) do
    case File.lstat(path) do
      {:error, reason} ->
        {:error, reason}

      {:ok, %{type: :regular, mode: mode, size: 45}} when band(mode, 0o777) == 0o600 ->
        with {:ok, <<"GSC1", revision::64, interval, _::binary>> = data} <- File.read(path),
             true <- interval in @intervals and data == encode({revision, interval}) do
          {:ok, {revision, interval}}
        else
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp encode({revision, interval}) do
    body = <<"GSC1", revision::64, interval>>
    body <> :crypto.hash(:sha256, body)
  end

  defp publish(_, {revision, _}, _) when revision > @max_revision, do: :error

  defp publish(path, record, install) do
    suffix = Base.url_encode64(:crypto.strong_rand_bytes(12))
    temp = Path.join(Path.dirname(path), ".settings-" <> suffix)

    with {:ok, file} <- File.open(temp, [:write, :binary, :raw, :exclusive]) do
      try do
        result =
          with :ok <- File.chmod(temp, 0o600),
               :ok <- :file.write(file, encode(record)) do
            :file.sync(file)
          end

        closed = File.close(file)

        with :ok <- result, :ok <- closed, :ok <- install.(temp, path) do
          sync_directory(Path.dirname(path))
        end
      after
        File.rm(temp)
      end
    end
  end

  # The rename is already visible. Report a durability warning rather than
  # reverting memory to an older revision if this filesystem cannot sync dirs.
  defp sync_directory(directory) do
    result =
      with {:ok, fd} <- :file.open(directory, [:raw, :read, :directory]) do
        try do
          :file.sync(fd)
        after
          :file.close(fd)
        end
      end

    if result != :ok, do: Logger.warning("configd directory sync unavailable")
    :ok
  end
end
