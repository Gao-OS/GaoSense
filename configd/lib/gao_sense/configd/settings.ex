defmodule GaoSense.Configd.Settings do
  @moduledoc """
  Single writer for the native monitor's poll interval and counter collection.

  Only confirmation advances the revision. The effective candidate, ticket
  digest and monotonic deadline are volatile. A restart restores the last
  published revision from a private file in a trusted daemon-owned directory.
  Restoring a retained version opens a trial. Confirming it appends a new
  revision so clients holding older revisions cannot overwrite a restore.
  """
  use GenServer

  require Logger
  import Bitwise, only: [band: 2]

  @intervals [5, 10, 15, 30, 60]
  @initial %{revision: 0, interval: 30, counters: true}
  @history_limit 16
  @max_size 5 + @history_limit * 10 + 32
  @max_revision 0xFFFF_FFFF_FFFF_FFFF

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  def status(pid), do: GenServer.call(pid, :status)
  def history(pid), do: GenServer.call(pid, :history)

  @doc "Read effective settings and the matching confirmed history in one call."
  def snapshot(pid), do: GenServer.call(pid, :snapshot)

  def stage(pid, revision, changes) when is_map(changes),
    do: GenServer.call(pid, {:stage, revision, changes})

  def stage(pid, revision, interval), do: stage(pid, revision, %{interval: interval})

  def restore(pid, revision, target), do: GenServer.call(pid, {:restore, revision, target})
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
         {:ok, [current | _] = history} <- load(path) do
      Logger.info(
        "configd settings loaded revision=#{current.revision} interval=#{current.interval}"
      )

      {:ok,
       %{
         path: path,
         history: history,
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

  defp dispatch(:history, state, _), do: {:reply, state.history, state}

  defp dispatch(:status, state, now), do: {:reply, status(state, now), state}

  defp dispatch(:snapshot, state, now) do
    {:reply, %{settings: status(state, now), history: state.history}, state}
  end

  defp dispatch({op, revision, data}, state, now) when op in [:stage, :restore] do
    current = hd(state.history)

    cond do
      state.pending != nil ->
        {:reply, {:error, :busy}, state}

      revision !== current.revision ->
        {:reply, {:error, :stale_revision}, state}

      true ->
        case candidate(op, data, state.history) do
          {:ok, ^current} -> {:reply, {:error, :unchanged}, state}
          {:ok, settings} -> start_trial(state, settings, now)
          {:error, _} = error -> {:reply, error, state}
        end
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

  defp status(state, now) do
    current = hd(state.history)
    trial = state.pending
    effective = if trial, do: trial.candidate, else: current

    %{
      revision: current.revision,
      confirmed: current.interval,
      confirmed_counters: current.counters,
      interval: effective.interval,
      counters: effective.counters,
      pending: trial != nil,
      remaining_ms: if(trial, do: trial.deadline - now, else: 0)
    }
  end

  defp candidate(:restore, target, [current | _] = history) do
    case Enum.find(history, &(&1.revision === target)) do
      nil -> {:error, :unknown_revision}
      version -> {:ok, %{version | revision: current.revision}}
    end
  end

  defp candidate(:stage, changes, [current | _]) do
    cond do
      map_size(changes) == 0 or Map.keys(changes) -- [:interval, :counters] != [] ->
        {:error, :invalid_settings}

      Map.get(changes, :interval, current.interval) not in @intervals ->
        {:error, :invalid_interval}

      not is_boolean(Map.get(changes, :counters, current.counters)) ->
        {:error, :invalid_settings}

      true ->
        {:ok, Map.merge(current, changes)}
    end
  end

  defp start_trial(state, candidate, now) do
    ticket = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
    deadline = now + state.timeout
    timer = :erlang.start_timer(deadline, self(), :rollback, abs: true)

    trial = %{
      candidate: candidate,
      digest: :crypto.hash(:sha256, ticket),
      timer: timer,
      deadline: deadline
    }

    Logger.info(
      "configd settings staged revision=#{candidate.revision} interval=#{candidate.interval} counters=#{candidate.counters}"
    )

    notify(state)
    {:reply, {:ok, ticket}, %{state | pending: trial}}
  end

  defp apply_decision(:cancel, state), do: {:reply, :ok, rollback(state, :cancelled)}

  defp apply_decision(:confirm, state) do
    previous = state.history
    current = hd(previous)
    next = %{state.pending.candidate | revision: current.revision + 1}
    history = [next | Enum.take(previous, @history_limit - 1)]

    install = fn temp, path ->
      # Check the entire confirmed history, including the oldest retained
      # revision. Never overwrite a missing, damaged or replaced history.
      case read_record(path) do
        {:ok, ^previous} ->
          if System.monotonic_time(:millisecond) < state.pending.deadline,
            do: File.rename(temp, path),
            else: :expired

        _ ->
          :error
      end
    end

    case publish(state.path, history, install) do
      :ok ->
        Logger.info(
          "configd settings confirmed revision=#{next.revision} interval=#{next.interval} counters=#{next.counters}"
        )

        {:reply, :ok, clear(%{state | history: history})}

      :expired ->
        {:reply, {:error, :invalid_ticket}, rollback(state, :expired)}

      _ ->
        Logger.error("configd settings write failed revision=#{current.revision}")
        {:reply, {:error, :storage}, rollback(state, :storage_failure)}
    end
  end

  defp rollback(state, reason) do
    Logger.info(
      "configd settings reverted revision=#{hd(state.history).revision} reason=#{reason}"
    )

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
        with :ok <- publish(path, [@initial], &File.ln/2), do: {:ok, [@initial]}

      result ->
        result
    end
  end

  defp read_record(path) do
    case File.lstat(path) do
      {:error, reason} ->
        {:error, reason}

      {:ok, %{type: :regular, mode: mode, size: size}}
      when band(mode, 0o7777) == 0o600 and size in 45..@max_size ->
        with {:ok, {:ok, data}} when byte_size(data) == size <-
               File.open(path, [:read, :binary, :raw], &:file.read(&1, @max_size + 1)),
             body_size = size - 32,
             <<body::binary-size(body_size), checksum::binary-size(32)>> = data,
             true <- checksum == :crypto.hash(:sha256, body) do
          decode(body)
        else
          _ -> :error
        end

      _ ->
        :error
    end
  end

  # Version 0.3 collected counters unconditionally. Upgrade only on the
  # next confirmation, retaining its actual revision without inventing history.
  defp decode(<<"GSC1", revision::64, interval>>) when interval in @intervals,
    do: {:ok, [%{revision: revision, interval: interval, counters: true}]}

  # GSC2 stores all retained versions newest first in one atomic publication.
  defp decode(<<"GSC2", count, rows::binary>>)
       when count in 1..@history_limit and byte_size(rows) == count * 10 do
    history =
      for <<revision::64, interval, flags <- rows>>, interval in @intervals, flags in [0, 1] do
        %{revision: revision, interval: interval, counters: flags == 1}
      end

    if length(history) == count and consecutive?(history), do: {:ok, history}, else: :error
  end

  defp decode(_), do: :error

  defp consecutive?([_]), do: true

  defp consecutive?([newer, older | rest]) do
    newer.revision == older.revision + 1 and consecutive?([older | rest])
  end

  defp encode(history) do
    rows =
      for entry <- history, into: <<>> do
        flags = if entry.counters, do: 1, else: 0
        <<entry.revision::64, entry.interval, flags>>
      end

    body = <<"GSC2", length(history), rows::binary>>
    body <> :crypto.hash(:sha256, body)
  end

  defp publish(_, [%{revision: revision} | _], _) when revision > @max_revision, do: :error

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
