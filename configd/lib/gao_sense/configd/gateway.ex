defmodule GaoSense.Configd.Gateway do
  @moduledoc """
  One writer for live changes. The old state is recoverable on disk before
  any kernel write. A confirmed operation survives a watchdog restart, but
  is never replayed. Loss of the volatile ticket always requests rollback.
  """
  use GenServer
  require Logger
  alias GaoSense.Configd.{Actions, GatewayAdapter, GatewayJournal, Import}

  @tables %{"filter.add.table" => "table-add", "filter.delete.table" => "table-delete"}
  @actions "/usr/local/opnsense/service/conf"

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  def request(pid, [verb, ticket]) when verb in ["confirm", "cancel"] and is_binary(ticket),
    do: GenServer.call(pid, {{verb, :crypto.hash(:sha256, ticket)}, now()}, 30_000)

  def request(pid, args), do: GenServer.call(pid, {args, now()}, 30_000)
  defp now, do: System.monotonic_time(:millisecond)

  @impl true
  def init(opts) do
    path = Keyword.fetch!(opts, :path)

    with {:ok, record} <- GatewayJournal.load(path) do
      state = %{
        path: path,
        record: record,
        adapter: Keyword.get(opts, :adapter, GatewayAdapter),
        directory: Keyword.get(opts, :directory, @actions),
        timeout: Keyword.get(opts, :timeout_ms, 60_000),
        retry: Keyword.get(opts, :retry_ms, 5_000),
        timer: nil,
        deadline: nil,
        digest: nil,
        draining: false
      }

      if record.pending do
        # Allow an orphaned command to reach its 2s deadline plus the
        # 1s kill grace. The adapter also takes a process-external lock.
        Keyword.get(opts, :settle, fn -> Process.sleep(4_000) end).()
        {:ok, revert(state, :restart)}
      else
        {:ok, state}
      end
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  @impl true
  def handle_call({args, sent}, _, state) do
    state = if expired?(state), do: revert(state, :expired), else: state

    if now() - sent > 5_000 do
      {:reply, {:error, :timeout}, state}
    else
      dispatch(args, state)
    end
  end

  @impl true
  def handle_info({:timeout, ref, reason}, %{timer: ref} = state) when is_reference(ref),
    do: {:noreply, revert(state, reason)}

  def handle_info(_, state), do: {:noreply, state}

  defp dispatch(["status"], s) do
    info = %{
      revision: s.record.revision,
      pending: public(s.record.pending),
      remaining_ms: if(s.deadline, do: max(s.deadline - now(), 0), else: 0),
      recovery_required: s.record.pending != nil and s.deadline == nil,
      draining: s.draining
    }

    {:reply, {:ok, info}, s}
  end

  defp dispatch(["history"], s) do
    history =
      Enum.with_index(s.record.history, fn op, idx ->
        Map.put(public(op), "revision", s.record.revision - idx)
      end)

    {:reply, {:ok, history}, s}
  end

  # rc.d may stop the guardian only after it has refused further trials
  # and verified restoration of any pending operation.
  defp dispatch(["drain"], s) do
    s = if s.record.pending, do: revert(s, :shutdown), else: s

    if s.record.pending do
      {:reply, {:error, :recovery_required}, s}
    else
      {:reply, {:ok, :draining}, %{s | draining: true}}
    end
  end

  defp dispatch(["stage", rev, action, target, address], s) do
    cond do
      s.draining ->
        {:reply, {:error, :draining}, s}

      s.record.pending != nil ->
        {:reply, {:error, :busy}, s}

      rev != Integer.to_string(s.record.revision) ->
        {:reply, {:error, :stale_revision}, s}

      s.record.revision == 9_223_372_036_854_775_807 ->
        {:reply, {:error, :storage}, s}

      true ->
        with {:ok, verb} <- authorize(action, s.directory),
             {:ok, op} <- s.adapter.prepare([verb, target, address]),
             :ok <- GatewayAdapter.validate(op),
             next = %{s.record | pending: op},
             :ok <- GatewayJournal.write(s.path, s.record, next) do
          stage(%{s | record: next})
        else
          {:error, _} = error -> {:reply, error, s}
        end
    end
  end

  defp dispatch({verb, digest}, s) when verb in ["confirm", "cancel"] do
    cond do
      s.digest == nil or digest != s.digest ->
        {:reply, {:error, :invalid_ticket}, s}

      verb == "cancel" ->
        reply_after_revert(s, :cancelled, {:ok, :cancelled})

      true ->
        confirm(s)
    end
  end

  defp dispatch(_, s), do: {:reply, {:error, :invalid_request}, s}

  defp authorize(action, _) when action in ["alias-add", "alias-remove"], do: {:ok, action}

  defp authorize(name, directory) when is_map_key(@tables, name) do
    with {:ok, defs} <- Import.inventory(directory),
         :local <- Actions.mode(name, defs[name]) do
      {:ok, @tables[name]}
    else
      _ -> {:error, :denied}
    end
  end

  defp authorize(_, _), do: {:error, :denied}

  defp public(nil), do: nil
  defp public(op), do: Map.delete(op, "baseline")
  defp expired?(s), do: s.deadline != nil and now() >= s.deadline

  defp stage(s) do
    deadline = now() + s.timeout
    timer = :erlang.start_timer(s.timeout, self(), :expired)
    s = %{s | deadline: deadline, timer: timer}

    with :ok <- s.adapter.apply(s.record.pending),
         :after <- s.adapter.state(s.record.pending),
         true <- not expired?(s) do
      ticket = Base.encode16(:crypto.strong_rand_bytes(24), case: :lower)
      result = %{id: ticket, revision: s.record.revision, remaining_ms: max(deadline - now(), 0)}
      Logger.info("Gateway change staged at revision #{s.record.revision}")
      {:reply, {:ok, result}, %{s | digest: :crypto.hash(:sha256, ticket)}}
    else
      _ -> reply_after_revert(s, :apply_failed, {:error, :unconfirmed})
    end
  end

  defp confirm(s) do
    record = GatewayJournal.commit(s.record)

    with :after <- s.adapter.state(s.record.pending),
         :ok <- GatewayJournal.write(s.path, s.record, record, fn -> not expired?(s) end) do
      Logger.info("Gateway change confirmed at revision #{record.revision}")
      {:reply, {:ok, %{revision: record.revision}}, reset(s, record)}
    else
      _ -> reply_after_revert(s, :confirm_failed, {:error, :unconfirmed})
    end
  end

  defp reply_after_revert(s, reason, reply) do
    next = revert(s, reason)
    {:reply, if(next.record.pending, do: {:error, :recovery_required}, else: reply), next}
  end

  defp reset(s, record) do
    if s.timer, do: Process.cancel_timer(s.timer)
    %{s | record: record, timer: nil, deadline: nil, digest: nil}
  end

  defp revert(s, reason) do
    s = reset(s, s.record)
    record = %{s.record | pending: nil}

    with :ok <- s.adapter.rollback(s.record.pending),
         :before <- s.adapter.state(s.record.pending),
         :ok <- GatewayJournal.write(s.path, s.record, record) do
      Logger.info("Gateway trial reverted (#{reason})")
      %{s | record: record}
    else
      _ ->
        if reason != :retry, do: Logger.error("Gateway rollback unverified, blocking new trials")
        %{s | timer: :erlang.start_timer(s.retry, self(), :retry)}
    end
  end
end
