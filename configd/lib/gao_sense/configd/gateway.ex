defmodule GaoSense.Configd.Gateway do
  @moduledoc """
  One writer for live changes. The old state is recoverable on disk before
  any kernel write. A confirmed operation survives a watchdog restart, but
  is never replayed. A network confirmation publishes config.xml atomically.
  """
  use GenServer
  require Logger

  alias GaoSense.Configd.{
    Actions,
    GatewayAdapter,
    GatewayJournal,
    Import,
    NetworkAdapter,
    NetworkConfig,
    PFAnchor
  }

  @network %{
    "address-set" => "interface.reconfigure",
    "vlan-add" => "interface.vlan.configure",
    "vlan-delete" => "interface.vlan.configure",
    "route-add" => "interface.routes.configure",
    "route-delete" => "interface.route.del"
  }

  @tables %{"filter.add.table" => "table-add", "filter.delete.table" => "table-delete"}
  @actions "/usr/local/opnsense/service/conf"

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  def request(pid, [verb, ticket]) when verb in ["confirm", "cancel"] and is_binary(ticket),
    do: GenServer.call(pid, {{verb, :crypto.hash(:sha256, ticket)}, now()}, 30_000)

  def request(pid, args), do: GenServer.call(pid, {args, now()}, 30_000)
  defp now, do: System.monotonic_time(:millisecond)

  @impl true
  def init(opts) do
    Process.flag(:sensitive, true)
    path = Keyword.fetch!(opts, :path)

    with {:ok, record} <- GatewayJournal.load(path) do
      state = %{
        path: path,
        record: record,
        adapter: Keyword.get(opts, :adapter, GatewayAdapter),
        network: Keyword.get(opts, :network, NetworkAdapter),
        firewall: Keyword.get(opts, :firewall, PFAnchor),
        source: Keyword.get_lazy(opts, :source, &NetworkConfig.source/0),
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

  defp dispatch(["firewall", rev, sha], s) when is_binary(sha),
    do: begin_trial(s, rev, fn -> prepare_policy(s, sha) end)

  defp dispatch(["restore", rev], s),
    do: begin_trial(s, rev, fn -> prepare_policy(s, :restore) end)

  defp dispatch([mode, rev, action, target, address], s) when mode in ["stage", "persist"],
    do: begin_trial(s, rev, fn -> prepare(s, mode, action, target, address) end)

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

  defp begin_trial(s, rev, prepare) do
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
        with {:ok, op} <- prepare.(),
             :ok <- GatewayJournal.validate(op),
             next = %{s.record | pending: op},
             :ok <- GatewayJournal.write(s.path, s.record, next) do
          stage(%{s | record: next})
        else
          {:error, _} = error -> {:reply, error, s}
        end
    end
  end

  defp prepare_policy(s, request) do
    with :ok <- allowed(s, "filter.reload"), do: s.firewall.prepare(request, s.record[:policy])
  end

  defp prepare(s, "stage", action, target, address) do
    with {:ok, verb} <- authorize(action, s.directory),
         do: s.adapter.prepare([verb, target, address])
  end

  defp prepare(s, "persist", action, target, value) do
    with :ok <- network_allowed(s, action),
         {:ok, op} <- s.network.prepare([action, target, value]) do
      NetworkConfig.prepare(s.source, op)
    end
  end

  defp network_allowed(s, action), do: allowed(s, @network[action])

  defp allowed(_, nil), do: {:error, :denied}

  defp allowed(s, name) do
    with {:ok, defs} <- Import.inventory(s.directory),
         :local <- Actions.mode(name, defs[name]) do
      :ok
    else
      _ -> {:error, :denied}
    end
  end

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
  defp public(%{"network" => op}), do: Map.put(public(op), "persistent", true)

  defp public(%{"action" => "firewall"} = op),
    do: %{"action" => "firewall", "target" => "gaosense", "sha256" => op["address"]}

  defp public(op), do: Map.delete(op, "baseline")
  defp expired?(s), do: s.deadline != nil and now() >= s.deadline

  defp device(%{record: %{pending: %{"network" => op}}} = s), do: {s.network, op}
  defp device(%{record: %{pending: %{"action" => "firewall"} = op}} = s), do: {s.firewall, op}
  defp device(s), do: {s.adapter, s.record.pending}

  defp stage(s) do
    deadline = now() + s.timeout
    timer = :erlang.start_timer(s.timeout, self(), :expired)
    s = %{s | deadline: deadline, timer: timer}

    {adapter, op} = device(s)

    with :ok <- adapter.apply(op),
         :after <- adapter.state(op),
         true <- not expired?(s) do
      ticket = Base.encode16(:crypto.strong_rand_bytes(24), case: :lower)
      result = %{id: ticket, revision: s.record.revision, remaining_ms: max(deadline - now(), 0)}
      Logger.info("Gateway change staged at revision #{s.record.revision}")
      {:reply, {:ok, result}, %{s | digest: :crypto.hash(:sha256, ticket)}}
    else
      _ -> reply_after_revert(s, :apply_failed, {:error, :unconfirmed})
    end
  end

  defp confirm(%{record: %{pending: %{"network" => op} = trial}} = s) do
    intent = %{s.record | pending: Map.put(trial, "publishing", true)}
    valid = fn -> not expired?(s) end

    prepare_commit = fn ->
      with :after <- s.network.state(op),
           :ok <- network_allowed(s, op["action"]),
           do: GatewayJournal.write(s.path, s.record, intent, valid)
    end

    case NetworkConfig.publish(s.source, trial, prepare_commit, valid) do
      :published ->
        next = finish(reset(s, intent))

        if next.record.pending do
          {:reply, {:error, :recovery_required}, next}
        else
          {:reply, {:ok, %{revision: next.record.revision}}, next}
        end

      :uncertain ->
        {:reply, {:error, :recovery_required}, retry(reset(s, intent), :sync)}

      :unpublished ->
        # The publisher knows rename did not happen. An independent writer
        # may have produced the same bytes, so do not infer a commit here.
        next = rollback(reset(s, intent), :publish_failed)
        reply_after_recovery(next, {:error, :unconfirmed})

      {:error, _} ->
        reply_after_revert(s, :confirm_failed, {:error, :unconfirmed})
    end
  end

  defp confirm(s) do
    record = GatewayJournal.commit(s.record)

    {adapter, op} = device(s)

    with :after <- adapter.state(op),
         :ok <- if(op["action"] == "firewall", do: allowed(s, "filter.reload"), else: :ok),
         :ok <- GatewayJournal.write(s.path, s.record, record, fn -> not expired?(s) end) do
      Logger.info("Gateway change confirmed at revision #{record.revision}")
      {:reply, {:ok, %{revision: record.revision}}, reset(s, record)}
    else
      _ -> reply_after_revert(s, :confirm_failed, {:error, :unconfirmed})
    end
  end

  defp reply_after_revert(s, reason, reply) do
    reply_after_recovery(revert(s, reason), reply)
  end

  defp reply_after_recovery(next, reply) do
    {:reply, if(next.record.pending, do: {:error, :recovery_required}, else: reply), next}
  end

  defp reset(s, record) do
    if s.timer, do: Process.cancel_timer(s.timer)
    %{s | record: record, timer: nil, deadline: nil, digest: nil}
  end

  defp revert(s, reason) do
    s = reset(s, s.record)

    case s.record.pending do
      %{"publishing" => true} = intent ->
        case NetworkConfig.outcome(s.source, intent) do
          :published -> finish(s)
          :unpublished -> rollback(s, reason)
          _ -> retry(s, reason)
        end

      _ ->
        rollback(s, reason)
    end
  end

  # Never undo a published configuration when only the bookkeeping failed.
  defp finish(s) do
    record = GatewayJournal.commit(s.record)

    case GatewayJournal.write(s.path, s.record, record) do
      :ok ->
        Logger.info("Gateway configuration published at revision #{record.revision}")
        %{s | record: record}

      _ ->
        retry(s, :retry)
    end
  end

  defp rollback(s, reason) do
    {adapter, op} = device(s)
    record = %{s.record | pending: nil}

    with :ok <- adapter.rollback(op),
         :before <- adapter.state(op),
         :ok <- GatewayJournal.write(s.path, s.record, record) do
      Logger.info("Gateway trial reverted (#{reason})")
      %{s | record: record}
    else
      _ -> retry(s, reason)
    end
  end

  defp retry(s, reason) do
    if reason != :retry, do: Logger.error("Gateway recovery unverified, blocking new trials")
    %{s | timer: :erlang.start_timer(s.retry, self(), :retry)}
  end
end
