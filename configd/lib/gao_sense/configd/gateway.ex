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
    BundleJournal,
    GatewayBundle,
    GatewayDrift,
    ChangeAudit,
    DelegatedPrefixes,
    PDControl,
    ProfileStore,
    ProfileDeploy,
    Services,
    GatewayAdapter,
    GatewayJournal,
    GatewayRepair,
    Import,
    NetworkAdapter,
    NetworkConfig,
    PFAliasStore,
    PFAnchor,
    PFCheckpoint,
    PFLibrary,
    PFRegression,
    TemplateTrial,
    Uplink,
    WanAddress,
    WanControl,
    WanServices
  }

  @profiles ~w(profile_plan profile_publish profile_history profile_compare profile_restore
               profile_preview profile_deploy batch_preview batch_deploy leases)
  @service_ops ["service" | @profiles]

  @network %{
    "address6-add" => "interface.reconfigure",
    "address6-set" => "interface.reconfigure",
    "address6-delete" => "interface.reconfigure",
    "address-set" => "interface.reconfigure",
    "vlan-add" => "interface.vlan.configure",
    "vlan-delete" => "interface.vlan.configure",
    "route-add" => "interface.routes.configure",
    "route-delete" => "interface.route.del"
  }

  @tables %{"filter.add.table" => "table-add", "filter.delete.table" => "table-delete"}
  @actions "/usr/local/opnsense/service/conf"

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  def request(pid, args, origin \\ :local)

  def request(pid, [verb, ticket], origin)
      when verb in ["confirm", "cancel"] and is_binary(ticket),
      do: GenServer.call(pid, {{verb, :crypto.hash(:sha256, ticket)}, now(), origin}, 175_000)

  def request(pid, [verb | _] = args, origin)
      when verb in ~w(profile_deploy batch_deploy profile_preview batch_preview bundle_plan bundle_trial template_plan template_trial template_review template_apply drain pd_refresh pd_drain wan_refresh wan_drain wan_apply pd_overview pd_apply),
      do: GenServer.call(pid, {args, now(), origin}, 175_000)

  def request(pid, args, origin), do: GenServer.call(pid, {args, now(), origin}, 30_000)
  defp now, do: System.monotonic_time(:millisecond)

  @impl true
  def init(opts) do
    Process.flag(:sensitive, true)
    path = Keyword.fetch!(opts, :path)

    with {:ok, record} <- GatewayJournal.load(path) do
      state = %{
        path: path,
        drift: GatewayDrift.init(opts),
        uplink: Uplink.new(opts[:uplink]),
        wan: opts[:wan],
        wan_status: %{status: :pending},
        wan_lease: nil,
        wan_review: nil,
        wan_recovery: false,
        wan_paused: false,
        pd: opts[:pd],
        pd_review: nil,
        pd_status: %{status: :pending},
        pd_paused: false,
        origin: :system,
        audit: opts[:audit],
        profiles: opts[:profiles],
        service: Keyword.get(opts, :service, &Services.manage/5),
        record: record,
        adapter: Keyword.get(opts, :adapter, GatewayAdapter),
        network: Keyword.get(opts, :network, NetworkAdapter),
        checkpoint: opts[:checkpoint],
        alias_review: nil,
        packet_review: nil,
        template_review: nil,
        template_grant: nil,
        boot_policy: nil,
        policy_ready: is_nil(opts[:checkpoint]),
        reconcile_ms: Keyword.get(opts, :reconcile_ms, 15_000),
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

      # An open bundle or template trial owns the profile undo stack.
      # Resolve its commit point before attempting generic recovery.
      group = match?(%{"action" => action} when action in ~w(bundle template), record.pending)

      unless group do
        if GatewayBundle.boot(state) != :ok, do: exit(:bundle_recovery_required)

        if ProfileDeploy.recover(state.profiles, state.audit) != :ok,
          do: Logger.error("Service rollback unconfirmed. Check the private deployment journal.")
      end

      if state.checkpoint, do: send(self(), :reconcile)
      if state.uplink, do: Process.send_after(self(), :uplink_tick, 5_000)
      if state.wan, do: Process.send_after(self(), :wan_tick, 5_000)
      if state.pd, do: Process.send_after(self(), :pd_tick, 5_000)

      if record.pending do
        # Allow an orphaned command to reach its 2s deadline plus the
        # 1s kill grace. The adapter also takes a process-external lock.
        Keyword.get(opts, :settle, fn ->
          if group and ProfileDeploy.pending?(state.profiles),
            do: Process.sleep(21_000),
            else: Process.sleep(4_000)
        end).()

        restored = revert(state, :restart)

        if restored.record.pending && restored.wan,
          do: {:ok, %{restored | wan_recovery: true}},
          else: {:ok, recover_wan(restored)}
      else
        {:ok, recover_wan(state)}
      end
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  @impl true
  def handle_call({args, sent, origin}, _, state) when origin in [:local, :web] do
    state = if expired?(state), do: revert(state, :expired), else: state

    if now() - sent > 5_000 do
      {:reply, {:error, :timeout}, state}
    else
      dispatch(args, %{state | origin: origin})
    end
  end

  @impl true
  def handle_info({:timeout, ref, reason}, %{timer: ref} = state) when is_reference(ref),
    do: {:noreply, revert(state, reason)}

  def handle_info(:reconcile, state) do
    next =
      if state.record.pending == nil and not state.draining do
        state |> reconcile() |> recover_services()
      else
        state
      end

    Process.send_after(
      self(),
      :reconcile,
      if(next.policy_ready, do: next.reconcile_ms, else: next.retry)
    )

    if {active(state), state.policy_ready} != {active(next), next.policy_ready} do
      {:noreply, GatewayDrift.invalidate(next)}
    else
      {:noreply, next}
    end
  end

  def handle_info(:uplink_tick, s) do
    # The same writer serializes filter reloads, trials and path selection.
    next =
      if s.uplink && wan_available?(s) do
        %{s | uplink: Uplink.tick(s.uplink, fn -> allowed(s, "filter.reload") end)}
      else
        s
      end

    if s.uplink, do: Process.send_after(self(), :uplink_tick, 5_000)
    {:noreply, next}
  end

  def handle_info(:wan_tick, s) do
    next =
      cond do
        s.draining or (s.record.pending != nil and wan_recovering?(s)) ->
          s

        s.wan_recovery ->
          recover_wan(s)

        WanServices.expire(s.wan) != :ok ->
          wan_recovery_required(s)

        s.wan_paused and s.wan_status.status == :error ->
          elem(run_wan(s, :drain), 1)

        s.wan_paused or not wan_available?(s) ->
          s

        true ->
          elem(run_wan(s, :refresh), 1)
      end

    if s.wan, do: Process.send_after(self(), :wan_tick, 10_000)
    {:noreply, next}
  end

  def handle_info(:pd_tick, s) do
    next =
      if s.draining or s.pd_paused or s.record.pending != nil or wan_recovering?(s) or
           not s.policy_ready or
           blocked?(s),
         do: s,
         else: elem(run_pd(s, :refresh), 1)

    if s.pd, do: Process.send_after(self(), :pd_tick, 15_000)
    {:noreply, next}
  end

  def handle_info({:drift, event}, s), do: {:noreply, GatewayDrift.handle(event, s)}

  def handle_info({:DOWN, ref, :process, _, _}, s),
    do: {:noreply, GatewayDrift.handle({:down, ref}, s)}

  def handle_info(_, state), do: {:noreply, state}

  defp wan_recovering?(s),
    do: s.wan_recovery or (s.wan_paused and s.wan_status.status == :error)

  defp wan_available?(s) do
    not (s.draining or wan_recovering?(s) or s.record.pending != nil or
           not s.policy_ready or blocked?(s))
  end

  # Even an unreachable upstream must not strand a partially published
  # generation. Quiesce services before removing attributable aliases.
  defp recover_wan(%{wan: nil} = s), do: s

  defp recover_wan(s) do
    with :ok <- WanServices.sync(s.wan, [], []),
         {:ok, nil} <- WanAddress.sync(s.wan, nil) do
      status = if s.wan_paused, do: :paused, else: :pending
      %{s | wan_recovery: false, wan_lease: nil, wan_review: nil, wan_status: %{status: status}}
    else
      _ ->
        unless s.wan_recovery,
          do: Logger.error("WAN recovery pending. Check the boot-local journals.")

        wan_recovery_required(s)
    end
  end

  defp wan_recovery_required(s) do
    %{
      s
      | wan_recovery: true,
        wan_lease: nil,
        wan_review: nil,
        wan_status: %{status: :error, reason: :recovery_required}
    }
  end

  defp run_wan(s, operation, approved? \\ fn _xml -> true end) do
    authority = fn ->
      with :ok <- allowed(s, "interface.newipv6"),
           {:ok, xml} <- NetworkConfig.snapshot(s.source),
           true <- approved?.(xml) or {:error, :stale_preview},
           do: {:ok, xml}
    end

    {reply, summary, lease} =
      case GaoSense.Configd.WanPrefix.run_gateway(s.wan, operation, s.wan_lease, authority) do
        {:ok, report, lease} ->
          {{:ok, report}, report, lease}

        {:revoked, reason} ->
          {{:error, reason}, %{status: :error, reason: reason}, nil}

        {:error, reason} = error ->
          if reason in [:denied, :invalid_parameters] && s.wan &&
               WanServices.sync(s.wan, [], []) != :ok do
            {{:error, :recovery_required}, %{status: :error, reason: :recovery_required}, nil}
          else
            {error, %{status: :error, reason: reason}, s.wan_lease}
          end
      end

    next = %{
      s
      | wan_status: Map.put(summary, :checked_at, System.system_time(:second)),
        wan_paused: operation == :drain or (s.wan_paused and match?({:error, _}, reply)),
        wan_lease: if(operation == :drain, do: nil, else: lease)
    }

    if reply == {:error, :recovery_required},
      do: {reply, wan_recovery_required(next)},
      else: {reply, next}
  end

  defp run_pd(s, operation), do: pd_result(s, operation, DelegatedPrefixes.run(s.pd, operation))

  defp pd_result(s, operation, result) do
    summary =
      case result do
        {:ok, report} -> report
        {:error, code} -> %{status: :error, reason: code}
      end

    next = %{
      s
      | pd_status: Map.put(summary, :checked_at, System.system_time(:second)),
        pd_paused: operation == :drain or (s.pd_paused and match?({:error, _}, result))
    }

    {result, next}
  end

  defp active(s), do: s.record[:policy] || s.boot_policy

  # The stock parent may not be loaded yet at startup. Never replay an
  # unconfirmed candidate, or adopt an unknown nonempty anchor.
  defp reconcile(s) do
    last = active(s)

    case PFCheckpoint.load(s.checkpoint) do
      {:ok, nil} when is_nil(last) ->
        %{s | policy_ready: true}

      {:ok, {op, _, _} = checkpoint} when op == last or (is_nil(last) and not s.policy_ready) ->
        with :ok <- allowed(s, "filter.reload"),
             :ok <- s.firewall.resume(checkpoint) do
          %{s | boot_policy: op, policy_ready: true}
        else
          _ -> %{s | policy_ready: false}
        end

      _ ->
        %{s | policy_ready: false}
    end
  end

  defp recover_services(%{policy_ready: true, profiles: %{live: _}, audit: audit} = s)
       when not is_nil(audit) do
    Enum.reduce(~w(kea6 radvd), s, fn name, state ->
      if wan_recovering?(state) or blocked?(state) do
        state
      else
        case GaoSense.Configd.IPv6Live.recover_once(
               state.profiles,
               name,
               Path.dirname(state.path),
               audit
             ) do
          :skip -> state
          _ -> GatewayDrift.invalidate(state)
        end
      end
    end)
  end

  defp recover_services(s), do: s

  defp blocked?(s), do: ProfileDeploy.pending?(s.profiles) or BundleJournal.pending?(s.profiles)

  defp dispatch([verb], s) when verb in ~w(drift drift_refresh) do
    {report, next} = GatewayDrift.read(s, verb == "drift_refresh")
    {:reply, {:ok, report}, next}
  end

  defp dispatch(["status"], s) do
    info = %{
      revision: s.record.revision,
      pending: public(s.record.pending),
      remaining_ms: if(s.deadline, do: max(s.deadline - now(), 0), else: 0),
      policy_persistent: not is_nil(s.checkpoint),
      policy_ready: s.policy_ready,
      recovery_required:
        wan_recovering?(s) or (s.record.pending == nil and blocked?(s)) or not s.policy_ready or
          (s.record.pending != nil and s.deadline == nil),
      draining: s.draining
    }

    {:reply, {:ok, info}, s}
  end

  defp dispatch(["wan_overview"], %{origin: :web} = s),
    do: WanControl.overview(s, wan_available?(s))

  defp dispatch(["pd_overview"], %{origin: :web} = s),
    do: PDControl.overview(s, wan_available?(s))

  defp dispatch(["pd_apply", verb, ticket], %{origin: :web} = s)
       when verb in ~w(refresh drain) and byte_size(ticket) == 64,
       do: PDControl.apply_review(s, verb, ticket, wan_available?(s), &pd_result/3)

  defp dispatch(["wan_apply", verb, ticket], %{origin: :web} = s)
       when verb in ~w(refresh drain) and byte_size(ticket) == 64,
       do: WanControl.apply_review(s, verb, ticket, wan_available?(s), &run_wan/3)

  defp dispatch(["uplink_status"], %{origin: :local} = s),
    do: {:reply, {:ok, Uplink.status(s.uplink)}, s}

  defp dispatch(["wan_status"], %{origin: :local} = s), do: {:reply, {:ok, s.wan_status}, s}
  defp dispatch(["pd_status"], %{origin: :local} = s), do: {:reply, {:ok, s.pd_status}, s}

  defp dispatch([op], %{origin: :local} = s)
       when op in ~w(pd_refresh pd_drain wan_refresh wan_drain) do
    cond do
      s.draining ->
        {:reply, {:error, :draining}, s}

      s.record.pending != nil ->
        {:reply, {:error, :busy}, s}

      not s.policy_ready or blocked?(s) or
          (wan_recovering?(s) and op in ~w(wan_refresh pd_refresh)) ->
        {:reply, {:error, :recovery_required}, s}

      true ->
        {reply, next} =
          case op do
            "wan_drain" -> run_wan(s, :drain)
            "wan_refresh" -> run_wan(s, :refresh)
            "pd_refresh" -> run_pd(s, :refresh)
            "pd_drain" -> run_pd(s, :drain)
          end

        {:reply, reply, next}
    end
  end

  defp dispatch(["audit"], s), do: {:reply, ChangeAudit.list(s.audit), s}

  defp dispatch(["packet_read"], s) do
    result = with :ok <- policy_readable(s), do: PFLibrary.read(s.checkpoint, :packets)
    {:reply, result, s}
  end

  defp dispatch(["packet_save", key, json], s)
       when byte_size(key) == 64 and byte_size(json) in 1..16_384 do
    result =
      with :ok <- policy_readable(s),
           true <- not is_nil(s.audit) or {:error, :unavailable} do
        ChangeAudit.run(s.audit, s.origin, "packet.save", "gaosense", fn ->
          PFLibrary.save(s.checkpoint, :packets, key, json)
        end)
      end

    {:reply, result, s}
  end

  defp dispatch(["alias_read"], s) do
    result = with :ok <- policy_readable(s), do: PFAliasStore.read(s.checkpoint)
    {:reply, result, s}
  end

  defp dispatch(["alias_save", key, json], s)
       when byte_size(key) == 64 and byte_size(json) in 1..65_536 do
    result =
      with :ok <- policy_readable(s),
           true <- not is_nil(s.audit) or {:error, :unavailable} do
        ChangeAudit.run(s.audit, s.origin, "alias.save", "gaosense", fn ->
          PFAliasStore.save(s.checkpoint, key, json)
        end)
      end

    {:reply, result, s}
  end

  defp dispatch(["alias_plan"], %{origin: :local} = s) do
    result =
      with :ok <- policy_readable(s),
           {:ok, preview, _} <- alias_plan(s),
           do: {:ok, preview}

    {:reply, result, s}
  end

  # An alias refresh only replaces the managed anchor. The normal PF
  # journal takes care of rollback even if the VM exits during the trial.
  defp dispatch(["alias_trial", rev, sha], %{origin: :local} = s) when byte_size(sha) == 64 do
    prepare = fn ->
      with :ok <- policy_readable(s),
           {:ok, body} <- reviewed_aliases(s, sha),
           do: prepare_policy(s, {:bundle, body})
    end

    case begin_trial(s, rev, prepare) do
      {:reply, {:ok, _} = result, next} -> {:reply, result, %{next | alias_review: sha}}
      other -> other
    end
  end

  defp dispatch(["policy_history"], s) do
    result = with :ok <- policy_readable(s), do: PFCheckpoint.history(s.checkpoint, active(s))
    {:reply, result, s}
  end

  defp dispatch(["policy_current"], s), do: read_version(s, active(s) && active(s)["address"])

  defp dispatch(["policy_version", sha], s) when byte_size(sha) == 64,
    do: read_version(s, sha)

  # Local root only. The web editor opens a typed plan and uses the
  # existing explicit review and digest-bound approval instead.
  defp dispatch(["policy_trial", rev, sha], %{origin: :local} = s) when byte_size(sha) == 64 do
    begin_trial(s, rev, fn ->
      with {:ok, _plan, body} <- editable_version(s, sha),
           do: prepare_policy(s, {:bundle, body})
    end)
  end

  # Keep long rc.d and validator calls away from an active rollback timer.
  defp dispatch([verb | _] = args, s) when verb in @service_ops do
    result =
      cond do
        s.draining -> {:error, :draining}
        not s.policy_ready -> {:error, :recovery_required}
        s.record.pending != nil -> {:error, :busy}
        wan_recovering?(s) or blocked?(s) -> {:error, :recovery_required}
        is_nil(s.audit) -> {:error, :unavailable}
        true -> service_request(args, s)
      end

    next =
      if verb in ~w(service profile_deploy batch_deploy), do: GatewayDrift.invalidate(s), else: s

    {:reply, result, next}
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
      # Even on a storage fault, leases have a bounded in-kernel expiry.
      {_, next} = run_wan(s, :drain)
      {_, next} = run_pd(next, :drain)

      {uplink_status, uplink} = Uplink.drain(next.uplink)
      next = %{next | uplink: uplink}

      if uplink_status != :ok or
           (not is_nil(next.wan) and WanServices.sync(next.wan, [], []) != :ok) do
        {:reply, {:error, :recovery_required}, next}
      else
        {:reply, {:ok, :draining}, %{next | draining: true}}
      end
    end
  end

  defp dispatch(["repair_plan", rev, kind, target], s) do
    result =
      with :ok <- available(s, rev),
           {:ok, _, review} <- GatewayRepair.prepare(s, kind, target),
           do: {:ok, review}

    {:reply, result, s}
  end

  defp dispatch(["repair_trial", rev, kind, target, sha], s) when byte_size(sha) == 64 do
    begin_trial(s, rev, fn ->
      case GatewayRepair.prepare(s, kind, target) do
        {:ok, %{"address" => ^sha} = op, _} -> {:ok, op}
        {:ok, _, _} -> {:error, :stale_preview}
        error -> error
      end
    end)
  end

  defp dispatch(["template_review", group], %{origin: :web} = s) do
    s = %{s | template_review: nil}

    with :ok <- available(s, Integer.to_string(s.record.revision)),
         {:ok, preview, proof} <- TemplateTrial.review(s, group) do
      {:reply, {:ok, preview}, %{s | template_review: proof}}
    else
      error -> {:reply, error, s}
    end
  end

  defp dispatch(["template_apply", group, sha, token], %{origin: :web} = s) do
    # Consume the proof before checking it. One attempted activation per read.
    previous = s.template_review
    s = %{s | template_review: nil}

    with {:ok, rev, grant} <- TemplateTrial.authorize(s, previous, group, sha, token) do
      begin_trial(
        s,
        rev,
        fn ->
          with {:ok, op, plans} <- TemplateTrial.reviewed(s, group, sha),
               {:ok, ^rev, ^grant} <- TemplateTrial.authorize(s, previous, group, sha, token),
               do: {:ok, op, plans}
        end,
        grant: grant
      )
    else
      error -> {:reply, error, s}
    end
  end

  defp dispatch(["template_plan", rev, group], %{origin: :local} = s) do
    result =
      with :ok <- available(s, rev),
           {:ok, _, _, preview} <- TemplateTrial.prepare(s, group),
           do: {:ok, preview}

    {:reply, result, s}
  end

  defp dispatch(["template_trial", rev, sha, group], %{origin: :local} = s)
       when byte_size(sha) == 64 do
    begin_trial(s, rev, fn -> TemplateTrial.reviewed(s, group, sha) end)
  end

  defp dispatch(["bundle_plan", rev, data], s) do
    result =
      with :ok <- available(s, rev),
           {:ok, op, _, preview} <- GatewayBundle.prepare(s, data),
           {:ok, _} <- PFRegression.review(s, op),
           do: {:ok, preview}

    {:reply, result, s}
  end

  defp dispatch(["bundle_trial", rev, sha, data], s) when byte_size(sha) == 64 do
    begin_trial(s, rev, fn ->
      case GatewayBundle.prepare(s, data) do
        {:ok, %{"address" => ^sha} = op, plans, _} -> {:ok, op, plans}
        {:ok, _, _, _} -> {:error, :stale_preview}
        error -> error
      end
    end)
  end

  defp dispatch({:web_policy, rev, sha, data}, s),
    do: begin_trial(s, rev, fn -> prepare_policy(s, {:web, sha, data}) end)

  defp dispatch(["firewall", rev, sha], s) when is_binary(sha),
    do: begin_trial(s, rev, fn -> prepare_policy(s, sha) end)

  defp dispatch(["restore", rev], s),
    do: begin_trial(s, rev, fn -> prepare_policy(s, :restore) end, restore: true)

  defp dispatch([mode, rev, action, target, address], s) when mode in ["stage", "persist"],
    do: begin_trial(s, rev, fn -> prepare(s, mode, action, target, address) end)

  defp dispatch({verb, digest}, s) when verb in ["confirm", "cancel"] do
    cond do
      match?(%{"action" => "template"}, s.record.pending) and
          s.origin != if(s.template_grant, do: :web, else: :local) ->
        {:reply, {:error, :invalid_ticket}, s}

      s.digest == nil or digest != s.digest ->
        {:reply, {:error, :invalid_ticket}, s}

      verb == "cancel" ->
        reply_after_revert(s, :cancelled, {:ok, :cancelled})

      true ->
        case note(s, "confirm", :started) do
          :ok ->
            {:reply, response, next} =
              if PFRegression.current?(s) do
                confirm(s)
              else
                reply_after_revert(s, :confirm_failed, {:error, :packet_tests_failed})
              end

            outcome =
              case response do
                {:ok, _} -> :ok
                {:error, :recovery_required} -> :unknown
                _ -> :failed
              end

            # A failed audit sync must never undo an already published edit.
            result =
              if note(s, "confirm", outcome) == :ok, do: response, else: {:error, :unconfirmed}

            {:reply, result, next}

          error ->
            {:reply, error, s}
        end
    end
  end

  defp dispatch(_, s), do: {:reply, {:error, :invalid_request}, s}

  defp service_request(["service", name, verb], s) do
    s.service.(name, verb, s.directory, s.audit, s.origin)
  end

  defp service_request([verb | _] = args, s)
       when verb in @profiles and not is_nil(s.profiles),
       do: ProfileStore.request(s.profiles, args, s.audit, s.origin)

  defp service_request(_, _), do: {:error, :invalid_request}

  defp note(s, action, outcome) do
    {kind, target} =
      case s.record.pending do
        %{"repair" => op} -> {"repair", op["action"]}
        %{"action" => "bundle"} -> {"bundle", "gateway"}
        %{"action" => "template"} = op -> {"template", TemplateTrial.target(op)}
        %{"network" => op} -> {"network", op["action"]}
        %{"action" => "firewall"} -> {"firewall", "gaosense"}
        %{"action" => op} -> {"runtime", op}
      end

    ChangeAudit.record(s.audit, s.origin, kind <> "." <> action, target, outcome)
  end

  defp available(s, rev) do
    cond do
      s.draining -> {:error, :draining}
      s.record.pending != nil -> {:error, :busy}
      not s.policy_ready or wan_recovering?(s) or blocked?(s) -> {:error, :recovery_required}
      rev != Integer.to_string(s.record.revision) -> {:error, :stale_revision}
      s.record.revision == 9_223_372_036_854_775_807 -> {:error, :storage}
      true -> :ok
    end
  end

  defp begin_trial(s, rev, prepare, opts \\ []) do
    with :ok <- available(s, rev),
         {:ok, op, plans} <- prepared(prepare.()),
         :ok <- GatewayJournal.validate(op),
         {:ok, tests} <- if(opts[:restore], do: {:ok, nil}, else: PFRegression.review(s, op)),
         next = %{s.record | pending: op},
         ready = %{
           s
           | record: next,
             packet_review: tests,
             template_review: nil,
             template_grant: opts[:grant]
         },
         :ok <- note(ready, "trial", :started),
         :ok <- GatewayJournal.write(s.path, s.record, next) do
      stage(GatewayDrift.invalidate(ready), plans)
    else
      {:error, _} = error -> {:reply, error, s}
    end
  end

  defp prepared({:ok, op}), do: {:ok, op, nil}
  defp prepared(other), do: other

  defp policy_readable(s) do
    with :ok <- available(s, Integer.to_string(s.record.revision)),
         :ok <- allowed(s, "filter.reload") do
      if is_map(s.checkpoint), do: :ok, else: {:error, :no_snapshot}
    end
  end

  defp alias_plan(s) do
    with :ok <- allowed(s, "filter.refresh_aliases"),
         do: PFAliasStore.plan(s.checkpoint, s.source, active(s))
  end

  defp reviewed_aliases(s, sha) do
    case alias_plan(s) do
      {:ok, %{sha256: ^sha}, body} -> {:ok, body}
      {:ok, _, _} -> {:error, :stale_preview}
      error -> error
    end
  end

  defp aliases_current?(%{alias_review: nil}, _), do: true

  defp aliases_current?(s, op) do
    case reviewed_aliases(s, s.alias_review) do
      {:ok, body} -> GaoSense.Configd.PFPreviewCLI.digest(body) == op["address"]
      _ -> false
    end
  end

  defp editable_version(s, sha) do
    with :ok <- policy_readable(s),
         {:ok, bytes} <- PFCheckpoint.version(s.checkpoint, active(s), sha),
         {:ok, xml} <- NetworkConfig.snapshot(s.source),
         {:ok, plan} <- GaoSense.Configd.PFPreviewCLI.editable(xml, bytes),
         do: {:ok, plan, bytes}
  end

  defp read_version(s, sha) do
    result = with {:ok, plan, _} <- editable_version(s, sha), do: {:ok, plan}
    {:reply, result, s}
  end

  defp prepare_policy(s, request) do
    with :ok <- allowed(s, "filter.reload"),
         true <- is_nil(s.checkpoint) or PFCheckpoint.matches?(s.checkpoint, active(s)) do
      s.firewall.prepare(request, active(s))
    else
      false -> {:error, :storage}
      error -> error
    end
  end

  defp prepare(s, "stage", action, target, address) do
    with {:ok, verb} <- authorize(action, s.directory),
         do: s.adapter.prepare([verb, target, address])
  end

  defp prepare(s, "persist", action, target, value) do
    with :ok <- network_allowed(s, action),
         {:ok, op} <- s.network.prepare([action, target, value]),
         {:ok, trial} <- NetworkConfig.prepare(s.source, op),
         :ok <- compatible_address(s, op) do
      {:ok, trial}
    end
  end

  defp compatible_address(s, %{"action" => "address6-" <> _} = op) do
    with {:ok, xml} <- NetworkConfig.snapshot(s.source),
         {:ok, candidate} <- GaoSense.Configd.NetworkXML.edit(xml, op),
         true <- ProfileDeploy.compatible_dhcp?(s.profiles, candidate) do
      :ok
    else
      _ -> {:error, :network_config_conflict}
    end
  end

  defp compatible_address(_, _), do: :ok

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

  defp public(%{"repair" => op, "address" => sha}),
    do: %{"action" => "repair", "target" => GatewayRepair.target(op), "sha256" => sha}

  defp public(%{"action" => "bundle"} = op),
    do: %{"action" => "bundle", "target" => "gateway", "sha256" => op["address"]}

  defp public(%{"action" => "template"} = op),
    do: %{"action" => "template", "target" => TemplateTrial.target(op), "sha256" => op["address"]}

  defp public(%{"network" => op}), do: Map.put(public(op), "persistent", true)

  defp public(%{"action" => "firewall"} = op),
    do: %{"action" => "firewall", "target" => "gaosense", "sha256" => op["address"]}

  defp public(op), do: Map.delete(op, "baseline")
  defp expired?(s), do: s.deadline != nil and now() >= s.deadline

  defp device(%{record: %{pending: %{"repair" => op}}} = s), do: {s.network, op}

  defp device(%{record: %{pending: %{"network" => op}}} = s), do: {s.network, op}

  defp device(%{record: %{pending: %{"action" => "firewall"} = op}} = s),
    do: {s.firewall, Map.delete(op, "publishing")}

  defp device(s), do: {s.adapter, s.record.pending}

  defp activate(%{record: %{pending: %{"repair" => op} = trial}} = s, nil) do
    with true <- GatewayRepair.current?(s, trial) and not expired?(s),
         :ok <- s.network.apply(op),
         :after <- s.network.state(op),
         true <- GatewayRepair.current?(s, trial),
         do: :ok
  end

  defp activate(s, nil) do
    {adapter, op} = device(s)
    with :ok <- adapter.apply(op), :after <- adapter.state(op), do: :ok
  end

  defp activate(%{record: %{pending: %{"action" => "template"}}} = s, plans),
    do: TemplateTrial.stage(s, plans, fn -> not expired?(s) end)

  defp activate(s, plans), do: GatewayBundle.stage(s, plans, fn -> not expired?(s) end)

  defp stage(s, plans) do
    deadline = now() + s.timeout
    timer = :erlang.start_timer(s.timeout, self(), :expired)
    s = %{s | deadline: deadline, timer: timer}

    with :ok <- activate(s, plans),
         true <- not expired?(s),
         :ok <- note(s, "trial", :ok),
         true <- not expired?(s) do
      ticket = Base.encode16(:crypto.strong_rand_bytes(24), case: :lower)
      result = %{id: ticket, revision: s.record.revision, remaining_ms: max(deadline - now(), 0)}
      Logger.info("Gateway change staged at revision #{s.record.revision}")
      {:reply, {:ok, result}, %{s | digest: :crypto.hash(:sha256, ticket)}}
    else
      _ -> reply_after_revert(s, :apply_failed, {:error, :unconfirmed})
    end
  end

  defp confirm(%{record: %{pending: %{"action" => "template"} = trial}} = s) do
    intent = %{s.record | pending: Map.put(trial, "publishing", true)}
    valid = fn -> not expired?(s) end

    with true <- TemplateTrial.ready?(s),
         :ok <- GatewayJournal.write(s.path, s.record, intent, valid) do
      next = reset(s, intent)

      case TemplateTrial.publish(s, valid) do
        :ok ->
          committed = finish(next)
          reply_after_recovery(committed, {:ok, %{revision: committed.record.revision}})

        _ ->
          reply_after_recovery(revert(next, :publish_failed), {:error, :unconfirmed})
      end
    else
      _ -> reply_after_revert(s, :confirm_failed, {:error, :unconfirmed})
    end
  end

  defp confirm(%{record: %{pending: %{"action" => "bundle"} = trial}} = s) do
    intent = %{s.record | pending: Map.put(trial, "publishing", true)}
    valid = fn -> not expired?(s) end
    prepare = fn -> GatewayJournal.write(s.path, s.record, intent, valid) end

    case GatewayBundle.publish(s, prepare, valid) do
      :published ->
        next = finish_bundle(reset(s, intent))
        reply_after_recovery(next, {:ok, %{revision: next.record.revision}})

      :uncertain ->
        {:reply, {:error, :recovery_required}, retry(reset(s, intent), :sync)}

      :unpublished ->
        reply_after_recovery(rollback(reset(s, intent), :publish_failed), {:error, :unconfirmed})

      {:error, _} ->
        reply_after_revert(s, :confirm_failed, {:error, :unconfirmed})
    end
  end

  defp confirm(%{record: %{pending: %{"network" => op} = trial}} = s) do
    intent = %{s.record | pending: Map.put(trial, "publishing", true)}
    valid = fn -> not expired?(s) end

    prepare_commit = fn ->
      with :after <- s.network.state(op),
           :ok <- network_allowed(s, op["action"]),
           :ok <- compatible_address(s, op),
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

  defp confirm(%{record: %{pending: %{"action" => "firewall"} = op}, checkpoint: store} = s)
       when not is_nil(store) do
    intent = %{s.record | pending: Map.put(op, "publishing", true)}
    valid = fn -> not expired?(s) end

    with :after <- s.firewall.state(op),
         :ok <- allowed(s, "filter.reload"),
         {:ok, programs} <- s.firewall.programs(op),
         :ok <- GatewayJournal.write(s.path, s.record, intent, valid) do
      check = fn ->
        valid.() and s.firewall.state(op) == :after and aliases_current?(s, op)
      end

      next = reset(s, intent)

      case PFCheckpoint.publish(store, active(s), programs, check, valid) do
        :published ->
          committed = finish(next)
          reply_after_recovery(committed, {:ok, %{revision: committed.record.revision}})

        :uncertain ->
          {:reply, {:error, :recovery_required}, retry(next, :sync)}

        :unpublished ->
          reply_after_recovery(rollback(next, :publish_failed), {:error, :unconfirmed})
      end
    else
      _ -> reply_after_revert(s, :confirm_failed, {:error, :unconfirmed})
    end
  end

  defp confirm(%{record: %{pending: %{"repair" => op} = trial}} = s) do
    record = GatewayJournal.commit(s.record)

    commit = fn held ->
      valid = fn ->
        GatewayRepair.current?(s, trial) and s.network.state(op) == :after and held.() and
          not expired?(s)
      end

      GatewayJournal.write(s.path, s.record, record, valid)
    end

    case NetworkConfig.while_current(s.source, trial["before"], commit) do
      :ok -> {:reply, {:ok, %{revision: record.revision}}, reset(s, record)}
      _ -> reply_after_revert(s, :confirm_failed, {:error, :unconfirmed})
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

    %{
      s
      | record: record,
        timer: nil,
        deadline: nil,
        digest: nil,
        alias_review: nil,
        packet_review: nil,
        template_grant: nil
    }
  end

  defp revert(s, reason) do
    s = reset(s, s.record)

    next = resolve_pending(s, reason)

    if is_nil(next.record.pending) and next.record.revision > s.record.revision do
      note(%{s | origin: :system}, "recovered", :ok)
    end

    next
  end

  defp resolve_pending(s, reason) do
    case s.record.pending do
      %{"publishing" => true, "action" => "template", "profiles" => refs} ->
        case ProfileDeploy.template_outcome(s.profiles, refs) do
          :published -> finish(s)
          :unpublished -> rollback(s, reason)
          :uncertain -> retry(s, reason)
        end

      %{"publishing" => true, "action" => "bundle"} = intent ->
        case GatewayBundle.outcome(s, intent) do
          :published -> finish_bundle(s)
          :unpublished -> rollback(s, reason)
          _ -> retry(s, reason)
        end

      %{"publishing" => true, "action" => "firewall"} = intent ->
        case s.checkpoint &&
               PFCheckpoint.committed?(s.checkpoint, Map.delete(intent, "publishing")) do
          :yes -> finish(s)
          :no -> rollback(s, reason)
          _ -> retry(s, reason)
        end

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
  defp finish_bundle(s) do
    if GatewayBundle.finalize(s, s.record.pending) == :ok do
      next = finish(s)

      if is_nil(next.record.pending), do: clear_bundle(s)

      next
    else
      retry(s, :sync)
    end
  end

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

  defp restore_trial(%{record: %{pending: %{"action" => "template", "profiles" => refs}}} = s),
    do: ProfileDeploy.bundle_undo(s.profiles, s.audit, refs, :template)

  defp restore_trial(%{record: %{pending: %{"action" => "bundle"}}} = s),
    do: GatewayBundle.rollback(s, &restore_device(s, s.firewall, &1))

  defp restore_trial(s) do
    {adapter, op} = device(s)
    restore_device(s, adapter, op)
  end

  # Remove durable progress only once the boot-local record no longer
  # points at it. A crash before cleanup is handled by GatewayBundle.boot/1.
  defp clear_bundle(%{record: %{pending: %{"action" => "bundle"}}} = s) do
    if BundleJournal.clear(s.profiles) != :ok,
      do: Logger.error("Gateway bundle needs journal cleanup")
  end

  defp clear_bundle(_), do: :ok

  defp rollback(s, reason) do
    record = %{s.record | pending: nil}

    with :ok <- restore_trial(s),
         :ok <- GatewayJournal.write(s.path, s.record, record) do
      clear_bundle(s)
      origin = if reason == :cancelled, do: s.origin, else: :system
      note(%{s | origin: origin}, "rollback." <> Atom.to_string(reason), :ok)
      Logger.info("Gateway trial reverted (#{reason})")
      %{s | record: record}
    else
      _ ->
        if reason != :retry, do: note(%{s | origin: :system}, "rollback", :unknown)
        retry(s, reason)
    end
  end

  defp restore_device(s, adapter, op) do
    with :ok <- adapter.rollback(op), :before <- adapter.state(op) do
      :ok
    else
      {:error, :drift} -> recover_checkpoint(s, op)
      _ -> :error
    end
  end

  # A stock reload can remove both the candidate and the old policy during
  # a trial. Only the durable predecessor may refill an empty anchor. Keep
  # the pending journal until resume has verified the new parent and rules.
  defp recover_checkpoint(%{checkpoint: store} = s, %{"action" => "firewall"} = op)
       when not is_nil(store) do
    last = active(s)

    with {:ok, {prior, _, _} = cp} <- PFCheckpoint.load(store),
         true <- prior == last or (is_nil(last) and not s.policy_ready),
         true <- prior["address"] == op["previous"] and prior["expected"] == op["baseline"],
         :ok <- allowed(s, "filter.reload") do
      s.firewall.resume(cp)
    else
      _ -> :error
    end
  end

  defp recover_checkpoint(_, _), do: :error

  defp retry(s, reason) do
    if reason != :retry, do: Logger.error("Gateway recovery unverified, blocking new trials")
    %{s | timer: :erlang.start_timer(s.retry, self(), :retry)}
  end
end
