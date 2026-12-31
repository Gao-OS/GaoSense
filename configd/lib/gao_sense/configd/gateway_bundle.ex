defmodule GaoSense.Configd.GatewayBundle do
  @moduledoc """
  One reviewed network change set, optionally with a managed PF program
  and private service profiles. The writer in Gateway serializes every
  operation. Only publication of the reviewed XML commits the bundle.
  """
  alias GaoSense.Configd.{
    Actions,
    BundleJournal,
    DeploymentOrder,
    Import,
    NetworkBatch,
    NetworkConfig,
    PFAnchor,
    PFCheckpoint,
    PFPreviewCLI,
    PFRegression,
    ProfileDeploy,
    ProfileGroups
  }

  import PFPreviewCLI, only: [digest: 1]

  @actions %{
    # Static address repair uses the same inventory check as a single trial.
    "address6-add" => "interface.reconfigure",
    "route6-add" => "interface.routes.configure",
    "route6-delete" => "interface.route.del",
    "gateway6-add" => "interface.routes.configure",
    "gateway6-delete" => "interface.routes.configure",
    "route-add" => "interface.routes.configure",
    "route-delete" => "interface.route.del",
    "gateway-add" => "interface.routes.configure",
    "gateway-delete" => "interface.routes.configure",
    "vlan-add" => "interface.vlan.configure",
    "vlan-delete" => "interface.vlan.configure",
    "loopback-add" => "interface.loopback.configure",
    "bridge-add" => "interface.bridge.configure",
    "bridge-delete" => "interface.bridge.configure",
    "lagg-add" => "interface.lagg.configure",
    "lagg-delete" => "interface.lagg.configure",
    "vip-add" => "interface.vip.configure",
    "vip-delete" => "interface.vip.configure"
  }

  defp hash?(value), do: is_binary(value) and Regex.match?(~r/\A[0-9a-f]{64}\z/, value)

  def validate(
        %{
          "action" => "bundle",
          "network" => ops,
          "policy" => pf,
          "profiles" => refs,
          "before" => before,
          "after" => next,
          "address" => sha,
          "publishing" => publishing
        } = op
      )
      when map_size(op) == 8 and is_boolean(publishing) and is_list(refs) and length(refs) <= 3 do
    with true <- before != next and Enum.all?([before, next, sha], &hash?/1),
         :ok <- NetworkBatch.validate(ops),
         true <- is_nil(pf) or PFAnchor.validate(pf) == :ok,
         true <-
           Enum.all?(refs, fn
             [_, old, new] -> old != new and hash?(old) and hash?(new)
             _ -> false
           end),
         true <- ProfileGroups.bundle?(Enum.map(refs, &hd/1)) do
      :ok
    else
      _ -> {:error, :invalid_parameters}
    end
  end

  def validate(_), do: {:error, :invalid_parameters}

  def prepare(s, data) when is_binary(data) and byte_size(data) in 1..65_536 do
    with {:ok, input} <- GaoSense.Configd.PFPlan.decode(data),
         %{"network" => network, "policy" => policy, "services" => names} = input
         when map_size(input) == 3 and is_list(network) and length(network) in 1..8 and
                (is_map(policy) or is_nil(policy)) <- input,
         {:ok, order} <- DeploymentOrder.plan(network, not is_nil(policy), names),
         :ok <- authorize(s, order.network, policy),
         {:ok, xml} <- NetworkConfig.snapshot(s.source),
         {:ok, ops, candidate} <- NetworkBatch.prepare(s.network, order.network, xml),
         true <- xml != candidate,
         true <- compatible?(s, ops, candidate),
         {:ok, pf} <- prepare_policy(s, policy, xml, candidate),
         {:ok, plans} <- ProfileDeploy.bundle_prepare(s.profiles, order.services, xml, candidate),
         {:ok, ^xml} <- NetworkConfig.snapshot(s.source) do
      refs = for p <- plans, do: [p.sub.name, digest(p.old), digest(p.new)]

      trial = %{
        "action" => "bundle",
        "network" => ops,
        "before" => digest(xml),
        "after" => digest(candidate),
        "policy" => pf,
        "publishing" => false,
        "profiles" => refs
      }

      sha =
        digest(
          :erlang.term_to_binary(
            {:bundle_v2, s.record.revision, trial, order.steps, Enum.map(plans, & &1.review)},
            [:deterministic]
          )
        )

      op = Map.put(trial, "address", sha)
      profiles = for p <- plans, do: %{service: p.sub.name, previous: p.old, content: p.new}

      preview = %{
        sha256: sha,
        network: order.network,
        steps: order.steps,
        policy: pf && pf["address"],
        profiles: profiles,
        revision: s.record.revision
      }

      with :ok <- validate(op), do: {:ok, op, plans, preview}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_parameters}
    end
  rescue
    _ -> {:error, :invalid_parameters}
  end

  def prepare(_, _), do: {:error, :invalid_parameters}

  @doc false
  def authorize(s, ops, policy) do
    required = for %{"action" => action} <- ops, do: @actions[action]
    all = if policy, do: ["filter.reload" | required], else: required

    with true <- length(required) == length(ops),
         {:ok, defs} <- Import.inventory(s.directory),
         true <- Enum.all?(all, &(is_binary(&1) and Actions.mode(&1, defs[&1]) == :local)) do
      :ok
    else
      _ -> {:error, :denied}
    end
  end

  defp prepare_policy(_, nil, _, _), do: {:ok, nil}
  defp prepare_policy(%{checkpoint: nil}, _, _, _), do: {:error, :denied}

  defp prepare_policy(s, policy, xml, candidate) do
    last = s.record[:policy] || s.boot_policy

    with true <- PFCheckpoint.matches?(s.checkpoint, last),
         {:ok, %{content: bytes}} <- PFPreviewCLI.build(xml, JSON.encode!(policy)),
         :ok <- PFPreviewCLI.revalidate(candidate, bytes),
         {:ok, %{"address" => sha} = op} <- s.firewall.prepare({:bundle, bytes}, last),
         true <- sha == digest(bytes),
         do: {:ok, op}
  end

  def stage(s, plans, valid) do
    op = s.record.pending

    before_each = fn i ->
      with true <- valid.(),
           :ok <- BundleJournal.progress(s.profiles, op, i, false),
           true <- valid.(),
           do: :ok
    end

    with :ok <- BundleJournal.start(s.profiles, op),
         true <- unchanged?(s, op),
         :ok <- NetworkBatch.apply(s.network, op["network"], before_each),
         true <- valid.(),
         :ok <- stage_policy(s, op, op["policy"], valid),
         true <- valid.(),
         :ok <- ProfileDeploy.bundle_stage(s.profiles, plans, valid),
         true <- valid.(),
         true <- unchanged?(s, op) and ready?(s, op) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  catch
    _, _ -> {:error, :unconfirmed}
  end

  defp stage_policy(_, _, nil, _), do: :ok

  defp stage_policy(s, op, policy, valid) do
    with true <- PFRegression.current?(s),
         :ok <- BundleJournal.progress(s.profiles, op, length(op["network"]), true),
         true <- valid.(),
         do: s.firewall.apply(policy)
  end

  # A VIP or next hop cannot take an address from an active lease pool.
  # A static route also cannot occupy a delegated prefix. Check committed
  # profiles even when this bundle contains no new DHCP draft.
  defp compatible?(s, ops, candidate) do
    not reserves?(ops) or ProfileDeploy.compatible_dhcp?(s.profiles, candidate)
  end

  defp reserves?(ops),
    do: Enum.any?(ops, &(&1["action"] in ~w(vip-add gateway-add gateway6-add route6-add)))

  defp compatible_now?(s, op, xml) do
    ops = op["network"]

    if reserves?(ops) do
      with {:ok, candidate} <- NetworkBatch.edit(xml, ops) do
        digest(candidate) == op["after"] and compatible?(s, ops, candidate)
      else
        _ -> false
      end
    else
      true
    end
  end

  defp unchanged?(s, op) do
    with {:ok, xml} <- NetworkConfig.snapshot(s.source),
         do:
           digest(xml) == op["before"] and authorized_context?(s, op) and
             compatible_now?(s, op, xml)
  end

  defp authorized_context?(s, op) do
    authorize(s, op["network"], op["policy"]) == :ok
  end

  defp ready?(s, op) do
    NetworkBatch.state(s.network, op["network"]) == :after and
      (is_nil(op["policy"]) or s.firewall.state(op["policy"]) == :after)
  end

  # Run expensive checks before taking the native XML lock. Re-read the
  # actual kernel state again inside the final conditional publication.
  def publish(s, write_intent, valid) do
    op = s.record.pending

    with :ok <- authorize(s, op["network"], op["policy"]),
         true <- ready?(s, op),
         {:ok, xml} <- NetworkConfig.snapshot(s.source),
         true <- digest(xml) == op["before"],
         true <- compatible_now?(s, op, xml),
         true <- ProfileDeploy.bundle_check(s.profiles, op["profiles"], xml),
         {:ok, programs} <- programs(s, op["policy"]),
         true <- valid.() do
      prepare = fn ->
        with true <- valid.() and ready?(s, op),
             :ok <- BundleJournal.intent(s.profiles, op, programs),
             do: write_intent.()
      end

      NetworkConfig.publish(s.source, op, prepare, valid)
    else
      _ -> {:error, :config_changed}
    end
  end

  defp programs(_, nil), do: {:ok, nil}

  defp programs(s, policy) do
    last = s.record[:policy] || s.boot_policy

    with true <- PFCheckpoint.matches?(s.checkpoint, last),
         {:ok, {^policy, bytes, previous}} <- s.firewall.programs(policy) do
      {:ok, [last, Base.encode64(bytes), Base.encode64(previous)]}
    else
      _ -> {:error, :drift}
    end
  end

  # A prior recovery may already have durably chosen to abort. A later
  # external XML write cannot turn that decision into a commit.
  def outcome(s, trial) do
    op = Map.put(trial, "publishing", false)

    case BundleJournal.read(s.profiles) do
      {:ok, %{"op" => ^op, "phase" => "trial"}} -> :unpublished
      {:ok, %{"op" => ^op, "phase" => "publishing"}} -> NetworkConfig.outcome(s.source, op)
      _ -> :uncertain
    end
  end

  def rollback(s, rollback_pf) do
    op = s.record.pending

    with {:ok, count, applied_pf} <- BundleJournal.progress(s.profiles, op) do
      # A conflict in one member does not prevent attempts on earlier ones.
      services = safe(fn -> ProfileDeploy.bundle_undo(s.profiles, s.audit, op["profiles"]) end)
      pf = if applied_pf, do: safe(fn -> rollback_pf.(op["policy"]) end), else: :ok
      network = safe(fn -> NetworkBatch.rollback(s.network, op["network"], count) end)

      if [services, pf, network] == [:ok, :ok, :ok],
        do: :ok,
        else: {:error, :unconfirmed}
    end
  end

  defp safe(f) do
    f.()
  catch
    _, _ -> :error
  end

  # Called after the XML rename, including after a lost acknowledgement.
  # No adapter is allowed to undo a published change here.
  def finalize(s, trial) do
    op = Map.put(trial, "publishing", false)

    with {:ok, %{"op" => ^op, "phase" => "publishing", "programs" => programs}} <-
           BundleJournal.read(s.profiles),
         :ok <- publish_pf(s, op["policy"], programs),
         :ok <- ProfileDeploy.bundle_finalize(s.profiles, op["profiles"]) do
      :ok
    else
      _ -> {:error, :storage}
    end
  rescue
    _ -> {:error, :storage}
  end

  defp publish_pf(_, nil, nil), do: :ok
  defp publish_pf(%{checkpoint: nil}, _, _), do: :error

  defp publish_pf(s, policy, [last, active, prior]) do
    case PFCheckpoint.committed?(s.checkpoint, policy) do
      :yes ->
        :ok

      :no ->
        programs = {policy, Base.decode64!(active), Base.decode64!(prior)}

        case PFCheckpoint.publish(s.checkpoint, last, programs, fn -> true end) do
          :published -> :ok
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp publish_pf(_, _, _), do: :error

  # A cold boot discards the kernel trial, boot-local journal and ticket.
  # Persistent activation records must be resolved before ordinary service
  # recovery or PF reconciliation, even if the new watchdog has revision 0.
  def boot(%{profiles: nil}), do: :ok

  def boot(s) do
    case BundleJournal.read(s.profiles) do
      :missing ->
        :ok

      {:ok, %{"op" => op, "phase" => phase}} ->
        outcome =
          if phase == "publishing", do: NetworkConfig.outcome(s.source, op), else: :unpublished

        result =
          case outcome do
            :published -> finalize(s, op)
            :unpublished -> abort_at_boot(s, op)
            _ -> :error
          end

        if result == :ok, do: BundleJournal.clear(s.profiles), else: {:error, :recovery_required}

      _ ->
        {:error, :storage}
    end
  end

  # Persist the abort before touching any service. A second crash and a
  # later matching XML write must not turn a partial undo into a commit.
  defp abort_at_boot(s, op) do
    with {:ok, _, _} <- BundleJournal.abort(s.profiles, op),
         do: ProfileDeploy.bundle_undo(s.profiles, s.audit, op["profiles"], :boot)
  end
end
