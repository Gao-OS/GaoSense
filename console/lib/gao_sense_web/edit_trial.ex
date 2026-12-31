defmodule GaoSenseWeb.EditTrial do
  @moduledoc """
  A single LiveView owns the watchdog ticket. The browser sees only a
  one-use form nonce. Bind each request to the last server-side review.
  """

  alias GaoSense.{AliasCatalog, PacketTests}
  alias GaoSenseWeb.{DriftReport, EditClient, NetworkBundle, NetworkPlan, PacketSuite, Source}

  @derive {Inspect, except: [:ticket, :bundle, :drift, :repair, :versions, :library, :packets]}
  defstruct [
    :nonce,
    :revision,
    :durable,
    :digest,
    :ticket,
    :bundle,
    :drift,
    :versions,
    :library,
    :packets,
    :repair,
    :deadline,
    :working,
    :feedback,
    :summary
  ]

  def new(feedback \\ nil), do: invalidate(%__MODULE__{feedback: feedback})

  def invalidate(s) do
    %{
      s
      | nonce: Base.url_encode64(:crypto.strong_rand_bytes(16)),
        digest: nil,
        bundle: nil,
        drift: nil,
        versions: nil,
        library: nil,
        packets: nil,
        repair: nil
    }
  end

  def prepare(
        %{gate: s} = a,
        %{
          "nonce" => nonce,
          "decision" => decision,
          "_operator_password" => password
        } = form
      ) do
    with true <- a.live and a.active and a.mode == :local and Source.edits?(),
         true <- is_nil(s.working) and s.nonce == nonce,
         true <- EditClient.valid_password?(password),
         {:ok, args, summary} <-
           request(
             decision,
             Map.merge(a, %{selected: form["version"], replace_saved: form["replace_saved"]})
           ) do
      next = %{s | working: decision, feedback: nil, summary: summary}
      {:ok, next, fn -> EditClient.request(password, args) end}
    else
      _ -> :ignore
    end
  end

  def prepare(_, _), do: :ignore

  defp request(action, %{gate: %{ticket: id} = s} = a) when is_binary(id) do
    if (action == "cancel" or (action == "confirm" and is_nil(a.error))) and
         s.deadline > now(),
       do: {:ok, [action, id], s.summary},
       else: :ignore
  end

  defp request(_, %{error: err}) when not is_nil(err), do: :ignore

  defp request(action, %{section: "drift", gate: %{repair: row, drift: report} = s})
       when is_map(row) do
    revision = Integer.to_string(report["revision"])
    args = [action, revision, row["kind"], row["target"]]

    case {action, s.digest} do
      {"repair_plan", nil} ->
        {:ok, args, nil}

      {"repair_trial", sha} when is_binary(sha) ->
        {:ok, args ++ [sha], "Restore #{row["kind"]} #{row["target"]} · SHA-256 " <> sha}

      _ ->
        :ignore
    end
  end

  defp request(verb, %{section: "drift"}) when verb in ~w(drift drift_refresh),
    do: {:ok, [verb], nil}

  defp request(_, %{section: "drift"}), do: :ignore
  defp request(_, %{context: %{assignments: []}}), do: :ignore

  defp request("status", _), do: {:ok, ["status"], nil}
  defp request(_, %{gate: %{revision: nil}}), do: :ignore

  defp request("persist", %{section: "network", command: command} = a) when is_binary(command) do
    with {:ok, ^command} <- NetworkPlan.network(a.context, a.op, a.fields),
         true <- a.gate.revision == a.fields["revision"],
         {:ok, args} <- NetworkPlan.network_args(a.context, a.op, a.fields) do
      {:ok, args, command}
    end
  end

  defp request("restore", %{section: "trial", trial: "restore", command: command} = a)
       when is_binary(command) do
    with {:ok, ^command} <- NetworkPlan.trial("restore", a.fields),
         true <- a.gate.revision == a.fields["revision"] do
      {:ok, ["restore", a.gate.revision], "Restore previous firewall policy"}
    end
  end

  defp request(action, %{section: "deployment", review: json} = a) when is_binary(json) do
    with {:ok, ^json} <- NetworkBundle.export(a.bundle, a.plan, a.context),
         true <- not a.bundle.include_policy or packets_match?(a) do
      case {action, a.gate.bundle} do
        {"bundle_plan", nil} ->
          {:ok, ["bundle_plan", a.gate.revision, json], nil}

        {"bundle_trial", %{digest: digest}} ->
          {:ok, ["bundle_trial", a.gate.revision, digest, json],
           "Network deployment · SHA-256 " <> digest}

        _ ->
          :ignore
      end
    end
  end

  defp request("packet_read", %{
         section: "policy",
         candidate: nil,
         review: nil,
         editing: nil,
         plan: %{"rules" => [_ | _]},
         gate: %{durable: true}
       }),
       do: {:ok, ["packet_read"], nil}

  defp request("packet_save", %{
         section: "policy",
         candidate: nil,
         review: nil,
         editing: nil,
         plan: %{"rules" => [_ | _]},
         suite: %PacketSuite{cases: tests},
         replace_saved: "yes",
         gate: %{
           durable: true,
           packets: %{"sha256" => key, "revision" => revision, "cases" => prior}
         }
       }) do
    with true <- tests != prior,
         {:ok, %{"sha256" => expected}} <- PacketTests.snapshot(revision + 1, tests) do
      {:ok, ["packet_save", key, JSON.encode!(tests)], expected}
    else
      _ -> :ignore
    end
  end

  defp request("alias_read", %{
         section: "policy",
         kind: "aliases",
         candidate: nil,
         review: nil,
         editing: nil,
         gate: %{durable: true}
       }),
       do: {:ok, ["alias_read"], nil}

  defp request("alias_save", %{
         section: "policy",
         kind: "aliases",
         candidate: nil,
         review: nil,
         editing: nil,
         replace_saved: "yes",
         plan: plan,
         gate: %{
           durable: true,
           library: %{"sha256" => key, "revision" => revision, "aliases" => saved}
         }
       }) do
    # The browser can approve only the server's current, compared draft.
    with true <- AliasCatalog.changes(plan, saved) != [],
         {:ok, %{"sha256" => expected}} <- AliasCatalog.snapshot(revision + 1, plan["aliases"]) do
      {:ok, ["alias_save", key, JSON.encode!(plan["aliases"])], expected}
    else
      _ -> :ignore
    end
  end

  defp request(verb, %{
         section: "policy",
         candidate: nil,
         review: nil,
         gate: %{durable: true}
       })
       when verb in ~w(policy_current policy_history),
       do: {:ok, [verb], nil}

  defp request("policy_version", %{
         section: "policy",
         candidate: nil,
         review: nil,
         selected: sha,
         gate: %{durable: true, versions: entries}
       })
       when is_list(entries) and is_binary(sha) do
    if Enum.any?(entries, &(&1.sha == sha and &1.kind == "portable")),
      do: {:ok, ["policy_version", sha], sha},
      else: :ignore
  end

  defp request(action, %{section: "policy", review: json} = a) when is_binary(json) do
    with {:ok, ^json} <- NetworkPlan.export(a.plan, a.context.assignments),
         true <- packets_match?(a) do
      case {action, a.gate.digest} do
        {"plan", nil} ->
          {:ok, ["plan", json], nil}

        {"firewall", sha} when is_binary(sha) ->
          {:ok, ["firewall", a.gate.revision, sha, json],
           "Replace managed policy · SHA-256 " <> sha}

        _ ->
          :ignore
      end
    end
  end

  defp request(_, _), do: :ignore

  # Re-evaluate server-owned cases, never an earlier green badge.
  defp packets_match?(a) do
    a.suite |> PacketSuite.run(a.plan, a.context.assignments) |> PacketSuite.matched?()
  end

  def finish(%{working: verb}, {:ok, %{"items" => _} = report})
      when verb in ~w(drift drift_refresh),
      do: %{new() | drift: report}

  def finish(%{working: verb}, {:error, :unknown}) when verb in ~w(drift drift_refresh),
    do: new("Cannot validate the drift report. Read a new snapshot.")

  def finish(%{working: "repair_plan", repair: row, drift: report} = s, {:ok, plan}) do
    args = ["repair_plan", Integer.to_string(report["revision"]), row["kind"], row["target"]]

    with {:ok, ^plan} <- DriftReport.plan(args, plan),
         true <- plan["expected"] == row["expected"] do
      %{s | nonce: new().nonce, working: nil, digest: plan["sha256"]}
    else
      _ -> new("The repair plan changed. Read a new snapshot.")
    end
  end

  def finish(
        %{working: "repair_trial", drift: report} = s,
        {:ok, %{id: _, remaining_ms: _, revision: rev} = trial}
      ) do
    if rev == Integer.to_string(report["revision"]) do
      start_ticket(%{s | revision: rev}, trial)
    else
      new("Unexpected trial revision. Verify the gateway before making another request.")
    end
  end

  def finish(%{working: verb}, {:error, reason})
      when verb in ~w(repair_plan repair_trial) and reason in [:stale, :validation],
      do:
        new(
          "Repair no longer matches the saved settings or runtime state. Request a fresh check."
        )

  def finish(%{working: "status"}, {:ok, %{revision: rev, durable: durable}}),
    do: %{new() | revision: rev, durable: durable}

  def finish(%{working: verb, summary: expected} = s, {:ok, data})
      when verb in ~w(packet_read packet_save) do
    if PacketTests.valid?(data) and (verb == "packet_read" or data["sha256"] == expected) do
      message = if verb == "packet_save", do: "Gateway tests updated. Running policy unchanged."
      %{invalidate(s) | working: nil, summary: nil, packets: data, feedback: message}
    else
      new("Cannot verify the saved tests. Read the gateway copy again.")
    end
  end

  def finish(%{working: "packet_save"}, {:error, :stale}),
    do: new("Another change replaced the gateway tests. Compare them again.")

  def finish(%{working: verb}, {:error, :storage}) when verb in ~w(packet_read packet_save),
    do: new("Gateway tests unavailable. Check their integrity and permissions.")

  def finish(_, {:error, :packet_tests_failed}),
    do:
      new("Saved packet tests failed or were unavailable. Compare gateway tests before retrying.")

  def finish(%{working: "alias_read"} = s, {:ok, data}) do
    if AliasCatalog.valid?(data),
      do: %{invalidate(s) | working: nil, library: data},
      else: new("Cannot validate the alias library. Read it again.")
  end

  def finish(%{working: "alias_save", summary: sha} = s, {:ok, %{"sha256" => sha} = data}) do
    if AliasCatalog.valid?(data) do
      %{
        invalidate(s)
        | working: nil,
          summary: nil,
          library: data,
          feedback: "Alias library saved. Running policy unchanged."
      }
    else
      new("Save unconfirmed. Read the alias library before retrying.")
    end
  end

  def finish(%{working: verb}, {:error, :storage}) when verb in ~w(alias_read alias_save),
    do: new("Alias library unavailable. Check its integrity and permissions on the gateway.")

  def finish(%{working: "alias_save"}, {:error, :stale}),
    do: new("The alias library changed. Compare it with the draft again.")

  def finish(%{working: "policy_history"} = s, {:ok, entries}) when is_list(entries),
    do: %{invalidate(s) | working: nil, versions: entries}

  def finish(%{working: "policy_version", summary: sha} = s, {:ok, %{policy: _, digest: sha}}),
    do: %{invalidate(s) | working: nil, summary: nil}

  def finish(%{working: "policy_current"} = s, {:ok, %{policy: _, digest: _}}),
    do: %{invalidate(s) | working: nil}

  def finish(%{working: verb} = s, {:error, :snapshot})
      when verb in ~w(policy_current policy_version policy_history),
      do: %{invalidate(s) | working: nil, feedback: "No editable confirmed policy is available."}

  def finish(%{working: "bundle_plan"} = s, {:ok, %{digest: digest} = bundle})
      when is_binary(digest),
      do: %{invalidate(s) | working: nil, bundle: bundle}

  def finish(%{working: "plan"} = s, {:ok, sha}) when is_binary(sha),
    do: %{invalidate(s) | working: nil, digest: sha}

  def finish(
        %{working: verb, revision: rev} = s,
        {:ok, %{id: _, remaining_ms: _, revision: rev} = trial}
      )
      when verb in ~w(persist restore firewall bundle_trial),
      do: start_ticket(s, trial)

  def finish(%{working: "cancel"}, :ok),
    do: new("Trial cancelled. The original state was restored.")

  def finish(%{working: "confirm"}, :ok),
    do: new("Change confirmed. Check status before the next trial.")

  def finish(%{ticket: id} = s, {:error, :denied}) when is_binary(id),
    do: %{
      s
      | working: nil,
        feedback: "Authorization denied. The rollback timer is still running.",
        nonce: new().nonce
    }

  def finish(_, {:error, :denied}),
    do: new("Authorization denied. Check the separate change password.")

  def finish(_, {:error, :unavailable}),
    do: new("Cannot reach the local watchdog. Check the edit service.")

  def finish(_, {:error, :expired}), do: new("The trial has ended. Check the gateway state.")

  def finish(_, {:error, :stale}),
    do: new("Configuration changed. Check status and review the change again.")

  def finish(_, {:error, :busy}),
    do: new("The watchdog is busy or recovering. Check status again later.")

  def finish(_, {:error, :rolled_back}),
    do: new("The deployment failed and the watchdog restored the previous state.")

  def finish(_, {:error, :validation}),
    do: new("Validation failed. Check the network order, policy and saved profiles.")

  def finish(_, {:error, :anchor}),
    do: new("The managed PF anchor is unavailable. Check the local configuration.")

  def finish(_, {:error, :snapshot}), do: new("No earlier managed policy is available.")
  def finish(_, _), do: new("Outcome unknown. Verify the gateway before making another request.")

  defp start_ticket(s, %{id: id, remaining_ms: ms}),
    do: %{invalidate(s) | ticket: id, deadline: now() + ms, working: nil}

  def now, do: System.monotonic_time(:millisecond)
end
