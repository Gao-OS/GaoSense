defmodule GaoSenseWeb.EditClient do
  @moduledoc """
  One request per explicit approval on the private watchdog socket.
  Never retry a write on a lost reply. Do not forward raw responses to the page.
  """
  alias GaoSenseWeb.{NetworkBundle, ServiceActivity, ServicePlan, Source}
  @socket "/var/run/gaosense-control/edit.sock"
  @opts [:binary, active: false, packet: 4, packet_size: 150_000, send_timeout: 1_000]

  def request(password, args) do
    Process.flag(:sensitive, true)

    with true <- Source.edits?(),
         true <- valid_password?(password),
         {:ok, socket} <- :gen_tcp.connect({:local, @socket}, 0, @opts, 1_000) do
      try do
        exchange(socket, password, args)
      after
        :gen_tcp.close(socket)
      end
    else
      false -> {:error, :denied}
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unknown}
  end

  # This separate, fixed frame is the only call made by the shared poller.
  # No operator credential or private audit record belongs in poller state.
  def events do
    with true <- Source.edits?(),
         {:ok, socket} <- :gen_tcp.connect({:local, @socket}, 0, @opts, 250) do
      try do
        read_events(socket)
      after
        :gen_tcp.close(socket)
      end
    else
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  @doc false
  def read_events(socket) do
    with :ok <- :gen_tcp.send(socket, JSON.encode!([1, "events"])),
         {:ok, data} <- :gen_tcp.recv(socket, 0, 750),
         [1, "ok", rows] <- JSON.decode!(data) do
      ServiceActivity.events(rows)
    else
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  end

  def valid_password?(password) do
    console = System.get_env("GAOSENSE_CONSOLE_PASSWORD")

    is_binary(console) and byte_size(console) >= 16 and is_binary(password) and
      byte_size(password) in 24..128 and Regex.match?(~r/\A[ -~]+\z/, password) and
      not Plug.Crypto.secure_compare(console, password)
  end

  @doc false
  def exchange(socket, password, [verb | _] = args) do
    timeout =
      cond do
        verb in ~w(profile_deploy batch_preview batch_deploy bundle_plan bundle_trial repair_plan repair_trial template_review template_apply confirm cancel wan_apply pd_overview pd_apply) ->
          180_000

        verb == "profile_preview" ->
          75_000

        true ->
          35_000
      end

    with data when byte_size(data) <= 150_000 <- JSON.encode!([1, password, args]),
         :ok <- :gen_tcp.send(socket, data),
         {:ok, raw} <- :gen_tcp.recv(socket, 0, timeout) do
      case JSON.decode!(raw) do
        [1, "ok", result] when verb == "report_live" ->
          live_report(args, result)

        [1, "ok", result] when verb == "policy_version" ->
          with {:ok, %{digest: sha} = entry} <- decode("policy_current", result),
               [^verb, ^sha] <- args do
            {:ok, entry}
          else
            _ -> {:error, :unknown}
          end

        [1, "ok", result] when verb == "repair_plan" ->
          GaoSenseWeb.DriftReport.plan(args, result)

        [1, "ok", result] when verb in ~w(template_review template_apply) ->
          GaoSenseWeb.TemplatePlan.decode(args, result)

        [1, "ok", result] when verb == "bundle_plan" ->
          NetworkBundle.decode(args, result)

        [1, "ok", result] when verb in ~w(wan_overview wan_apply) ->
          GaoSenseWeb.WanOverview.decode(args, result)

        [1, "ok", result] when verb in ~w(pd_overview pd_apply) ->
          GaoSenseWeb.PDOverview.decode(args, result)

        [1, "ok", result]
        when verb in ~w(profile_plan profile_publish profile_history profile_compare profile_restore profile_preview profile_deploy batch_preview batch_deploy leases service audit) ->
          ServicePlan.decode(args, result)

        [1, "ok", result] ->
          decode(verb, result)

        [1, "error", "denied"] ->
          {:error, :denied}

        [1, "error", "invalid_ticket"] ->
          {:error, :expired}

        [1, "error", reason]
        when reason in ~w(stale_preview stale_revision network_config_conflict) ->
          {:error, :stale}

        [1, "error", reason] when reason in ["busy", "draining", "recovery_required"] ->
          {:error, :busy}

        [1, "error", reason]
        when reason in ~w(invalid_parameters invalid_config validation_failed) ->
          {:error, :validation}

        [1, "error", "validator_unavailable"] ->
          {:error, :validator}

        [1, "error", "rolled_back"] ->
          {:error, :rolled_back}

        [1, "error", "unavailable"] ->
          {:error, :service_unavailable}

        [1, "error", "packet_tests_failed"] ->
          {:error, :packet_tests_failed}

        [1, "error", "storage"] ->
          {:error, :storage}

        [1, "error", "missing_anchor"] ->
          {:error, :anchor}

        [1, "error", "no_snapshot"] ->
          {:error, :snapshot}

        _ ->
          {:error, :unknown}
      end
    else
      _ -> {:error, :unknown}
    end
  rescue
    _ -> {:error, :unknown}
  end

  @doc false
  def live_report(
        ["report_live", name],
        %{"origin" => "live", "name" => name, "sampled_at" => at, "value" => value} = result
      )
      when map_size(result) == 4 and is_integer(at) and (is_map(value) or is_list(value)) do
    with true <- GaoSense.Configd.ReportGroups.live?(name),
         true <- (System.system_time(:millisecond) - at) in 0..15_000,
         {:ok, time} <- DateTime.from_unix(at, :millisecond) do
      {:ok, %{origin: "live", sampled_at: time, value: value}}
    else
      _ -> {:error, :unknown}
    end
  end

  def live_report(_, _), do: {:error, :unknown}

  defp decode(verb, report) when verb in ~w(drift drift_refresh),
    do: GaoSenseWeb.DriftReport.decode(report)

  defp decode("status", %{
         "revision" => rev,
         "pending" => pending,
         "draining" => false,
         "recovery_required" => false,
         "policy_persistent" => durable
       })
       when is_integer(rev) and rev >= 0 and is_nil(pending) and is_boolean(durable),
       do: {:ok, %{revision: Integer.to_string(rev), durable: durable}}

  defp decode("status", _), do: {:error, :busy}

  defp decode(verb, data) when verb in ~w(packet_read packet_save) do
    if GaoSense.PacketTests.valid?(data), do: {:ok, data}, else: {:error, :unknown}
  end

  defp decode(verb, data) when verb in ~w(alias_read alias_save) do
    if GaoSense.AliasCatalog.valid?(data), do: {:ok, data}, else: {:error, :unknown}
  end

  defp decode("policy_history", rows) when is_list(rows) and length(rows) <= 8 do
    entries =
      for %{"sha256" => sha, "kind" => kind, "counts" => values} = row <- rows,
          map_size(row) == 3,
          {:ok, ^sha} <- [decode("plan", row)],
          (kind in ~w(empty generated) and values == []) or
            (kind == "portable" and is_list(values) and length(values) == 4 and
               Enum.at(values, 1) in 1..64 and Enum.all?(values, &(&1 in 0..64))) do
        %{sha: sha, kind: kind, counts: values}
      end

    if length(Enum.uniq_by(entries, & &1.sha)) == length(rows),
      do: {:ok, entries},
      else: {:error, :unknown}
  end

  defp decode("policy_current", %{"policy" => plan, "sha256" => sha} = data)
       when map_size(data) == 2 and is_binary(sha) do
    with {:ok, ^sha} <- decode("plan", data),
         :ok <- GaoSense.FirewallPlan.validate(plan) do
      {:ok, %{policy: plan, digest: sha}}
    else
      _ -> {:error, :unknown}
    end
  end

  defp decode("plan", %{"sha256" => sha}) when is_binary(sha) do
    if Regex.match?(~r/\A[0-9a-f]{64}\z/, sha), do: {:ok, sha}, else: {:error, :unknown}
  end

  defp decode(verb, %{"id" => ticket, "remaining_ms" => ms, "revision" => rev})
       when verb in ~w(persist firewall restore bundle_trial repair_trial) and is_binary(ticket) and
              is_integer(ms) and
              ms in 1..60_000 and is_integer(rev) and rev >= 0 do
    if Regex.match?(~r/\A[0-9a-f]{48}\z/, ticket),
      do: {:ok, %{id: ticket, remaining_ms: ms, revision: Integer.to_string(rev)}},
      else: {:error, :unknown}
  end

  defp decode("cancel", "cancelled"), do: :ok
  defp decode("confirm", %{"revision" => rev}) when is_integer(rev) and rev > 0, do: :ok
  defp decode(_, _), do: {:error, :unknown}
end
