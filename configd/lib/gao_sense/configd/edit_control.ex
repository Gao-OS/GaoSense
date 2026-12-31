defmodule GaoSense.Configd.EditControl do
  @moduledoc """
  Optional second listener inside the watchdog. Accept only operations that
  have an interactive review screen. Neither the diagnostic socket nor this
  listener can submit raw PF text, file names, executable names or arbitrary rc actions.
  """
  alias GaoSense.Configd.{ChangeAudit, Gateway, PFPreviewCLI, ProfileGroups, Socket}
  import Bitwise, only: [band: 2]

  @directory "/var/run/gaosense-control"
  @credential "/usr/local/etc/gaosense.operator"
  @console "/usr/local/etc/gaosense.password"
  @max 150_000

  def children do
    case System.get_env("GAOSENSE_EDIT_UID") do
      nil ->
        []

      value ->
        uid = String.to_integer(value)
        true = uid > 0

        child =
          {Socket,
           path: @directory <> "/edit.sock",
           uid: uid,
           mode: 0o600,
           request_limit: @max,
           handler_timeout: 177_000,
           handler: &handle/1}

        [Supervisor.child_spec(child, id: __MODULE__)]
    end
  end

  def handle(data) do
    handle(data, &authorized?/1, &request/1, &PFPreviewCLI.web_plan/1)
  end

  defp request(["report_live", name]), do: GaoSense.Configd.Filter.live(name)
  defp request(args), do: Gateway.request(Gateway, args, :web)

  defp authorized?(password) do
    case verify(password, @credential, @console, 0) do
      true ->
        true

      false ->
        Process.sleep(500)
        false
    end
  end

  @doc false
  def verify(password, file, login, uid) do
    with true <- is_binary(password) and byte_size(password) in 24..128,
         true <- Regex.match?(~r/\A[ -~]+\z/, password),
         {:ok, expected} <- secret(file, uid),
         {:ok, basic} <- secret(login, uid),
         false <- equal?(expected, basic) do
      equal?(expected, password)
    else
      _ -> false
    end
  end

  defp equal?(a, b), do: :crypto.hash_equals(:crypto.hash(:sha256, a), :crypto.hash(:sha256, b))

  defp secret(path, uid) do
    with {:ok, %{type: :regular, uid: ^uid, links: 1, mode: m, size: n}} <- File.lstat(path),
         true <- band(m, 0o7777) == 0o600 and n in 1..1024,
         {:ok, value} when byte_size(value) == n <- File.read(path),
         value = String.replace_suffix(value, "\n", ""),
         false <- String.contains?(value, ["\r", "\n", <<0>>]) do
      {:ok, value}
    else
      _ -> :error
    end
  end

  @doc false
  def handle(data, auth, request, compile),
    do: handle(data, auth, request, compile, ChangeAudit.store())

  # Only the console UID can open edit.sock. This one two-element frame
  # returns a fixed public projection while the writer is busy activating.
  # No password or approval token is cached by the event reader.
  @doc false
  def handle(data, auth, request, compile, audit) do
    with true <- byte_size(data) in 1..@max,
         [1, password, args] when is_binary(password) and is_list(args) <- JSON.decode!(data),
         true <- auth.(password) do
      result =
        if Enum.all?(args, &is_binary/1),
          do: dispatch(args, request, compile),
          else: {:error, :invalid_request}

      case result do
        {:ok, payload} -> JSON.encode!([1, "ok", payload])
        {:error, reason} when is_atom(reason) -> JSON.encode!([1, "error", reason])
        _ -> JSON.encode!([1, "error", "unconfirmed"])
      end
    else
      [1, "events"] ->
        case ChangeAudit.activity(audit) do
          {:ok, rows} -> JSON.encode!([1, "ok", rows])
          _ -> JSON.encode!([1, "error", "unavailable"])
        end

      _ ->
        JSON.encode!([1, "error", "denied"])
    end
  rescue
    _ -> JSON.encode!([1, "error", "invalid_request"])
  catch
    :exit, _ -> JSON.encode!([1, "error", "unconfirmed"])
  end

  defp dispatch([op] = args, request, _) when op in ~w(wan_overview pd_overview),
    do: request.(args)

  defp dispatch([op, verb, ticket] = args, request, _)
       when op in ~w(wan_apply pd_apply) and verb in ~w(refresh drain) and byte_size(ticket) == 64 do
    if Regex.match?(~r/\A[0-9a-f]{64}\z/, ticket),
      do: request.(args),
      else: {:error, :invalid_request}
  end

  defp dispatch(["template_review", group] = args, request, _) do
    if ProfileGroups.template?(group), do: request.(args), else: {:error, :invalid_request}
  end

  defp dispatch(["template_apply", group, sha, token] = args, request, _) do
    if ProfileGroups.template?(group) and
         Enum.all?([sha, token], &Regex.match?(~r/\A[0-9a-f]{64}\z/, &1)),
       do: request.(args),
       else: {:error, :invalid_request}
  end

  defp dispatch(["status"] = args, request, _), do: request.(args)

  defp dispatch([verb] = args, request, _) when verb in ~w(drift drift_refresh),
    do: request.(args)

  defp dispatch(["audit"] = args, request, _), do: request.(args)

  defp dispatch(["report_live", name] = args, request, _) when byte_size(name) in 1..64 do
    if GaoSense.Configd.ReportGroups.live?(name),
      do: request.(args),
      else: {:error, :invalid_request}
  end

  defp dispatch(["packet_save", key, json] = args, request, _)
       when byte_size(key) == 64 and byte_size(json) in 1..16_384,
       do: request.(args)

  defp dispatch(["alias_save", key, json] = args, request, _)
       when byte_size(key) == 64 and byte_size(json) in 1..65_536,
       do: request.(args)

  defp dispatch([verb] = args, request, _)
       when verb in ~w(packet_read alias_read policy_current policy_history),
       do: request.(args)

  defp dispatch(["policy_version", sha] = args, request, _) when byte_size(sha) == 64,
    do: request.(args)

  defp dispatch(["service", name, verb] = args, request, _)
       when name != "unbound" and verb in ~w(start restart stop reload) and
              byte_size(name) in 1..32 do
    if GaoSense.Configd.ActionRegistry.web_service?(name, verb),
      do: request.(args),
      else: {:error, :invalid_request}
  end

  defp dispatch(["bundle_plan", rev, data] = args, request, _)
       when byte_size(rev) in 1..19 and byte_size(data) in 1..65_536,
       do: request.(args)

  defp dispatch(["bundle_trial", rev, sha, data] = args, request, _)
       when byte_size(rev) in 1..19 and byte_size(sha) == 64 and byte_size(data) in 1..65_536,
       do: request.(args)

  defp dispatch(["profile_plan", service, json] = args, request, _)
       when service in ~w(unbound dnsmasq kea kea6 radvd) and byte_size(json) in 1..4096,
       do: request.(args)

  defp dispatch(["profile_publish", service, sha, json] = args, request, _)
       when service in ~w(unbound dnsmasq kea kea6 radvd) and byte_size(sha) == 64 and
              byte_size(json) in 1..4096,
       do: request.(args)

  defp dispatch(["leases", service] = args, request, _) when service in ~w(kea dnsmasq),
    do: request.(args)

  defp dispatch(["profile_history", service] = args, request, _)
       when service in ~w(unbound dnsmasq kea kea6 radvd),
       do: request.(args)

  defp dispatch(["profile_preview", name] = args, request, _)
       when name in ~w(unbound dnsmasq kea kea6 radvd),
       do: request.(args)

  defp dispatch(["profile_deploy", name, sha] = args, request, _)
       when name in ~w(unbound dnsmasq kea kea6 radvd) and byte_size(sha) == 64,
       do: request.(args)

  defp dispatch([verb | _] = args, request, _) when verb in ~w(batch_preview batch_deploy) do
    case GaoSense.Configd.ProfileGroups.parse(args) do
      {:ok, _, _} -> request.(args)
      :error -> {:error, :invalid_request}
    end
  end

  defp dispatch([op, service, id | rest] = args, request, _)
       when service in ~w(unbound dnsmasq kea kea6 radvd) and
              ((op == "profile_compare" and rest == []) or
                 (op == "profile_restore" and length(rest) == 1 and byte_size(hd(rest)) == 64)) do
    if Regex.match?(~r/\A[1-9][0-9]{0,17}\z/, id),
      do: request.(args),
      else: {:error, :invalid_request}
  end

  defp dispatch([action, id] = args, request, _)
       when action in ~w(confirm cancel) and byte_size(id) == 48,
       do: request.(args)

  defp dispatch(["restore", rev] = args, request, _) when byte_size(rev) in 1..19,
    do: request.(args)

  defp dispatch([verb, rev, kind, target | rest] = args, request, _)
       when kind in ~w(vlan vip route bridge lagg loopback interface6 route6) and
              byte_size(rev) in 1..19 and
              byte_size(target) in 1..64 and
              ((verb == "repair_plan" and rest == []) or
                 (verb == "repair_trial" and length(rest) == 1 and byte_size(hd(rest)) == 64)),
       do: request.(args)

  defp dispatch(["persist", rev, action, target, value] = args, request, _)
       when action in ~w(address-set address6-add address6-set address6-delete vlan-add vlan-delete route-add route-delete) and
              byte_size(rev) in 1..19 and byte_size(target) in 1..80 and byte_size(value) in 1..80,
       do: request.(args)

  defp dispatch(["plan", data], _, compile) when byte_size(data) in 1..65_536 do
    with {:ok, %{content: body} = plan} <- compile.(data) do
      {:ok,
       Map.take(plan, [:rules, :aliases, :nat, :forwards])
       |> Map.put(:sha256, PFPreviewCLI.digest(body))}
    end
  end

  defp dispatch(["firewall", rev, sha, data], request, _)
       when byte_size(rev) in 1..19 and byte_size(sha) == 64 and byte_size(data) in 1..65_536,
       do: request.({:web_policy, rev, sha, data})

  defp dispatch(_, _, _), do: {:error, :invalid_request}
end
