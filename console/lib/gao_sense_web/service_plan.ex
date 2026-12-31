defmodule GaoSenseWeb.ServicePlan do
  @moduledoc """
  Project the imported service inventory onto the local action allowlist.
  The watchdog separately checks the installed definitions and validates
  DNS and DHCP profiles against current XML and the daemon syntax checker.
  """
  alias GaoSense.Configd.{ActionRegistry, ProfileGroups}
  alias GaoSenseWeb.{NetworkPlan, ServiceDraft}

  @profiles ~w(unbound dnsmasq kea kea6 radvd)
  @verbs ~w(start stop restart reload)

  # Keep the existing button values for DHCPv4 pairs. Only an entry from
  # the shared ordered allowlist can become a socket request.
  @groups (for names <- ProfileGroups.batches() do
             key =
               case names do
                 ["unbound", name] -> name
                 _ -> Enum.join(names, ".")
               end

             {key, names}
           end)

  def groups(profile), do: Enum.filter(@groups, fn {_, names} -> profile in names end)

  def group(key) do
    case List.keyfind(@groups, key, 0) do
      {_, names} -> names
      nil -> []
    end
  end

  def context(mode, snapshot) do
    ctx = NetworkPlan.context(mode, snapshot)

    interfaces =
      ctx.assignments
      |> NetworkPlan.physical()
      |> Enum.filter(&Regex.match?(~r/\A(?:lan|opt[1-9][0-9]{0,4})\z/, &1.id))
      |> Enum.reject(&String.starts_with?(&1.device, "ppp"))

    %{
      interfaces: interfaces,
      operations: operations(mode, snapshot),
      imported: ctx.imported
    }
  end

  defp operations(:demo, _), do: [{"kea", ~w(start restart)}, {"dnsmasq", ~w(start restart)}]

  defp operations(:local, %{compat: %{actions: actions}}) do
    allowed = MapSet.new(for %{name: name, support: "local"} <- actions, do: name)

    for {service, {_, verbs}} <- Enum.sort(ActionRegistry.services()),
        service != "unbound",
        supported =
          for(
            verb <- verbs,
            verb in @verbs,
            MapSet.member?(allowed, service <> "." <> verb),
            do: verb
          ),
        supported != [],
        do: {service, supported}
  end

  defp operations(_, _), do: []

  # Project only the fields a particular request may display. Never show
  # a mismatched target, free-form diagnostic, or an unvalidated candidate.
  def decode(["profile_plan", service, _], %{
        "service" => service,
        "sha256" => sha,
        "content" => text,
        "validated" => true
      })
      when service in @profiles do
    if digest?(sha) and content?(text) and text != "",
      do: {:ok, %{digest: sha, content: text}},
      else: {:error, :unknown}
  end

  def decode(["profile_history", service], %{
        "service" => service,
        "current" => current,
        "params" => params,
        "revisions" => revisions,
        "deployable" => deployable
      })
      when service in @profiles and is_boolean(deployable) and is_list(revisions) and
             length(revisions) <= 16 do
    true = content?(current)
    rows = Enum.map(revisions, &revision/1)
    true = length(Enum.uniq_by(rows, & &1.id)) == length(rows)
    fields = ServiceDraft.load(service, params)
    true = is_nil(params) or (current != "" and is_map(fields))

    {:ok,
     %{
       current: current,
       fields: fields,
       revisions: rows,
       deployable: deployable and not is_nil(fields)
     }}
  rescue
    _ -> {:error, :unknown}
  end

  def decode(["profile_compare", service, id], %{
        "service" => service,
        "id" => id,
        "current" => previous,
        "content" => text,
        "sha256" => sha,
        "restorable" => restorable
      })
      when service in @profiles and is_boolean(restorable) do
    comparison(sha, previous, text, restorable)
  end

  # Only the dedicated withdrawal can propose an absent fragment.
  def decode(["unbound-withdraw"], %{
        "service" => "unbound",
        "previous" => previous,
        "content" => "",
        "sha256" => sha
      }) do
    if digest?(sha) and content?(previous) and previous != "" do
      {:ok, %{digest: sha, previous: previous, content: "", allowed: true}}
    else
      {:error, :unknown}
    end
  end

  def decode(["profile_preview", service], %{
        "service" => service,
        "previous" => previous,
        "content" => text,
        "sha256" => sha
      })
      when service in @profiles do
    comparison(sha, previous, text, true)
  end

  def decode(["batch_preview" | _] = args, %{"sha256" => sha, "profiles" => rows}) do
    {:ok, names, nil} = ProfileGroups.parse(args)
    true = length(rows) == length(names)

    profiles =
      Enum.zip_with(names, rows, fn name, row ->
        %{"service" => ^name, "previous" => previous, "content" => text} = row
        true = map_size(row) == 3
        {:ok, change} = comparison(sha, previous, text, true)
        {name, change}
      end)

    {:ok,
     %{digest: sha, allowed: Enum.all?(profiles, fn {_, p} -> p.allowed end), profiles: profiles}}
  rescue
    _ -> {:error, :unknown}
  end

  def decode(["profile_publish", service, sha, _], %{"service" => service, "sha256" => sha})
      when service in @profiles,
      do: confirm(sha)

  def decode(["profile_restore", service, _, sha], %{"service" => service, "sha256" => sha})
      when service in @profiles,
      do: confirm(sha)

  def decode(["profile_deploy", service, sha], %{
        "service" => service,
        "sha256" => sha,
        "status" => "running"
      })
      when service in @profiles,
      do: confirm(sha)

  def decode(["batch_deploy" | _] = args, %{
        "services" => names,
        "sha256" => sha,
        "status" => "running"
      }) do
    case ProfileGroups.parse(args) do
      {:ok, ^names, ^sha} -> confirm(sha)
      _ -> {:error, :unknown}
    end
  end

  def decode(["leases", service], %{
        "service" => service,
        "leases" => rows,
        "truncated" => truncated
      })
      when service in ~w(kea dnsmasq) and is_list(rows) and length(rows) <= 128 and
             is_boolean(truncated) do
    {:ok, %{rows: Enum.map(rows, &lease(&1, service)), truncated: truncated}}
  rescue
    _ -> {:error, :unknown}
  end

  def decode(["service", service, op], %{
        "service" => service,
        "operation" => op,
        "status" => status
      })
      when (op == "stop" and status == "stopped") or
             (op in ~w(start restart reload) and status == "running"),
      do: {:ok, status}

  def decode(["audit"], rows) when is_list(rows) and length(rows) <= 50 do
    {:ok, Enum.map(rows, &audit_row/1)}
  rescue
    _ -> {:error, :unknown}
  end

  def decode(_, _), do: {:error, :unknown}

  defp confirm(sha), do: if(digest?(sha), do: :ok, else: {:error, :unknown})

  defp digest?(value), do: is_binary(value) and Regex.match?(~r/\A[0-9a-f]{64}\z/, value)

  defp content?(text),
    do:
      is_binary(text) and byte_size(text) <= 16_384 and
        Regex.match?(~r/\A[\x20-\x7E\t\n]*\z/, text)

  defp revision(%{"id" => id, "sha256" => sha}) do
    true = Regex.match?(~r/\A[1-9][0-9]{0,17}\z/, id) and digest?(sha)
    %{id: id, digest: sha}
  end

  defp comparison(sha, previous, text, allowed) do
    if digest?(sha) and content?(previous) and content?(text) and text != "" do
      {:ok,
       %{digest: sha, previous: previous, content: text, allowed: allowed and previous != text}}
    else
      {:error, :unknown}
    end
  end

  defp lease(%{"address" => ip, "mac" => mac, "hostname" => host, "expires" => at}, service)
       when is_binary(ip) and byte_size(ip) <= 39 and is_binary(host) and is_binary(mac) and
              is_integer(at) and at >= 0 do
    true =
      ServiceDraft.ipv4?(ip) or (service == "dnsmasq" and mac == "" and ServiceDraft.ipv6?(ip))

    true = mac == "" or Regex.match?(~r/\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z/i, mac)
    true = Regex.match?(~r/\A[a-zA-Z0-9._-]{0,254}\z/, host)
    %{address: ip, mac: mac, hostname: host, expires: if(at == 0, do: "Unlimited", else: utc(at))}
  end

  defp utc(at), do: DateTime.from_unix!(at) |> Calendar.strftime("%Y-%m-%d %H:%M:%S UTC")

  defp audit_row(%{
         "seq" => seq,
         "time" => at,
         "action" => action,
         "target" => target,
         "origin" => origin,
         "outcome" => outcome
       })
       when is_integer(seq) and seq > 0 and is_integer(at) and at >= 0 and
              origin in ~w(web local system) and outcome in ~w(started ok failed unknown) do
    true = Enum.all?([action, target], &Regex.match?(~r/\A[a-z0-9._-]{1,48}\z/, &1))
    time = utc(at)
    %{seq: seq, time: time, action: action, target: target, origin: origin, outcome: outcome}
  end
end
