defmodule GaoSenseWeb.ServicePlan do
  @moduledoc """
  Project the imported service inventory onto the local action allowlist.
  The watchdog separately checks the installed definitions and validates
  DNS and DHCP profiles against current XML and the daemon syntax checker.
  """
  alias GaoSense.Configd.ActionRegistry
  alias GaoSenseWeb.NetworkPlan

  @profiles ~w(unbound dnsmasq kea)
  @verbs ~w(start stop restart reload)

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

  def fields("unbound"), do: ~w(domain address ttl)
  def fields(service) when service in ~w(dnsmasq kea), do: ~w(interface start end lease dns)

  def defaults("unbound", demo, _) do
    %{
      "domain" => if(demo, do: "printer.example.test", else: ""),
      "address" => if(demo, do: "192.0.2.10", else: ""),
      "ttl" => "300"
    }
  end

  def defaults(service, demo, interfaces) when service in ~w(dnsmasq kea) do
    %{
      "interface" => (List.first(interfaces) || %{})[:id] || "",
      "start" => if(demo, do: "192.0.2.210", else: ""),
      "end" => if(demo, do: "192.0.2.229", else: ""),
      "lease" => "3600",
      "dns" => if(demo, do: "192.0.2.1", else: "")
    }
  end

  def draft(service, input, interfaces) when service in @profiles and is_map(input) do
    if Enum.sort(Map.keys(input)) == Enum.sort(fields(service)) and
         Enum.all?(input, fn {key, value} -> valid?(key, value, interfaces) end) do
      {:ok, JSON.encode!(input)}
    else
      :error
    end
  end

  def draft(_, _, _), do: :error

  defp valid?(_, v, _) when not is_binary(v) or byte_size(v) not in 1..254, do: false
  defp valid?("interface", id, interfaces), do: Enum.any?(interfaces, &(&1.id == id))
  defp valid?("lease", seconds, _), do: duration?(seconds, 600..604_800)
  defp valid?("ttl", seconds, _), do: duration?(seconds, 60..86_400)

  defp valid?("domain", name, _) do
    domain = String.replace_suffix(name, ".", "")

    byte_size(domain) <= 253 and String.contains?(domain, ".") and
      not Regex.match?(~r/\A[0-9.]+\z/, domain) and
      Enum.all?(
        String.split(domain, "."),
        &Regex.match?(~r/\A[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\z/, &1)
      )
  end

  defp valid?(_, ip, _) do
    case :inet.parse_ipv4strict_address(String.to_charlist(ip)) do
      {:ok, {a, b, _, _} = address} when a in 1..223 and a != 127 and {a, b} != {169, 254} ->
        to_string(:inet.ntoa(address)) == ip

      _ ->
        false
    end
  end

  defp duration?(seconds, range) do
    case Integer.parse(seconds) do
      {n, ""} -> n in range and Integer.to_string(n) == seconds
      _ -> false
    end
  end

  # Project only the fields a particular request may display. Never show
  # a mismatched target, free-form diagnostic, or an unvalidated candidate.
  def decode(["profile_plan", service, _], %{
        "service" => service,
        "sha256" => sha,
        "content" => text,
        "validated" => true
      })
      when service in @profiles and is_binary(sha) and is_binary(text) and
             byte_size(text) in 1..65_536 do
    if Regex.match?(~r/\A[0-9a-f]{64}\z/, sha) and Regex.match?(~r/\A[\x20-\x7E\t\n]+\z/, text),
      do: {:ok, %{digest: sha, content: text}},
      else: {:error, :unknown}
  end

  def decode(["profile_publish", service, sha, _], %{"service" => service, "sha256" => sha})
      when service in @profiles and is_binary(sha) and byte_size(sha) == 64,
      do: :ok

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
    time = DateTime.from_unix!(at) |> Calendar.strftime("%Y-%m-%d %H:%M:%S UTC")
    %{seq: seq, time: time, action: action, target: target, origin: origin, outcome: outcome}
  end
end
