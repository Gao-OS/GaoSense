defmodule GaoSense.Configd.ChangeImpact do
  @moduledoc """
  Local review of interface events, DNS, firewall and maintenance changes.
  Never dispatch hooks or retrieve remote data. Job files, certificate stores
  and flow databases are inspected by filename and size only.
  """
  alias GaoSense.Configd.{Config, FilterData, OperatorProbe}

  @links ~w(interface.linkup.start interface.linkup.stop interface.newip interface.newipv6)
  @jobs ~w(interface.capture.start interface.capture.stop interface.ping.start interface.ping.stop)
  @config ~w(dns.reload unbound.dnsbl interface.apply filter.refresh_aliases
    filter.schedule.bogons filter.update.bogons filter.update.geoip shaper.reload ipfw.reload
    system.trust.configure)
  @device ~r/\A[a-zA-Z][a-zA-Z0-9_.-]{0,31}\z/

  def dispatch(name, args, read) do
    impact(name, args, read) |> Map.merge(%{action: name, preview: true})
  end

  defp impact(name, [], read) when name in @config do
    {:ok, tree} = Config.parse(read.(:xml))
    config(name, tree, read)
  end

  defp impact(name, [id], read) when name in @jobs do
    unless OperatorProbe.valid_job?(id), do: throw(:invalid_parameters)
    ["interface", kind, verb] = String.split(name, ".")
    source = if kind == "ping", do: :ping, else: :capture
    entries = read.({:retention, source})
    job = Enum.find(entries, &(&1.name == id <> ".json"))

    outputs =
      Enum.filter(entries, fn row ->
        if source == :ping do
          row.name == id <> ".log"
        else
          String.starts_with?(row.name, id <> "_") and String.ends_with?(row.name, ".pcap")
        end
      end)

    %{
      operation: verb,
      job: id,
      configured: job != nil,
      blocker: if(is_nil(job), do: :unknown_job),
      existing_outputs: length(outputs),
      bytes: size(outputs)
    }
  end

  defp impact(name, [device], read) when name in @links do
    unless Regex.match?(@device, device), do: throw(:invalid_parameters)
    {:ok, tree} = Config.parse(read.(:xml))
    assignments = Enum.filter(Config.summary(tree).interfaces, &(&1.device == device))
    devices = read.(:devices)
    addresses = Map.get(devices, device, [])

    family =
      case name do
        "interface.newip" -> 4
        "interface.newipv6" -> 8
        _ -> nil
      end

    count =
      Enum.count(addresses, fn addr ->
        {:ok, ip} = FilterData.ip(addr)
        is_nil(family) or tuple_size(ip) == family
      end)

    blocker =
      cond do
        assignments == [] -> :unassigned
        length(assignments) > 1 -> :ambiguous
        not hd(assignments).enabled -> :disabled
        name == "interface.linkup.stop" -> nil
        not Map.has_key?(devices, device) -> :missing_device
        not is_nil(family) and count == 0 -> :missing_address
        true -> nil
      end

    %{
      device: device,
      assignments: Enum.map(assignments, & &1.id),
      matching_addresses: count,
      present: Map.has_key?(devices, device),
      blocker: blocker
    }
  end

  defp impact("netflow.aggregate.repair", [], read) do
    files = Enum.filter(read.({:retention, :flows}), &String.ends_with?(&1.name, ".sqlite"))
    %{databases: length(files), bytes: size(files), restart: :flowd_aggregate}
  end

  defp impact("system.trust.download_crls", [], read) do
    system = read.({:retention, :system_trust})
    local = read.({:retention, :local_trust})
    sources = Enum.count(system ++ local, &String.ends_with?(&1.name, [".crt", ".pem"]))

    previous =
      Enum.filter(local, &Regex.match?(~r/\Aca-crl-upd-opn-[0-9a-f]{64}\.crl\z/, &1.name))

    %{candidate_certificates: sources, managed_crls: length(previous), bytes: size(previous)}
  end

  defp impact(_, _, _), do: throw(:invalid_parameters)

  defp config("interface.apply", tree, read) do
    changes = JSON.decode!(read.(:pending_interfaces))
    changes = if changes == [], do: %{}, else: changes
    known = Config.summary(tree).interfaces
    devices = read.(:devices)

    pending =
      for %{id: id, device: source} <- known,
          row = Map.get(changes, id),
          action = row["pending_action"],
          action in ["delete", "relink"] do
        target = if action == "relink", do: row["pending_if"]
        true = action == "delete" or Regex.match?(@device, target)

        %{
          interface: id,
          operation: action,
          from: source,
          target: target,
          blocker:
            if(action == "relink" and not Map.has_key?(devices, target), do: :missing_device)
        }
      end

    %{pending: pending, unmatched: map_size(changes) - length(pending)}
  end

  defp config("dns.reload", tree, _) do
    ub = field(tree, ~w(OPNsense unboundplus general enabled)) == "1"
    dnsmasq = field(tree, ~w(dnsmasq enable)) == "1"

    %{
      unbound: ub,
      dnsmasq: dnsmasq,
      unbound_hosts: enabled(tree, ~w(OPNsense unboundplus hosts host)),
      dnsmasq_hosts: length(Config.select(tree, ~w(dnsmasq hosts)))
    }
  end

  defp config("unbound.dnsbl", tree, _) do
    lists = Config.select(tree, ~w(OPNsense unboundplus dnsbl blocklist))
    active = Enum.filter(lists, &enabled?/1)

    %{
      configured: length(lists),
      enabled: length(active),
      custom_sources: Enum.sum(for list <- active, do: count_csv(field(list, ["blocklists"])))
    }
  end

  defp config(name, tree, _) when name in ~w(filter.schedule.bogons filter.update.bogons) do
    targets =
      for group <- Config.select(tree, ["interfaces"]),
          %Config{tag: id} = iface <- group.content,
          Regex.match?(@device, id),
          Config.select(iface, ["enable"]) != [],
          Config.select(iface, ["blockbogons"]) != [],
          do: id

    %{protected_interfaces: targets, scheduled: name == "filter.schedule.bogons"}
  end

  defp config(name, tree, _) when name in ~w(filter.refresh_aliases filter.update.geoip) do
    aliases =
      tree |> Config.select(~w(OPNsense Firewall Alias aliases alias)) |> Enum.filter(&enabled?/1)

    types = Enum.map(aliases, &field(&1, ["type"]))
    geo = Enum.count(types, &(&1 == "geoip"))
    source = field(tree, ~w(OPNsense Firewall Alias geoip url)) not in ["", nil]

    if name == "filter.update.geoip" do
      %{dependent_aliases: geo, source_configured: source}
    else
      %{
        enabled: length(types),
        geoip: geo,
        remote: Enum.count(types, &(&1 in ~w(url urltable urljson asn)))
      }
    end
  end

  defp config(name, tree, _) when name in ~w(ipfw.reload shaper.reload) do
    pipes = enabled(tree, ~w(OPNsense TrafficShaper pipes pipe))
    queues = enabled(tree, ~w(OPNsense TrafficShaper queues queue))
    rules = enabled(tree, ~w(OPNsense TrafficShaper rules rule))

    %{
      component: if(name == "ipfw.reload", do: :ipfw, else: :dnctl),
      pipes: pipes,
      queues: queues,
      rules: rules,
      queue_dependencies_missing: queues > 0 and pipes == 0
    }
  end

  defp config("system.trust.configure", tree, _) do
    cas = Config.select(tree, ["ca"])
    certificates = Config.select(tree, ["cert"])
    ids = MapSet.new(cas, &field(&1, ["refid"]))

    orphaned =
      Enum.count(certificates, fn row ->
        ref = field(row, ["caref"])
        ref not in [nil, ""] and not MapSet.member?(ids, ref)
      end)

    %{authorities: length(cas), certificates: length(certificates), missing_ca: orphaned}
  end

  defp enabled(tree, path), do: Enum.count(Config.select(tree, path), &enabled?/1)
  defp enabled?(row), do: field(row, ["enabled"]) in ["1", nil]

  defp field(node, path) do
    case Config.select(node, path) do
      [] -> nil
      [item] -> Config.text(item)
    end
  end

  defp count_csv(nil), do: 0
  defp count_csv(text), do: length(String.split(text, ",", trim: true))
  defp size(files), do: Enum.sum(Enum.map(files, & &1.size))
end
