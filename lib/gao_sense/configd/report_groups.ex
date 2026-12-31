defmodule GaoSense.Configd.ReportGroups do
  @moduledoc "Publication membership and maximum sample age shared by Configd and Phoenix."
  @groups %{
    "feed" => ~w(firmware.feed),
    "ha" => ~w(system.ha.services_cached),
    "probe" => ~w(interface.portprobe),
    "trace" => ~w(interface.traceroute),
    "pf" =>
      ~w(filter.diag.info filter.diag.state_size filter.diag.table_size filter.list.tables filter.list.pfsync filter.list.rule_ids filter.rule.stats),
    "policy" =>
      ~w(filter.list.legacy_rules filter.list.legacy_outbound_nat interface.gateways.list),
    "unbound" =>
      ~w(unbound.stats unbound.check unbound.dumpinfra unbound.dumpcache unbound.listinsecure unbound.listlocaldata unbound.listlocalzones),
    "states" => ~w(filter.list.states filter.diag.top),
    "fingerprints" => ~w(filter.list.osfp),
    "internal" => ~w(filter.list.non_mvc_rules),
    "tables" => ~w(filter.list.table filter.find_table_references),
    "activity" => ~w(system.diag.activity),
    "events" => ~w(system.diag.log system.diag.log_stream system.diag.log_live),
    "queries" =>
      ~w(unbound.qstats.clients unbound.qstats.details unbound.qstats.query unbound.qstats.rolling unbound.qstats.totals),
    "gateways" => ~w(interface.gateways.status),
    "traffic" => ~w(interface.show.top),
    "membership" => ~w(auth.list.groups),
    "capture" => ~w(interface.capture.view),
    "dns" => ~w(dns.query),
    "dnsbl" => ~w(unbound.domain.test),
    "bpf" => ~w(interface.show.bpf),
    "ipsec" => ~w(ipsec.list.status ipsec.list.sad),
    "pools" => ~w(ipsec.list.pools ipsec.list.leases),
    "spd" => ~w(ipsec.list.spd),
    "tunnels" => ~w(ipsec.list.legacy_vti ipsec.get.swanctl),
    "wireguard" => ~w(wireguard.show wireguard.showconf wireguard.showhandshake),
    "openvpn" => ~w(openvpn.connections),
    "monit" => ~w(monit.check),
    "monitor" => ~w(monit.fetch),
    "netflow" => ~w(netflow.cache.stats),
    "shaper" => ~w(shaper.stats),
    "syslog" => ~w(syslog.stats),
    "zfs" => ~w(zfs.snapshot.list)
  }

  @by_action for {group, names} <- @groups, name <- names, into: %{}, do: {name, group}
  # Only a single named projection may be requested on the authenticated
  # edit socket. Extending the publication catalogue does not opt groups in.
  def live?(name),
    do: Map.get(@by_action, name) in ~w(pf policy unbound states fingerprints internal)

  # Only a local operator may select a job, domain or interface list.
  # Neither a sampler marker nor a socket argument may select these inputs.
  def archive?(group), do: group in ~w(feed ha probe trace)
  def manual?(group), do: archive?(group) or group in ~w(traffic capture dns dnsbl)
  def groups, do: @groups
  def group(name), do: Map.fetch!(@by_action, name)
  def age_limit("policy"), do: 300

  def age_limit(group) when group in ~w(feed ha probe trace) do
    [name] = Map.fetch!(@groups, group)
    GaoSense.Configd.OfflineRegistry.lifetime(name)
  end

  def age_limit(group) when is_map_key(@groups, group), do: 30
end
