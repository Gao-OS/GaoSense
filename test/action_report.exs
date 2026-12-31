# Run from configd/ with mix run --no-start ../test/action_report.exs
alias GaoSense.Configd.{ActionRegistry, Actions, Import, ReportGroups}

{options, args} = OptionParser.parse!(System.argv(), strict: [write: :boolean])

directory =
  case args do
    [] -> Path.expand("../opnsense-fixtures/src/opnsense/service/conf/actions.d", __DIR__)
    [path] -> path
  end

{:ok, definitions} = Import.inventory(directory)
false = definitions["system.status"].stock_267
true = GaoSense.Configd.WanServices.contracts?(definitions)

for name <- ~w(plugins.configure.dns plugins.configure.dhcp) do
  false = GaoSense.Configd.WanServices.contracts?(Map.delete(definitions, name))
end

rows = Actions.summary(definitions)
366 = length(rows)
true = Enum.all?(rows, &ActionRegistry.valid?/1)

%{native: 175, partial: 3, local: 188} =
  Enum.frequencies_by(rows, &ActionRegistry.support/1)

matched = for row <- rows, ActionRegistry.support(row) != :catalog, do: row.name

unless matched == ActionRegistry.names() do
  raise "Pinned definitions no longer match the compiled registry: #{inspect(ActionRegistry.names() -- matched)}"
end

modes = [native: "Native", partial: "Partial", local: "Local CLI", catalog: "Catalog only"]
topic = fn row -> hd(String.split(row.name, ".", parts: 2)) end

table_row = fn name, list ->
  counts = Enum.frequencies_by(list, &ActionRegistry.support/1)
  values = for {mode, _} <- modes, do: Map.get(counts, mode, 0)
  "| #{name} | #{Enum.join(values, " | ")} | #{length(list)} |"
end

totals = table_row.("**Total**", rows)
topics = Enum.sort(Enum.group_by(rows, topic))
table = Enum.map_join(topics, "\n", fn {name, list} -> table_row.(name, list) end)

local = for row <- rows, ActionRegistry.support(row) == :local, do: row.name

counts = Enum.frequencies_by(local, &ActionRegistry.local_scope/1)
%{services: 46, maintenance: 116, network: 15, gateway: 7, keygen: 3, transform: 1} = counts
true = Enum.all?(ActionRegistry.web_grants(), &(ActionRegistry.local_scope(&1) == :services))
trial_gates = Enum.filter(local, &ActionRegistry.trial_gate?/1)
12 = length(trial_gates)
true = Enum.all?(trial_gates, &(ActionRegistry.local_scope(&1) in [:network, :maintenance]))

published = for name <- matched, ActionRegistry.lookup(name).handler == :published, do: name
with_optional = Enum.sort(["interface.show.top" | published])
^with_optional = ReportGroups.groups() |> Map.values() |> List.flatten() |> Enum.sort()
native = Enum.count(rows, &(ActionRegistry.support(&1) == :native))

publication_table =
  ReportGroups.groups()
  |> Enum.sort()
  |> Enum.map_join("\n", fn {group, names} ->
    actions = Enum.map_join(names, ", ", &"`#{&1}`")

    command =
      case group do
        group when group in ~w(feed ha probe trace) -> "publish-report #{hd(names)}"
        "traffic" -> "publish-traffic LIST"
        "capture" -> "publish-capture UUID"
        name when name in ~w(dns dnsbl) -> "publish-#{name} DOMAIN"
        _ -> "publish #{group}"
      end

    "| `gaosense-filter #{command}` | #{ReportGroups.age_limit(group)} s | #{actions} |"
  end)

summary = """
# OPNsense action migration

[Core baseline](https://github.com/opnsense/core/tree/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d) · 366 distinct actions · 31 definition files

| Topic | Native | Partial | Local CLI | Catalog only | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
#{totals}
#{table}

- **Native** returns a normalized GaoSense result. Legacy wire and output formats may differ.
  PID checks use process names. Firmware logs return event types only. IDS alert files expose metadata only.
  RRD averages cover one hour. Passive reports use only files readable by the Configd account.
  They use Kea memfile data, read-only SQLite queries, selected NAT fields, job metadata and PF event headers.
  Missing or private data is unavailable. The ordinary listener never opens Kea control sockets.
  A private Kea data directory, an ongoing lease file cleanup or multiple providers can prevent the
  offline read. Leave its permissions unchanged. Use the operator command for a live query.
  Of the #{native} native handlers, #{native - length(published)} use ordinary local sources, including three offline firmware
  checks against the last package plan, the completed audit count and a local license lookup. The other #{length(published)} require a recent report.
  The optional `interface.show.top --recent` mode also reads an operator report.
  The default and `--hosts` rankings use interface counters and a closed NetFlow bucket respectively.
  The original CLI reads still work independently. The complete MAC vendor index uses
  deterministic pages with a file digest. TLS catalogs include cipher properties, installed
  RFC labels and the stock group list. GeoIP reports include source filenames and a timestamp when present.
  [Native read contracts](native-reads.md) cover the pinned HA and Syslog catalogs, configuration-derived
  defaults, typed sysctl metadata, passive discovery, interface state and redacted sockets.
  System status covers 18 stock detectors including URI-scoped checks, with explicit unknowns.
  Configd environment reads include the fixed base file and overrides with secrets redacted.
  CPU and traffic [streams](native-reads.md#bounded-streams) use a sequence of independent reads.
  [Template inventory](templates.md) counts the installed targets.
- **Partial** supports a subset of the arguments, output or effects. Template reload and cleanup affect private previews.
  Comma-separated namespace groups use the same preflight checks.
  Trust discovery maps certificate fingerprints to their sources and covers managed domains and two approved local
  certificate patterns. Other configured paths and arbitrary regular expressions stay restricted.
- **Local CLI** requires matching definitions and privileged execution. Includes gateway trials and service operations. The dedicated edit socket can also request selected service operations.
  Kea lease reads return address metadata only. DNS queries use the system resolver for A and AAAA records.
  The gateway checks the network definitions used by [coordinated trials](../opnsense/sysutils/gaosense#gateway-bundles).
  `filter.reload` updates the reserved GaoSense anchor only.
  The local CLI supports #{counts.network} [network previews](../configd#network-configuration-previews).
  Bridge, LAGG, VIP and RA also gate selected live operations through the watchdog.
  Loopback supports [runtime repair](../opnsense/sysutils/gaosense#review-and-repair-a-missing-resource)
  of one missing unassigned device. Alias refresh and new IPv6 events also gate
  managed PF and WAN changes. DNS and DHCP configuration definitions gate the WAN service transaction.
  `dns.reload` gates withdrawal of GaoSense-managed Unbound overrides. It does not regenerate host files.
  `unbound.dnsbl` and `unbound.dnsblquick` gate reviewed local domain blocklist changes.
  Each of these #{length(trial_gates)} definitions counts once.
  The [maintenance tools](../configd#maintenance-previews) add #{counts.maintenance} previews covering packages, storage, PF, ARP, VPN, accounts, data retention and DHCP.
  Local change previews also cover DNS, link events, pending assignments, diagnostic jobs, NetFlow,
  alias refreshes, shaping, CARP, HA synchronization, Unbound, Web GUI restart and trust stores.
  The 15 additional change reviews cover legacy interface changes, DNS and DHCP plugin impact,
  LDAP cleanup, config hooks, backup, HA, alerts and VPN or captive portal session impact.
  Power and reset previews count enabled interfaces, live devices and selected records at risk.
  Bulk PF previews count states for an exact rule label or numeric gateway.
  These previews do not run hooks, fetch updates or modify the host.
  [Root-only utilities](native-reads.md#private-operator-utilities) stage new VPN keys and strip default assets from a portal ZIP.
  They never install keys or a template. No secret enters an action response.
  Reconciliation reports cover installed and configured plugins, repository cache alignment,
  update blockers, changelog files, effective Suricata rule counts, IPFW counters and CRL references.
  Core log retention covers system, filter, dhcpd, resolver, routing and vpn. NetFlow removal
  estimates use regular file metadata only.
  A separate root grant can enable seven more Web operations for Cron, NetFlow aggregate and Syslog.
  OpenSSH remains console-only. Its three lifecycle actions reuse a reviewed generated file and
  still offer local impact previews. They count only as service operations.
  IPsec, Captive Portal, Radvd, Unbound and Syslog stop remain local.
  The Unbound blocklist test evaluates one domain for a loopback client.
  Firmware metadata queries use local caches. Log streams return bounded samples and omit messages.
  Network and VPN reads project measurements and selected configuration fields without keys.
  DNS history uses a bounded offline export. NetFlow reports cover one hour of interface totals.
  IDS, portal and NetFlow database reports require SQLite. Capture reports count lengths only.
- **Catalog only** can be inspected. GaoSense will refuse execution.

## Optional report snapshots

After importing, a local root operator may publish each group independently. Each command
requires all of that group's exact action definitions. The ordinary listener can only read
the resulting root-owned report, never trigger collection or contact the control endpoints.

| Operator command | Maximum age | Included actions |
| --- | ---: | --- |
#{publication_table}

Four archive groups require fresh standard input with `publish-report`. The `ha` group shares
only running and total counts. The other three share projected results without endpoint,
banner or hop data. No archive group takes part in the sampler.
The `traffic`, `capture`, `dns` and `dnsbl` groups require manual input from root.
For `traffic` the operator selects one to four enabled assignments
and explicitly shares numeric host addresses and rates for 30 seconds. Peer pairs stay private.
For `capture` the operator shares the job ID and per-device packet and byte counts.
For `dns` or `dnsbl` the operator shares the selected domain and its A and AAAA answers
or its local blocklist verdict. No socket request can choose a name or job.
The optional `membership` report shows numeric group IDs and resolved member counts.
For automatic collection of groups without manual inputs, configure the [gateway sampler](../configd#report-sampler)
before starting the gateway. Both paths use the same validation and expiry limits.
The separate, authenticated [Live button](../configd#live-report-reads) can query
#{Enum.count(published, &ReportGroups.live?/1)} of these actions on demand. Enable the corresponding group first.
Each approval returns a single current projection without updating the report file.
WireGuard counters and handshake summaries are grouped by device. IPsec leases are
counts per pool. IPsec VTI and SPD rows omit tunnel and selector addresses.
The resolver cache and upstream reports omit individual records and
server addresses. For full local output, run the individual CLI action as root.

The `queries`, `events` and `activity` groups are nine restricted upstream reads.
Only root collects them. Their socket projections omit process names, PIDs, log text,
DNS names, client addresses and stable client identifiers. They have no Live button.
The `tables` group publishes complete PF table names and entries, including negated networks,
for at most 16 tables and 4,096 total entries. Validate this disclosure before enabling.
The `states` group omits endpoints. The `internal` group shows filter fields from
generated rules or legacy XML on 26.7. No runtime plugin code runs during a read.

Only opt in if the console account may see those fields, including configured names and addresses.
Files under `/var/run/gaosense-reports-*.json` are root-owned, mode 0640, group `_gaosense`.
A complete group replaces the previous file atomically. A failed refresh leaves the preceding
generation in place. The socket returns the original sample time and origin and rejects
future data, expired data, a different imported XML digest or changed import or `/conf`
directory metadata. With private `/conf`, an in-place edit or same-second replacement can
be invisible until reimport. Reimport after changes, then republish. The time limit controls
socket reads. It does not erase the files.

## Coverage

The [26.7 compatibility test](../test/release_actions.exs) checks the release inventory independently.
Stock 26.7 includes 352 of these handlers across 359 definitions. Fourteen registered names are absent.
For 59 older signatures that omit access groups, matching requires a byte-identical upstream file.
WireGuard restart, IDS update, IDS reload and portal session restriction changes also require the stock file for their older signatures.
The two-argument route deletion definition has its own strict match and the same watchdog constraints.

Of #{length(rows)} baseline definitions, #{length(matched)} have a handler. The #{length(local)} local entries include #{counts.services} service operations,
#{counts.network + counts.maintenance} CLI previews, #{counts.gateway} gateway operations, #{counts.keygen} private key generators and #{counts.transform} portal conversion. #{length(trial_gates)} preview definitions also check live operations.
These cover managed Unbound override removal and local blocklist trials, bridge, LAGG, VIP, router advertisements, loopback repair, WAN prefix changes, managed alias updates and WAN DNS and DHCP service changes.
The [offline reports](native-reads.md#offline-action-reports) include one native read of
a completed `firmware.audit` and four native summaries of explicitly published operator imports for `firmware.feed`, `system.ha.services_cached`,
`interface.portprobe` and `interface.traceroute`. They do not initiate an audit, fetch a feed,
contact an HA peer or send diagnostic packets. Handler counts include these and previews.
Each name appears once. Separate GaoSense operations such as system overview, service discovery,
configuration trials and offline XML edits contribute zero to these totals.
"""

sections =
  Enum.map_join(modes, "\n", fn {mode, title} ->
    list = Enum.filter(rows, &(ActionRegistry.support(&1) == mode))

    lines =
      for {name, group} <- Enum.sort(Enum.group_by(list, topic)) do
        "- **#{name}** " <> Enum.map_join(group, ", ", &("`" <> &1.name <> "`"))
      end

    "## #{title} (#{length(list)})\n\n#{if list == [], do: "None in the pinned baseline.", else: Enum.join(lines, "\n")}\n"
  end)

report = """
#{summary}
See the [execution contract](../configd#migration-boundary) and [operator guide](../opnsense/sysutils/gaosense#local-operator-commands).
Regenerate from `configd/` with `mix run --no-start ../test/action_report.exs --write /path/to/core/src/opnsense/service/conf/actions.d`.
CI verifies this report against the pinned checkout.

#{sections}\
"""

path = Path.expand("../docs/action-migration.md", __DIR__)

if options[:write] do
  File.write!(path, report)
else
  unless File.read!(path) == report do
    raise "Stale action migration report. Regenerate with --write and review the diff."
  end
end

if output = System.get_env("GITHUB_STEP_SUMMARY"), do: File.write!(output, summary, [:append])
IO.puts(totals)
