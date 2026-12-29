# Run from configd/ with mix run --no-start ../test/action_report.exs
alias GaoSense.Configd.{ActionRegistry, Actions, Import}

{options, args} = OptionParser.parse!(System.argv(), strict: [write: :boolean])

directory =
  case args do
    [] -> Path.expand("../opnsense-fixtures/src/opnsense/service/conf/actions.d", __DIR__)
    [path] -> path
  end

{:ok, definitions} = Import.inventory(directory)
rows = Actions.summary(definitions)
366 = length(rows)
true = Enum.all?(rows, &ActionRegistry.valid?/1)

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

counts =
  Enum.frequencies_by(local, fn name ->
    case ActionRegistry.lookup(name).handler do
      h when h in [:service, :operator_service] ->
        :services

      :gateway ->
        :gateway

      :network_preview ->
        :network

      :package_plan when name in ~w(firmware.check firmware.probe firmware.connection) ->
        :reads

      h
      when h in [
             :change_impact,
             :package_plan,
             :impact,
             :vpn_plan,
             :storage_plan,
             :access_plan,
             :retention_plan
           ] ->
        :maintenance

      h when h in [:report, :filter, :interface_extra, :dnsbl] ->
        :reads
    end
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
- **Partial** supports a subset of the arguments, output or effects. Template reload and cleanup affect private previews.
  Hostwatch uses current ARP and NDP entries. TLS inventory lists the local library's reported choices.
  System alerts cover root disk space. Sysctl defaults exclude values derived from configuration.
  Traffic ranks interfaces over one interval. Environment reads expose locale settings only.
  HA, trust and Syslog catalogs use core options, source IDs and literal program names.
- **Local CLI** requires matching definitions and privileged execution. Includes firewall, interface and DNS reads,
  gateway trials and service operations. The dedicated edit socket can also request selected service operations.
  Kea lease reads return address metadata only. DNS queries use the system resolver for A and AAAA records.
  The gateway checks the network definitions used by [coordinated trials](../opnsense/sysutils/gaosense#gateway-bundles).
  `filter.reload` updates the reserved GaoSense anchor only.
  The local CLI supports #{counts.network} [network previews](../configd#network-configuration-previews).
  Bridge, LAGG and VIP also gate selected live operations through the watchdog.
  The [maintenance tools](../configd#maintenance-previews) add #{counts.maintenance} previews covering packages, storage, PF, ARP, VPN, SSH, accounts, data retention and DHCP.
  Local change previews also cover DNS, link events, pending assignments, diagnostic jobs, NetFlow,
  alias refreshes, shaping and trust stores. They do not run hooks, fetch updates or modify the host.
  Three firmware checks use the last local update result. They cannot refresh repository data.
  Cron, IPsec, Captive Portal, NetFlow aggregate, Radvd and Syslog controls require a local operator.
  The Unbound blocklist test evaluates one domain for a loopback client.
  Firmware metadata queries use local caches. Log streams return bounded samples and omit messages.
  Network and VPN reads project measurements and selected configuration fields without keys.
  DNS history uses a bounded offline export. NetFlow reports cover one hour of interface totals.
  IDS, portal and NetFlow database reports require SQLite. Capture reports count lengths only.
- **Catalog only** can be inspected. GaoSense will refuse execution.

The [26.7 compatibility test](../test/release_actions.exs) checks the release inventory independently.
Stock 26.7 includes 297 of these handlers across 359 definitions. Eight registered names are absent.
For 43 older signatures that omit access groups, matching requires a byte-identical upstream file.
WireGuard restart also requires the stock file for its older parameter string.
The two-argument route deletion definition has its own strict match and the same watchdog constraints.

Of #{length(rows)} baseline definitions, #{length(matched)} have a handler. The #{length(local)} local entries include #{counts.services} service operations,
#{counts.reads} reads, #{counts.network + counts.maintenance} CLI previews and #{counts.gateway} gateway operations. Three previews also gate live bundle changes.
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

    "## #{title} (#{length(list)})\n\n#{Enum.join(lines, "\n")}\n"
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
