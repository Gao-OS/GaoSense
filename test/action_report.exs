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

summary = """
# OPNsense action migration

[Core baseline](https://github.com/opnsense/core/tree/48ca8f6ecebc48f008502ae357315ab1094d610a/src/opnsense/service/conf/actions.d) · 366 distinct actions · 31 definition files

| Topic | Native | Partial | Local CLI | Catalog only | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
#{totals}
#{table}

- **Native** returns a normalized GaoSense result. Legacy wire and output formats may differ.
- **Partial** supports a subset of the arguments, output or effects. Template reload and cleanup affect private previews.
  Hostwatch uses current ARP and NDP entries. TLS inventory lists the local library's reported choices.
  System alerts cover root disk space. Sysctl defaults exclude values derived from configuration.
  Traffic ranks interfaces over one interval. Environment reads expose locale settings only.
  HA, trust and Syslog catalogs use core options, source IDs and literal program names.
- **Local CLI** requires matching definitions and privileged execution. Includes firewall, interface and DNS reads,
  gateway trials and service operations. The dedicated edit socket can also request selected service operations.
  Kea lease reads return address metadata only. DNS queries use the system resolver for A and AAAA records.
  The four network configuration actions gate static IPv4, VLAN and route changes. The gateway also checks them for [coordinated trials](../opnsense/sysutils/gaosense#gateway-bundles).
  `filter.reload` updates the reserved GaoSense anchor only.
  The 15 additional `*.configure` previews in [network planning](../configd#network-configuration-previews) generate plans only.
  Captive Portal, NetFlow aggregate, Radvd and Syslog controls require a local operator.
  The Unbound blocklist test evaluates one domain for a loopback client.
  Local firmware queries use cached metadata. Log streams return bounded samples and omit messages.
  Network and VPN reads project measurements and selected configuration fields without keys.
  DNS history uses a bounded offline export. NetFlow reports cover one hour of interface totals.
  IDS, portal and NetFlow database reports require SQLite. Capture reports count lengths only.
- **Catalog only** can be inspected. GaoSense will refuse execution.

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
