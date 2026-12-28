# Check stock OPNsense 26.7 separately. The installed set can include plugins.
alias GaoSense.Configd.{ActionRegistry, Actions, Import}

directory =
  List.first(System.argv()) || Path.expand("../opnsense-26.7/src/opnsense/service/conf", __DIR__)

# The release also ships actions_service.conf directly in conf/.
# The seven legacy service entries remain catalog-only.
{:ok, definitions} = Import.inventory(directory)
7 = Enum.count(definitions, fn {name, _} -> String.starts_with?(name, "service.") end)
rows = Actions.summary(definitions)
359 = length(rows)
true = Enum.all?(rows, &ActionRegistry.valid?/1)

counts = Enum.frequencies_by(rows, &ActionRegistry.support/1)
%{native: 38, partial: 34, local: 124, catalog: 163} = counts
IO.inspect(counts, label: "OPNsense 26.7 core release (359 actions)")

# Missing definitions, different CLI arguments and changes to allowed_groups
# must not silently gain a handler when the migration registry expands.
unavailable = ~w(
  captiveportal.stop dnsmasq.stop filter.add.table filter.delete.table filter.list.automatic_destination_nat
  filter.list.automatic_source_nat filter.list.non_mvc_rules hostwatch.stop ids.stop
  interface.capture.view interface.list.media-opts interface.list.wlan-adapters interface.route.del
  interface.tap.configure interface.wlan.configure interface.wlan.regdomain kea.stop monit.fetch monit.stop
  netflow.aggregate.stop netflow.collect.stop netflow.stop radvd.stop syslog.stop
  system.diag.activity system.diag.log system.diag.log_live system.diag.log_stream
  unbound.qstats.clients unbound.qstats.details unbound.qstats.query unbound.qstats.rolling
  unbound.qstats.totals unbound.stop
)
supported = for row <- rows, ActionRegistry.support(row) != :catalog, do: row.name
^unavailable = ActionRegistry.names() -- supported
