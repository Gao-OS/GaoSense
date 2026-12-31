# Check stock OPNsense 26.7 separately. The installed set can include plugins.
alias GaoSense.Configd.{ActionRegistry, Actions, Import}

directory =
  List.first(System.argv()) || Path.expand("../opnsense-26.7/src/opnsense/service/conf", __DIR__)

# The release also ships actions_service.conf directly in conf/.
# The seven legacy service entries remain catalog-only.
{:ok, definitions} = Import.inventory(directory)
true = definitions["system.status"].stock_267
7 = Enum.count(definitions, fn {name, _} -> String.starts_with?(name, "service.") end)
# The stock files omit both plugin hooks. Missing or modified evidence
# from any of the four required authorities must block WAN activation.
true = GaoSense.Configd.WanServices.contracts?(definitions)

for name <-
      ~w(interface.newipv6 unbound.restart kea.start kea.restart radvd.configure radvd.start radvd.restart) do
  false = GaoSense.Configd.WanServices.contracts?(Map.delete(definitions, name))
  false = GaoSense.Configd.WanServices.contracts?(put_in(definitions[name].stock_267, false))
end

false =
  GaoSense.Configd.WanServices.contracts?(Map.put(definitions, "plugins.configure.dns", nil))

rows = Actions.summary(definitions)
359 = length(rows)
true = Enum.all?(rows, &ActionRegistry.valid?/1)

counts = Enum.frequencies_by(rows, &ActionRegistry.support/1)
%{native: 165, partial: 3, local: 184, catalog: 7} = counts
IO.inspect(counts, label: "OPNsense 26.7 core release (359 actions)")

# Every registered name present in stock core must match its reviewed contract.
unavailable = ~w(
  auth.ldap.cleanup filter.list.automatic_destination_nat filter.list.automatic_source_nat firmware.feed
  interface.legacy.apply interface.list.media-opts interface.list.wlan-adapters
  interface.ppp.configure interface.tap.configure interface.wlan.configure interface.wlan.regdomain monit.fetch
  plugins.configure.dhcp plugins.configure.dns
)
supported = for row <- rows, ActionRegistry.support(row) != :catalog, do: row.name
^unavailable = ActionRegistry.names() -- supported
true = Enum.all?(unavailable, &(not Map.has_key?(definitions, &1)))

# Prove that removing allowed_groups alone cannot opt a custom file into
# the reviewed 26.7 release. The fixture on disk is never modified.
guarded =
  for name <- supported,
      %{options: %{"allowed_groups" => _}} = entry <- [ActionRegistry.lookup(name)],
      not Map.has_key?(definitions[name].options, "allowed_groups"),
      name != "interface.route.del" do
    row = definitions[name]
    :catalog = Actions.mode(name, %{row | stock_267: false})

    :catalog =
      Actions.mode(name, %{row | options: Map.put(row.options, "allowed_groups", "wheel")})

    entry.source
  end

59 = length(guarded)

for name <- ~w(wireguard.restart ids.reload ids.update captiveportal.set.session_restrictions) do
  row = definitions[name]
  :catalog = Actions.mode(name, %{row | stock_267: false})
end

for file <- Enum.uniq(guarded) do
  data = File.read!(Path.join([directory, "actions.d", file]))
  {:ok, changed} = Actions.parse(file, data <> "\n# local override\n")
  true = Enum.all?(changed, fn {_, row} -> not row.stock_267 end)
end
