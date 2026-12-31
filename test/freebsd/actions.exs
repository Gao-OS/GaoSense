# Run with the installed Client as _gaosense in the disposable appliance VM.
alias GaoSense.Configd.{ActionRegistry, Client, ReportGroups}

{:error, :eacces} = File.read("/conf/config.xml")
{:error, :eacces} = File.read("/var/db/gaosense-configd/compatibility.json")
{:ok, %{config: config, actions: actions} = imported} = Client.compatibility()
{:ok, %{compat: ^imported}} = Client.snapshot()
%{hostname: "OPNsense", domain: "internal", sections: 11} = config
[{"wan", "mismatch1"}, {"lan", "mismatch0"}] = for i <- config.interfaces, do: {i.id, i.device}
366 = length(actions)
137 = Enum.count(actions, & &1.parameterized)

counts = Enum.frequencies_by(actions, &ActionRegistry.support/1)
%{native: 175, partial: 3, local: 188} = counts
IO.inspect(counts, label: "Pinned 366-action baseline")

for a <- actions do
  case ActionRegistry.support(a) do
    :catalog -> {:error, :catalog_only} = Client.invoke(a.name)
    :local -> {:error, :local_only} = Client.invoke(a.name)
    _ -> :ok
  end
end

{:error, :unknown_action} = Client.invoke("settings.status")
{:error, :invalid_parameters} = Client.invoke("system.sysctl.values", ["kern.hostname"])
{:error, :invalid_parameters} = Client.invoke("template.reload", ["../etc"])
{:ok, services} = Client.services()
true = Enum.any?(services, &(&1["name"] == "monit"))

# Report every broken projection in one run. Never log raw probe data.
checks =
  [
    {"system.overview", [],
     fn data ->
       %{
         "os" => "FreeBSD",
         "cpu_count" => n,
         "memory_bytes" => mem,
         "cpu_percent" => pct,
         "uptime_seconds" => uptime
       } = data

       n > 0 and mem > 0 and pct >= 0 and pct <= 100 and uptime >= 0
     end},
    {"system.cpu.stream", ["1"], fn %{"total" => n} -> n >= 0 and n <= 100 end},
    {"system.sysctl.values", ["hw.ncpu,kern.ostype"], &(&1["kern.ostype"] == "FreeBSD")},
    {"system.diag.disk", [],
     fn %{"devices" => devices} ->
       Enum.any?(devices, &(&1["mountpoint"] == "/" and &1["total_bytes"] > 0))
     end},
    {"system.status", [],
     &(&1["scope"] == "diskspace" and &1["mountpoint"] == "/" and
         &1["checks"]["diskspace"] == &1["severity"] and map_size(&1["checks"]) == 12 and
         map_size(&1["statuses"]) == 7 and is_list(&1["alerts"]) and is_list(&1["unknown"]))},
    {"system.sysctl.defaults", [],
     &(map_size(&1) == 58 and &1["net.inet.ip.forwarding"]["default"] == "1")},
    {"configd.environment", [],
     &(&1["action_environment"]["source"] in ~w(inherited configured unavailable) and
         Map.keys(&1) --
           ~w(LANG LC_ALL LC_CTYPE LC_COLLATE LC_MONETARY LC_NUMERIC LC_TIME LC_MESSAGES action_environment http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY) ==
           [])},
    {"system.ha.options", [],
     &(&1["users"] == "Users and Groups" and &1["syslog"] == "Netflow / Insight")},
    {"system.trust.ext_sources", [], &("lab" in &1)},
    {"syslog.list.applications", [], &Enum.any?(&1, fn app -> app["program"] == "filterlog" end)},
    {"ids.list.installablerulesets", [], &(&1["count"] == 1)},
    {"health.fetch", ["gs13-traffic"],
     &match?(%{"samples" => [%{"values" => [120.0, nil]}]}, &1)},
    {"ids.list.alertlogs", [], &Enum.any?(&1, fn row -> row["filename"] == "eve.json" end)},
    {"interface.ping.list", [], &match?(%{"jobs" => [%{"id" => _}]}, &1)},
    {"interface.capture.list", [], &match?(%{"jobs" => [%{"id" => _}]}, &1)},
    {"interface.portprobe", [],
     &match?(%{"live" => false, "report" => %{"response_bytes" => 7}}, &1)},
    {"auth.list.groups", [], &(&1 == [%{"gid" => 1999, "members" => 1}])},
    {"interface.capture.view", [],
     &match?(
       %{
         "interfaces" => [
           %{"device" => "em0", "packets" => 1, "wire_bytes" => 12, "captured_bytes" => 7}
         ]
       },
       &1
     )},
    {"firmware.audit", [],
     &(&1 == %{"source" => "completed_audit", "live" => false, "problems" => 0})},
    {"interface.ping.view", ["22bdc2c9-195b-460a-8213-bee40b418802"],
     &match?(%{"samples" => [%{"received" => 3}]}, &1)},
    {"filter.list.legacy_rules", [], &(&1 == [])},
    {"filter.list.legacy_outbound_nat", [], &(&1 == [])},
    {"interface.gateways.list", [], &(&1 == [])},
    {"firmware.connection", [], &(&1["repository"] == "ok")},
    {"firmware.check", [], &(&1["counts"]["new_packages"] == 0)},
    {"firmware.probe", [], &(&1["checked"] == 0 and &1["conflicts"] == [])},
    {"unbound.check", [], &(&1["valid"] == true)},
    {"unbound.stats", [], &(&1["total.num.queries"] == "73")},
    {"unbound.dumpcache", [], &(&1["by_type"] == %{"TXT" => 1})},
    {"unbound.dumpinfra", [], &(&1["servers"] == 1 and &1["lame"] == 0)},
    {"unbound.listlocaldata", [], &match?([%{"rrtype" => "TXT"}], &1)},
    {"unbound.listlocalzones", [], &match?([%{"type" => "static"}], &1)},
    {"unbound.listinsecure", [], &(&1 == ["example.invalid."])},
    {"filter.list.automatic_source_nat", [], &(&1 == [%{"interface" => "lan"}])},
    {"filter.list.automatic_destination_nat", [], &(&1 == [%{"to_port" => "443"}])},
    {"filter.read.log", ["2"], &match?(%{"rows" => [%{"rule" => 58}]}, &1)},
    {"filter.stream.log", [], &match?(%{"interval_ms" => 1000, "rows" => []}, &1)},
    {"dnsmasq.list.leases", [],
     &(&1 == %{"records" => [%{"address" => "192.0.2.6", "expire" => 1_700_000_000}]})},
    {"kea.list.leases4", [],
     &match?(%{"source" => "memfile", "records" => [%{"address" => "192.0.2.1"}]}, &1)},
    {"kea.list.leases6", [],
     &match?(%{"source" => "memfile", "records" => [%{"prefix_len" => 56}]}, &1)},
    {"ids.query.alerts", [], &match?(%{"rows" => [%{"sid" => 73}]}, &1)},
    {"ids.list.rules", [], &match?([%{"sid" => 15, "rev" => 1}], &1)},
    {"ids.query.rules", ["1"],
     &match?([%{"sid" => 15, "enabled" => false, "action" => "drop"}], &1)},
    {"ids.list.rulemetadata", [], &match?([%{"value" => "high", "count" => 2}], &1)},
    {"captiveportal.list_clients", ["2"],
     &(&1 == [%{"zone" => 2, "address" => "192.0.2.7", "started" => 42}])},
    {"captiveportal.fetch_template", ["default"],
     fn %{"payload" => payload, "size" => size} ->
       byte_size(payload) == size and
         :zip.extract(Base.decode64!(payload), [:memory]) == {:ok, [{~c"index.html", "hello\n"}]}
     end},
    {"netflow.aggregate.metadata", [], &(&1["last_sync"] == 1234)},
    {"netflow.aggregate.top", [], &match?([%{"interface" => "igb0", "bytes" => 97}], &1)},
    {"netflow.aggregate.export", ["FlowInterfaceTotals"],
     &match?(%{"rows" => [%{"device" => "igb0"}]}, &1)},
    {"netflow.aggregate.fetch", [],
     &match?(%{"samples" => [%{"incoming" => %{"packets" => 2}}]}, &1)},
    {"ntpd.status", [], &match?(%{"ntpq_servers" => [%{"stratum" => 2}]}, &1)},
    {"firmware.license", ["pkg"], &match?([%{"license" => _, "text" => _} | _], &1)},
    {"firmware.local", [], &Enum.any?(&1, fn row -> row["name"] == "pkg" end)},
    {"firmware.health", [], &(&1["expected"] == "26.7.1_2")},
    {"firmware.running", [],
     &(&1["observation"] == "open_descriptors" and &1["busy"] in [nil, false])},
    {"firmware.status", [], &(&1["events"] == ["request", "done"])},
    {"firmware.log.show", [], &(&1["events"] == ["install"])},
    {"health.list", [], &Enum.any?(&1, fn row -> row["name"] == "gs13-traffic" end)},
    {"system.list.nameservers", [], &is_list/1},
    {"firmware.plugin", ["core"], &(&1["installed"] == true)},
    {"firmware.remote", ["pkg"], &match?(%{"packages" => [%{"name" => "pkg"} | _]}, &1)},
    {"firmware.details", ["pkg"], &match?([%{"name" => "pkg"} | _], &1)},
    {"firmware.tiers", ["pkg"], &is_list/1},
    {"firmware.product", [], &(&1["product_version"] == "26.7.1_2")},
    {"firmware.changelog.current", [], &(&1 == "26.7.1")},
    {"firmware.changelog.html", ["26.7.2"], &(&1["content"] == "<p>release</p>")},
    {"firmware.changelog.text", ["26.7.2"], &(&1["content"] == "release")},
    {"firmware.changelog.latest", [], &(&1 == "26.7.2")},
    {"firmware.changelog.date", ["26.7.2"], &(&1 == "2026-09-01")},
    {"firmware.changelog.list", [], &match?([%{"version" => "26.7.2"}], &1)},
    {"openssh.query", [], &match?(%{"kex" => [_ | _], "key-sig" => [_ | _]}, &1)},
    {"system.show.vmstat_mem", [], &match?(%{"malloc" => [_ | _], "zones" => [_ | _]}, &1)},
    {"system.show.swapinfo", [], &is_list(&1["swap"])},
    {"system.sensors", [], &is_list/1},
    {"zfs.snapshot.supported", [], &is_boolean(&1["supported"])},
    {"system.show.mbuf", [], &is_integer(&1.total)},
    {"interface.show.memory", [], &is_integer(&1.total)},
    {"interface.show.interfaces", [], &Enum.any?(&1, fn row -> row.name == "lo0" end)},
    {"interface.list.ifconfig", ["lo0"], &match?([%{"name" => "lo0"}], &1)},
    {"interface.address", ["lo0"],
     fn data ->
       Enum.any?(data["lo0"], &(&1["address"] == "127.0.0.1"))
     end},
    {"interface.list.stats", ["lo0"], &match?([%{"rx" => _, "tx" => _, "index" => _}], &1)},
    {"interface.show.traffic", [], &is_map(&1["interfaces"])},
    {"interface.routes.list", ["-n"], &Enum.any?(&1, fn row -> row["netif"] == "lo0" end)},
    {"interface.list.arp", ["json"], &is_list/1},
    {"interface.list.ndp", ["json"], &is_list/1},
    {"interface.show.protocol", [], &(map_size(&1) > 0)},
    {"filter.list.diverts", [], &(&1["8000"] == "Intrusion Detection")},
    {"filter.geoip.stats", [], &(&1 == %{"address_count" => 30, "file_count" => 2})},
    {"interface.list.macdb", [], &(&1["vendors"]["001122"] == "Example, Inc.")},
    {"interface.capture.macinfo", ["00:11:22:33:44:55"], &(&1["org"] == "Example, Inc.")},
    {"dnsmasq.list.dhcp_options", [], &(&1["Common"]["3"] == "router [3]")},
    {"dnsmasq.list.dhcp_options6", [], &(&1["Assigned"]["23"] == "dns [23]")},
    {"kea.list.dhcp_options", [], &(&1["Assigned"]["3"] == "router [3]")},
    {"kea.list.dhcp_options6", [], &(&1["Assigned"]["23"] == "dns [23]")},
    {"hostwatch.dump", [], &is_list/1},
    {"hostwatch.dump_full", [], &is_list/1},
    {"system.openssl.version", [], &String.starts_with?(&1, "OpenSSL ")},
    {"system.ssl.ciphers", [], &(map_size(&1) > 0)},
    {"system.ssl.ciphers-keyval", ["TLSv1.3"], &(map_size(&1) > 0)},
    {"system.tls.groups", [], &(map_size(&1) > 0)},
    {"system.list.shells", [], &(&1["/bin/sh"] == "/bin/sh")},
    {"system.list.locales", [], &(&1["zh_CN"] == "Chinese (Simplified)")},
    {"system.list.timezones", [], &(&1["Asia/Shanghai"] == "Asia/Shanghai")},
    {"system.sysctl.gather", [],
     &(&1["kern.ostype"]["value"] == "FreeBSD" and &1["hw.ncpu"]["type"] in ["r", "w", "t"])},
    {"configd.actions", ["json"],
     &(length(&1) == 366 and Enum.count(&1, fn row -> row["mode"] == "native" end) == 175)},
    {"configd.lookup", ["interface show interfaces"], &(&1 == "OK")},
    {"template.list", [], &("OPNsense/Monit [2]" in &1)},
    {"template.cleanup", ["OPNsense/Monit"], &(&1["removed"] == false)},
    {"template.reload", ["OPNsense/Dnsmasq"],
     &(&1["content"] == "dnsmasq_enable=\"YES\"\ndnsmasq_skip=\"YES\"\n")}
  ] ++
    for name <-
          ~w(captiveportal.status ipsec.status netflow.aggregate.status radvd.status unbound.status) do
      {name, [], &(&1["status"] in ["stopped", "unknown"])}
    end ++
    for name <-
          ~w(monit.status ids.status netflow.status netflow.collect.status syslog.status dnsmasq.status hostwatch.status kea.status) do
      {name, [], &(&1["status"] == "running")}
    end

registered =
  for a <- actions,
      ActionRegistry.support(a) in [:partial, :native],
      ActionRegistry.lookup(a.name).handler != :interface_extra,
      do: a.name

# Only a disconnected VNET may gather PF data. The later check uses the
# real fixture and this same client after publishing within that VNET.
unpublished =
  for {group, names} <- ReportGroups.groups(),
      group not in ~w(policy unbound traffic capture membership probe),
      name <- names,
      do: name

for name <- unpublished, do: {:error, :unavailable} = Client.invoke(name)
true = Enum.sort(registered) == Enum.sort(unpublished ++ for({n, _, _} <- tl(checks), do: n))

{:ok, %{value: %{"statuses" => scoped}}} =
  Client.invoke("system.status", ["/ui/unbound/general"])

true = map_size(scoped) == 8 and scoped["unboundoverride"] in ~w(ok notice unknown)
{:error, :invalid_parameters} = Client.invoke("system.status", ["dismiss", "firewall"])

results =
  for {name, args, check} <- checks do
    result = if name == "system.overview", do: Client.overview(), else: Client.invoke(name, args)

    tested =
      case result do
        {:error, :unavailable} when name == "firmware.license" ->
          # Packages built without license files have no readable document.
          Path.wildcard("/usr/local/share/licenses/pkg-[0-9]*/*") == []

        {:error, :unavailable} when name == "openssh.query" ->
          not File.regular?("/usr/bin/ssh") and not File.regular?("/usr/local/bin/ssh")

        {:ok, value} ->
          try do
            check.(if name == "system.overview", do: value, else: value.value)
          rescue
            _ -> false
          end

        {:error, reason} ->
          reason
      end

    IO.puts("#{name} -> #{inspect(tested)}")
    tested == true
  end

true = Enum.all?(results)
IO.puts("Verified existing reads and all local-only and catalog-only socket denials")
