defmodule GaoSense.Configd.InspectionRegistry do
  @moduledoc "Exact upstream definitions for passive lookups and local operator diagnostics."

  @scripts "/usr/local/opnsense/scripts/"
  @dnsmasq @scripts <> "dnsmasq/dnsmasq_dhcp_options.py "
  @lookups [
    {"filter.list.diverts", :native, @scripts <> "filter/list_divert_sockets.php", "%s", "300"},
    {"filter.geoip.stats", :partial, "cat /usr/local/share/GeoIP/alias.stats", "",
     :ignore_errors},
    {"dnsmasq.list.dhcp_options", :native, @dnsmasq <> "dhcp", "", "-1"},
    {"dnsmasq.list.dhcp_options6", :native, @dnsmasq <> "dhcp6", "", "-1"},
    {"interface.list.macdb", :partial, @scripts <> "interfaces/list_macdb.py", "", nil},
    {"interface.capture.macinfo", :native, @scripts <> "interfaces/macinfo.py", "%s", nil}
  ]

  @inspections [
    {"filter.list.osfp", "filter/list_osfp.py", "%s", nil},
    {"filter.list.legacy_rules", "filter/list_legacy_rules.php", "", nil},
    {"filter.list.legacy_outbound_nat", "filter/list_legacy_outbound_nat.php", "", nil},
    {"filter.list.automatic_source_nat", "filter/list_non_mvc_rules.php", "source_nat", nil},
    {"filter.list.automatic_destination_nat", "filter/list_non_mvc_rules.php", "destination_nat",
     nil},
    {"filter.list.non_mvc_rules", "filter/list_non_mvc_rules.php", "filter", nil},
    {"interface.gateways.list", "routes/gateways.php", "%s", "20"},
    {"dnsmasq.list.leases", "dnsmasq/get_dnsmasq_leases.py", "", nil},
    {"unbound.dumpcache", "unbound/wrapper.py -c", "", nil},
    {"unbound.dumpinfra", "unbound/wrapper.py -i", "", nil},
    {"unbound.stats", "unbound/wrapper.py -s", "", nil},
    {"unbound.listinsecure", "unbound/wrapper.py -I", "", nil},
    {"unbound.listlocalzones", "unbound/wrapper.py -l", "", nil},
    {"unbound.listlocaldata", "unbound/wrapper.py -d", "", nil},
    {"unbound.check", "unbound/check.sh", "", nil}
  ]

  def definitions do
    reads =
      for {name, mode, cmd, args, extra} <- @lookups,
          do: {name, mode, :lookup, options(cmd, args, extra)}

    inspections =
      for {name, script, args, extra} <- @inspections do
        fields = options(@scripts <> script, args, extra)

        cond do
          name in ~w(dnsmasq.list.leases filter.list.automatic_source_nat filter.list.automatic_destination_nat) ->
            {name, :native, :passive, fields}

          name in ~w(filter.list.osfp filter.list.non_mvc_rules) ->
            {name, :local, :filter, fields}

          true ->
            {name, :native, :published, fields}
        end
      end

    status =
      {"unbound.status", :native, :observation,
       options("/usr/local/sbin/pluginctl -s unbound status", "", nil)}

    [status | reads ++ inspections]
  end

  defp options(command, params, extra) do
    fields = %{"command" => command, "parameters" => params, "type" => "script_output"}

    case extra do
      nil -> fields
      :ignore_errors -> Map.put(fields, "errors", "no")
      ttl -> Map.put(fields, "cache_ttl", ttl)
    end
  end
end
