defmodule GaoSense.Configd.ActionRegistry do
  @moduledoc """
  Closed inventory shared by the reader, dispatcher and UI. Command text
  is used for matching only. Neither argv nor a module comes from a file.
  """
  @reads [
    {"interface.show.interfaces", :native, :metric,
     "/usr/bin/netstat -i -n -W -b -d --libxo json", ""},
    {"interface.show.memory", :native, :metric, "/usr/bin/netstat -m --libxo json", ""},
    {"system.show.mbuf", :native, :metric, "/usr/bin/netstat -m --libxo json", ""},
    {"system.diag.disk", :native, :system, "/usr/local/opnsense/scripts/system/disk_info.py", ""},
    {"system.show.swapinfo", :native, :system, "/usr/local/opnsense/scripts/system/swapinfo.py",
     ""},
    {"system.show.vmstat_mem", :native, :system, "/usr/bin/vmstat", "-m -z --libxo json"},
    {"system.sysctl.values", :native, :system, "/usr/local/opnsense/scripts/system/sysctl.py",
     "--values %s"},
    {"system.cpu.stream", :native, :system, "/usr/local/opnsense/scripts/system/cpu.py",
     "--interval %s"},
    {"interface.show.protocol", :native, :interface, "/usr/bin/netstat -s --libxo json", ""},
    {"interface.show.traffic", :native, :interface,
     "/usr/local/opnsense/scripts/interfaces/traffic_stats.php", ""},
    {"interface.address", :native, :interface, "/usr/local/sbin/pluginctl -46", "%s"},
    {"interface.list.ifconfig", :native, :interface, "/usr/local/sbin/pluginctl -D", "%s"},
    {"interface.list.stats", :native, :interface, "/usr/local/sbin/pluginctl -I", "%s"},
    {"interface.routes.list", :native, :interface,
     "/usr/local/opnsense/scripts/routes/show_routes.py", "%s"},
    {"interface.list.arp", :native, :interface,
     "/usr/local/opnsense/scripts/interfaces/list_arp.py", "%s %s"},
    {"interface.list.ndp", :native, :interface,
     "/usr/local/opnsense/scripts/interfaces/list_ndp.py", "%s"},
    {"configd.actions", :native, :inventory, "configd.actions", "%s"},
    {"configd.lookup", :native, :inventory, "configd.lookup", "%s"},
    {"template.list", :native, :templates, "template.list", ""},
    {"template.reload", :partial, :templates, "template.reload", "%s"}
  ]

  @services %{
    "monit" => {"monit", ~w(status start stop restart reload)},
    "ids" => {"suricata", ~w(status start stop restart)},
    "netflow" => {"netflow", ~w(status start stop restart)},
    "netflow.collect" => {"flowd", ~w(status start stop restart)},
    "hostwatch" => {"hostwatch", ~w(status start stop restart)},
    "kea" => {"kea", ~w(status start stop restart)},
    "syslog" => {"syslog-ng", ~w(status)},
    "dnsmasq" => {"dnsmasq", ~w(status start stop restart)},
    "unbound" => {"unbound", ~w(start stop restart)}
  }

  # Some upstream definitions delegate to pluginctl. These command strings
  # identify the definition only. The operator uses its own fixed adapters.
  @service_commands %{
    "unbound.start" => "/usr/local/sbin/pluginctl -c unbound_start",
    "unbound.stop" => "/usr/local/sbin/pluginctl -c unbound_stop",
    "unbound.restart" => "/usr/local/sbin/pluginctl -c unbound_start",
    "dnsmasq.start" => "/usr/local/sbin/pluginctl -s dnsmasq start",
    "dnsmasq.restart" => "/usr/local/sbin/pluginctl -s dnsmasq restart",
    "hostwatch.status" => "/usr/local/sbin/pluginctl -s hostwatch status",
    "kea.status" => "/usr/local/sbin/pluginctl -s kea-dhcp status"
  }
  @service_actions (for {topic, {rc, verbs}} <- @services, verb <- verbs do
                      mode = if verb == "status", do: :native, else: :local

                      name = topic <> "." <> verb

                      command =
                        Map.get(
                          @service_commands,
                          name,
                          "/usr/local/etc/rc.d/" <> rc <> " " <> verb
                        )

                      {name, mode, :service, command, ""}
                    end)

  @standard Map.new(@reads ++ @service_actions, fn {name, mode, handler, command, parameters} ->
              type =
                cond do
                  handler in [:inventory, :templates] -> "inline"
                  name == "system.cpu.stream" -> "stream_output"
                  mode == :local -> "script"
                  true -> "script_output"
                end

              extra =
                cond do
                  handler == :service and mode == :native and name != "kea.status" ->
                    %{"errors" => "no"}

                  handler == :service and String.ends_with?(name, ".stop") ->
                    %{"allowed_groups" => "wheel,wwwonly"}

                  name in ["interface.list.arp", "interface.list.ndp"] ->
                    %{"cache_ttl" => "30"}

                  name == "template.reload" ->
                    %{"root_dir" => "/", "config" => "/conf/config.xml"}

                  name == "template.list" ->
                    %{"root_dir" => "/"}

                  true ->
                    %{}
                end

              expected =
                Map.merge(extra, %{
                  "command" => command,
                  "parameters" => parameters,
                  "type" => type
                })

              topic = hd(String.split(name, ".", parts: 2))

              {name,
               %{
                 handler: handler,
                 mode: mode,
                 source: "actions_" <> topic <> ".conf",
                 options: expected
               }}
            end)

  @network [
    {"filter.reload", :local, :gateway,
     %{
       "type" => "script",
       "command" => "/usr/local/etc/rc.filter_configure",
       "parameters" => "%s"
     }},
    {"interface.reconfigure", :local, :gateway,
     %{
       "type" => "script",
       "command" => "/usr/local/etc/rc.configure_interface",
       "parameters" => "%s"
     }},
    {"interface.vlan.configure", :local, :gateway,
     %{
       "type" => "script",
       "command" => "/usr/local/opnsense/scripts/interfaces/reconfigure_vlans.php",
       "parameters" => ""
     }},
    {"interface.routes.configure", :local, :gateway,
     %{"type" => "script", "command" => "/usr/local/etc/rc.routing_configure", "parameters" => ""}},
    {"interface.route.del", :local, :gateway,
     %{
       "type" => "script",
       "command" => "/usr/local/opnsense/scripts/routes/del_route.py",
       "parameters" => "--family %s --destination %s --gateway %s",
       "allowed_groups" => "wheel,wwwonly"
     }}
  ]

  @changes (for {name, program, params} <- [
                  {"filter.add.table", "/sbin/pfctl", "-t %s -T add %s"},
                  {"filter.delete.table", "/usr/local/opnsense/scripts/filter/delete_table.py",
                   "%s %s"}
                ] do
              {name, :local, :gateway,
               %{
                 "type" => "script",
                 "command" => program,
                 "parameters" => params,
                 "allowed_groups" => "wheel,wwwonly"
               }}
            end)

  @additional GaoSense.Configd.OfflineRegistry.definitions() ++
                GaoSense.Configd.OperatorTasksRegistry.definitions() ++
                GaoSense.Configd.ImpactReviewRegistry.definitions() ++
                GaoSense.Configd.TransitionRegistry.definitions() ++
                GaoSense.Configd.InterfaceRegistry.definitions() ++
                GaoSense.Configd.FilterRegistry.definitions() ++
                GaoSense.Configd.InspectionRegistry.definitions() ++
                GaoSense.Configd.ApplianceRegistry.definitions() ++
                GaoSense.Configd.OperatorRegistry.definitions() ++
                GaoSense.Configd.ReportRegistry.definitions() ++
                GaoSense.Configd.ReconcileRegistry.definitions() ++
                GaoSense.Configd.MaintenanceRegistry.definitions() ++
                GaoSense.Configd.ImpactRegistry.definitions() ++
                GaoSense.Configd.ReviewRegistry.definitions() ++
                GaoSense.Configd.PreviewRegistry.definitions() ++ @changes ++ @network
  @definitions Enum.reduce(@additional, @standard, fn {name, mode, handler, options}, acc ->
                 [topic, _] = String.split(name, ".", parts: 2)
                 if Map.has_key?(acc, name), do: raise("Duplicate action #{name}")

                 Map.put(acc, name, %{
                   handler: handler,
                   mode: mode,
                   source: "actions_" <> topic <> ".conf",
                   options: options
                 })
               end)

  # Grant eligibility is shared by the edit listener and the console.
  # Ordinary service discovery never grants mutation authority.
  @extra_web %{
    "cron" => ~w(restart),
    "netflow.aggregate" => ~w(start restart stop),
    "syslog" => ~w(start restart reload)
  }
  @web_services for(
                  {name, {_, verbs}} <- @services,
                  name != "unbound",
                  into: %{},
                  do: {name, verbs -- ["status"]}
                )
                |> Map.merge(@extra_web)
  @grants for {name, verbs} <- @extra_web, verb <- verbs, do: name <> "." <> verb

  def web_services, do: @web_services
  def web_service?(name, verb), do: verb in Map.get(@web_services, name, [])
  def web_grants, do: @grants
  def services, do: @services
  def names, do: Map.keys(@definitions) |> Enum.sort()
  def lookup(name), do: Map.get(@definitions, name)

  # Keep the same distinctions in the coverage report and console.
  # A separate trial can depend on a preview definition. It never executes
  # the preview itself, and matching the definition alone grants no access.
  def local_scope(name) do
    case lookup(name) do
      %{mode: :local, handler: handler} -> local_handler(handler)
      _ -> nil
    end
  end

  defp local_handler(h) when h in [:service, :operator_service, :ssh_service], do: :services
  defp local_handler(h) when h in [:keygen, :transform], do: h
  defp local_handler(:gateway), do: :gateway
  defp local_handler(:network_preview), do: :network

  defp local_handler(h)
       when h in [
              :power_preview,
              :state_preview,
              :impact_review,
              :review,
              :transition,
              :change_impact,
              :package_plan,
              :impact,
              :vpn_plan,
              :storage_plan,
              :access_plan,
              :retention_plan
            ],
       do: :maintenance

  def trial_gate?(name),
    do:
      name in ~w(dns.reload unbound.dnsbl unbound.dnsblquick interface.bridge.configure interface.lagg.configure
    interface.vip.configure radvd.configure interface.newipv6 filter.refresh_aliases
    interface.loopback.configure plugins.configure.dns plugins.configure.dhcp)

  # Only these read handlers have a second reviewed definition in
  # stock 26.7. Compare all other fields exactly, including allowed_groups.
  @release_reads %{
    "kea.list.dhcp_options" => {"cache_ttl", "86400"},
    "kea.list.dhcp_options6" => {"cache_ttl", "86400"},
    "system.sensors" => {"cache_ttl", "86400"},
    "ids.query.alerts" => {"parameters", "--limit %s --offset %s --filter %s --fileid %s"},
    "system.sysctl.gather" => {"ttl", nil},
    "dnsmasq.list.dhcp_options" => {"cache_ttl", "86400"},
    "dnsmasq.list.dhcp_options6" => {"cache_ttl", "86400"},
    "interface.list.assign-opts" => {"cache_ttl", "30"},
    "interface.routes.list" => {"parameters", "%s %s"},
    "system.diag.disk" => {"command", "/bin/df -ahT --libxo json"}
  }

  # The 26.7 route deletion adapter is still restricted to an exact managed
  # IPv4 route. It never delegates the release's two-argument command.
  @route_267 %{
    "type" => "script_output",
    "command" => "/usr/local/opnsense/scripts/routes/del_route.py",
    "parameters" => "--destination %s --gateway %s"
  }
  @legacy_267 %{
    "type" => "script_output",
    "command" => "/usr/local/opnsense/scripts/filter/list_non_mvc_rules.php",
    "parameters" => "",
    "cache_ttl" => "60"
  }

  # A missing group alone never grants permission. These older definitions
  # additionally require a byte-identical stock source file and the existing
  # root CLI, root-published summary or authenticated watchdog operation.
  @legacy_group ~w(
    firmware.poweroff firmware.reboot system.reset_factory_defaults filter.kill.gateway_states filter.kill.states
    ipsec.disconnect unbound.dnsblquick ipsec.saddelete ipsec.spddelete
    system.ha.exec openvpn.kill captiveportal.disconnect
    ipfw.flush netflow.flush syslog.reset system.clear.log
    openssh.stop openvpn.stop wireguard.stop ids.drop.alertlog system.flush.config_history unbound.qstats.reset kea.delete.lease
    captiveportal.stop dnsmasq.stop filter.add.table filter.delete.table
    filter.flush.sources filter.flush.states filter.kill.state filter.kill.table
    hostwatch.stop ids.stop interface.capture.view interface.flush.arp
    interface.remove.arp ipsec.stop kea.stop monit.stop
    netflow.aggregate.stop netflow.collect.stop netflow.stop radvd.stop
    syslog.stop system.diag.activity system.diag.log system.diag.log_live
    system.diag.log_stream unbound.qstats.clients unbound.qstats.details unbound.qstats.query
    unbound.qstats.rolling unbound.qstats.totals unbound.stop zfs.snapshot.activate
    zfs.snapshot.clone zfs.snapshot.create zfs.snapshot.destroy zfs.snapshot.rename
  )

  def match_definition(name, source, fields, stock_267 \\ false) do
    options = fields |> Map.drop(["description", "message"]) |> Map.put_new("parameters", "")

    case lookup(name) do
      %{source: ^source, options: ^options, mode: mode} ->
        mode

      %{source: ^source, mode: :local}
      when name == "interface.route.del" and options == @route_267 ->
        :local

      %{source: ^source, mode: :native, handler: :published}
      when name == "filter.list.non_mvc_rules" and options == @legacy_267 ->
        :native

      %{source: ^source, mode: :local, options: expected}
      when stock_267 and name == "captiveportal.set.session_restrictions" ->
        variant =
          Map.replace!(
            expected,
            "parameters",
            "--zoneid=%s --sessionid=%s --session_timeout=%s --accounting_interval=%s"
          )

        if options == variant, do: :local, else: :catalog

      %{source: ^source, mode: :local, handler: :review}
      when stock_267 and name in ["ids.reload", "ids.update"] ->
        if GaoSense.Configd.ReviewRegistry.stock_267?(name, options), do: :local, else: :catalog

      %{source: ^source, mode: :local, options: expected}
      when stock_267 and name == "wireguard.restart" ->
        if Map.replace!(expected, "parameters", "restart %s") == options,
          do: :local,
          else: :catalog

      %{source: ^source, mode: mode, handler: handler, options: expected}
      when stock_267 and name in @legacy_group and (mode == :local or handler == :published) ->
        if Map.delete(expected, "allowed_groups") == options, do: mode, else: :catalog

      %{source: ^source, options: expected, mode: mode}
      when is_map_key(@release_reads, name) and
             (mode in [:native, :partial] or name in ["system.sensors", "ids.query.alerts"]) ->
        {key, value} = Map.fetch!(@release_reads, name)

        variant =
          if is_nil(value),
            do: Map.delete(expected, key),
            else: Map.replace!(expected, key, value)

        if options == variant, do: mode, else: :catalog

      _ ->
        :catalog
    end
  end

  def support(%{native: true}), do: :native
  def support(%{support: "partial"}), do: :partial
  def support(%{support: "local"}), do: :local
  def support(_), do: :catalog

  def valid?(row) do
    mode = support(row)

    case lookup(row.name) do
      _ when mode == :catalog ->
        true

      %{mode: :local} when mode == :local and row.name == "interface.route.del" ->
        row.type in ["script", "script_output"] and row.parameterized

      %{mode: ^mode, options: opts} ->
        row.type == opts["type"] and
          row.parameterized == String.contains?(opts["parameters"], "%s")

      _ ->
        false
    end
  end
end
