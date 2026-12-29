defmodule GaoSense.Configd.TransitionRegistry do
  @moduledoc false
  def definitions,
    do: [
      {"interface.carp", :local, :transition,
       %{
         "command" => "/usr/local/etc/rc.syshook carp",
         "parameters" => "%s %s",
         "type" => "script"
       }},
      {"interface.carp_set_status", :local, :transition,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/carp_set_status.php",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"interface.update.carp.service_status", :local, :transition,
       %{
         "command" => "/usr/local/sbin/carp_service_status",
         "parameters" => "",
         "type" => "script"
       }},
      {"interface.invoke.registration", :local, :transition,
       %{"command" => "/usr/local/sbin/pluginctl -i", "parameters" => "", "type" => "script"}},
      {"interface.routes.alarm", :local, :transition,
       %{
         "command" =>
           "/usr/local/bin/flock -n -E 0 -o /tmp/filter_reload_gateway.lock /usr/local/etc/rc.routing_configure alarm",
         "parameters" => "%s",
         "type" => "script"
       }},
      {"filter.sync", :local, :transition,
       %{
         "command" => "/usr/local/etc/rc.filter_synchronize",
         "parameters" => "",
         "type" => "script"
       }},
      {"system.ha_reconfigure_backup", :local, :transition,
       %{
         "command" =>
           "/usr/local/bin/flock -n -E 0 -o /tmp/ha_reconfigure_backup.lock /usr/local/etc/rc.filter_synchronize pre_check_master restart_services",
         "parameters" => "",
         "type" => "script"
       }},
      {"firmware.configure", :local, :transition,
       %{
         "command" => "/usr/local/etc/rc.configure_firmware",
         "parameters" => "",
         "type" => "script"
       }},
      {"firmware.reload", :local, :transition,
       %{
         "command" => "/usr/local/sbin/pluginctl -c firmware_reload",
         "parameters" => "",
         "type" => "script"
       }},
      {"ipsec.connect", :local, :transition,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/connect.py",
         "parameters" => "%s",
         "type" => "script"
       }},
      {"ipsec.disconnect", :local, :transition,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/disconnect.py",
         "parameters" => "%s",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"webgui.restart", :local, :transition,
       %{
         "command" => "/usr/local/etc/rc.restart_webgui",
         "parameters" => "%s",
         "type" => "script"
       }},
      {"unbound.cache", :local, :transition,
       %{
         "command" => "/usr/local/opnsense/scripts/unbound/cache.sh",
         "parameters" => "%s",
         "type" => "script"
       }},
      {"unbound.dnsblquick", :local, :transition,
       %{
         "command" => "/usr/local/opnsense/scripts/unbound/blocklists.py modify",
         "parameters" => "--uuid %s --domain %s --action %s",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"wireguard.renew", :local, :transition,
       %{
         "command" => "/usr/local/opnsense/scripts/wireguard/reresolve-dns.py",
         "parameters" => "",
         "type" => "script"
       }}
    ]
end
