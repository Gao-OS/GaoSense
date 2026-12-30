defmodule GaoSense.Configd.ApplianceRegistry do
  @moduledoc "Reviewed read-only action signatures. Command strings never form an argument vector."

  def definitions do
    [
      {"kea.list.dhcp_options", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/kea/kea_dhcp_options.py dhcp",
         "parameters" => "",
         "type" => "script_output",
         "cache_ttl" => "-1"
       }},
      {"kea.list.dhcp_options6", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/kea/kea_dhcp_options.py dhcp6",
         "parameters" => "",
         "type" => "script_output",
         "cache_ttl" => "-1"
       }},
      {"kea.list.leases4", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/kea/get_kea_leases.py",
         "parameters" => "--proto inet",
         "type" => "script_output"
       }},
      {"kea.list.leases6", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/kea/get_kea_leases.py",
         "parameters" => "--proto inet6",
         "type" => "script_output"
       }},
      {"dns.query", :local, :filter,
       %{
         "command" => "/usr/local/opnsense/scripts/system/query_dns.py",
         "parameters" => "--server %s %s",
         "type" => "script_output"
       }},
      {"hostwatch.dump", :partial, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/list_hosts.py -n",
         "parameters" => "",
         "type" => "script_output",
         "errors" => "no",
         "cache_ttl" => "30"
       }},
      {"hostwatch.dump_full", :partial, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/list_hosts.py -v -n",
         "parameters" => "",
         "type" => "script_output",
         "errors" => "no"
       }},
      {"system.openssl.version", :native, :lookup,
       %{
         "command" => "/usr/local/bin/openssl version | cut -f -2 -d ' '",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"system.ssl.ciphers", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/system/ssl_ciphers.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"system.ssl.ciphers-keyval", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/system/ssl_ciphers.py",
         "parameters" => "--filter %s --format key_value",
         "type" => "script_output"
       }},
      {"system.tls.groups", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/system/tls_groups.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"system.list.shells", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/system/list_shells.py",
         "parameters" => "",
         "type" => "script_output",
         "cache_ttl" => "300"
       }},
      {"system.list.locales", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/system/get_locales.php",
         "parameters" => "",
         "type" => "script_output",
         "cache_ttl" => "300"
       }},
      {"system.list.timezones", :partial, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/system/get_timezones.php",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"system.list.nameservers", :native, :system_public,
       %{
         "command" => "/usr/local/opnsense/scripts/system/nameservers.php",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"system.diag.activity", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/system/activity.py",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"system.sensors", :native, :system_public,
       %{
         "command" =>
           "sysctl -aF | awk -F \": \" '$2 ~ \"^IK\" { print $1 }' | grep -v -e \"\\._\" -e \"\\.ctt\" -e \"\\.[pt][m012]\" -e \"\\.tjmax\" | sort",
         "parameters" => "",
         "type" => "script_output",
         "cache_ttl" => "-1"
       }},
      {"system.sysctl.gather", :partial, :system,
       %{
         "command" => "/usr/local/opnsense/scripts/system/sysctl.py",
         "parameters" => "--gather",
         "type" => "script_output",
         "ttl" => "-1"
       }},
      {"syslog.stats", :native, :published,
       %{
         "command" => "/usr/local/sbin/syslog-ng-ctl stats",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"zfs.snapshot.list", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/system/bectl.py",
         "parameters" => "list",
         "type" => "script_output"
       }},
      {"zfs.snapshot.supported", :native, :system_public,
       %{
         "command" => "/usr/local/opnsense/scripts/system/bectl.py",
         "parameters" => "is_supported",
         "type" => "script_output"
       }},
      {"wireguard.show", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/wireguard/wg_show.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"wireguard.showhandshake", :native, :published,
       %{
         "command" => "/usr/bin/wg show all latest-handshakes",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ntpd.status", :native, :observation,
       %{
         "command" => "/usr/local/opnsense/scripts/ntpd/ntpd_status.php",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"netflow.aggregate.status", :native, :observation,
       %{
         "command" => "/usr/local/etc/rc.d/flowd_aggregate status",
         "parameters" => "",
         "type" => "script_output",
         "errors" => "no"
       }},
      {"ipsec.status", :native, :observation,
       %{
         "command" => "/usr/local/sbin/pluginctl -s strongswan status",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"radvd.status", :native, :observation,
       %{
         "command" => "/usr/local/sbin/pluginctl -s radvd status",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.local", :native, :observation,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh -u query local",
         "parameters" => "",
         "type" => "script_output"
       }}
    ]
  end
end
