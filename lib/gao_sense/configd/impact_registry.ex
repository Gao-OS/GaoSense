defmodule GaoSense.Configd.ImpactRegistry do
  @moduledoc "Pinned signatures for local change impact reports. No mutation is authorized."

  def definitions do
    [
      {"dns.reload", :local, :change_impact,
       %{
         "command" => "/usr/local/sbin/pluginctl -c dns_reload",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"filter.refresh_aliases", :local, :change_impact,
       %{
         "command" =>
           "/usr/local/bin/flock -n -E 0 -o /tmp/filter_update_tables.lock /usr/local/opnsense/scripts/filter/update_tables.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"filter.schedule.bogons", :local, :change_impact,
       %{
         "command" => "daemon -f /usr/local/opnsense/scripts/firmware/launcher.sh -ur 900 bogons",
         "parameters" => "",
         "type" => "script"
       }},
      {"filter.update.bogons", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh -u bogons",
         "parameters" => "",
         "type" => "script"
       }},
      {"filter.update.geoip", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/filter/download_geoip.py",
         "parameters" => "",
         "type" => "script"
       }},
      {"interface.apply", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/apply_pending_if_changes.php",
         "parameters" => "",
         "type" => "script"
       }},
      {"interface.capture.start", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/capture.py",
         "parameters" => "--job %s start",
         "type" => "script_output"
       }},
      {"interface.capture.stop", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/capture.py",
         "parameters" => "--job %s stop",
         "type" => "script_output"
       }},
      {"interface.linkup.start", :local, :change_impact,
       %{"command" => "/usr/local/etc/rc.linkup", "parameters" => "start %s", "type" => "script"}},
      {"interface.linkup.stop", :local, :change_impact,
       %{"command" => "/usr/local/etc/rc.linkup", "parameters" => "stop %s", "type" => "script"}},
      {"interface.newip", :local, :change_impact,
       %{"command" => "/usr/local/etc/rc.newwanip", "parameters" => "%s %s", "type" => "script"}},
      {"interface.newipv6", :local, :change_impact,
       %{"command" => "/usr/local/etc/rc.newwanipv6", "parameters" => "%s %s", "type" => "script"}},
      {"interface.ping.start", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/ping.py",
         "parameters" => "--job %s start",
         "type" => "script_output"
       }},
      {"interface.ping.stop", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/ping.py",
         "parameters" => "--job %s stop",
         "type" => "script_output"
       }},
      {"ipfw.reload", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/shaper/start.sh ipfw",
         "parameters" => "",
         "type" => "script"
       }},
      {"netflow.aggregate.repair", :local, :change_impact,
       %{
         "command" =>
           "/usr/local/opnsense/scripts/netflow/flowd_aggregate.py --repair && /usr/local/etc/rc.d/flowd_aggregate start && sleep 1",
         "parameters" => "",
         "type" => "script"
       }},
      {"shaper.reload", :local, :change_impact,
       %{
         "command" => "/usr/local/opnsense/scripts/shaper/start.sh dnctl",
         "parameters" => "",
         "type" => "script"
       }},
      {"system.trust.configure", :local, :change_impact,
       %{
         "command" => "/usr/local/sbin/pluginctl -c trust_reload",
         "parameters" => "",
         "type" => "script"
       }},
      {"system.trust.download_crls", :local, :change_impact,
       %{
         "command" =>
           "/usr/local/opnsense/scripts/system/crl_fetch.py || /usr/local/opnsense/scripts/system/certctl.py rehash",
         "parameters" => "",
         "type" => "script"
       }},
      {"unbound.dnsbl", :local, :change_impact,
       %{
         "command" =>
           "/usr/local/opnsense/scripts/unbound/blocklists.py update && [ -f /var/unbound/data/dnsbl_format_warning ] && /usr/local/sbin/pluginctl -c unbound_start || true",
         "parameters" => "",
         "type" => "script"
       }}
    ]
  end
end
