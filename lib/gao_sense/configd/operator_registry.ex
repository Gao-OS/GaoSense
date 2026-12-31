defmodule GaoSense.Configd.OperatorRegistry do
  @moduledoc "Read signatures only. Imported commands and parameters are never executed."
  def definitions do
    [
      {"auth.list.groups", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/auth/list_group_members.php",
         "parameters" => "",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"captiveportal.status", :native, :observation,
       %{
         "command" => "/usr/local/sbin/pluginctl -s captiveportal status",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"filter.read.log", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/filter/read_log.py",
         "parameters" => "--limit %s --digest %s",
         "type" => "script_output"
       }},
      {"filter.stream.log", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/filter/read_log.py --stream",
         "parameters" => "",
         "type" => "stream_output"
       }},
      {"firmware.changelog.current", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/latest.php now",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.changelog.date", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/changelog-date.php",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"firmware.changelog.html", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh",
         "parameters" => "-u changelog html %s",
         "type" => "script_output"
       }},
      {"firmware.changelog.latest", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/latest.php",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.changelog.list", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh",
         "parameters" => "-u changelog list",
         "type" => "script_output"
       }},
      {"firmware.changelog.text", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh",
         "parameters" => "-u changelog text %s",
         "type" => "script_output"
       }},
      {"firmware.details", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh -u details",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"firmware.license", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/license.sh",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"firmware.log.show", :native, :observation,
       %{
         "command" => "/usr/local/sbin/opnsense-update -G",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.plugin", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/plugin.sh",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"firmware.product", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/product.php",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.remote", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh -u query remote",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.status", :native, :observation,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/read.sh",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.tiers", :native, :firmware_public,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh -u query tiers",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"health.fetch", :native, :observation,
       %{
         "command" => "/usr/local/opnsense/scripts/health/fetchData.py",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"health.list", :native, :system_public,
       %{
         "command" => "/usr/local/opnsense/scripts/health/listReports.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ids.list.alertlogs", :native, :observation,
       %{
         "command" => "/usr/local/opnsense/scripts/suricata/listAlertLogs.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ids.query.alerts", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/suricata/queryAlertLog.py",
         "parameters" => "--limit %s --offset %s --filter=%s --fileid %s",
         "type" => "script_output"
       }},
      {"interface.capture.list", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/capture.py list",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"interface.gateways.status", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/routes/gateway_status.php",
         "type" => "script_output",
         "parameters" => ""
       }},
      {"interface.ping.list", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/ping.py list",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"interface.ping.view", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/ping.py",
         "parameters" => "--job %s --detail %s view",
         "type" => "script_output"
       }},
      {"ipsec.list.leases", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/list_leases.py --leases",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ipsec.list.legacy_vti", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/get_legacy_vti.php",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ipsec.list.pools", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/list_leases.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ipsec.list.spd", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/list_spd.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ipsec.list.status", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/list_status.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"monit.check", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/monit/setup.sh; /usr/local/bin/monit -t 2>&1",
         "errors" => "no",
         "type" => "script_output",
         "parameters" => ""
       }},
      {"netflow.cache.stats", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/netflow/flowctl_stats.py",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"openssh.query", :native, :lookup,
       %{
         "command" => "/usr/local/opnsense/scripts/openssh/ssh_query.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"shaper.stats", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/shaper/dummynet_stats.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"system.diag.log", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/syslog/queryLog.py",
         "parameters" =>
           "--limit %s --offset %s --filter %s  --module %s --filename %s --severity %s --valid_from %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"system.diag.log_live", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/syslog/streamLog.py",
         "parameters" => "--offset %s --filter %s  --module %s --filename %s --severity %s",
         "type" => "stream_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"system.diag.log_stream", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/syslog/queryLog.py",
         "parameters" =>
           "--limit %s --offset %s --filter %s  --module %s --filename %s --severity %s --valid_from %s --output text",
         "type" => "stream_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"system.status", :native, :system,
       %{
         "command" => "/usr/local/opnsense/scripts/system/status.php",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"system.sysctl.defaults", :native, :system,
       %{
         "command" => "/usr/local/opnsense/scripts/system/sysctl_defaults.php",
         "type" => "script_output",
         "cache_ttl" => "300",
         "parameters" => ""
       }},
      {"wireguard.showconf", :native, :published,
       %{"command" => "/usr/bin/wg show all", "parameters" => "", "type" => "script_output"}}
    ]
  end
end
