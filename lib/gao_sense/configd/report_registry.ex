defmodule GaoSense.Configd.ReportRegistry do
  @moduledoc "Pinned read-only projections, including restricted variants of reporting actions."
  def definitions do
    [
      {"configd.environment", :partial, :catalog_read,
       %{"command" => "env | sort", "parameters" => "", "type" => "script_output"}},
      {"system.ha.options", :partial, :catalog_read,
       %{
         "command" => "pluginctl -x",
         "parameters" => "",
         "type" => "script_output",
         "cache_ttl" => "60"
       }},
      {"system.trust.ext_sources", :partial, :catalog_read,
       %{
         "command" => "/usr/local/opnsense/scripts/system/cert_fetch_local.py",
         "type" => "script_output",
         "cache_ttl" => "60",
         "parameters" => ""
       }},
      {"syslog.list.applications", :partial, :catalog_read,
       %{
         "command" => "/usr/local/opnsense/scripts/syslog/list_applications.php",
         "parameters" => "",
         "type" => "script_output",
         "cache_ttl" => "20"
       }},
      {"ids.list.installablerulesets", :native, :catalog_read,
       %{
         "command" => "/usr/local/opnsense/scripts/suricata/listInstallableRulesets.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"interface.show.top", :partial, :interface_extra,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/traffic_top.py",
         "parameters" => "--interfaces %s",
         "type" => "script_output"
       }},
      {"captiveportal.fetch_template", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/captiveportal/fetch_template.py",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"captiveportal.list_clients", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/captiveportal/listClients.py",
         "parameters" => "-z %s",
         "type" => "script_output"
       }},
      {"firmware.running", :native, :observation,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/running.sh",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"firmware.health", :native, :observation,
       %{
         "command" =>
           "/usr/sbin/daemon -f /usr/local/opnsense/scripts/firmware/launcher.sh health",
         "parameters" => "",
         "type" => "script"
       }},
      {"ids.list.rules", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/suricata/listRuleMetadata.py",
         "parameters" => "--mode rules",
         "type" => "script_output"
       }},
      {"ids.list.rulemetadata", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/suricata/listRuleMetadata.py",
         "parameters" => "--mode properties",
         "type" => "script_output"
       }},
      {"ids.query.rules", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/suricata/queryInstalledRules.py",
         "parameters" => "--limit %s --offset %s --filter %s --sort_by %s",
         "type" => "script_output"
       }},
      {"interface.capture.view", :local, :report,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/capture.py",
         "parameters" => "--job %s --detail %s view",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"ipsec.list.sad", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/list_sad.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"ipsec.get.swanctl", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/get_swanctl.py",
         "parameters" => "",
         "type" => "script_output"
       }},
      {"monit.fetch", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/monit/status.php",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"netflow.aggregate.metadata", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/netflow/flowd_aggregate_metadata.py",
         "parameters" => "%s",
         "type" => "script_output"
       }},
      {"netflow.aggregate.fetch", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/netflow/get_timeseries.py",
         "parameters" =>
           "--provider %s --start_time %s --end_time %s --resolution %s --key_fields %s --sample %s",
         "type" => "script_output"
       }},
      {"netflow.aggregate.top", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/netflow/get_top_usage.py",
         "parameters" =>
           "--provider %s --start_time %s --end_time %s --key_fields %s --value_field %s --filter %s --max_hits %s",
         "type" => "script_output"
       }},
      {"netflow.aggregate.export", :native, :passive,
       %{
         "command" => "/usr/local/opnsense/scripts/netflow/export_details.py",
         "parameters" => "--provider %s --start_time %s --end_time %s --resolution %s",
         "type" => "script_output"
       }},
      {"openvpn.connections", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/openvpn/ovpn_status.py",
         "parameters" => "--option %s",
         "type" => "script_output"
       }},
      {"unbound.qstats.clients", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/unbound/stats.py rolling",
         "parameters" => "--interval %s --timeperiod %s --clients",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"unbound.qstats.details", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/unbound/stats.py details",
         "parameters" => "--limit %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"unbound.qstats.query", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/unbound/stats.py details",
         "parameters" => "--client %s --start %s --end %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"unbound.qstats.rolling", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/unbound/stats.py rolling",
         "parameters" => "--interval %s --timeperiod %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"unbound.qstats.totals", :native, :published,
       %{
         "command" => "/usr/local/opnsense/scripts/unbound/stats.py totals",
         "parameters" => "--max %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }}
    ]
  end
end
