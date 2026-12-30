defmodule GaoSense.Configd.ImpactReviewRegistry do
  @moduledoc "Signatures of local, read-only change reviews. No imported command is ever executed."
  def definitions,
    do: [
      {"auth.ldap.cleanup", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/auth/ldap_sync_cleanup.php",
         "parameters" => "",
         "type" => "script"
       }},
      {"captiveportal.allow", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/captiveportal/allow.py",
         "parameters" => "--zoneid=%s --username=%s --ip_address=%s --authenticated_via=%s",
         "type" => "script_output"
       }},
      {"captiveportal.disconnect", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/captiveportal/disconnect.py",
         "parameters" => "%s %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"captiveportal.set.session_restrictions", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/captiveportal/set_session_restrictions.py",
         "parameters" =>
           "--zoneid=%s --sessionid=%s --session_timeout=%s --idle_timeout=%s --accounting_interval=%s",
         "type" => "script_output"
       }},
      {"interface.legacy.apply", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/apply_legacy_if_changes.php",
         "parameters" => "",
         "type" => "script"
       }},
      {"interface.ppp.configure", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/reconfigure_ppp.php",
         "parameters" => "%s",
         "type" => "script"
       }},
      {"ipsec.saddelete", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/saddelete.py",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"ipsec.spddelete", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/ipsec/spddelete.py",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"openvpn.kill", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/openvpn/kill_session.py",
         "parameters" => "%s %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"plugins.configure.dhcp", :local, :impact_review,
       %{"command" => "/usr/local/sbin/pluginctl -c dhcp", "parameters" => "", "type" => "script"}},
      {"plugins.configure.dns", :local, :impact_review,
       %{"command" => "/usr/local/sbin/pluginctl -c dns", "parameters" => "", "type" => "script"}},
      {"system.dismiss.status", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/system/status.php dismiss",
         "parameters" => "%s",
         "type" => "script"
       }},
      {"system.event.config_changed", :local, :impact_review,
       %{
         "parameters" => "",
         "command" => "/usr/local/opnsense/scripts/system/trigger_config_changed_events.py",
         "type" => "script"
       }},
      {"system.ha.exec", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/system/ha_xmlrpc_exec.php",
         "parameters" => "%s %s %s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"system.remote.backup", :local, :impact_review,
       %{
         "command" => "/usr/local/opnsense/scripts/system/remote_backup.php",
         "parameters" => "%s",
         "type" => "script"
       }}
    ]
end
