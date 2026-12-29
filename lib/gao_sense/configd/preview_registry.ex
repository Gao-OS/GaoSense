defmodule GaoSense.Configd.PreviewRegistry do
  @moduledoc "Root-only impact previews. The upstream command text is never used as executable code."

  def definitions do
    [
      {"auth.add.user", :local, :access_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/auth/add_user.php -u",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"auth.sync.user", :local, :access_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/auth/sync_user.php -u",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"auth.sync.group", :local, :access_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/auth/sync_group.php -g",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"auth.user.changed", :local, :access_plan,
       %{
         "command" => "/usr/local/sbin/pluginctl -c user_changed",
         "parameters" => "%s",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"openssh.start", :local, :access_plan,
       %{"command" => "/usr/local/etc/rc.sshd", "parameters" => "", "type" => "script"}},
      {"openssh.stop", :local, :access_plan,
       %{
         "command" => "/bin/pkill -TERM sshd",
         "parameters" => "",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"openssh.restart", :local, :access_plan,
       %{"command" => "/usr/local/etc/rc.sshd", "parameters" => "", "type" => "script"}},
      {"openvpn.start", :local, :vpn_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/openvpn/ovpn_service_control.php",
         "parameters" => "start %s",
         "type" => "script"
       }},
      {"openvpn.stop", :local, :vpn_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/openvpn/ovpn_service_control.php",
         "parameters" => "stop %s",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"openvpn.restart", :local, :vpn_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/openvpn/ovpn_service_control.php",
         "parameters" => "restart %s",
         "type" => "script"
       }},
      {"wireguard.start", :local, :vpn_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/wireguard/wg-service-control.php",
         "parameters" => "start %s",
         "type" => "script"
       }},
      {"wireguard.stop", :local, :vpn_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/wireguard/wg-service-control.php",
         "parameters" => "stop %s",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"wireguard.restart", :local, :vpn_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/wireguard/wg-service-control.php",
         "parameters" => "-a restart %s",
         "type" => "script"
       }},
      {"health.flush", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/health/flush_rrd.py",
         "parameters" => "%s",
         "type" => "script"
       }},
      {"ids.drop.alertlog", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/suricata/dropAlertLog.py",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"interface.capture.remove", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/capture.py",
         "parameters" => "--job %s remove",
         "type" => "script_output"
       }},
      {"interface.capture.archive", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/capture.py",
         "parameters" => "--job %s archive",
         "type" => "script_output"
       }},
      {"interface.ping.remove", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/interfaces/ping.py",
         "parameters" => "--job %s remove",
         "type" => "script_output"
       }},
      {"firmware.changelog.remove", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/firmware/launcher.sh",
         "parameters" => "-u changelog remove",
         "type" => "script"
       }},
      {"firmware.log.clear", :local, :retention_plan,
       %{
         "command" => "/usr/local/sbin/opnsense-update -es",
         "parameters" => "",
         "type" => "script"
       }},
      {"firmware.flush", :local, :retention_plan,
       %{"command" => "rm -f /tmp/pkg_upgrade.json", "parameters" => "", "type" => "script"}},
      {"firmware.cleanup", :local, :retention_plan,
       %{
         "command" =>
           "/usr/sbin/daemon -f /usr/local/opnsense/scripts/firmware/launcher.sh cleanup",
         "parameters" => "",
         "type" => "script"
       }},
      {"system.flush.config_history", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/system/flush_config_history",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly",
         "parameters" => ""
       }},
      {"unbound.qstats.reset", :local, :retention_plan,
       %{
         "command" => "/bin/rm -f /var/unbound/data/unbound.duckdb; configctl unbound restart",
         "errors" => "no",
         "parameters" => "",
         "type" => "script",
         "allowed_groups" => "wheel,wwwonly"
       }},
      {"kea.delete.lease", :local, :retention_plan,
       %{
         "command" => "/usr/local/opnsense/scripts/kea/del_kea_leases.py",
         "parameters" => "%s",
         "type" => "script_output",
         "allowed_groups" => "wheel,wwwonly"
       }}
    ]
  end
end
