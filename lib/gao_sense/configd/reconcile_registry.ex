defmodule GaoSense.Configd.ReconcileRegistry do
  @moduledoc """
  Root-only service verbs and read-only network previews. Upstream command
  text is an identity check only, including the compound shell expressions.
  """
  @local %{
    "captiveportal" => {"captiveportal", ~w(start restart stop)},
    "netflow.aggregate" => {"flowd_aggregate", ~w(start restart stop)},
    "radvd" => {"radvd", ~w(start restart stop)},
    "syslog" => {"syslog-ng", ~w(start restart stop reload)}
  }
  @scripts "/usr/local/opnsense/scripts/interfaces/reconfigure_"
  @plugin "/usr/local/sbin/pluginctl -c "
  @models [
    {"dhcrelay.configure", @plugin <> "dhcrelay", "%s"},
    {"interface.bridge.configure", @scripts <> "bridges.php", ""},
    {"interface.gif.configure", @scripts <> "gifs.php", ""},
    {"interface.gre.configure", @scripts <> "gres.php", ""},
    {"interface.lagg.configure", @scripts <> "laggs.php", ""},
    {"interface.loopback.configure", @plugin <> "loopback", ""},
    {"interface.monitor.configure", @plugin <> "monitor", ""},
    {"interface.neighbor.configure", @scripts <> "neighbors.php", ""},
    {"interface.pfsync.configure", @plugin <> "pfsync", ""},
    {"interface.settings.configure", @plugin <> "networking_reload", ""},
    {"interface.tap.configure", @plugin <> "tap", ""},
    {"interface.vip.configure", @scripts <> "vips.php", ""},
    {"interface.vxlan.configure", @plugin <> "vxlan", ""},
    {"interface.wlan.configure", @scripts <> "wlan.php", ""},
    {"radvd.configure", @plugin <> "radvd", ""}
  ]

  def local_services, do: @local

  def definitions do
    services =
      for {name, {_, verbs}} <- @local, verb <- verbs do
        fields = %{"type" => "script", "command" => command(name, verb), "parameters" => ""}

        pinned =
          if verb == "stop", do: Map.put(fields, "allowed_groups", "wheel,wwwonly"), else: fields

        {name <> "." <> verb, :local, :operator_service, pinned}
      end

    previews =
      for {name, command, params} <- @models do
        {name, :local, :network_preview,
         %{"type" => "script", "command" => command, "parameters" => params}}
      end

    services ++
      previews ++
      [
        {"unbound.domain.test", :native, :published,
         %{
           "command" => "/usr/local/opnsense/scripts/unbound-dnsbl/dnsbl_match.py",
           "parameters" => "--domain %s --src %s",
           "type" => "script_output"
         }},
        {"template.cleanup", :partial, :templates,
         %{
           "command" => "template.cleanup",
           "parameters" => "%s",
           "type" => "inline",
           "root_dir" => "/"
         }}
      ]
  end

  defp command("captiveportal", "stop"), do: "/usr/local/etc/rc.d/captiveportal onestop"
  defp command("captiveportal", verb), do: "/usr/local/etc/rc.d/captiveportal " <> verb
  defp command("netflow.aggregate", "stop"), do: "/usr/local/etc/rc.d/flowd_aggregate stop"

  defp command("netflow.aggregate", verb),
    do: "/usr/local/etc/rc.d/flowd_aggregate " <> verb <> " && sleep 1"

  defp command("radvd", verb), do: "/usr/local/sbin/pluginctl -s radvd " <> verb
  defp command("syslog", "stop"), do: "/usr/local/etc/rc.d/syslog-ng stop"
  defp command("syslog", _), do: "/usr/local/sbin/pluginctl -s syslog-ng restart"
end
