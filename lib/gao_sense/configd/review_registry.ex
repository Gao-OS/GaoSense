defmodule GaoSense.Configd.ReviewRegistry do
  @moduledoc "Exact upstream signatures for local retention and reconciliation reports."

  @scripts "/usr/local/opnsense/scripts/"
  @firmware @scripts <> "firmware/launcher.sh"
  @install @scripts <> "suricata/installRules.py"
  @update "\n" <> @scripts <> "suricata/rule-updater.py &&\n" <> @install <> " &&\n"
  @signal "(pkill -USR2 suricata || true)"

  def definitions do
    [
      entry("firmware.poll", @firmware <> " -r 1500 check", "%s"),
      entry("firmware.auto-update", "/usr/local/etc/rc.firmware -r 1500", "%s"),
      entry("firmware.resync", "/usr/sbin/daemon -f " <> @firmware <> " resync"),
      entry("firmware.sync", "/usr/sbin/daemon -f " <> @firmware <> " sync"),
      entry("firmware.changelog.cron", @firmware, "-u changelog cron"),
      entry("firmware.changelog.fetch", @firmware, "-u changelog fetch"),
      entry("ids.install.rules", @install),
      entry("ids.reload", @install <> " && " <> @signal),
      entry("ids.update", @update <> @signal),
      entry("syslog.archive", @scripts <> "syslog/log_archive"),
      entry("syslog.reset", "/usr/local/sbin/pluginctl -c syslog_reset", "", :restricted),
      entry("system.clear.log", @scripts <> "syslog/clearlog.php", "-m%s -f%s", :restricted),
      entry("netflow.flush", @scripts <> "netflow/flush_all.sh all", "", :restricted),
      entry("ipfw.flush", @scripts <> "shaper/flush_all.sh", "", :restricted),
      entry("system.trust.crl", "/usr/local/sbin/pluginctl -c crl")
    ]
  end

  def stock_267?("ids.reload", %{"command" => cmd} = options),
    do:
      cmd == @install <> " && pkill -USR2 suricata" and
        Map.delete(options, "command") == %{"type" => "script", "parameters" => ""}

  def stock_267?("ids.update", %{"command" => cmd} = options),
    do:
      cmd == @update <> "pkill -USR2 suricata" and
        Map.delete(options, "command") == %{
          "type" => "script",
          "parameters" => "",
          "errors" => "no"
        }

  def stock_267?(_, _), do: false

  defp entry(name, command, parameters \\ "", access \\ :normal) do
    fields = %{"type" => "script", "command" => command, "parameters" => parameters}

    fields =
      if access == :restricted,
        do: Map.put(fields, "allowed_groups", "wheel,wwwonly"),
        else: fields

    {name, :local, :review, fields}
  end
end
