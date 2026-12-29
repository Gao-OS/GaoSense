defmodule GaoSense.Configd.MaintenanceRegistry do
  @moduledoc """
  Local operators only. The command strings below identify imported definitions,
  never programs to execute. Only the service verbs can change runtime state.
  """

  @firmware "/usr/sbin/daemon -f /usr/local/opnsense/scripts/firmware/launcher.sh "
  @launcher "/usr/local/opnsense/scripts/firmware/launcher.sh "
  @be "/usr/local/opnsense/scripts/system/bectl.py"
  @group %{"allowed_groups" => "wheel,wwwonly"}
  @ipsec "/usr/local/sbin/pluginctl -c ipsec"
  @stop "/usr/local/etc/rc.d/strongswan onestop"

  def local_services do
    %{"ipsec" => {"strongswan", ~w(start stop restart reload)}, "cron" => {"cron", ~w(restart)}}
  end

  def definitions do
    firmware =
      for op <- ~w(update upgrade install remove reinstall lock unlock connection) do
        args = if op in ~w(upgrade connection), do: "", else: "%s"
        entry("firmware." <> op, :package_plan, @firmware <> op, args)
      end

    zfs =
      for op <- ~w(activate clone create destroy rename) do
        source = if op in ~w(clone rename), do: " --from-source=''%s", else: ""

        entry(
          "zfs.snapshot." <> op,
          :storage_plan,
          @be,
          op <> source <> " --beName=''%s",
          "script_output",
          @group
        )
      end

    firmware ++
      zfs ++
      [
        entry("cron.restart", :operator_service, "/usr/local/sbin/pluginctl -s cron restart", ""),
        entry("ipsec.start", :operator_service, @ipsec, ""),
        entry("ipsec.restart", :operator_service, @stop <> "; " <> @ipsec, ""),
        entry("ipsec.reload", :operator_service, @ipsec, ""),
        entry("ipsec.stop", :operator_service, @stop, "", "script", @group),
        entry("firmware.check", :package_plan, "daemon -f " <> @launcher <> "check", "%s"),
        entry("firmware.probe", :package_plan, @launcher <> "check", "%s"),
        entry("zfs.scrub", :storage_plan, "/usr/sbin/daemon -f /sbin/zpool scrub", "%s"),
        entry("zfs.trim", :storage_plan, "/usr/sbin/daemon -f /sbin/zpool trim", "%s"),
        entry(
          "filter.flush.sources",
          :impact,
          "/sbin/pfctl",
          "-F Sources",
          "script_output",
          @group
        ),
        entry("filter.flush.states", :impact, "/sbin/pfctl", "-F state", "script_output", @group),
        entry(
          "filter.kill.table",
          :impact,
          "/usr/local/opnsense/scripts/filter/kill_table.py",
          "%s",
          "script",
          @group
        ),
        entry(
          "filter.kill.state",
          :impact,
          "/sbin/pfctl",
          "-k id -k %s/%s 2>&1",
          "script_output",
          Map.put(@group, "errors", "no")
        ),
        entry("interface.flush.arp", :impact, "arp -da", "", "script_output", @group),
        entry(
          "interface.remove.arp",
          :impact,
          "/usr/sbin/arp -d",
          "%s 2> /dev/null",
          "script",
          Map.put(@group, "errors", "no")
        ),
        entry(
          "openvpn.configure",
          :vpn_plan,
          "/usr/local/sbin/pluginctl -c crl; /usr/local/opnsense/scripts/openvpn/ovpn_service_control.php",
          "-a configure"
        ),
        entry(
          "wireguard.configure",
          :vpn_plan,
          "/usr/local/opnsense/scripts/wireguard/wg-service-control.php",
          "-a configure %s"
        )
      ]
  end

  defp entry(name, handler, command, params, type \\ "script", extra \\ %{}) do
    opts = %{"command" => command, "type" => type, "parameters" => params}

    if name in ~w(firmware.connection firmware.check firmware.probe) do
      {name, :native, :firmware_cache, Map.merge(opts, extra)}
    else
      {name, :local, handler, Map.merge(opts, extra)}
    end
  end
end
