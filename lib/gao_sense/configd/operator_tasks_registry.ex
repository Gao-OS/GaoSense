defmodule GaoSense.Configd.OperatorTasksRegistry do
  @moduledoc "Pinned identities for operator-only power and PF previews, key generation and portal conversion."

  @guarded %{"allowed_groups" => "wheel,wwwonly"}
  @power %{"command" => "/usr/local/etc/rc.halt", "type" => "script", "parameters" => ""}
  @reboot %{@power | "command" => "/usr/local/etc/rc.reboot"}
  @scripts "/usr/local/opnsense/scripts/"

  def definitions do
    [
      {"system.halt", :local, :power_preview, @power},
      {"system.reboot", :local, :power_preview, @reboot},
      {"firmware.poweroff", :local, :power_preview, Map.merge(@power, @guarded)},
      {"firmware.reboot", :local, :power_preview, Map.merge(@reboot, @guarded)},
      {"system.reset_factory_defaults", :local, :power_preview,
       signature(@scripts <> "system/factory_defaults.php", "", @guarded)},
      {"filter.kill.states", :local, :state_preview,
       signature(@scripts <> "filter/kill_states.py", "--filter=%s --label=%s", @guarded)},
      {"filter.kill.gateway_states", :local, :state_preview,
       signature("/sbin/pfctl", "-k gateway -k %s 2>&1", Map.put(@guarded, "errors", "no"))},
      {"wireguard.gen_psk", :local, :keygen, signature("/usr/bin/wg genpsk")},
      {"wireguard.gen_keypair", :local, :keygen,
       signature(@scripts <> "wireguard/gen_keypair.py")},
      {"openvpn.genkey", :local, :keygen,
       signature(@scripts <> "openvpn/genkey.py", "%s --server_key %s")},
      {"captiveportal.strip_template", :local, :transform,
       signature(@scripts <> "captiveportal/strip_template.py", "%s")}
    ]
  end

  defp signature(command, params \\ "", extra \\ %{}) do
    Map.merge(%{"command" => command, "type" => "script_output", "parameters" => params}, extra)
  end
end
