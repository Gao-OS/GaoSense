defmodule GaoSense.Configd.OfflineRegistry do
  @moduledoc "Stock action signatures for local-only historical evidence."
  @scripts "/usr/local/opnsense/scripts/"
  @cached %{
    "firmware.feed" => 1800,
    "system.ha.services_cached" => 5,
    "interface.traceroute" => 300,
    "interface.portprobe" => 300
  }
  def lifetime(name), do: @cached[name]

  def definitions do
    [
      {"firmware.audit", :local, :offline,
       %{
         "command" => "/usr/sbin/daemon -f " <> @scripts <> "firmware/launcher.sh security",
         "type" => "script",
         "parameters" => ""
       }},
      cached("firmware.feed", "firmware/launcher.sh -u feed"),
      cached("system.ha.services_cached", "system/ha_xmlrpc_exec.php services"),
      cached(
        "interface.traceroute",
        "interfaces/traceroute.py",
        "--domain %s --ipproto %s --source_address %s --protocol %s"
      ),
      cached(
        "interface.portprobe",
        "interfaces/portprobe.py",
        "--hostname %s --port %s --ipproto %s --source_address %s --source_port %s --showtext %s"
      )
    ]
  end

  defp cached(name, command, params \\ "") do
    fields = %{
      "type" => "script_output",
      "command" => @scripts <> command,
      "parameters" => params
    }

    opts =
      if params == "",
        do: Map.put(fields, "cache_ttl", Integer.to_string(lifetime(name))),
        else: fields

    {name, :local, :offline, opts}
  end
end
