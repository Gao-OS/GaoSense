defmodule GaoSense.Configd.InterfaceRegistry do
  @moduledoc false
  # Imported strings describe the expected upstream definitions only. No
  # executable, flag or shell fragment is supplied to the probe from here.
  @scripts "/usr/local/opnsense/scripts/interfaces/"
  @wlan ~S[sysctl -n net.wlan.devices | jq -R 'split(" ") | map({key: ., value: .}) | from_entries']

  @actions [
    {"list.assign-opts", :partial, @scripts <> "list_assign_options.php", ""},
    {"list.media-opts", :native, @scripts <> "list_mediaopts.php", ""},
    {"list.wlan-adapters", :native, @wlan, ""},
    {"wlan.regdomain", :native, @scripts <> "list_regdomain.py", "%s"},
    {"settings.gen_duid", :partial, @scripts <> "gen_duid.php", "%s"},
    {"stream.traffic", :partial, @scripts <> "traffic_stats.php", "%s"},
    {"show.carp", :partial, @scripts <> "carp_global_status.php", ""},
    {"show.sockets", :partial, "/usr/bin/netstat -a -n -W -R -x --libxo json", ""},
    {"dump.sockstat", :partial, @scripts <> "list_sockstat.py", ""},
    {"show.bpf", :native, "/usr/bin/netstat -B --libxo json", ""},
    {"show.netisr", :native, "/usr/bin/netstat -Q --libxo json", ""}
  ]

  def definitions do
    for {action, mode, command, parameters} <- @actions do
      type = if action == "stream.traffic", do: "stream_output", else: "script_output"
      opts = %{"command" => command, "parameters" => parameters, "type" => type}

      opts =
        if String.starts_with?(action, "list."), do: Map.put(opts, "cache_ttl", "60"), else: opts

      handler = if action == "show.bpf", do: :published, else: :interface_extra
      {"interface." <> action, mode, handler, opts}
    end
  end
end
