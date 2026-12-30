defmodule GaoSense.Configd.TransitionReview do
  @moduledoc """
  Read-only change estimates for the root CLI. No action argument chooses a
  command, path, network destination or hook. Only return aggregate impact.
  """

  alias GaoSense.Configd.{
    ApplianceInspection,
    CatalogRead,
    Config,
    DNSBlocklist,
    Inspection,
    InterfaceExtra,
    NetworkRead
  }

  import Bitwise, only: [band: 2]

  def dispatch(name, args, read) do
    Map.merge(review(name, args, read), %{action: name, preview: true})
  end

  defp review("interface.carp", [event], read) do
    [_, number, device, state] =
      Regex.run(~r/\A([1-9]\d{0,2})@([A-Za-z][A-Za-z0-9_.-]{0,14}):(MASTER|BACKUP|INIT)\z/, event) ||
        throw(:invalid_parameters)

    vhid = String.to_integer(number)
    if vhid > 255, do: throw(:invalid_parameters)
    tree = xml(read)
    ports = for port <- interfaces(tree), field(port, "if") == device, do: port.tag

    matched =
      for vip <- Config.select(tree, ~w(virtualip vip)),
          field(vip, "vhid") == number,
          field(vip, "interface") in ports,
          do: field(vip, "mode")

    %{
      state: state,
      vhid: vhid,
      carp_vips: Enum.count(matched, &(&1 == "carp")),
      ip_aliases: Enum.count(matched, &(&1 == "ipalias")),
      hooks: read.({:transition, :carp})
    }
  end

  defp review("interface.carp_set_status", [mode], read)
       when mode in ~w(maintenance enable disable) do
    tree = xml(read)
    vips = Enum.count(Config.select(tree, ~w(virtualip vip)), &(field(&1, "vhid") != ""))

    case mode do
      "maintenance" ->
        entering = Config.select(tree, ["virtualip_carp_maintenancemode"]) == []

        %{
          enter_maintenance: entering,
          demotion: if(entering, do: 240, else: :restore_tunable),
          virtual_ips: vips
        }

      _ ->
        %{allow: mode == "enable", configure_pfsync: mode == "enable", virtual_ips: vips}
    end
  end

  defp review("interface.update.carp.service_status", [], read) do
    case InterfaceExtra.invoke(
           "interface.show.carp",
           [],
           %{},
           %{},
           fn :carp ->
             {:ok, read.(:carp_counters)}
           end,
           &Process.sleep/1
         ) do
      {:ok, %{available: true, demotion: level}} ->
        factor = 1_048_576
        set = band(level, factor) != 0

        %{
          checks: read.({:transition, :checks}),
          service_demotion: set,
          delta_if_failed: if(set, do: 0, else: factor),
          delta_if_healthy: if(set, do: -factor, else: 0)
        }

      {:ok, %{available: false}} ->
        throw(:unavailable)

      _ ->
        throw(:unavailable)
    end
  end

  defp review("interface.invoke.registration", [], read) do
    devices = read.(:devices)

    bindings =
      for port <- interfaces(xml(read)),
          Config.select(port, ["enable"]) != [],
          device = field(port, "if"),
          device != "",
          do: device

    %{
      assigned: length(bindings),
      missing: Enum.count(bindings, &(not Map.has_key?(devices, &1))),
      shared_devices: bindings |> Enum.frequencies() |> Enum.count(fn {_, n} -> n > 1 end)
    }
  end

  defp review("interface.routes.alarm", [names], read) when byte_size(names) in 1..512 do
    gateways = String.split(names, ",")

    unless length(gateways) in 1..16 and gateways == Enum.uniq(gateways),
      do: throw(:invalid_parameters)

    Enum.each(gateways, &identifier!/1)
    tree = xml(read)

    status =
      for row <- NetworkRead.dispatch("interface.gateways.status", [], read),
          row.name in gateways,
          into: %{},
          do: {row.name, row.status}

    count = fn path, key ->
      Enum.count(Config.select(tree, path), &(field(&1, key) in gateways))
    end

    %{
      requested: length(gateways),
      configured: count.(~w(OPNsense Gateways gateway_item), "name"),
      observed: Enum.frequencies_by(gateways, &Map.get(status, &1, :unknown)),
      direct_routes: count.(~w(staticroutes route), "gateway"),
      direct_rules: count.(~w(filter rule), "gateway"),
      restart_monitors: false
    }
  end

  defp review(name, [], read) when name in ~w(filter.sync system.ha_reconfigure_backup) do
    tree = xml(read)
    {:ok, options} = CatalogRead.invoke("system.ha.options", [])
    selected = csv(field(tree, ~w(hasync syncitems)))
    backup = name == "system.ha_reconfigure_backup"
    core = Enum.filter(Map.keys(options), &(&1 in selected)) |> Enum.sort()

    %{
      target_configured: field(tree, ~w(hasync synchronizetoip)) != "",
      core_sections: core,
      other_sections: length(selected -- core),
      require_master: backup,
      restart_services: backup,
      selected_static_routes: sync_count(tree, core, "staticroutes", "route"),
      selected_virtual_ips: sync_count(tree, core, "virtualip", "vip")
    }
  end

  defp review(name, [], read) when name in ~w(firmware.configure firmware.reload) do
    hooks = read.({:transition, :repos})

    if name == "firmware.configure" do
      tree = xml(read)

      %{
        repository_scripts: hooks,
        convert_config: true,
        authorities: length(Config.select(tree, ["ca"])),
        users: length(Config.select(tree, ~w(system user))),
        reload_cron: true,
        reload_syslog: true
      }
    else
      %{repository_scripts: hooks, convert_config: false}
    end
  end

  defp review("ipsec.connect", [id], read) do
    identifier!(id)
    lines = String.split(read.(:connections), "\n", trim: true)

    {_, total, found, children} =
      Enum.reduce(lines, {false, 0, 0, 0}, fn line, {active, total, found, children} = acc ->
        case Regex.run(~r/\A([A-Za-z0-9_.-]+): IKEv[12](?:\/2)?(?:,|\z)/, line) do
          [_, conn] ->
            {conn == id, total + 1, if(conn == id, do: found + 1, else: found), children}

          nil ->
            if active and
                 Regex.match?(~r/\A\s+[\w.-]+: (?:TUNNEL|TRANSPORT|BEET|PASS|DROP)(?:,|\z)/, line),
               do: {active, total, found, children + 1},
               else: acc
        end
      end)

    true = lines == [] or total > 0
    %{connections: found, children_to_initiate: children}
  end

  defp review("ipsec.disconnect", [id], read) do
    identifier!(id)
    names = NetworkRead.dispatch("ipsec.list.status", [], read)
    count = Enum.count(names, &(&1.name == id))
    %{matching_ike_sas: count, terminate_by_name: count > 0}
  end

  defp review("wireguard.renew", [], read) do
    tree = xml(read)
    enabled = field(tree, ~w(OPNsense wireguard general enabled)) == "1"

    endpoints =
      for peer <- Config.select(tree, ~w(OPNsense wireguard client clients client)),
          field(peer, "enabled") != "0",
          field(peer, "serveraddress") != "",
          key = field(peer, "pubkey"),
          key != "",
          into: %{},
          do: {Config.attribute(peer, "uuid"), key}

    now = System.system_time(:second)

    handshakes =
      Map.new(
        ApplianceInspection.dispatch("wireguard.showhandshake", [], read),
        &{{&1.interface, &1.peer}, &1.latest_handshake}
      )

    # A missing peer can still be an endpoint candidate. Never print peer keys.
    devices =
      for server <- Config.select(tree, ~w(OPNsense wireguard server servers server)),
          enabled,
          field(server, "enabled") != "0",
          do: {"wg" <> field(server, "instance"), csv(field(server, "peers"))}

    ages =
      for {device, peers} <- devices,
          peer <- peers,
          key = endpoints[peer],
          do: now - Map.get(handshakes, {device, key}, 0)

    %{
      endpoint_bindings: length(ages),
      stale_or_missing: Enum.count(ages, &(&1 > 135)),
      threshold_seconds: 135
    }
  end

  defp review("webgui.restart", [], read), do: review("webgui.restart", ["0"], read)

  defp review("webgui.restart", [arg], read) do
    unless arg == "renew" or
             (Regex.match?(~r/\A\d{1,3}\z/, arg) and String.to_integer(arg) <= 300),
           do: throw(:invalid_parameters)

    tree = xml(read)
    https = field(tree, ~w(system webgui protocol)) != "http"

    port =
      case field(tree, ~w(system webgui port)) do
        "" -> if https, do: 443, else: 80
        text -> String.to_integer(text)
      end

    true = port in 1..65535

    %{
      regenerate_certificate: arg == "renew",
      delay_seconds: if(arg == "renew", do: 0, else: String.to_integer(arg)),
      https: https,
      port: port,
      binding_count: length(csv(field(tree, ~w(system webgui interfaces))))
    }
  end

  defp review("unbound.cache", [op], read) when op in ~w(flush load dump) do
    bytes = read.({:transition, :cache})

    plan = %{
      operation: op,
      archive_present: not is_nil(bytes),
      archive_bytes: bytes,
      replaces_archive: op == "dump" and not is_nil(bytes),
      removes_archive: op == "flush" and not is_nil(bytes)
    }

    if op == "dump",
      do: Map.put(plan, :records, length(Inspection.dispatch("unbound.dumpcache", [], read))),
      else: plan
  end

  defp review("unbound.dnsblquick", [argument], read) when byte_size(argument) in 1..300 do
    [_, id, op, raw] =
      Regex.run(
        ~r/\A([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}):(block|allow):(.+)\z/,
        argument
      ) ||
        throw(:invalid_parameters)

    domain = DNSBlocklist.normalize(raw)
    %{"config" => policies, "data" => entries} = JSON.decode!(read.(:dnsbl))
    %{"passlist" => pass} = policies[id] || throw(:unavailable)
    listed = domain in String.split(pass || "", "|")
    blocked = Enum.any?(Map.get(entries, domain, []), fn %{"idx" => idx} -> idx == id end)

    %{
      operation: op,
      add_literal: op == "allow" and not listed,
      remove_literal: op == "block" and listed,
      add_custom_entry: op == "block" and not blocked
    }
  end

  defp review(_, _, _), do: throw(:invalid_parameters)

  defp sync_count(tree, selected, section, row) do
    if section in selected,
      do: Enum.count(Config.select(tree, [section, row]), &(Config.select(&1, ["nosync"]) == [])),
      else: 0
  end

  defp identifier!(input) do
    unless Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z/, input),
      do: throw(:invalid_parameters)
  end

  defp xml(read) do
    {:ok, tree} = Config.parse(read.(:xml))
    tree
  end

  defp interfaces(tree) do
    for row <- Config.select(tree, ["interfaces"]), %Config{} = port <- row.content, do: port
  end

  defp field(tree, key) do
    case Config.select(tree, List.wrap(key)) do
      [] -> ""
      [row] -> String.trim(Config.text(row))
    end
  end

  defp csv(text), do: text |> String.split(",", trim: true) |> Enum.uniq()

  # Inspect only root-owned regular executable metadata. Never load a hook.
  @directories %{
    config: "/usr/local/etc/rc.syshook.d/config",
    carp: "/usr/local/etc/rc.syshook.d/carp",
    checks: "/usr/local/etc/rc.carp_service_status.d",
    repos: "/usr/local/opnsense/scripts/firmware/repos"
  }
  def read(id) when is_map_key(@directories, id) do
    path = Map.fetch!(@directories, id)

    with {:ok, %{type: :directory, uid: 0}} <- File.lstat(path),
         {:ok, files} when length(files) <= 256 <- File.ls(path) do
      Enum.count(files, fn file ->
        case File.lstat(Path.join(path, file)) do
          {:ok, %{type: :regular, uid: 0, mode: mode}} ->
            band(mode, 0o111) != 0 and not String.starts_with?(file, ".") and
              (id != :repos or (file != "README" and not String.ends_with?(file, ".pkgsave")))

          _ ->
            false
        end
      end)
    else
      {:error, :enoent} -> 0
      _ -> throw(:unavailable)
    end
  end

  def read(:cache) do
    case File.lstat("/var/unbound/cache.dump.gz") do
      {:ok, %{type: :regular, size: size}} -> size
      {:error, :enoent} -> nil
      _ -> throw(:unavailable)
    end
  end
end
