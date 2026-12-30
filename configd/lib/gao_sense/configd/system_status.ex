defmodule GaoSense.Configd.SystemStatus do
  @moduledoc """
  Stock SystemStatus detectors and URI scopes. The result preserves the old
  disk and passive checks. Warnings are separate from unobservable sources.
  """
  alias GaoSense.Configd.{ActionEnvironment, Inspection, Probe, SystemAlerts}
  @unbound "/usr/local/etc/unbound.opnsense.d"
  @targets "/usr/local/opnsense/service/templates/OPNsense/Unbound/core/+TARGETS"
  @ipsec ~w(/ui/ipsec/connections* /ui/ipsec/tunnels*)
  @scopes %{
    captiveportal: ~w(/ui/captiveportal*),
    configdproxyoverride: ~w(/ui/core/hasync /ui/core/firmware /ui/opncentral/host/admin),
    dnsmasqoverride: ~w(/ui/dnsmasq/* /ui/dnsmasq),
    hostdiscovery: ~w(/ui/hostdiscovery/settings),
    idsoverride: ~w(/ui/ids /ui/ids/policy),
    ipsecikev1: @ipsec,
    ipsecoverride: @ipsec,
    monitoverride: ~w(/ui/monit),
    opensshoverride: ~w(/system_advanced_admin.php),
    resolvconfoverride: ~w(/system_general.php),
    unboundoverride: ~w(/ui/unbound/*)
  }
  @priorities %{systembooting: 1, ipsecikev1: 3, diskspace: 5, crashreporter: 10, firewall: 20}

  def valid?([]), do: true

  def valid?([path]) when is_binary(path) and byte_size(path) <= 256,
    do: Regex.match?(~r/\A\/[a-zA-Z0-9_.\/-]*\z/, path) and ".." not in String.split(path, "/")

  def valid?(_), do: false

  def report(disk, args, opts) do
    report(disk, args, opts, SystemAlerts.collect(), &probe/1)
  end

  @doc false
  def report(disk, args, opts, passive, read) do
    path = List.first(args)
    hostwatch = if opts.hostwatch_enabled, do: :ok, else: :warning
    crash = crash_severity(passive, opts.development)
    live = read.(:live_media)
    checks = Map.put(passive, :diskspace, disk.severity)

    statuses = %{
      firewall: checks.firewall,
      crashreporter: crash,
      diskspace: if(live == :notice, do: :ok, else: disk.severity),
      livemedia: live,
      rootlock: if(opts.no_root, do: :ok, else: read.(:root_lock)),
      systembooting: read.(:booting),
      unboundblocklist: checks.unbound_blocklist,
      captiveportal: hostwatch,
      hostdiscovery: hostwatch,
      dnsmasqoverride: checks.dnsmasq_override,
      idsoverride: checks.ids_override,
      monitoverride: checks.monit_override,
      opensshoverride: checks.openssh_override,
      resolvconfoverride: checks.resolver_override,
      ipsecoverride: combine(checks.swanctl_override, checks.strongswan_override)
    }

    statuses =
      statuses
      |> Map.filter(fn {id, _} -> in_scope?(id, path) end)
      |> scoped(:unboundoverride, path, fn -> read.(:unbound) end)
      |> scoped(:configdproxyoverride, path, fn -> read.(:proxy) end)
      |> scoped(:ipsecikev1, path, fn -> ikev1(opts, read) end)

    alerts =
      for {id, severity} <- statuses, severity in [:error, :warning, :notice] do
        %{
          id: id,
          severity: severity,
          priority: Map.get(@priorities, id, 2),
          banner: id not in [:diskspace, :crashreporter, :firewall, :unboundblocklist],
          persistent: id not in [:ipsecikev1, :crashreporter, :firewall]
        }
      end

    unknown = for {id, :unknown} <- statuses, do: id

    Map.merge(disk, %{
      checks: checks,
      statuses: statuses,
      unknown: Enum.sort(unknown),
      alerts: Enum.sort_by(alerts, &{&1.priority, &1.id}),
      coverage: if(unknown == [], do: "observed", else: "unknown")
    })
  end

  defp in_scope?(id, path) when is_map_key(@scopes, id) do
    is_binary(path) and
      Enum.any?(@scopes[id], fn prefix ->
        if String.ends_with?(prefix, "*"),
          do: String.starts_with?(path, String.trim_trailing(prefix, "*")),
          else: prefix == path
      end)
  end

  defp in_scope?(_, _), do: true

  defp scoped(statuses, id, path, read) do
    if in_scope?(id, path) do
      case read.() do
        :absent -> statuses
        status -> Map.put(statuses, id, status)
      end
    else
      statuses
    end
  end

  defp ikev1(opts, read) do
    cond do
      opts.stock_system_267 ->
        :absent

      opts.ikev1 ->
        :notice

      opts.legacy_ikev1 ->
        case read.(:legacy_ui) do
          :present -> :notice
          :absent -> :ok
          _ -> :unknown
        end

      true ->
        :ok
    end
  end

  defp combine(left, right) do
    cond do
      :notice in [left, right] -> :notice
      :unknown in [left, right] -> :unknown
      true -> :ok
    end
  end

  defp crash_severity(checks, development) do
    cond do
      checks.php_errors == :error and not development -> :error
      checks.crash == :warning -> :warning
      checks.php_errors == :error -> :notice
      :unknown in [checks.php_errors, checks.crash] -> :unknown
      true -> :ok
    end
  end

  defp probe(:proxy), do: ActionEnvironment.proxy_override()
  defp probe(:legacy_ui), do: presence("/usr/local/www/vpn_ipsec_phase1.php")

  defp probe(:root_lock) do
    case presence("/var/run/www_non_root") do
      :absent -> :ok
      :present -> :error
      _ -> :unknown
    end
  end

  defp probe(:live_media) do
    # Never attempt the PHP implementation's write to the root filesystem.
    case presence("/.probe.for.readonly") do
      :present ->
        :ok

      :absent ->
        with {:ok, rows} <- Probe.run(:mounts),
             [opts] <-
               for(
                 line <- String.split(rows, "\n"),
                 [_, "/", _, flags, _, _] <- [String.split(line)],
                 do: String.split(flags, ",")
               ) do
          cond do
            "ro" in opts -> :notice
            "rw" in opts -> :ok
            true -> :unknown
          end
        else
          _ -> :unknown
        end

      _ ->
        :unknown
    end
  end

  defp probe(:booting) do
    case presence("/var/run/booting") do
      :absent -> :ok
      :present -> Probe.boot_status()
      _ -> :unknown
    end
  end

  defp probe(:unbound) do
    case File.lstat(@unbound) do
      {:error, :enoent} ->
        :ok

      {:ok, %{type: :directory, uid: 0, mode: mode}} when Bitwise.band(mode, 0o022) == 0 ->
        {:ok, files} = File.ls(@unbound)
        true = length(files) <= 512
        unbound(files, Inspection.regular(@targets, true))

      _ ->
        :unknown
    end
  catch
    _, _ -> :unknown
  end

  @doc false
  def unbound(files, targets) do
    managed =
      for line <- String.split(targets, "\n"),
          [_, target] <- [String.split(line, ":", parts: 2)],
          into: MapSet.new(),
          do: String.trim(target)

    custom =
      Enum.any?(files, fn name ->
        not String.starts_with?(name, ".") and String.ends_with?(name, ".conf") and
          not MapSet.member?(managed, Path.join(@unbound, name))
      end)

    if custom, do: :notice, else: :ok
  end

  defp presence(path) do
    case File.lstat(path) do
      {:ok, %{type: :regular}} -> :present
      {:error, :enoent} -> :absent
      _ -> :unknown
    end
  end
end
