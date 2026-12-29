defmodule GaoSense.Configd.RetentionPlan do
  @moduledoc """
  Local impact previews. Only inspect file metadata in known locations.
  Never open captures, backup XML, query databases or updater logs.
  """
  alias GaoSense.Configd.{FilterData, OperatorProbe, ResolverRead}

  @dirs %{
    backups: "/conf/backup",
    packages: "/var/cache/pkg",
    changelog: "/usr/local/opnsense/changelog",
    health: "/var/db/rrd",
    ping: "/tmp/ping",
    capture: "/tmp/captures",
    alerts: "/var/log/suricata",
    flows: "/var/netflow",
    logs: "/var/log",
    system_trust: "/usr/share/certs/trusted",
    local_trust: "/usr/local/share/certs"
  }
  @files %{
    event: "/conf/event_config_changed.json",
    progress: "/tmp/pkg_upgrade.json",
    update_log: "/var/cache/opnsense-update/.update.log",
    queries: "/var/unbound/data/unbound.duckdb"
  }
  @fixed %{
    "firmware.log.clear" => [:update_log],
    "firmware.flush" => [:progress],
    "system.flush.config_history" => [:backups, :event],
    "unbound.qstats.reset" => [:queries],
    "firmware.cleanup" => [:packages],
    "firmware.changelog.remove" => [:changelog]
  }

  def dispatch(action, [], read) when is_map_key(@fixed, action) do
    rows =
      for source <- @fixed[action],
          row <- read.({:retention, source}),
          selected?(source, row.name),
          do: row

    report(
      action,
      rows,
      case action do
        "firmware.cleanup" -> :package_cache
        "firmware.changelog.remove" -> :reset_index
        "unbound.qstats.reset" -> :restart_required
        _ -> :remove
      end
    )
  end

  def dispatch("health.flush" = action, [report], read) do
    unless String.ends_with?(report, ".rrd") and
             OperatorProbe.valid_report?(Path.rootname(report)),
           do: throw(:invalid_parameters)

    exact(action, :health, report, :remove, read)
  end

  def dispatch("ids.drop.alertlog" = action, [name], read) do
    unless Regex.match?(~r/\Aeve\.json(?:\.[0-9]{1,10})?\z/, name), do: throw(:invalid_parameters)
    exact(action, :alerts, name, if(name == "eve.json", do: :truncate, else: :remove), read)
  end

  def dispatch(action, [id], read)
      when action in ~w(interface.ping.remove interface.capture.remove interface.capture.archive) do
    unless OperatorProbe.valid_job?(id), do: throw(:invalid_parameters)
    source = if action == "interface.ping.remove", do: :ping, else: :capture
    op = if action == "interface.capture.archive", do: :archive, else: :remove
    files = read.({:retention, source})
    unless Enum.any?(files, &(&1.name == id <> ".json")), do: throw(:unavailable)

    rows =
      for row <- files,
          String.starts_with?(row.name, id),
          op != :archive or not String.ends_with?(row.name, ".zip"),
          do: row

    report(action, rows, op)
  end

  def dispatch("kea.delete.lease" = action, [ip], read) do
    case FilterData.ip(ip) do
      {:ok, parsed} ->
        address = to_string(:inet.ntoa(parsed))
        {family, key} = if tuple_size(parsed) == 4, do: {:inet, :kea4}, else: {:inet6, :kea6}
        %{records: records} = ResolverRead.leases(family, read.(key))
        matches = Enum.filter(records, &(&1.address == address))

        blocker =
          case matches do
            [] -> :not_found
            [_] -> nil
            _ -> :ambiguous
          end

        %{preview: true, action: action, address: address, leases: matches, blocker: blocker}

      _ ->
        throw(:invalid_parameters)
    end
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp selected?(:changelog, name), do: not String.starts_with?(name, "changelog.txz")
  defp selected?(:packages, name), do: String.ends_with?(name, [".pkg", ".txz"])
  defp selected?(_, _), do: true

  defp exact(action, source, name, operation, read) do
    case Enum.filter(read.({:retention, source}), &(&1.name == name)) do
      [row] -> report(action, [row], operation)
      _ -> throw(:unavailable)
    end
  end

  defp report(action, rows, operation) do
    %{
      preview: true,
      action: action,
      operation: operation,
      files: length(rows),
      bytes: Enum.sum(Enum.map(rows, & &1.size)),
      newest: Enum.max(Enum.map(rows, & &1.modified), fn -> nil end)
    }
  end

  def metadata(key) when is_map_key(@files, key) do
    path = @files[key]

    case File.lstat(Path.dirname(path)) do
      {:ok, %{type: :directory}} -> List.wrap(entry(Path.dirname(path), Path.basename(path)))
      {:error, :enoent} -> []
      _ -> throw(:unavailable)
    end
  end

  def metadata({:log, name}) when name in ~w(system filter dhcpd resolver routing vpn) do
    directory(Path.join(@dirs.logs, name))
  end

  def metadata(key) when is_map_key(@dirs, key), do: directory(@dirs[key])

  defp directory(path) do
    case File.lstat(path) do
      {:ok, %{type: :directory}} ->
        case File.ls(path) do
          {:ok, names} when length(names) <= 8192 ->
            for name <- names, row = entry(path, name), do: row

          {:ok, _} ->
            throw(:too_large)

          _ ->
            throw(:unavailable)
        end

      {:error, :enoent} ->
        []

      _ ->
        throw(:unavailable)
    end
  end

  defp entry(dir, name) do
    case File.lstat(Path.join(dir, name), time: :posix) do
      {:ok, %{type: :regular, size: size, mtime: time}} ->
        %{name: name, size: size, modified: time}

      {:ok, _} ->
        nil

      {:error, :enoent} ->
        nil

      _ ->
        throw(:unavailable)
    end
  end
end
