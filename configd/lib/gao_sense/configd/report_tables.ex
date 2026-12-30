defmodule GaoSense.Configd.ReportTables do
  @moduledoc """
  Read stock reporting databases with fixed queries and restricted row types.
  Nothing from the request becomes SQL, a database path or a command argument.
  """
  @rules "/usr/local/etc/suricata/rules/rules.sqlite"
  @clients "/var/captiveportal/captiveportal.sqlite"
  @flows "/var/netflow/interface_000300.sqlite"
  @meta "/var/netflow/metadata.sqlite"

  @flow """
  SELECT CAST(strftime('%s',mtime) AS INTEGER) AS time,
         "if" AS device, direction, round(octets) AS bytes, round(packets) AS packets
  FROM timeserie WHERE mtime >= datetime('now', '-1 hour')
    AND mtime <= datetime('now') ORDER BY mtime DESC, "if", direction LIMIT 2001
  """
  # FlowSourceAddrTotals stores one row per device/address/direction at the
  # beginning of each UTC bucket. Ignore the open bucket and older data.
  @flow_hosts """
  SELECT CAST(strftime('%s',mtime) AS INTEGER) AS time,
         "if" AS device, direction, src_addr AS address, round(octets) AS bytes
  FROM timeserie
  WHERE mtime = datetime((CAST(strftime('%s','now') AS INTEGER) / 300 - 1) * 300, 'unixepoch')
  LIMIT 2001
  """
  @hosts "/var/db/hostwatch/hosts.db"
  @host_columns "interface_name AS device, ether_address AS ether, ip_address AS address, protocol"
  @host_source " FROM v_hosts WHERE protocol IN ('inet', 'inet6') ORDER BY last_seen DESC, interface_name, ip_address LIMIT 2001"
  @queries %{
    hosts:
      {@hosts, "SELECT " <> @host_columns <> @host_source, ~w(device ether address protocol)},
    hosts_full:
      {@hosts,
       "SELECT " <>
         @host_columns <> ", organization_name AS vendor, first_seen, last_seen" <> @host_source,
       ~w(device ether address protocol vendor first_seen last_seen)},
    clients:
      {@clients,
       """
       SELECT zoneid AS zone, ip_address AS address, CAST(created AS INTEGER) AS started
       FROM cp_clients WHERE deleted=0 ORDER BY created DESC LIMIT 2001
       """, ~w(zone address started)},
    ids_histogram:
      {@rules,
       """
       SELECT property, value, number_of_rules AS count FROM metadata_histogram
       ORDER BY number_of_rules DESC, property, value LIMIT 200
       """, ~w(property value count)},
    ids_plan:
      {@rules,
       """
       SELECT coalesce(c.enabled,r.enabled) AS enabled,
              coalesce(c.action,r.action) AS action, count(*) AS count,
              count(c.sid) AS overrides
       FROM rules r LEFT JOIN local_rule_changes c ON c.sid=r.sid
       GROUP BY 1, 2 ORDER BY 1, 2 LIMIT 2001
       """, ~w(enabled action count overrides)},
    ids_list:
      {@rules,
       """
       SELECT sid, rev, source FROM rules ORDER BY sid LIMIT 200
       """, ~w(sid rev source)},
    ids_query:
      {@rules,
       """
       SELECT r.sid, r.rev, r.source, coalesce(c.enabled,r.enabled) AS enabled,
              coalesce(c.action,r.action) AS action
       FROM rules r LEFT JOIN local_rule_changes c ON c.sid=r.sid
       ORDER BY r.sid LIMIT 200
       """, ~w(sid rev source enabled action)},
    flow_meta: {@meta, "SELECT max(mtime) AS last_sync FROM sync_timestamp", ~w(last_sync)},
    flow_hosts:
      {"/var/netflow/src_addr_000300.sqlite", @flow_hosts,
       ~w(time device direction address bytes)},
    flows: {@flows, @flow, ~w(time device direction bytes packets)}
  }

  @doc false
  def query(id), do: Map.fetch!(@queries, id)

  def read(id, command) do
    {path, sql, _} = query(id)

    with {:ok, %{type: :directory, uid: 0, mode: m}} when Bitwise.band(m, 0o022) == 0 <-
           File.lstat(Path.dirname(path)),
         {:ok, %{type: :regular, uid: 0, mode: mode, links: 1}}
         when Bitwise.band(mode, 0o022) == 0 <- File.lstat(path) do
      command.(
        ~w(/usr/local/bin/sqlite3 -batch -safe -readonly -json -init /dev/null) ++ [path, sql]
      )
    else
      _ -> throw(:unavailable)
    end
  end

  def rows(id, bytes) do
    {_, _, fields} = query(id)
    rows = if String.trim(bytes) == "", do: [], else: JSON.decode!(bytes)
    unless is_list(rows) and length(rows) <= 2000, do: throw(:too_large)

    for row <- rows do
      Map.new(fields, fn key -> {key, field(key, Map.fetch!(row, key))} end)
    end
  end

  defp field("address", ip) do
    {:ok, addr} = GaoSense.Configd.FilterData.ip(ip)
    to_string(:inet.ntoa(addr))
  end

  defp field("enabled", flag) when flag in [0, 1], do: flag == 1
  defp field("direction", value) when value in ~w(in out), do: value

  defp field(key, value) when key in ~w(bytes packets) and is_number(value) and value >= 0,
    do: round(value)

  defp field(key, value)
       when key in ~w(zone started sid rev count time overrides) and is_integer(value) and
              value >= 0,
       do: value

  defp field("last_sync", value) when is_number(value) and value >= 0, do: value

  defp field("last_sync", value) when is_binary(value) do
    {:ok, date} = NaiveDateTime.from_iso8601(value)
    date |> DateTime.from_naive!("Etc/UTC") |> DateTime.to_unix()
  end

  defp field("vendor", value) when value in ["", nil], do: nil

  defp field(key, value)
       when key in ~w(source property value action device ether protocol vendor first_seen last_seen) and
              byte_size(value) in 1..256 do
    true = String.printable?(value) and not String.contains?(value, ["\n", "\r", "\t"])
    value
  end

  def flow("metadata", [row]),
    do: %{
      last_sync: row["last_sync"],
      aggregators: %{
        "FlowInterfaceTotals" => [30, 300, 3600, 86400],
        "FlowDstPortTotals" => [300, 3600, 86400],
        "FlowSourceAddrTotals" => [300, 3600, 86400],
        "FlowSourceAddrDetails" => [86400]
      }
    }

  def flow("export", rows) do
    # Keep the export structured. Avoid generating spreadsheet formulas
    # from externally supplied interface names.
    %{provider: "FlowInterfaceTotals", resolution: 300, format: "json", rows: rows}
  end

  def flow("fetch", rows) do
    samples =
      rows
      |> Enum.group_by(& &1["time"])
      |> Enum.map(fn {t, batch} ->
        %{time: t, incoming: totals(batch, "in"), outgoing: totals(batch, "out")}
      end)
      |> Enum.sort_by(& &1.time)

    %{provider: "FlowInterfaceTotals", resolution: 300, samples: samples}
  end

  def flow("top", rows) do
    rows
    |> Enum.group_by(&{&1["device"], &1["direction"]})
    |> Enum.map(fn {{device, dir}, batch} ->
      Map.merge(totals(batch, dir), %{interface: device, direction: dir})
    end)
    |> Enum.sort_by(&{-&1.bytes, &1.interface, &1.direction})
    |> Enum.take(20)
  end

  defp totals(batch, dir) do
    Enum.reduce(batch, %{packets: 0, bytes: 0}, fn
      %{"direction" => ^dir, "packets" => p, "bytes" => b}, acc ->
        %{packets: acc.packets + p, bytes: acc.bytes + b}

      _, acc ->
        acc
    end)
  end
end
