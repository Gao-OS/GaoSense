defmodule GaoSense.Configd.Published do
  @moduledoc """
  Short-lived, opt-in snapshots. Only the local operator can collect these
  reports. A socket request cannot start a refresh, open XML, run pfctl or
  contact Unbound. A publication always replaces one complete generation.
  """
  alias GaoSense.Configd.{Actions, Filter, Import, Inspection}

  @groups %{
    "pf" => ~w(filter.diag.info filter.diag.state_size filter.diag.table_size
               filter.list.tables filter.list.pfsync filter.list.rule_ids filter.rule.stats),
    "policy" =>
      ~w(filter.list.legacy_rules filter.list.legacy_outbound_nat interface.gateways.list),
    "unbound" => ~w(unbound.stats unbound.check unbound.dumpinfra unbound.dumpcache
                    unbound.listinsecure unbound.listlocaldata unbound.listlocalzones)
  }
  @ttl 300_000
  @bytes 2_097_152
  @report_bytes 524_288

  def groups, do: @groups

  def publish(group, definitions, probe) when is_map_key(@groups, group) do
    # The installed launcher checks the two service UIDs share this group.
    {gid, 0} = System.cmd("/usr/bin/id", ["-g", "_gsconfigd"])
    {^gid, 0} = System.cmd("/usr/bin/id", ["-g", "_gaosense"])
    group_id = gid |> String.trim() |> String.to_integer()
    true = group_id > 0

    with {:ok, body, count} <- collect(group, definitions, probe, &generation/0),
         :ok <- replace(path(group), body, group_id) do
      {:ok, %{published: count, group: group, lifetime_seconds: div(@ttl, 1000)}}
    end
  rescue
    _ -> {:error, :unavailable}
  catch
    _ -> {:error, :unavailable}
  end

  def publish(_, _, _), do: {:error, :invalid_parameters}

  @doc false
  def collect(group, definitions, probe, generation) do
    names = Map.fetch!(@groups, group)
    unless Enum.all?(names, &(Actions.mode(&1, definitions[&1]) == :native)), do: throw(:denied)

    before = generation.()
    xml = probe.(:xml)
    sampled_at = System.system_time(:millisecond)

    source = source(group, probe, xml)

    reports =
      Map.new(names, fn name ->
        case Filter.invoke(name, [], definitions, source) do
          {:ok, value} ->
            report = project(name, value)
            if byte_size(JSON.encode!(report)) > @report_bytes, do: throw(:too_large)
            {name, report}

          {:error, code} ->
            throw(code)
        end
      end)

    unless probe.(:xml) == xml and generation.() == before, do: throw(:unavailable)
    bytes = JSON.encode!([1, group, sampled_at, before, Import.xml_id(xml), reports])
    if byte_size(bytes) > @bytes, do: throw(:too_large)
    {:ok, bytes, length(names)}
  rescue
    _ -> {:error, :unavailable}
  catch
    code when code in [:unavailable, :invalid_response, :denied, :too_large] -> {:error, code}
  end

  # Read each counter source only once. State and table views must agree
  # with the info view even as live PF counters advance.
  defp source("pf", probe, _) do
    answers =
      Map.new(
        [
          ~w(-v -s info),
          ~w(-s memory),
          ~w(-vv -s Tables),
          ~w(-s Tables),
          ~w(-s creatorids),
          ~w(-v -s rules)
        ],
        &{&1, probe.(&1)}
      )

    &Map.fetch!(answers, &1)
  end

  defp source("policy", _, xml), do: fn :xml -> xml end
  defp source("unbound", probe, _), do: probe

  # Cached queries and recursive upstreams are not a list of local zones.
  # Preserve quantitative information without publishing clients, remote
  # names or addresses, cache keys, record contents or arbitrary labels.
  defp project("unbound.dumpcache", rows) do
    types = Enum.frequencies_by(rows, & &1.rrtype)
    ttls = for %{ttl: n} <- rows, is_integer(n), do: n
    %{records: length(rows), by_type: types, minimum_ttl: Enum.min(ttls, fn -> nil end)}
  end

  defp project("unbound.dumpinfra", rows) do
    %{
      servers: length(rows),
      lame: Enum.count(rows, & &1.lame),
      counters: Enum.map(rows, & &1.counters)
    }
  end

  defp project(_, value), do: value

  def invoke(name, [], imported_at, identity) do
    {group, _} = Enum.find(@groups, fn {_, names} -> name in names end)
    file = path(group)
    {:ok, %{type: :regular, uid: 0, mode: mode}} = File.lstat(file)
    true = Bitwise.band(mode, 0o7777) == 0o640
    bytes = Inspection.regular(file, true)

    decode(bytes, name, imported_at, identity, generation(), System.system_time(:millisecond))
  rescue
    _ -> {:error, :unavailable}
  catch
    _ -> {:error, :unavailable}
  end

  def invoke(_, _, _, _), do: {:error, :invalid_parameters}

  @doc false
  def decode(bytes, name, imported_at, identity, current, now) do
    with true <- is_binary(identity) and byte_size(identity) == 64 and byte_size(bytes) <= @bytes,
         [1, group, at, ^current, ^identity, reports] when is_integer(at) <- JSON.decode!(bytes),
         true <- at >= imported_at and (now - at) in 0..@ttl,
         names = Map.fetch!(@groups, group),
         true <- name in names and Enum.sort(Map.keys(reports)) == Enum.sort(names),
         value when not is_nil(value) <- reports[name],
         true <- byte_size(JSON.encode!(value)) <= @report_bytes do
      {:ok, %{sampled_at: at, value: value}}
    else
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  end

  # Both UIDs can stat the directory even when /conf is 0700. Re-import
  # invalidates all older generations. A directory replacement or rename
  # also invalidates the reports without requiring access to config.xml.
  defp generation do
    {:ok, %{type: :directory} = dir} = File.lstat("/conf", time: :posix)
    {:ok, %{type: :regular} = snapshot} = File.lstat(Import.destination(), time: :posix)
    [dir.inode, dir.ctime, dir.mtime, snapshot.inode, snapshot.ctime, snapshot.mtime]
  end

  defp path(group) when is_map_key(@groups, group), do: "/var/run/gaosense-reports-#{group}.json"

  defp replace(file, bytes, gid) do
    {:ok, %{type: :directory, uid: 0, mode: m}} = File.lstat(Path.dirname(file))
    true = Bitwise.band(m, 0o022) == 0
    temp = file <> "." <> Base.encode16(:crypto.strong_rand_bytes(12))
    {:ok, stream} = File.open(temp, [:exclusive, :write, :binary, :raw])

    try do
      :ok = File.chmod(temp, 0o600)
      :ok = :file.write(stream, bytes)
      :ok = :file.sync(stream)
      :ok = File.chgrp(temp, gid)
      :ok = File.chmod(temp, 0o640)
      :ok = File.rename(temp, file)
    after
      File.close(stream)
      File.rm(temp)
    end
  end
end
