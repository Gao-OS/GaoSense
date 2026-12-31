defmodule GaoSense.Configd.Published do
  @moduledoc """
  Short-lived, opt-in snapshots. Only a root operator or the opt-in gateway sampler
  can publish reports. An authenticated edit request can read a single approved
  projection directly without refreshing the ordinary socket's snapshots.
  """
  alias GaoSense.Configd.{Actions, Filter, Import, Inspection}

  alias GaoSense.Configd.{ReportGroups, ReportProjection}
  @groups ReportGroups.groups()
  @bytes 2_097_152
  @report_bytes 524_288

  def groups, do: @groups

  # A live read uses the installed definition and current data, independently
  # of the unprivileged importer. Recheck authorization on both sides of the
  # probe. No request text becomes an argument, command or file name.
  @doc false
  def live(name, enabled, inventory, probe) do
    with true <- ReportGroups.live?(name),
         group = ReportGroups.group(name),
         true <- group in enabled.(),
         {:ok, definitions} <- inventory.(),
         :native <- Actions.mode(name, definitions[name]),
         at = System.system_time(:millisecond),
         {:ok, data} <- Filter.invoke(name, [], definitions, probe),
         value = project(name, data),
         true <- byte_size(JSON.encode!(value)) <= 131_072,
         {:ok, current} <- inventory.(),
         true <- current[name] == definitions[name],
         true <- group in enabled.() do
      {:ok, %{name: name, sampled_at: at, origin: "live", value: value}}
    else
      false -> {:error, :denied}
      :catalog -> {:error, :denied}
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  catch
    _, _ -> {:error, :unavailable}
  end

  def publish(group, definitions, probe) when is_map_key(@groups, group) do
    with {:ok, body, count} <- collect(group, definitions, probe, &generation/0),
         :ok <- store(group, body) do
      {:ok, %{published: count, group: group, lifetime_seconds: ReportGroups.age_limit(group)}}
    end
  end

  def publish(_, _, _), do: {:error, :invalid_parameters}

  @doc false
  def sample(group, definitions, probe) when is_map_key(@groups, group),
    do: collect(group, definitions, probe, &generation/0, "sampler")

  @doc false
  def store(group, body) when is_map_key(@groups, group) and byte_size(body) <= @bytes do
    # The installed launcher checks the two service UIDs share this group.
    {gid, 0} = System.cmd("/bin/timeout", ~w(-k 1 1 /usr/bin/id -g _gsconfigd))
    {^gid, 0} = System.cmd("/bin/timeout", ~w(-k 1 1 /usr/bin/id -g _gaosense))
    group_id = gid |> String.trim() |> String.to_integer()
    true = group_id > 0

    replace(path(group), body, group_id)
  rescue
    _ -> {:error, :unavailable}
  catch
    _ -> {:error, :unavailable}
  end

  @doc false
  def collect(group, definitions, probe, generation, origin \\ "operator") do
    names = Map.fetch!(@groups, group)
    unless Enum.all?(names, &(Actions.mode(&1, definitions[&1]) == :native)), do: throw(:denied)

    if ReportGroups.manual?(group) and origin != "operator", do: throw(:denied)
    before = generation.()
    xml = probe.(:xml)
    sampled_at = System.system_time(:millisecond)

    source = source(group, probe, xml)

    reports =
      cond do
        ReportGroups.archive?(group) ->
          [name] = names
          %{name => GaoSense.Configd.OfflineReport.shared(name, source.(:archive_input))}

        group in ~w(queries tables traffic) ->
          ReportProjection.collect(group, source)

        true ->
          Map.new(names, fn name ->
            # Derive the text report from typed events. Do not parse or
            # include a formatted log line in the shared file.
            lookup = if name == "system.diag.log_stream", do: "system.diag.log", else: name

            args = if ReportGroups.manual?(group), do: [source.(:selection)], else: []

            case Filter.invoke(lookup, args, definitions, source) do
              {:ok, value} -> {name, project_selected(name, args, value)}
              {:error, code} -> throw(code)
            end
          end)
      end

    true = Enum.sort(Map.keys(reports)) == Enum.sort(names)

    for {_, report} <- reports do
      if byte_size(JSON.encode!(report)) > @report_bytes, do: throw(:too_large)
    end

    unless probe.(:xml) == xml and generation.() == before, do: throw(:unavailable)
    bytes = JSON.encode!([2, origin, group, sampled_at, before, Import.xml_id(xml), reports])
    if byte_size(bytes) > @bytes, do: throw(:too_large)
    {:ok, bytes, length(names)}
  rescue
    _ -> {:error, :unavailable}
  catch
    code
    when code in [:unavailable, :invalid_response, :denied, :too_large, :invalid_parameters] ->
      {:error, code}

    _ ->
      {:error, :unavailable}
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

  defp source("states", probe, _) do
    data = probe.(~w(-v -s states))
    fn ~w(-v -s states) -> data end
  end

  defp source("events", probe, _) do
    tail = probe.({:log, :system, :last})

    fn
      {:log, :system, :last} -> tail
      {:log, :system, :live} -> probe.({:log, :system, :live})
    end
  end

  defp source("policy", _, xml), do: fn :xml -> xml end

  defp source("ipsec", probe, _) do
    sas = probe.(:sas)
    fn :sas -> sas end
  end

  defp source(_, probe, xml) do
    fn
      :xml -> xml
      id -> probe.(id)
    end
  end

  # A selected report identifies the exact input that the operator disclosed.
  # The socket cannot substitute a job, choose a DNS server or start a query.
  defp project_selected("interface.capture.view", [id], rows),
    do: %{job: id, interfaces: rows}

  defp project_selected("dns.query", [host], %{a: a, aaaa: aaaa}),
    do: %{domain: host, a: a, aaaa: aaaa}

  defp project_selected(name, _, value), do: project(name, value)

  defp project("auth.list.groups", rows) do
    for %{gid: gid, members: members} <- rows, do: %{gid: gid, members: length(members)}
  end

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

  # Do not publish public keys or per-client tunnel addresses.
  defp project("wireguard.show", %{records: rows}) do
    rows
    |> Enum.group_by(& &1.interface)
    |> Map.new(fn {dev, peers} ->
      {dev,
       %{
         peers: length(peers),
         rx: Enum.sum(Enum.map(peers, & &1.rx)),
         tx: Enum.sum(Enum.map(peers, & &1.tx))
       }}
    end)
  end

  defp project("wireguard.showhandshake", rows) do
    rows
    |> Enum.group_by(& &1.interface)
    |> Map.new(fn {dev, peers} ->
      times = Enum.map(peers, & &1.latest_handshake)

      {dev,
       %{latest: Enum.max(times), never: Enum.count(times, &(&1 == 0)), peers: length(times)}}
    end)
  end

  defp project("ipsec.list.leases", %{leases: leases}),
    do:
      Map.new(Enum.group_by(leases, & &1.pool), fn {pool, rows} ->
        {pool, %{online: Enum.count(rows, & &1.online), total: length(rows)}}
      end)

  defp project("ipsec.list.spd", rows),
    do: Enum.map(rows, &Map.take(&1, [:direction, :protocol, :type]))

  defp project("ipsec.list.legacy_vti", rows),
    do: Enum.map(rows, &Map.take(&1, [:ikeid, :reqid, :interface]))

  defp project("system.diag.activity", rows), do: ReportProjection.activity(rows)
  defp project("system.diag.log", data), do: %{counts: ReportProjection.events(data.rows)}

  defp project("system.diag.log_live", data),
    do: %{interval_ms: data.interval_ms, counts: ReportProjection.events(data.rows)}

  defp project("system.diag.log_stream", data) do
    entries = ReportProjection.events(data.rows)
    %{text: Enum.map_join(entries, "\n", &"#{&1.facility}\t#{&1.severity}\t#{&1.count}")}
  end

  defp project(_, value), do: value

  def invoke(name, args, imported_at, identity) do
    if ReportProjection.valid?(name, args) do
      fetch(name, args, imported_at, identity)
    else
      {:error, :invalid_parameters}
    end
  end

  defp fetch(name, args, imported_at, identity) do
    group = ReportGroups.group(name)
    file = path(group)
    {:ok, %{type: :regular, uid: 0, mode: mode}} = File.lstat(file)
    true = Bitwise.band(mode, 0o7777) == 0o640
    bytes = Inspection.regular(file, true)

    with {:ok, sample} <-
           decode(
             bytes,
             name,
             imported_at,
             identity,
             generation(),
             System.system_time(:millisecond)
           ) do
      ReportProjection.select(name, args, sample)
    end
  rescue
    _ -> {:error, :unavailable}
  catch
    _ -> {:error, :unavailable}
  end

  @doc false
  def decode(bytes, name, imported_at, identity, current, now) do
    with true <- is_binary(identity) and byte_size(identity) == 64 and byte_size(bytes) <= @bytes,
         [2, origin, group, at, ^current, ^identity, reports]
         when is_integer(at) and origin in ["sampler", "operator"] <- JSON.decode!(bytes),
         true <- not ReportGroups.manual?(group) or origin == "operator",
         true <-
           at >= imported_at and now >= at and now - at <= 1000 * ReportGroups.age_limit(group),
         names = Map.fetch!(@groups, group),
         true <- name in names and Enum.sort(Map.keys(reports)) == Enum.sort(names),
         value when not is_nil(value) <- reports[name],
         true <- byte_size(JSON.encode!(value)) <= @report_bytes do
      {:ok, %{sampled_at: at, value: value, origin: origin}}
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
