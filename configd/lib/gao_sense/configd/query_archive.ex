defmodule GaoSense.Configd.QueryArchive do
  @moduledoc """
  Bounded offline reporting from Unbound's periodic DuckDB export. Never
  open a live database, execute its load.sql or return domains or hostnames.
  """
  alias GaoSense.Configd.FilterData

  @header "uuid,time,client,family,type,domain,action,source,blocklist,rcode,resolve_time_ms,dnssec_status,ttl"
  @csv_field ~S/(?:"(?:[^"]|"")*"|[^",]*)/
  @line Regex.compile!(
          "\\A[^,]*,(\\d{1,12}),([^,]+),[^,]*,([A-Z0-9-]{1,16})," <>
            @csv_field <>
            ",([012]),([012])," <> @csv_field <> ",([0-9]{0,5}),[^,]*,[^,]*,[^,]*\\z"
        )

  def report("details", args, read) do
    limit = limit(args)
    project(read, &Enum.take(&1, limit))
  end

  def report("query", [client], read) do
    with {:ok, ip} <- FilterData.ip(client) do
      value = to_string(:inet.ntoa(ip))
      project(read, fn rows -> rows |> Enum.filter(&(&1.client == value)) |> Enum.take(100) end)
    else
      _ -> throw(:invalid_parameters)
    end
  end

  def report("totals", [], read), do: project(read, &counts/1)

  def report(kind, [], read) when kind in ~w(rolling clients) do
    project(read, fn rows ->
      stop = if rows == [], do: 0, else: hd(rows).time

      rows
      |> Enum.filter(&(&1.time > stop - 3600))
      |> Enum.group_by(&(div(&1.time, 300) * 300))
      |> Enum.map(fn {time, events} ->
        if kind == "rolling" do
          Map.put(counts(events), :start, time)
        else
          top =
            events
            |> Enum.frequencies_by(& &1.client)
            |> Enum.sort_by(fn {k, n} -> {-n, k} end)
            |> Enum.take(10)
            |> Enum.map(fn {ip, n} -> %{address: ip, queries: n} end)

          %{start: time, clients: top}
        end
      end)
      |> Enum.sort_by(& &1.start)
    end)
  end

  def report(_, _, _), do: throw(:invalid_parameters)

  # Parse the export once for all five projections. Ranks restart on every
  # sample. No stable client identifier or arbitrary DNS type enters the file.
  def summaries(read) do
    rows = events(read)
    newest = if rows != [], do: hd(rows).time
    recent = Enum.filter(rows, &(&1.time > newest - 3600))
    buckets = recent |> Enum.group_by(&(div(&1.time, 300) * 300)) |> Enum.sort()
    report = fn data -> %{data: data, newest: newest, source: "duckdb-export"} end

    clients =
      for {time, entries} <- buckets do
        sizes = entries |> Enum.frequencies_by(& &1.client) |> Map.values() |> Enum.sort(:desc)
        %{start: time, distinct: length(sizes), busiest: Enum.take(sizes, 10)}
      end

    by_client =
      recent
      |> Enum.group_by(& &1.client)
      |> Map.values()
      |> Enum.map(&counts/1)
      |> Enum.sort_by(&{&1.total, &1}, :desc)
      |> Enum.take(100)
      |> Enum.with_index(1)
      |> Enum.map(fn {stats, rank} -> Map.put(stats, :rank, rank) end)

    details =
      for row <- Enum.take(rows, 100),
          do: Map.take(row, [:time, :rcode, :source, :action])

    rolling = for {time, entries} <- buckets, do: Map.put(counts(entries), :start, time)

    %{
      "unbound.qstats.details" => report.(details),
      "unbound.qstats.totals" => report.(counts(rows)),
      "unbound.qstats.rolling" => report.(rolling),
      "unbound.qstats.query" => report.(by_client),
      "unbound.qstats.clients" => report.(clients)
    }
  end

  defp events(read) do
    [@header | lines] = read.({:reporting, :queries}) |> String.split("\n", trim: true)
    if length(lines) > 25_000, do: throw(:too_large)
    lines |> Enum.map(&event/1) |> Enum.sort_by(& &1.time, :desc)
  end

  defp project(read, handler) do
    rows = events(read)

    %{
      source: "duckdb-export",
      newest: if(rows != [], do: hd(rows).time),
      data: handler.(rows)
    }
  end

  defp event(line) when byte_size(line) <= 4096 do
    [_, time, client, type, action, source, rcode] = Regex.run(@line, line)
    {:ok, ip} = FilterData.ip(client)

    %{
      time: String.to_integer(time),
      client: to_string(:inet.ntoa(ip)),
      type: type,
      action: String.to_integer(action),
      source: String.to_integer(source),
      rcode: if(rcode != "", do: String.to_integer(rcode))
    }
  end

  defp counts(rows) do
    %{
      total: length(rows),
      passed: Enum.count(rows, &(&1.action == 0)),
      blocked: Enum.count(rows, &(&1.action == 1)),
      dropped: Enum.count(rows, &(&1.action == 2)),
      resolved: Enum.count(rows, &(&1.source == 0)),
      local: Enum.count(rows, &(&1.source == 2)),
      cached: Enum.count(rows, &(&1.source == 1))
    }
  end

  def limit([]), do: 100

  def limit([n]) when byte_size(n) in 1..3 do
    case Integer.parse(n) do
      {value, ""} when value in 1..200 ->
        if Integer.to_string(value) == n, do: value, else: throw(:invalid_parameters)

      _ ->
        throw(:invalid_parameters)
    end
  end

  def limit(_), do: throw(:invalid_parameters)
end
