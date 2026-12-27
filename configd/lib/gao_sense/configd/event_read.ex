defmodule GaoSense.Configd.EventRead do
  @moduledoc """
  Numeric observations and recent event headers. No arbitrary filenames,
  packet contents, log messages, job settings or user-supplied regexes.
  """
  alias GaoSense.Configd.OperatorProbe

  @queries %{
    "filter.read.log" => {:filter, :last},
    "filter.stream.log" => {:filter, :live},
    "system.diag.log" => {:system, :last},
    "system.diag.log_live" => {:system, :live},
    "system.diag.log_stream" => {:system, :text}
  }
  @jobs %{"interface.ping.list" => :ping, "interface.capture.list" => :capture}

  def dispatch(name, args, probe) when is_map_key(@queries, name) do
    {kind, mode} = Map.fetch!(@queries, name)
    max_rows = limit(args)
    read_mode = if mode == :live, do: :live, else: :last

    rows =
      probe.({:log, kind, read_mode})
      |> lines()
      |> Enum.reverse()
      |> Stream.map(&parse_log(&1, kind))
      |> Stream.reject(&is_nil/1)
      |> Enum.take(max_rows)

    case mode do
      :live ->
        %{interval_ms: 1_000, rows: Enum.reverse(rows)}

      :last ->
        %{rows: rows}

      :text ->
        %{text: Enum.map_join(rows, "\n", &"#{&1.timestamp}\t#{&1.severity}\t#{&1.process}")}
    end
  end

  def dispatch("ids.list.alertlogs", [], probe), do: probe.(:alert_files)

  def dispatch("ids.query.alerts", args, probe) do
    max_rows = limit(args)

    rows =
      probe.(:alerts)
      |> lines()
      |> Enum.reverse()
      |> Stream.map(&JSON.decode!/1)
      |> Stream.filter(&is_map(&1["alert"]))
      |> Stream.map(fn %{"alert" => alert, "timestamp" => time} ->
        true = alert["action"] in ["allowed", "blocked", "would_drop"]
        true = is_integer(alert["signature_id"]) and alert["signature_id"] >= 0
        true = is_integer(alert["severity"]) and alert["severity"] in 0..255
        true = Regex.match?(~r/\A[0-9T:Z.+-]{10,40}\z/, time)

        %{
          timestamp: time,
          sid: alert["signature_id"],
          severity: alert["severity"],
          action: alert["action"]
        }
      end)
      |> Enum.take(max_rows)

    %{rows: rows}
  end

  def dispatch(name, [], probe) when is_map_key(@jobs, name) do
    %{jobs: probe.({:jobs, Map.fetch!(@jobs, name)})}
  end

  def dispatch("interface.ping.view", [id], probe) do
    unless OperatorProbe.valid_job?(id), do: throw(:invalid_parameters)

    summaries =
      for line <- lines(probe.({:ping_result, id})), pair = ping(line) do
        {sent, received} = pair
        true = sent > 0 and received <= sent

        %{
          sent: sent,
          received: received,
          loss_percent: Float.round(100 * (sent - received) / sent, 2)
        }
      end

    %{id: id, samples: Enum.take(summaries, -100)}
  end

  def dispatch("health.list", [], probe) do
    for name <- probe.(:reports) do
      topic =
        case String.split(name, "-") do
          [_] -> "services"
          ["system" | _] -> "system"
          parts -> List.last(parts)
        end

      %{name: name, topic: topic}
    end
  end

  def dispatch("health.fetch", [report], probe) do
    name = String.replace_suffix(report, ".rrd", "")
    unless OperatorProbe.valid_report?(name), do: throw(:invalid_parameters)
    [header | rows] = lines(probe.({:report, name}))
    columns = String.split(header)
    true = length(columns) in 1..256 and length(rows) <= 4096
    true = Enum.all?(columns, &Regex.match?(~r/\A[A-Za-z0-9_-]{1,64}\z/, &1))

    samples =
      for line <- rows do
        [ts, values] = String.split(line, ":", parts: 2)
        true = Regex.match?(~r/\A[0-9]{1,16}\z/, ts)
        metrics = String.split(values)
        true = length(metrics) == length(columns)
        %{timestamp: String.to_integer(ts), values: Enum.map(metrics, &numeric/1)}
      end

    %{name: name, window_seconds: 3600, columns: columns, samples: samples}
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp ping(line) do
    case Regex.run(~r/\A(\d{1,12}) packets? transmitted, (\d{1,12}) (?:packets? )?received/, line) do
      [_, sent, count] ->
        {String.to_integer(sent), String.to_integer(count)}

      nil ->
        case Regex.run(~r/\A(\d{1,12})\/(\d{1,12}) packets received/, line) do
          [_, count, sent] -> {String.to_integer(sent), String.to_integer(count)}
          nil -> nil
        end
    end
  end

  defp numeric(value) do
    if String.downcase(value) in ~w(nan -nan inf -inf) do
      nil
    else
      {n, ""} = Float.parse(value)
      n
    end
  end

  # The stock local log destinations use RFC 5424. Only parse expected
  # headers and, for filterlog, non-payload rule fields.
  defp parse_log(line, kind) do
    with [_, pri, ts, process] <-
           Regex.run(~r/\A<(\d{1,3})>1 ([0-9T:Z.+-]{10,40}) \S+ ([a-zA-Z0-9_.\/@-]{1,64}) /, line),
         priority when priority <= 191 <- String.to_integer(pri) do
      row = %{
        timestamp: ts,
        severity: rem(priority, 8),
        facility: div(priority, 8),
        process: process
      }

      if kind == :system, do: row, else: filter_record(line, row)
    else
      _ -> nil
    end
  end

  defp filter_record(line, %{process: "filterlog"} = header) do
    with [rule, _, _, _, device, _, action, direction, family, _] <-
           line |> String.split() |> List.last() |> String.split(",", parts: 10),
         true <- Regex.match?(~r/\A\d{1,10}\z/, rule),
         true <- Regex.match?(~r/\A[a-zA-Z0-9_.-]{1,32}\z/, device),
         true <- action in ~w(pass block match) and direction in ~w(in out) and family in ~w(4 6) do
      Map.merge(header, %{
        rule: String.to_integer(rule),
        device: device,
        action: action,
        direction: direction,
        ip_version: String.to_integer(family)
      })
    else
      _ -> nil
    end
  end

  defp filter_record(_, _), do: nil

  defp limit([]), do: 50

  defp limit([n]) when is_binary(n) and byte_size(n) in 1..3 do
    case Integer.parse(n) do
      {value, ""} when value in 1..200 -> value
      _ -> throw(:invalid_parameters)
    end
  end

  defp limit(_), do: throw(:invalid_parameters)
  defp lines(data), do: String.split(data, "\n", trim: true)
end
