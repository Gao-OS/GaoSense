defmodule GaoSenseWeb.Telemetry do
  @moduledoc """
  A short window of Configd observations shared by all viewers. Use the
  sampler's timestamps, never the interval between reads of its cache.
  """
  alias GaoSenseWeb.ServiceActivity

  @limit 24
  @max_counter 0xFFFF_FFFF_FFFF_FFFF

  def record(history, %{sampled_at: %DateTime{} = at} = snapshot) do
    point = %{
      at: at,
      counters: counters(snapshot[:traffic]),
      services: ServiceActivity.observations(snapshot)
    }

    case history do
      [] ->
        [point]

      [last | _] ->
        case DateTime.compare(at, last.at) do
          :eq -> history
          :lt -> [point]
          :gt -> [point | Enum.take(history, @limit - 1)]
        end
    end
  end

  def record(_, _), do: []

  defp counters(rows) when is_list(rows) and length(rows) <= 256 do
    data =
      for %{name: name, rx: rx, tx: tx} <- rows,
          is_binary(name) and byte_size(name) in 1..15 and
            Regex.match?(~r/\A[A-Za-z0-9_.-]+\z/, name),
          rx in 0..@max_counter and tx in 0..@max_counter,
          into: %{},
          do: {name, {rx, tx}}

    if map_size(data) == length(rows), do: data, else: %{}
  end

  defp counters(_), do: %{}

  def names([point | _]), do: point.counters |> Map.keys() |> Enum.sort()
  def names([]), do: []

  def rates(points, name) do
    points
    |> Enum.reverse()
    |> Enum.chunk_every(2, 1, :discard)
    |> Enum.map(fn [a, b] ->
      dt = DateTime.diff(b.at, a.at, :millisecond)

      with {rx0, tx0} <- a.counters[name],
           {rx, tx} when rx >= rx0 and tx >= tx0 and dt > 0 <- b.counters[name] do
        %{at: b.at, rx: (rx - rx0) * 8_000 / dt, tx: (tx - tx0) * 8_000 / dt}
      else
        _ -> nil
      end
    end)
  end

  def health([], _), do: []

  def health([latest | _] = points, events) do
    chronological = Enum.reverse(points)

    for %{name: name, label: label} = daemon <- latest.services do
      states =
        for point <- chronological do
          row = Enum.find(point.services, &(&1.name == name))
          {point.at, row.status}
        end

      changes =
        Enum.count(Enum.chunk_every(states, 2, 1, :discard), fn [{_, a}, {_, b}] ->
          :unknown not in [a, b] and a != b
        end)

      Map.merge(daemon, %{states: states, changes: changes, deployment: deployment(events, label)})
    end
  end

  defp deployment(events, label) when is_list(events) do
    name = if label == "Kea DHCPv4", do: "Kea", else: label

    Enum.find(events, fn event ->
      event.action in ["Deployment", "Joint deployment", "Rollback"] and
        name in String.split(event.target, " + ")
    end)
  end

  defp deployment(_, _), do: nil
end
