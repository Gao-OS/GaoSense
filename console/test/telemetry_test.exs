defmodule GaoSenseWeb.TelemetryTest do
  use ExUnit.Case, async: true

  alias GaoSenseWeb.{Telemetry, TelemetryPanel}

  defp sample(ms, rx, tx, status \\ :running) do
    %{
      sampled_at: DateTime.add(~U[2026-06-12 11:00:00.000Z], ms, :millisecond),
      traffic: [%{name: "igb0", rx: rx, tx: tx}],
      services: [%{name: "unbound", status: status}]
    }
  end

  defp render(points, extra \\ %{}) do
    %{
      __changed__: nil,
      points: points,
      events: [],
      channel: nil,
      stale: false,
      restricted: false,
      enabled: true
    }
    |> Map.merge(extra)
    |> TelemetryPanel.panel()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end

  test "rates use elapsed milliseconds, ignore cache rereads and keep one bounded window" do
    assert Telemetry.health([], :disabled) == []
    initial = Telemetry.record([], sample(0, 500, 500))
    assert render(initial) =~ "Waiting for two consecutive samples"
    points = Telemetry.record(initial, sample(2500, 313_000, 500))
    assert Telemetry.record(points, sample(2500, 999, 999)) == points
    assert [%{rx: 1_000_000.0, tx: +0.0}] = Telemetry.rates(points, "igb0")
    assert render(points) =~ "1.0 Mbit/s"
    assert render(points) =~ "0 bit/s"
    assert render(points, %{stale: true}) =~ "Stale"
    assert render(points, %{enabled: false}) =~ "Traffic counters are disabled"
    assert Telemetry.record(points, sample(0, 500, 500)) == initial

    history =
      Enum.reduce(1..60, [], fn i, history ->
        Telemetry.record(history, sample(i * 5000, i, i))
      end)

    assert length(history) == 24
    assert length(Telemetry.rates(history, "igb0")) == 23
  end

  test "counter reset, duplicate names and missing observations do not invent zero traffic" do
    initial = Telemetry.record([], sample(0, 500, 500))
    next = sample(5000, 600, 700)

    for rows <- [
          nil,
          next.traffic ++ next.traffic,
          [%{name: "bad name", rx: 1, tx: 2}],
          [%{name: "igb0", rx: -1, tx: 9}]
        ] do
      points = Telemetry.record(initial, %{next | traffic: rows})
      assert Telemetry.names(points) == []
      assert Telemetry.rates(points, "igb0") == [nil]
      assert render(points) =~ "Interface counters unavailable"

      assert Telemetry.rates(Telemetry.record(points, sample(10_000, 1000, 1000)), "igb0") == [
               nil,
               nil
             ]
    end

    reset = Telemetry.record(initial, sample(5000, 600, 1))
    assert Telemetry.rates(reset, "igb0") == [nil]
    assert render(reset) =~ "Waiting for two consecutive samples"

    assert [nil, %{rx: 1.6, tx: +0.0}] =
             Telemetry.rates(Telemetry.record(reset, sample(10_000, 601, 1)), "igb0")
  end

  test "process transitions exclude unknown states and deployment results stay separate" do
    points =
      [:running, :unknown, :running, :stopped]
      |> Enum.with_index()
      |> Enum.reduce([], fn {state, i}, points ->
        Telemetry.record(points, sample(5000 * i, i, 0, state))
      end)

    event = %{
      target: "Unbound + Kea",
      action: "Joint deployment",
      outcome: "ok",
      at: hd(points).at
    }

    assert [
             %{status: :stopped, changes: 1, deployment: ^event},
             %{status: :unknown, changes: 0, deployment: nil},
             %{status: :unknown, changes: 0, deployment: ^event}
           ] = Telemetry.health(points, [event])

    html = render(points, %{events: [event], restricted: true})
    assert html =~ "Stopped"
    assert html =~ "Joint deployment"
    assert html =~ "Restricted visibility"
    assert render(points, %{events: :unavailable}) =~ "Deployment events unavailable"
  end
end
