defmodule GaoSenseWeb.TelemetryPanel do
  @moduledoc "Traffic and process observations from the console's shared samples."
  use Phoenix.Component
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  alias GaoSenseWeb.Telemetry

  def panel(assigns) do
    names = Telemetry.names(assigns.points)
    name = if assigns.channel in names, do: assigns.channel, else: List.first(names)
    rates = Telemetry.rates(assigns.points, name)
    peak = Enum.max(for(r <- rates, r, do: max(r.rx, r.tx)), fn -> 0 end)

    assigns =
      assign(assigns,
        names: names,
        name: name,
        rates: rates,
        peak: peak,
        current: List.last(rates),
        services: Telemetry.health(assigns.points, assigns.events)
      )

    ~H"""
    <div class="telemetry">
      <section class="panel" id="live-traffic" aria-labelledby="traffic-heading">
        <div class="plan-head">
          <h2 id="traffic-heading">Interface traffic</h2>
          <form :if={@enabled && @name} phx-change="traffic" phx-submit="traffic">
            <select name="channel" aria-label="Traffic interface">
              <option :for={name <- @names} value={name} selected={name == @name}>{name}</option>
            </select>
          </form>
        </div>
        <%= cond do %>
          <% !@enabled -> %>
            <p>Traffic counters are disabled. Open Monitor to enable collection.</p>
          <% is_nil(@name) -> %>
            <p>Interface counters unavailable.</p>
          <% true -> %>
            <div class="rates">
              <div :for={{key, label} <- [rx: "Receive", tx: "Transmit"]} class={key}>
                <span class="dot"></span>{label}
                <strong>{if @current, do: rate(@current[key]), else: "—"}</strong>
              </div>
            </div>
            <p :if={!@current} role="status">
              Waiting for two consecutive samples with continuous counters.
            </p>
            <figure :if={Enum.any?(@rates)}>
              <svg
                viewBox="0 0 480 106"
                preserveAspectRatio="none"
                role="img"
                aria-label={"Average receive and transmit rates on #{@name}, oldest to newest"}
              >
                <path stroke="#dce4e9" stroke-dasharray="3 4" d="M0 5H480M0 55H480" />
                <path stroke="#dce4e9" d="M0 105H480" />
                <g
                  :for={{point, i} <- Enum.with_index(@rates)}
                  transform={"translate(#{(23 - length(@rates) + i)*21}, 0)"}
                >
                  <%= if point do %>
                    <title>{time(point.at)} · RX {rate(point.rx)} · TX {rate(point.tx)}</title>
                    <rect
                      :for={{key, x} <- [rx: 0, tx: 9]}
                      class={key}
                      x={x}
                      y={105 - height(point[key], @peak)}
                      width="8"
                      height={height(point[key], @peak)}
                      rx="2"
                    />
                  <% else %>
                    <title>No continuous counters</title>
                    <path stroke="#8696a3" stroke-width="2" d="M3 99H15" />
                  <% end %>
                </g>
              </svg>
              <figcaption>
                <span>{time(List.last(@points).at)}</span>
                <span>Peak {rate(@peak)}</span>
                <span>{time(hd(@points).at)}</span>
              </figcaption>
            </figure>
        <% end %>
        <p :if={@enabled && @name}>
          {if @stale, do: "Stale · ", else: ""}Each pair shows one sample interval. Gaps mark missing or reset counters.
        </p>
      </section>

      <section class="panel" id="service-health" aria-labelledby="health-heading">
        <div class="plan-head">
          <h2 id="health-heading">Service health</h2>
          <small>{if @stale, do: "Stale · ", else: ""}{length(@points)} of 24 samples</small>
        </div>
        <div :for={row <- @services} class="health-row">
          <div class="plan-head">
            <strong>{row.label}</strong>
            <small>{row.changes} {if row.changes == 1, do: "transition", else: "transitions"}</small>
            <.dm_badge variant={badge(row.status)} soft pill size="sm">
              {label(row.status)}
            </.dm_badge>
          </div>
          <div class="state-track" aria-label={row.label <> " process history"}>
            <span
              :for={{at, state} <- Enum.reverse(row.states)}
              class={state}
              title={time(at) <> " · " <> label(state)}
            ></span>
          </div>
          <small :if={row.deployment}>
            {row.deployment.action} · {row.deployment.outcome} · {Calendar.strftime(
              row.deployment.at,
              "%Y-%m-%d %H:%M UTC"
            )}
          </small>
        </div>
        <p>
          Process observations, oldest to newest. DNS responses and DHCP leases require separate checks.
        </p>
        <p :if={@restricted}>Restricted visibility. Unseen processes are unknown.</p>
        <p :if={@events == :unavailable}>Deployment events unavailable.</p>
      </section>
    </div>
    """
  end

  defp height(value, peak), do: Float.round(value * 100 / max(peak, 1), 2)
  defp badge(:running), do: "success"
  defp badge(:stopped), do: "warning"
  defp badge(:unknown), do: "neutral"
  defp label(state), do: state |> Atom.to_string() |> String.capitalize()
  defp time(at), do: Calendar.strftime(at, "%H:%M:%S UTC")

  defp rate(value) when value >= 1_000_000_000,
    do: "#{Float.round(value / 1_000_000_000, 2)} Gbit/s"

  defp rate(value) when value >= 1_000_000, do: "#{Float.round(value / 1_000_000, 2)} Mbit/s"
  defp rate(value) when value >= 1_000, do: "#{Float.round(value / 1_000, 2)} kbit/s"
  defp rate(value), do: "#{round(value)} bit/s"
end
