defmodule GaoSenseWeb.ServiceActivity do
  @moduledoc "Public status and change summaries. The authenticated audit log stays session-local."
  use Phoenix.Component
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]

  @daemons [{"unbound", "Unbound"}, {"dnsmasq", "Dnsmasq"}, {"kea-dhcp4", "Kea DHCPv4"}]
  @targets %{
    "unbound" => "Unbound",
    "dnsmasq" => "Dnsmasq",
    "kea" => "Kea",
    "kea6" => "Kea DHCPv6",
    "radvd" => "Router advertisements",
    "unbound.dnsmasq" => "Unbound + Dnsmasq",
    "unbound.kea" => "Unbound + Kea",
    "kea6.radvd" => "Kea DHCPv6 + RA",
    "unbound.kea6.radvd" => "Unbound + Kea DHCPv6 + RA"
  }
  @actions %{
    "profile.publish" => "Profile save",
    "profile.restore" => "Version restore",
    "profile.deploy" => "Deployment",
    "profile.rollback" => "Rollback",
    "profile.batch" => "Joint deployment"
  }

  def events(rows) when is_list(rows) and length(rows) <= 16 do
    events = Enum.map(rows, &event/1)
    seqs = Enum.map(events, & &1.seq)
    true = seqs == Enum.sort(Enum.uniq(seqs), :desc)
    {:ok, events}
  rescue
    _ -> {:error, :unavailable}
  end

  def events(_), do: {:error, :unavailable}

  defp event(%{
         "action" => action,
         "target" => target,
         "time" => time,
         "seq" => seq,
         "outcome" => result
       })
       when is_map_key(@actions, action) and is_map_key(@targets, target) and
              result in ~w(started ok failed unknown) and is_integer(time) and time > 0 and
              is_integer(seq) and seq in 1..999_999_999_999_999_999 do
    %{
      seq: seq,
      at: DateTime.from_unix!(time),
      action: @actions[action],
      target: @targets[target],
      outcome: result
    }
  end

  def observations(snapshot) do
    services = (snapshot || %{})[:services] || []

    for {name, label} <- @daemons do
      status =
        case Enum.filter(services, &(&1.name == name)) do
          [%{status: status}] when status in [:running, :stopped] -> status
          _ -> :unknown
        end

      %{name: name, label: label, status: status}
    end
  end

  defp badge(:running), do: "success"
  defp badge(:stopped), do: "warning"
  defp badge(:unknown), do: "neutral"
  defp badge("ok"), do: "success"
  defp badge("started"), do: "neutral"
  defp badge(_), do: "warning"

  defp label("ok"), do: "Succeeded"
  defp label(outcome), do: outcome |> to_string() |> String.capitalize()

  def summary(assigns) do
    ~H"""
    <div class="service-summary" id="service-summary">
      <div class="observations" aria-label="Last observed processes">
        <span :for={process <- @processes}>
          <span class={"dot " <> to_string(process.status)}></span>
          {process.label}
          <strong>{label(process.status)}</strong>
        </span>
      </div>
      <button
        type="button"
        phx-click="section"
        phx-value-section="activity"
        phx-target={@target}
        disabled={@busy}
        aria-live="polite"
      >
        <%= case @events do %>
          <% [event | _] -> %>
            {event.target} · {event.action} · {label(event.outcome)}
          <% :unavailable -> %>
            Event feed unavailable
          <% _ -> %>
            View activity
        <% end %>
      </button>
    </div>
    """
  end

  def activity(assigns) do
    ~H"""
    <div class="plan-grid service-activity">
      <section class="panel">
        <div class="plan-head">
          <h2>Process status</h2>
          <.dm_badge variant={if @available, do: "success", else: "warning"} soft pill>
            {cond do
              !@available -> "Stale"
              @demo -> "Sample"
              true -> "Monitoring"
            end}
          </.dm_badge>
        </div>
        <p :if={@at}>
          Sampled {Calendar.strftime(@at, "%Y-%m-%d %H:%M:%S UTC")}
        </p>
        <div id="observed-processes" aria-live="polite">
          <div :for={process <- @processes} class="service-row">
            <div>
              <strong>{process.label}</strong>
              <code>{process.name}</code>
            </div>
            <.dm_badge variant={badge(process.status)} soft pill>
              <span class="dot"></span>{label(process.status)}
            </.dm_badge>
          </div>
        </div>
        <p :if={@restricted}>Limited process visibility. Unseen services show as unknown.</p>
        <p>Process visibility alone cannot verify DNS answers or DHCP leases.</p>
      </section>
      <section class="panel">
        <div class="plan-head">
          <h2>Profile events</h2>
          <.dm_badge :if={is_list(@events)} variant="neutral" soft pill>Auto-refresh</.dm_badge>
        </div>
        <p>Up to 16 recent events, newest first. Open Audit log for operator details.</p>
        <div role="status" aria-live="polite">
          <%= case @events do %>
            <% :disabled -> %>
              <p>Local Web approvals are required to receive profile events.</p>
            <% :unavailable -> %>
              <p class="plan-error">Event feed unavailable. Waiting for the watchdog.</p>
            <% [] -> %>
              <p>No profile events recorded.</p>
            <% rows -> %>
              <ol id="profile-events">
                <li :for={row <- rows} class="service-row" id={"profile-event-#{row.seq}"}>
                  <div>
                    <strong>{row.target}</strong>
                    · {row.action}
                    <time datetime={DateTime.to_iso8601(row.at)}>
                      {Calendar.strftime(row.at, "%Y-%m-%d %H:%M:%S UTC")}
                    </time>
                  </div>
                  <.dm_badge variant={badge(row.outcome)} soft pill>{label(row.outcome)}</.dm_badge>
                </li>
              </ol>
          <% end %>
        </div>
      </section>
    </div>
    """
  end
end
