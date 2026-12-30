defmodule GaoSenseWeb.PDPanel do
  @moduledoc false
  use Phoenix.Component
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]

  def overview(assigns) do
    ~H"""
    <div class="plan-grid wan-panel">
      <section class="panel">
        <div class="plan-head">
          <h2>Downstream IPv6 routes</h2>
          <.dm_badge :if={@report} variant={variant(@report.status)} soft pill>
            <span class="dot"></span>{String.capitalize(@report.status)}
          </.dm_badge>
        </div>
        <%= if @report do %>
          <p>{description(@report.status)}</p>
          <dl>
            <div :if={@report.checked_at}>
              <dt>Last check</dt>
              <dd>{timestamp(@report.checked_at)}</dd>
            </div>
            <div :if={@report.changes}>
              <dt>Route changes at last check</dt>
              <dd>{@report.changes}</dd>
            </div>
            <div>
              <dt>Web access</dt>
              <dd>{if @report.controls, do: "Operator controls", else: "Read only"}</dd>
            </div>
          </dl>
          <div :if={@report.controls and is_nil(@review)} class="plan-buttons wan-controls">
            <button
              :for={
                {action, label} <- [{"refresh", "Review refresh"}, {"drain", "Review withdrawal"}]
              }
              type="button"
              phx-click="pd-review"
              phx-value-action={action}
              phx-target={@target}
            >{label}</button>
          </div>
          <.review :if={@review} action={@review} target={@target} gate={@gate} />
        <% else %>
          <p>
            Read the route watcher’s last check. With a local grant, compare verified routes against active Kea DHCPv6 delegations before making changes.
          </p>
          <p :if={!@live}>Access requires local Web approvals and the change password.</p>
        <% end %>
        <div :if={@live and is_nil(@review)} class={@report && "wan-reread"}>
          <p :if={@report}>
            Reading again replaces the gateway’s previous route approval. The snapshot clears after one minute.
          </p>
          <.approval
            gate={@gate}
            target={@target}
            actions={[{"pd_overview", if(@report, do: "Read again", else: "Read routes")}]}
          />
        </div>
      </section>
      <section class="panel">
        <div class="plan-head">
          <h2>
            {if @report && @report.controls, do: "Verified routes", else: "Last route snapshot"}
          </h2>
          <.dm_badge :if={@report} variant="neutral" soft pill>
            {length(@report.routes)} {if length(@report.routes) == 1, do: "route", else: "routes"}
          </.dm_badge>
        </div>
        <%= if @report do %>
          <p :if={@report.routes == []}>
            No routes reported. Check the kernel table after a failed check.
          </p>
          <.route :for={row <- @report.routes} row={row} label="Kernel expiry" />
          <%= if @report.controls do %>
            <h3>Matching Kea leases</h3>
            <p :if={@report.leases == []}>A refresh would withdraw all managed routes.</p>
            <.route :for={row <- @report.leases} row={row} label="Lease expiry" />
            <p>
              Kernel deadlines are capped at 180 seconds. A lease with five seconds or less remaining cannot renew a route.
            </p>
          <% else %>
            <p>
              Read again to review changes. Controls require a local grant, registered routers and a verified Kea service.
            </p>
          <% end %>
        <% else %>
          <p>
            The gateway maps each registered router to an IPv6 next hop. Only a root operator can change the router list or the delegation pool.
          </p>
        <% end %>
      </section>
    </div>
    """
  end

  defp route(assigns) do
    ~H"""
    <div class="wan-address">
      <strong>{@row.device}</strong>
      <code>{@row.prefix}</code>
      <dl>
        <div>
          <dt>Next hop</dt><dd>{@row.via}</dd>
        </div>
        <div>
          <dt>{@label}</dt><dd>{timestamp(@row.expires)}</dd>
        </div>
      </dl>
    </div>
    """
  end

  defp review(assigns) do
    ~H"""
    <div id="service-review">
      <h3>
        {if @action == "drain", do: "Withdraw downstream routes?", else: "Refresh downstream routes?"}
      </h3>
      <div class="plan-error">
        <%= if @action == "drain" do %>
          <p>
            Withdraw every managed downstream route. Automatic checks pause until a successful refresh or watchdog restart. Routers can lose connectivity.
          </p>
        <% else %>
          <p>
            Add or renew routes for matching leases and withdraw released routes and previous next hops. A successful check resumes automatic updates.
          </p>
        <% end %>
        <p>
          Changes take effect immediately without a rollback timer. Kea leases and WAN delegation stay unchanged. Keep an independent console open.
        </p>
      </div>
      <.approval
        gate={@gate}
        target={@target}
        actions={[
          {"pd_apply", if(@action == "drain", do: "Confirm withdrawal", else: "Confirm refresh")}
        ]}
      />
      <button type="button" phx-target={@target} phx-click="discard">Cancel</button>
    </div>
    """
  end

  defp variant("enabled"), do: "success"
  defp variant("error"), do: "warning"
  defp variant(_), do: "neutral"

  defp description("enabled"), do: "The last check used the registered downstream routers."
  defp description("pending"), do: "Waiting for the first route check."
  defp description("disabled"), do: "The last check found no router bindings."
  defp description("paused"), do: "Automatic checks are paused after a withdrawal."
  defp description("error"), do: "The last check failed. Inspect the gateway and audit log."

  defp timestamp(unix),
    do: unix |> DateTime.from_unix!() |> Calendar.strftime("%Y-%m-%d %H:%M:%S UTC")
end
