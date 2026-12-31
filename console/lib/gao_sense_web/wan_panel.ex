defmodule GaoSenseWeb.WanPanel do
  @moduledoc false
  use Phoenix.Component
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]

  def overview(assigns) do
    ~H"""
    <div class="plan-grid wan-panel">
      <section class="panel">
        <div class="plan-head">
          <h2>WAN prefix delegation</h2>
          <.dm_badge :if={@report} variant={variant(@report.status)} soft pill>
            <span class="dot"></span>{String.capitalize(@report.status)}
          </.dm_badge>
        </div>
        <%= if @report do %>
          <p>{description(@report.status)}</p>
          <dl>
            <div>
              <dt>Last check</dt>
              <dd>{timestamp(@report.checked_at)}</dd>
            </div>
            <div :if={@report.upstream}>
              <dt>Active uplink</dt>
              <dd>{String.capitalize(@report.upstream)}</dd>
            </div>
            <div :if={@report.renew_at}>
              <dt>Renewal</dt>
              <dd>{timestamp(@report.renew_at)}</dd>
            </div>
            <div :if={@report.expires}>
              <dt>Lease expires</dt>
              <dd>{timestamp(@report.expires)}</dd>
            </div>
            <div>
              <dt>Managed services</dt>
              <dd>{if @report.services, do: "Enabled", else: "Off"}</dd>
            </div>
            <div>
              <dt>Web access</dt>
              <dd>{if @report.controls, do: "Operator controls", else: "Read only"}</dd>
            </div>
          </dl>
          <p :if={@report.upstream == "backup"}>
            The backup is delegating prefixes. Check the upstream route separately.
          </p>
          <p :if={@report.services}>
            The managed group includes gateway AAAA records in Unbound, stateless Kea DHCPv6 and router advertisements. Verify service health separately.
          </p>
          <p :if={!@report.controls}>
            Operations require a local grant and an eligible gateway state.
          </p>
          <div :if={@report.controls and is_nil(@review)} class="plan-buttons wan-controls">
            <button
              :for={
                {action, label} <- [{"refresh", "Review refresh"}, {"drain", "Review withdrawal"}]
              }
              type="button"
              phx-click="wan-review"
              phx-value-action={action}
              phx-target={@target}
            >{label}</button>
          </div>
          <.review :if={@review} action={@review} target={@target} gate={@gate} />
        <% else %>
          <p>
            Read the watchdog’s last DHCPv6 check and the delegated LAN addresses.
            Reading status leaves the WAN client unchanged.
          </p>
          <p :if={!@live}>Access requires local Web approvals and the change password.</p>
        <% end %>
        <div :if={@live and is_nil(@review)} class={@report && "wan-reread"}>
          <p :if={@report}>
            This snapshot clears after one minute. Reading again replaces any open WAN approval on this gateway.
          </p>
          <.approval
            gate={@gate}
            target={@target}
            actions={[{"wan_overview", if(@report, do: "Read again", else: "Read status")}]}
          />
        </div>
      </section>

      <section class="panel">
        <div class="plan-head">
          <h2>LAN addresses</h2>
          <.dm_badge :if={@report} variant="neutral" soft pill>
            {length(@report.lans)} current · {length(@report.deprecated)} deprecated
          </.dm_badge>
        </div>
        <%= cond do %>
          <% is_nil(@report) -> %>
            <p>
              Each LAN receives a /64 from the WAN prefix. During renumbering, an older address can remain until its grace period ends.
            </p>
            <h3>Local setup</h3>
            <p>
              A root operator configures the WAN client, LAN assignments, grace period and optional services on the gateway.
            </p>
          <% @report.lans == [] -> %>
            <p>
              The last check reported no LAN addresses. Verify the gateway before reassigning a port.
            </p>
          <% true -> %>
            <p>Kernel lifetimes can end before the WAN lease. All times are UTC.</p>
            <.address :for={row <- @report.lans} row={row} retired={false} />
            <.address :for={row <- @report.deprecated} row={row} retired={true} />
        <% end %>
      </section>
      <.routing :if={@report && @report.routing} path={@report && @report.routing} />
    </div>
    """
  end

  defp routing(assigns) do
    ~H"""
    <section class="panel" id="uplink-health">
      <div class="plan-head">
        <h2>IPv4 policy routing</h2>
        <.dm_badge
          variant={routing_variant(@path)}
          soft
          pill
        >
          {String.capitalize(@path.status)}
        </.dm_badge>
      </div>
      <p>Checked {timestamp(@path.checked_at)}</p>
      <p :if={@path[:decision] || (@path[:groups] && hd(@path.groups).decision)}>
        Changes include the initial activation. Counts reset when monitoring restarts or sampling is interrupted.
      </p>
      <%= cond do %>
        <% @path.status == "error" -> %>
          <p>Cannot verify the active rules. Check the local watchdog and PF anchor.</p>
        <% Map.has_key?(@path, :groups) -> %>
          <p>
            Link and rule numbers follow the local grant. Weights apply to new connections within the active tier.
          </p>
          <dl>
            <div :for={{health, i} <- Enum.with_index(@path.links, 1)}>
              <dt>Link {i}</dt>
              <dd>
                <.dm_badge variant={if health == "up", do: "success", else: "warning"} soft pill>
                  {String.capitalize(health)}
                </.dm_badge>
              </dd>
            </div>
          </dl>
          <details class="wan-address" id="uplink-rules">
            <summary>Rule paths · {length(@path.paths)} rules</summary>
            <dl>
              <div :for={{rule, group, links} <- @path.paths} id={"uplink-rule-#{rule}"}>
                <dt>Rule {rule} · Group {group}</dt>
                <dd>{path_label(links)}</dd>
              </div>
            </dl>
          </details>
          <section
            :for={{g, i} <- Enum.with_index(@path.groups, 1)}
            id={"uplink-group-#{i}"}
            class="wan-address"
          >
            <div class="plan-head">
              <strong>Group {i}</strong>
              <.dm_badge :if={g.active == []} variant="warning" soft pill>Blocked</.dm_badge>
              <.dm_badge :if={g.active != []} variant="neutral" soft pill>
                Tier {hd(g.active).tier}
              </.dm_badge>
            </div>
            <p>Rules {Enum.join(g.rules, ", ")}</p>
            <dl :if={g.active != []}>
              <div :for={member <- g.active}>
                <dt>Link {member.link}</dt>
                <dd>Weight {member.weight}</dd>
              </div>
            </dl>
            <p :if={g.active == []}>No eligible link. New matching connections are blocked.</p>
            <.decision :if={g.decision} value={g.decision} />
          </section>
        <% true -> %>
          <dl>
            <div>
              <dt>Primary monitor</dt><dd>{String.capitalize(@path.primary)}</dd>
            </div>
            <div>
              <dt>Backup monitor</dt><dd>{String.capitalize(@path.backup)}</dd>
            </div>
          </dl>
          <.decision :if={@path.decision} value={@path.decision} legacy={true} />
          <p>
            Only new connections matching the approved rule use this selection. IPv6 delegation runs independently.
          </p>
      <% end %>
    </section>
    """
  end

  attr(:value, :map, required: true)
  attr(:legacy, :boolean, default: false)

  defp decision(assigns) do
    ~H"""
    <p>{reason(@value.reason)}</p>
    <dl>
      <div>
        <dt>Selection changes</dt>
        <dd>{@value.changes}</dd>
      </div>
      <div :if={@value.previous}>
        <dt>Previous path</dt>
        <dd>{if @legacy, do: legacy_label(@value.previous), else: path_label(@value.previous)}</dd>
      </div>
      <div :if={@value.changed_at}>
        <dt>Last change</dt>
        <dd>{timestamp(@value.changed_at)}</dd>
      </div>
    </dl>
    """
  end

  defp routing_variant(%{status: "ready", groups: groups}) do
    if Enum.all?(groups, &(is_nil(&1.decision) or &1.decision.reason == "preferred")),
      do: "success",
      else: "warning"
  end

  defp routing_variant(%{status: "primary", decision: nil}), do: "success"
  defp routing_variant(%{decision: %{reason: "preferred"}}), do: "success"
  defp routing_variant(_), do: "warning"

  defp path_label([]), do: "Blocked"
  defp path_label([link]), do: "Link #{link}"
  defp path_label(links), do: "Links " <> Enum.join(links, ", ")
  defp legacy_label([]), do: "Blocked"
  defp legacy_label([1]), do: "Primary"
  defp legacy_label([2]), do: "Backup"

  defp reason("qualifying"), do: "Waiting for two consecutive good samples."
  defp reason("ineligible"), do: "Degraded links cannot enter service."

  defp reason("unverified"),
    do: "Some monitors have no valid sample. No healthy link is available."

  defp reason("outage"), do: "All links in this group are down."

  defp reason("holding"),
    do: "A selected link is down or unknown. Removal requires three consecutive bad samples."

  defp reason("degraded"), do: "A degraded link remains in service."

  defp reason("fallback"),
    do:
      "Using a backup tier. A returning preferred link needs six good samples while a path remains active."

  defp reason("reduced"), do: "Only part of the preferred pool is active."
  defp reason("preferred"), do: "All preferred links are healthy and selected."

  defp address(assigns) do
    ~H"""
    <div class="wan-address">
      <div class="plan-head">
        <strong>{@row.device}</strong>
        <.dm_badge variant={if @retired, do: "warning", else: "success"} soft pill>
          {if @retired, do: "Deprecated", else: "Current"}
        </.dm_badge>
      </div>
      <code>{@row.address}</code>
      <dl>
        <div>
          <dt>{if @retired, do: "Preference ended", else: "Preferred until"}</dt>
          <dd>{timestamp(@row.preferred_until)}</dd>
        </div>
        <div>
          <dt>Kernel expiry</dt>
          <dd>{timestamp(@row.kernel_expires)}</dd>
        </div>
      </dl>
    </div>
    """
  end

  defp review(assigns) do
    ~H"""
    <div id="service-review">
      <h3>
        {if @action == "drain", do: "Withdraw all delegated addresses?", else: "Run a WAN check now?"}
      </h3>
      <div class="plan-error">
        <%= if @action == "drain" do %>
          <p>
            This removes current and deprecated addresses from every managed LAN, stops managed router advertisements and Kea DHCPv6, and removes dynamic gateway DNS records. Clients may lose IPv6 connectivity.
          </p>
          <p>Automatic checks pause until a successful refresh or watchdog restart.</p>
        <% else %>
          <p>
            A successful refresh resumes automatic checks. It can renumber LANs, withdraw addresses and restart managed services, interrupting clients.
          </p>
        <% end %>
        <p>
          Changes take effect immediately without a rollback timer. Keep an independent console open.
        </p>
      </div>
      <.approval
        gate={@gate}
        target={@target}
        actions={[
          {"wan_apply", if(@action == "drain", do: "Confirm withdrawal", else: "Confirm refresh")}
        ]}
      />
      <button type="button" phx-target={@target} phx-click="discard">Cancel</button>
    </div>
    """
  end

  defp variant("bound"), do: "success"
  defp variant(status) when status in ~w(error withdrawn), do: "warning"
  defp variant(_), do: "neutral"

  defp description("bound"), do: "The last check confirmed a delegated prefix."
  defp description("pending"), do: "Waiting for the first WAN check."
  defp description("disabled"), do: "The WAN client is disabled on the gateway."
  defp description("paused"), do: "Automatic checks are paused after a withdrawal."
  defp description("withdrawn"), do: "The upstream server withdrew the prefix."
  defp description("error"), do: "The last check failed. Inspect the gateway and audit log."

  defp timestamp(nil), do: "Unavailable"

  defp timestamp(unix),
    do: unix |> DateTime.from_unix!() |> Calendar.strftime("%Y-%m-%d %H:%M:%S UTC")
end
