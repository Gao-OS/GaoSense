defmodule GaoSenseWeb.ServiceRecords do
  @moduledoc false
  use Phoenix.Component
  alias GaoSenseWeb.{ServiceImpact, ServicePlan}
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Table, only: [dm_table: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]

  def picker(assigns) do
    ~H"""
    <div class="plan-kinds" role="group" aria-label="Profile type">
      <button
        :for={{key, label} <- @profiles}
        type="button"
        phx-click="profile"
        phx-target={@target}
        phx-value-profile={key}
        aria-pressed={to_string(@profile == key)}
      >{label}</button>
    </div>
    """
  end

  def leases(assigns) do
    ~H"""
    <section class="panel">
      <div class="edit-active">
        <h2>Active {if @profile == "dnsmasq", do: "DHCPv4 and DHCPv6", else: "DHCPv4"} leases</h2>
        <.picker profiles={@profiles} profile={@profile} target={@target} />
        <p>Request a snapshot from {@label}. Expiry times use UTC.</p>
        <.approval
          :if={@live}
          gate={@gate}
          target={@target}
          actions={[{"leases", if(@leases, do: "Refresh leases", else: "Read leases")}]}
        />
        <p :if={!@live}>Access requires local Web approvals and the change password.</p>
        <p :if={@leases && @leases.rows == []}>No active leases.</p>
        <p :if={@leases && @leases.truncated} class="plan-error">
          Only the first 128 leases are shown.
        </p>
      </div>
      <.dm_table :if={@leases && @leases.rows != []} id="service-leases" data={@leases.rows} hover>
        <:col :let={row} label="IP address"><code>{row.address}</code></:col>
        <:col :let={row} label="Hostname">{if row.hostname == "", do: "—", else: row.hostname}</:col>
        <:col :let={row} label="MAC address">{if row.mac == "", do: "—", else: row.mac}</:col>
        <:col :let={row} label="Expires">{row.expires}</:col>
      </.dm_table>
    </section>
    """
  end

  def versions(assigns) do
    ~H"""
    <div class="plan-grid">
      <section class="panel">
        <h2>Saved profiles</h2>
        <.picker profiles={@profiles} profile={@profile} target={@target} />
        <p>View the private configuration and up to 16 previous versions for {@label}.</p>
        <.approval
          :if={@live and is_nil(@review)}
          gate={@gate}
          target={@target}
          actions={[{"profile_history", if(@history, do: "Refresh versions", else: "Read versions")}]}
        />
        <p :if={!@live}>Access requires local Web approvals and the change password.</p>
        <div :if={@history}>
          <h3>Current private configuration</h3>
          <p :if={@history.current == ""}>No saved profile.</p>
          <div :if={@history.current != ""}>
            <pre class="profile-text">{@history.current}</pre>
            <div class="plan-buttons">
              <button
                :if={@history.fields}
                type="button"
                phx-click="edit-current"
                phx-target={@target}
              >Edit as draft</button>
              <button :if={@history.deployable} type="button" phx-click="deploy" phx-target={@target}>Review deployment</button>
            </div>
            <div
              :if={@history.deployable}
              class="joint-actions"
            >
              <h3>Joint deployment</h3>
              <p>Every selected profile needs changes and local deployment permission.</p>
              <div class="plan-buttons">
                <button
                  :for={{key, names} <- ServicePlan.groups(@profile)}
                  type="button"
                  phx-click="batch"
                  phx-value-dhcp={key}
                  phx-target={@target}
                >{group_label(@profiles, names)}</button>
              </div>
            </div>
            <p :if={is_nil(@history.fields)}>
              This profile cannot be rebuilt from saved inputs and the current gateway settings.
            </p>
            <p :if={!@history.deployable}>
              Deployment requires a validated profile and local opt-in on the gateway.
            </p>
          </div>
          <h3>Previous versions</h3>
          <p :if={@history.revisions == []}>No earlier revisions.</p>
          <div :for={row <- @history.revisions} class="service-row">
            <span>Revision {row.id}</span>
            <code title={row.digest}>{String.slice(row.digest, 0, 12)}</code>
            <button
              type="button"
              phx-click="revision"
              phx-target={@target}
              phx-value-id={row.id}
              aria-label={"Compare revision #{row.id}"}
            >Compare</button>
          </div>
        </div>
      </section>
      <section class="panel">
        <h2>
          {if match?({:batch, _}, @review), do: "Joint deployment review", else: @label <> " review"}
        </h2>
        <p :if={is_nil(@review)}>
          Select a revision to compare with the current private configuration. Restoring a revision leaves the running service unchanged.
        </p>
        <div :if={@review} id="service-review">
          <%= case @review do %>
            <% :deploy -> %>
              <h3>Deploy the saved {@label} profile</h3>
              <.warning services={[@profile]} />
            <% {:batch, key} -> %>
              <h3>{group_label(@profiles, ServicePlan.group(key))}</h3>
              <p>
                One approval deploys the group immediately. On failure the watchdog attempts to restore the previous configurations in reverse order.
              </p>
              <p :if={"radvd" in ServicePlan.group(key)}>
                Use managed or assisted advertisements on the same interface with the same DNS server as Kea DHCPv6.
              </p>
              <.warning services={ServicePlan.group(key)} />
            <% {:revision, row} -> %>
              <h3>Current private profile → revision {row.id}</h3>
              <p>Restoring creates a private version. The running configuration is unchanged.</p>
          <% end %>
          <div :if={@checked}>
            <%= if match?({:batch, _}, @review) do %>
              <p :if={!@checked.allowed} class="plan-error">
                {if length(@checked.profiles) == 2, do: "Both profiles", else: "All three profiles"} must change. Deploy a single service if only one profile changed.
              </p>
              <div :for={{service, change} <- @checked.profiles}>
                <h3>{label(@profiles, service)} · Live → saved</h3>
                <.comparison service={service} change={change} id={"profile-diff-" <> service} />
              </div>
            <% else %>
              <h3>{if @review == :deploy, do: "Live → saved profile", else: "Changes on restore"}</h3>
              <.comparison service={@profile} change={@checked} id="profile-diff" />
            <% end %>
            <p>Review SHA-256 <code>{@checked.digest}</code></p>
          </div>
          <.approval
            :if={@live and (is_nil(@checked) or @checked.allowed)}
            gate={@gate}
            target={@target}
            actions={actions(@review, @checked)}
          />
          <button type="button" phx-click="discard" phx-target={@target}>Dismiss review</button>
        </div>
      </section>
    </div>
    """
  end

  defp group_label(profiles, names), do: Enum.map_join(names, " + ", &label(profiles, &1))

  defp label(profiles, name), do: elem(List.keyfind(profiles, name, 0), 1)

  def warning(assigns) do
    ~H"""
    <div class="plan-error">
      <p :if={"unbound" in @services}>
        Unbound reloads the profile and checks local DNS answers and forwarding rules.
      </p>
      <p :if={"kea" in @services}>
        Kea takes over DHCPv4 in exclusive lab mode. It uses a separate lease database and checks leases through its required control socket and hook.
      </p>
      <p :if={"kea6" in @services}>
        Kea takes exclusive control of DHCPv6 on UDP/547. Check the IPv6 pool, advertised DNS and any delegation bindings before proceeding.
      </p>
      <p :if={"radvd" in @services}>
        Router advertisements change the default router and DNS on this link. Clients may retain earlier advertisements until expiry.
      </p>
      <p :if={"dnsmasq" in @services}>
        The watchdog replaces the managed include and restarts Dnsmasq.
      </p>
      <p>Clients may lose DNS or DHCP access. Keep a recovery console open.</p>
      <p :if={length(@services) == 1}>
        If the health check fails, the watchdog attempts to roll back.
      </p>
    </div>
    """
  end

  def comparison(assigns) do
    assigns = assign(assigns, :impact, ServiceImpact.compare(assigns[:service], assigns.change))

    ~H"""
    <div>
      <div :if={@impact != []} class="plan-buttons" aria-label="Profile changes">
        <.dm_badge :for={label <- @impact} variant="neutral" soft>{label}</.dm_badge>
      </div>
      <p :if={@change.previous == @change.content}>The files are identical.</p>
      <p :if={@change.previous == ""}>No previous file.</p>
      <div class="profile-text profile-diff" id={@id}>
        <span :for={{kind, line} <- diff(@change)} class={kind}>{prefix(kind)}{line}</span>
      </div>
      <p :if={!@change.allowed and @change.previous != @change.content} class="plan-error">
        This revision cannot be rebuilt from saved inputs and the current gateway settings. Comparison only.
      </p>
    </div>
    """
  end

  defp actions({:batch, key}, checked) do
    scope = if length(ServicePlan.group(key)) == 2, do: "both", else: "all three"

    if checked,
      do: [{"batch_deploy", "Deploy #{scope} services"}],
      else: [{"batch_preview", "Compare #{scope} profiles"}]
  end

  defp actions(:deploy, nil), do: [{"profile_preview", "Compare with live profile"}]
  defp actions(:deploy, _), do: [{"profile_deploy", "Deploy profile"}]
  defp actions({:revision, _}, nil), do: [{"profile_compare", "Read comparison"}]
  defp actions({:revision, row}, _), do: [{"profile_restore", "Restore revision #{row.id}"}]

  defp prefix(:ins), do: "+ "
  defp prefix(:del), do: "- "
  defp prefix(:eq), do: "  "

  defp lines(""), do: []
  defp lines(text), do: String.split(text, "\n")

  defp diff(%{previous: previous, content: content}) do
    left = lines(previous)
    right = lines(content)

    # Bound the work for unusual legacy files. Show both complete files
    # as a replacement if a line diff would be too costly.
    chunks =
      if length(left) + length(right) <= 512 do
        List.myers_difference(left, right)
      else
        [del: [previous], ins: [content]]
      end

    for {kind, rows} <- chunks, line <- rows, do: {kind, line}
  end
end
