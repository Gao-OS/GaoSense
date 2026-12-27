defmodule GaoSenseWeb.ServiceRecords do
  @moduledoc false
  use Phoenix.Component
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
        <h2>Active DHCPv4 leases</h2>
        <.picker profiles={@profiles} profile={@profile} target={@target} />
        <p>Request a snapshot from {@label}. Expiry times use UTC.</p>
        <.approval
          :if={@live}
          gate={@gate}
          target={@target}
          actions={[{"leases", if(@leases, do: "Refresh leases", else: "Read leases")}]}
        />
        <p :if={!@live}>Access requires local Web approvals and the change password.</p>
        <p :if={@leases && @leases.rows == []}>No active IPv4 leases.</p>
        <p :if={@leases && @leases.truncated} class="plan-error">
          Only the first 128 leases are shown.
        </p>
      </div>
      <.dm_table :if={@leases && @leases.rows != []} id="service-leases" data={@leases.rows} hover>
        <:col :let={row} label="IPv4 address"><code>{row.address}</code></:col>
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
            <p :if={is_nil(@history.fields)}>
              This profile cannot be rebuilt from saved inputs and the current gateway settings.
            </p>
            <p :if={@profile == "dnsmasq" and !@history.deployable}>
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
        <h2>{@label} review</h2>
        <p :if={is_nil(@review)}>
          Select a revision to compare with the current private configuration. Restoring a revision leaves the running service unchanged.
        </p>
        <div :if={@review} id="service-review">
          <%= if @review == :deploy do %>
            <h3>Deploy the saved Dnsmasq profile</h3>
            <p class="plan-error">
              This replaces the managed include and restarts Dnsmasq. Clients may lose DNS or DHCP access. Keep a recovery console open. If the health check fails, the watchdog attempts to roll back.
            </p>
          <% else %>
            <h3>Current private profile → revision {elem(@review, 1).id}</h3>
            <p>Restoring creates a private version. The running configuration is unchanged.</p>
          <% end %>
          <div :if={@checked}>
            <h3>
              {if @review == :deploy, do: "Live include → saved profile", else: "Changes on restore"}
            </h3>
            <p :if={@checked.previous == @checked.content}>The files are identical.</p>
            <p :if={@checked.previous == ""}>No previous file.</p>
            <div class="profile-text profile-diff" id="profile-diff">
              <span :for={{kind, line} <- diff(@checked)} class={kind}>{prefix(kind)}{line}</span>
            </div>
            <p>Review SHA-256 <code>{@checked.digest}</code></p>
            <p :if={!@checked.allowed and @checked.previous != @checked.content} class="plan-error">
              This revision cannot be rebuilt from saved inputs and the current gateway settings. Comparison only.
            </p>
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

  defp actions(:deploy, nil), do: [{"profile_preview", "Compare with live include"}]
  defp actions(:deploy, _), do: [{"profile_deploy", "Deploy and restart"}]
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
