defmodule GaoSenseWeb.TemplatePanel do
  @moduledoc false
  use Phoenix.Component
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]
  alias GaoSense.Configd.{DNSPolicy, KeaReservations, ProfileGroups}
  alias GaoSenseWeb.{ServiceRecords, TemplatePlan}

  def panel(assigns) do
    assigns =
      assign(assigns,
        running: TemplatePlan.running?(assigns.plan),
        withdraw: assigns.group == "unbound-withdraw",
        reservations: assigns.group in KeaReservations.groups(),
        ipv6: assigns.group == KeaReservations.group("kea6"),
        blocklist: not is_nil(DNSPolicy.action(assigns.group))
      )

    ~H"""
    <div class="plan-grid">
      <section class="panel">
        <div class="plan-head">
          <h2>{if @running, do: "Trial in progress", else: "Service templates"}</h2>
          <.dm_badge :if={!@running} variant="neutral" soft pill>
            {if @plan, do: "Review", else: "EEx"}
          </.dm_badge>
          <strong
            :if={@running}
            id="template-clock"
            phx-hook="TrialClock"
            phx-update="ignore"
            data-remaining={TemplatePlan.remaining(@plan)}
          >Automatic rollback pending</strong>
        </div>
        <%= if @plan do %>
          <h3>{group_label(@profiles, @group)}</h3>
          <%= if @running do %>
            <p :if={@withdraw}>Confirm only if the old DNS overrides should stay removed.
              Check that local clients still resolve names. You can deploy your saved draft later.</p>
            <p :if={@reservations}>
              Verify the expected address on the DHCP client before confirming.
              Rolling back cannot revoke an issued lease.
            </p>
            <p :if={@blocklist}>
              Check a blocked domain and an unrelated local record before confirming.
              Removing a block restores normal resolution, subject to other DNS policies.
            </p>
            <p :if={!@withdraw and !@blocklist and !@reservations}>
              Check DNS, leases or advertisements from another client before confirming.
              Leaving this view lets the watchdog roll the trial back.
            </p>
            <p :if={!@available} class="plan-error">
              Monitoring is unavailable. You can still roll back.
            </p>
            <.approval
              target={@target}
              gate={@gate}
              actions={
                if @available,
                  do: [{"confirm", "Confirm changes"}, {"cancel", "Roll back"}],
                  else: [{"cancel", "Roll back"}]
              }
            />
          <% else %>
            <p>Review every file. The 60-second rollback window starts when activation begins.</p>
            <p :if={@withdraw} class="plan-error">
              This removes the managed startup and running Unbound files, then reloads DNS.
              Local records and forwarding rules listed here may stop working.
              Your saved draft stays available.
            </p>
            <p :if={@reservations} class="plan-error">
              Kea will restart on this subnet. Verify each {if @ipv6, do: "DUID", else: "MAC address"}, reserved IP and hostname.
              A conflicting active lease prevents confirmation.
            </p>
            <p :if={@blocklist} class="plan-error">
              Blocked domains and their subdomains return NXDOMAIN.
              Unbound reloads the list on this gateway for all clients.
            </p>
            <ServiceRecords.warning
              :if={!@withdraw and !@blocklist and !@reservations}
              services={ProfileGroups.services(@group)}
            />
            <.approval
              target={@target}
              gate={@gate}
              actions={[
                {"template_apply", if(@withdraw, do: "Withdraw for 60s", else: "Start 60s trial")}
              ]}
            />
            <button type="button" phx-click="discard" phx-target={@target}>Discard review</button>
          <% end %>
        <% else %>
          <p :if={@reservations}>
            Change only static bindings on the running Kea {if @ipv6, do: "DHCPv6", else: "DHCPv4"} service.
            Leave pools, lease time and DNS unchanged. The gateway requires a separate reservation grant.
          </p>
          <p :if={@withdraw}>Review the active Unbound overrides before removing them.
            The gateway administrator must also enable DNS withdrawal.</p>
          <p :if={@blocklist}>
            <%= if @group == "unbound-quick" do %>
              Add or remove exactly one blocked domain.
            <% else %>
              Replace the entire managed list with the saved selection.
            <% end %>
            Keep host records and forwarders unchanged. This requires the separate DNS blocklist grant.
          </p>
          <p :if={!@withdraw and !@blocklist and !@reservations}>
            Compare saved profiles with running service files, then try the changes for up to one minute.
          </p>
          <div class="plan-edit">
            <form phx-change="template-select" phx-target={@target}>
              <label>
                Service or operation
                <select name="group" disabled={!@live}>
                  <option :for={key <- ProfileGroups.templates()} value={key} selected={key == @group}>
                    {group_label(@profiles, key)}
                  </option>
                </select>
              </label>
            </form>
          </div>
          <.approval
            :if={@live}
            target={@target}
            gate={@gate}
            actions={[
              {"template_review", if(@withdraw, do: "Review removal", else: "Compare service files")}
            ]}
          />
          <p :if={!@live}>Access requires local Web approvals and the change password.</p>
        <% end %>
      </section>
      <section :if={!@plan} class="panel">
        <h2>Before starting a trial</h2>
        <ol class="template-steps">
          <li :if={!@withdraw}>Save each changed profile under DNS &amp; DHCP.</li>
          <li :if={@withdraw}>Check that the active overrides can be removed.
            To restore them after confirmation, review the saved draft and deploy it again.</li>
          <li>Enable each service and the separate template trial grant on the gateway.</li>
          <li>Keep a recovery console open. Confirm only after checking the running services.</li>
        </ol>
        <p>Another comparison replaces the last review. Reviews expire after one minute.</p>
      </section>
      <section :if={@plan} class={["panel", !@running && "template-review"]}>
        <div class="plan-head">
          <h2>Service changes</h2>
          <.dm_badge variant="neutral" soft pill>Revision {@plan.revision}</.dm_badge>
        </div>
        <p>Review SHA-256 <code>{@plan.digest}</code></p>
        <div :for={{name, change} <- @plan.profiles}>
          <h3>{group_label(@profiles, name)}</h3>
          <.bindings :if={@reservations} service={name} change={change} />
          <ServiceRecords.comparison id={"template-diff-#{name}"} service={name} change={change} />
        </div>
      </section>
    </div>
    """
  end

  defp bindings(assigns) do
    rows = KeaReservations.edits(assigns.change.previous, assigns.change.content, assigns.service)
    assigns = assign(assigns, :rows, rows)

    ~H"""
    <dl aria-label="Changed reservations">
      <div :for={row <- @rows} class="plan-row">
        <dt><code>{row[:mac] || row[:duid]}</code></dt>
        <dd :if={row.old}>Before · {row.old.ip} · {row.old.host}</dd>
        <dd :if={row.new}>After · {row.new.ip} · {row.new.host}</dd>
      </div>
    </dl>
    """
  end

  defp group_label(_, "kea6-reservations"), do: "Edit Kea IPv6 reservations"
  defp group_label(_, "kea-reservations"), do: "Edit Kea IPv4 reservations"
  defp group_label(_, "unbound-quick"), do: "Change one DNS block"
  defp group_label(_, "unbound-blocklist"), do: "Replace DNS blocklist"
  defp group_label(_, "unbound-withdraw"), do: "Withdraw Unbound overrides"

  defp group_label(profiles, group) do
    group |> String.split(",") |> Enum.map_join(" + ", &elem(List.keyfind(profiles, &1, 0), 1))
  end
end
