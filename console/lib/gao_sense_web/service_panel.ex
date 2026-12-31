defmodule GaoSenseWeb.ServicePanel do
  @moduledoc "Session-local service edits. Every privileged step needs a fresh approval."
  use Phoenix.LiveComponent
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]
  import GaoSenseWeb.ServiceEditor, only: [editor: 1]
  import GaoSenseWeb.ServiceRecords, only: [versions: 1, leases: 1, picker: 1]
  alias GaoSenseWeb.{EditClient, Poller, ServiceActivity, ServiceDraft, ServicePlan, Source}
  alias GaoSenseWeb.{PDOverview, PDPanel, TemplatePanel, TemplatePlan, WanOverview, WanPanel}

  @sections [
    {"profile", "DNS & DHCP"},
    {"templates", "Service trials"},
    {"wan", "Dynamic IPv6"},
    {"pd", "PD routes"},
    {"versions", "Versions"},
    {"leases", "Leases"},
    {"service", "Lifecycle"},
    {"activity", "Activity"},
    {"audit", "Audit log"}
  ]
  @profiles [
    {"unbound", "Unbound"},
    {"dnsmasq", "Dnsmasq"},
    {"kea", "Kea"},
    {"kea6", "Kea DHCPv6"},
    {"radvd", "Router advertisements"}
  ]

  @impl true
  def mount(socket) do
    {:ok,
     assign(socket,
       section: "profile",
       profile: "unbound",
       working: nil,
       sections: @sections,
       profiles: @profiles,
       active: false
     )}
  end

  @impl true
  def update(%{template_expired: ref}, socket) do
    case socket.assigns do
      %{working: nil, checked: %TemplatePlan{ref: ^ref, ticket: id}} ->
        message = if id, do: message(:expired), else: "Review expired. Compare the files again."
        {:ok, invalidate(socket, message)}

      _ ->
        {:ok, socket}
    end
  end

  def update(%{pd_expired: ref}, socket) do
    case socket.assigns.pd do
      %PDOverview{ref: ^ref} ->
        {:ok, invalidate(socket, "Route snapshot expired. Read routes again.")}

      _ ->
        {:ok, socket}
    end
  end

  def update(%{wan_expired: ref}, socket) do
    case socket.assigns.wan do
      %WanOverview{ref: ^ref} ->
        {:ok, invalidate(socket, "IPv6 snapshot expired. Read status again.")}

      _ ->
        {:ok, socket}
    end
  end

  def update(%{mode: mode, active: active, snapshot: snapshot, error: error} = incoming, socket) do
    live = mode == :local and Source.edits?()
    context = ServicePlan.context(mode, snapshot)
    old = socket.assigns

    socket =
      assign(socket,
        mode: mode,
        live: live,
        active: active,
        context: context,
        processes: ServiceActivity.observations(snapshot),
        sampled_at: snapshot && snapshot[:sampled_at],
        restricted: match?(%{visibility: :restricted}, snapshot),
        events: if(live, do: Map.get(incoming, :events, :unavailable), else: :disabled),
        error: error,
        available: is_nil(error) and not is_nil(snapshot)
      )

    cond do
      # Keep a live rollback action available during a telemetry outage.
      active and live and old.section == "templates" and
          (TemplatePlan.running?(old[:checked]) or match?({"template_apply", _}, old.working)) ->
        {:ok, socket}

      old[:context] != context or old[:live] != live or old[:mode] != mode or
        old.active != active or old[:error] != error ->
        {:ok, reset(socket)}

      true ->
        {:ok, socket}
    end
  end

  defp reset(socket) do
    a = socket.assigns
    defaults = ServiceDraft.defaults(a.profile, a.mode == :demo, a.context.interfaces)
    socket |> invalidate() |> assign(fields: defaults, history: nil, leases: nil, audit: nil)
  end

  defp invalidate(socket, notice \\ nil) do
    assign(socket,
      gate: %{nonce: Base.url_encode64(:crypto.strong_rand_bytes(16))},
      review: nil,
      wan: nil,
      pd: nil,
      checked: nil,
      notice: notice
    )
  end

  @impl true
  def handle_event(_, _, %{assigns: %{active: false}} = socket), do: {:noreply, socket}

  def handle_event(_, _, %{assigns: %{working: op}} = socket) when not is_nil(op),
    do: {:noreply, socket}

  def handle_event(event, _, %{assigns: %{checked: %TemplatePlan{ticket: ticket}}} = socket)
      when is_binary(ticket) and event != "approve",
      do: {:noreply, socket}

  def handle_event("section", %{"section" => section}, socket)
      when section in ~w(profile templates wan pd versions leases service activity audit) do
    profile =
      if section == "leases" and socket.assigns.profile not in ~w(kea dnsmasq),
        do: "dnsmasq",
        else: socket.assigns.profile

    {:noreply, socket |> assign(section: section, profile: profile) |> reset()}
  end

  def handle_event("profile", %{"profile" => profile}, %{assigns: %{section: section}} = socket)
      when (section in ~w(profile versions) and profile in ~w(unbound dnsmasq kea kea6 radvd)) or
             (section == "leases" and profile in ~w(dnsmasq kea)),
      do: {:noreply, socket |> assign(:profile, profile) |> reset()}

  def handle_event("discard", _, socket),
    do:
      {:noreply, socket |> invalidate() |> assign(wan: socket.assigns.wan, pd: socket.assigns.pd)}

  # The audit store belongs to the watchdog and remains readable during a sampler outage.
  def handle_event(_, _, %{assigns: %{available: false, section: section}} = socket)
      when section not in ["audit", "templates"],
      do: {:noreply, socket}

  def handle_event(
        "template-select",
        %{"group" => group},
        %{assigns: %{section: "templates", live: true, available: true, checked: nil}} = socket
      ) do
    if GaoSense.Configd.ProfileGroups.template?(group) do
      {:noreply, socket |> invalidate() |> assign(review: group)}
    else
      {:noreply, invalidate(socket)}
    end
  end

  def handle_event(
        "pd-review",
        %{"action" => action},
        %{assigns: %{section: "pd", live: true, review: nil, pd: pd}} = socket
      ) do
    with true <- Source.edits?(),
         {:ok, _} <- PDOverview.command(pd, action) do
      {:noreply, socket |> invalidate() |> assign(pd: pd, review: action)}
    else
      _ -> {:noreply, invalidate(socket)}
    end
  end

  def handle_event(
        "wan-review",
        %{"action" => action},
        %{assigns: %{section: "wan", live: true, review: nil, wan: wan}} = socket
      ) do
    with true <- Source.edits?(),
         {:ok, _} <- WanOverview.command(wan, action) do
      {:noreply, socket |> invalidate() |> assign(wan: wan, review: action)}
    else
      _ -> {:noreply, invalidate(socket)}
    end
  end

  def handle_event(
        event,
        %{"group" => group} = params,
        %{assigns: %{section: "profile", fields: fields}} = socket
      )
      when event in ~w(add remove) do
    rows =
      case event do
        "add" -> ServiceDraft.add(fields, group)
        "remove" -> ServiceDraft.remove(fields, group, params["index"])
      end

    {:noreply, socket |> invalidate() |> assign(fields: rows)}
  end

  def handle_event(event, params, %{assigns: %{section: "profile"} = a} = socket)
      when event in ~w(change review) do
    socket = invalidate(socket)

    case ServiceDraft.change(a.fields, params["fields"]) do
      :error ->
        {:noreply, assign(socket, notice: "Check the profile fields and lengths.")}

      {:ok, fields} when event == "change" ->
        {:noreply, assign(socket, fields: fields)}

      {:ok, fields} ->
        case ServiceDraft.encode(a.profile, fields, a.context.interfaces) do
          {:ok, json} -> {:noreply, assign(socket, fields: fields, review: json)}
          {:error, message} -> {:noreply, assign(socket, fields: fields, notice: message)}
        end
    end
  end

  def handle_event(
        "edit-current",
        _,
        %{assigns: %{section: "versions", history: %{fields: fields}}} = socket
      )
      when is_map(fields) do
    {:noreply, socket |> assign(section: "profile") |> reset() |> assign(fields: fields)}
  end

  def handle_event(
        "revision",
        %{"id" => id},
        %{assigns: %{section: "versions", history: %{revisions: rows}}} = socket
      ) do
    socket = invalidate(socket)

    case Enum.find(rows, &(&1.id == id)) do
      nil -> {:noreply, socket}
      row -> {:noreply, assign(socket, review: {:revision, row})}
    end
  end

  def handle_event(
        "deploy",
        _,
        %{assigns: %{section: "versions", history: %{deployable: true}}} = socket
      ) do
    {:noreply, socket |> invalidate() |> assign(review: :deploy)}
  end

  def handle_event(
        "batch",
        %{"dhcp" => dhcp},
        %{assigns: %{section: "versions", profile: profile, history: %{deployable: true}}} =
          socket
      ) do
    if profile in ServicePlan.group(dhcp) do
      {:noreply, socket |> invalidate() |> assign(review: {:batch, dhcp})}
    else
      {:noreply, invalidate(socket)}
    end
  end

  def handle_event(
        "prepare",
        %{"name" => name, "verb" => verb},
        %{assigns: %{section: "service"} = a} = socket
      ) do
    socket = invalidate(socket)

    if allowed?(a, name, verb) do
      {:noreply, assign(socket, review: {name, verb})}
    else
      {:noreply, socket}
    end
  end

  def handle_event(
        "approve",
        %{"nonce" => nonce, "decision" => decision, "_operator_password" => password},
        %{assigns: %{mode: :local, live: true} = a} = socket
      ) do
    with true <- Source.edits?() and nonce == a.gate.nonce,
         true <- EditClient.valid_password?(password),
         {:ok, args} <- request(decision, a) do
      {:noreply,
       socket
       |> assign(working: {decision, nonce}, notice: nil, audit: nil, wan: nil, pd: nil)
       |> start_async(:manage, fn -> EditClient.request(password, args) end)}
    else
      _ ->
        {:noreply,
         retry_ticket(socket, "Review the request again and use your separate change password.")}
    end
  end

  def handle_event(_, _, socket), do: {:noreply, socket}

  defp allowed?(a, name, verb) do
    Enum.any?(a.context.operations, fn {service, verbs} -> name == service and verb in verbs end)
  end

  # All operands come from the reviewed assigns, never from the password form.
  defp request(op, %{section: "templates", available: false}) when op != "cancel", do: :error

  defp request(op, %{section: "templates"} = a) do
    TemplatePlan.command(op, a.review || a.profile, a.checked)
  end

  defp request("pd_overview", %{section: "pd", review: nil}), do: {:ok, ["pd_overview"]}

  defp request("pd_apply", %{section: "pd", pd: pd, review: action}),
    do: PDOverview.command(pd, action)

  defp request("wan_overview", %{section: "wan", review: nil}), do: {:ok, ["wan_overview"]}

  defp request("wan_apply", %{section: "wan", wan: wan, review: action}),
    do: WanOverview.command(wan, action)

  defp request("service", %{section: "service", review: {name, verb}} = a) do
    if allowed?(a, name, verb), do: {:ok, ["service", name, verb]}, else: :error
  end

  defp request(op, %{section: "profile", review: json} = a) when is_binary(json) do
    with {:ok, ^json} <- ServiceDraft.encode(a.profile, a.fields, a.context.interfaces) do
      case {op, a.checked} do
        {"profile_plan", nil} -> {:ok, [op, a.profile, json]}
        {"profile_publish", %{digest: sha}} -> {:ok, [op, a.profile, sha, json]}
        _ -> :error
      end
    else
      _ -> :error
    end
  end

  defp request("leases", %{section: "leases", profile: name}) when name in ~w(dnsmasq kea),
    do: {:ok, ["leases", name]}

  defp request("profile_history", %{section: "versions", profile: name, review: nil}),
    do: {:ok, ["profile_history", name]}

  defp request("profile_compare", %{
         section: "versions",
         profile: name,
         review: {:revision, row},
         checked: nil
       }),
       do: {:ok, ["profile_compare", name, row.id]}

  defp request("profile_restore", %{
         section: "versions",
         profile: name,
         review: {:revision, row},
         checked: %{allowed: true, digest: sha}
       }),
       do: {:ok, ["profile_restore", name, row.id, sha]}

  defp request("profile_preview", %{
         section: "versions",
         profile: service,
         review: :deploy,
         checked: nil
       }),
       do: {:ok, ["profile_preview", service]}

  defp request("profile_deploy", %{
         section: "versions",
         profile: service,
         review: :deploy,
         checked: %{allowed: true, digest: sha}
       }),
       do: {:ok, ["profile_deploy", service, sha]}

  defp request("batch_preview", %{section: "versions", review: {:batch, dhcp}, checked: nil}),
    do: {:ok, ["batch_preview" | ServicePlan.group(dhcp)]}

  defp request("batch_deploy", %{
         section: "versions",
         review: {:batch, dhcp},
         checked: %{allowed: true, digest: sha}
       }),
       do: {:ok, ["batch_deploy" | ServicePlan.group(dhcp)] ++ [sha]}

  defp request("audit", %{section: "audit"}), do: {:ok, ["audit"]}
  defp request(_, _), do: :error

  @impl true
  def handle_async(:manage, result, %{assigns: %{working: {decision, nonce}}} = socket) do
    socket = assign(socket, :working, nil)
    a = socket.assigns

    if a.active and a.live and
         (a.available or decision in ~w(audit template_apply confirm cancel)) and
         nonce == a.gate.nonce and
         Source.edits?() do
      {:noreply, finish(socket, decision, result)}
    else
      {:noreply, invalidate(socket, "View changed. Check the audit log before retrying.")}
    end
  end

  defp retry_ticket(socket, notice) do
    case socket.assigns.checked do
      %TemplatePlan{ticket: id} = plan when is_binary(id) ->
        if TemplatePlan.remaining(plan) > 0 do
          keep_template(socket, plan, notice)
        else
          invalidate(socket, message(:expired))
        end

      _ ->
        invalidate(socket, notice)
    end
  end

  defp keep_template(socket, plan, notice) do
    if connected?(socket),
      do:
        send_update_after(
          socket.assigns.myself,
          [template_expired: plan.ref],
          TemplatePlan.remaining(plan)
        )

    socket |> invalidate(notice) |> assign(review: plan.group, checked: plan)
  end

  defp finish(socket, "template_review", {:ok, {:ok, %TemplatePlan{} = plan}}) do
    if plan.group == (socket.assigns.review || socket.assigns.profile),
      do: keep_template(socket, plan, nil),
      else: invalidate(socket, message(:stale))
  end

  defp finish(socket, "template_apply", {:ok, {:ok, ticket}}) do
    case TemplatePlan.started(socket.assigns.checked, ticket) do
      {:ok, plan} -> keep_template(socket, plan, nil)
      _ -> invalidate(socket, message(:unknown))
    end
  end

  defp finish(socket, decision, {:ok, :ok}) when decision in ["confirm", "cancel"] do
    Poller.refresh()

    message =
      if decision == "confirm",
        do: "Service deployment confirmed.",
        else: "Trial cancelled. The previous service configuration was restored."

    invalidate(socket, message)
  end

  defp finish(socket, decision, {:ok, {:error, :denied}})
       when decision in ["confirm", "cancel"] do
    retry_ticket(socket, "Authorization denied. The rollback timer is still running.")
  end

  defp finish(socket, decision, {:ok, {:error, :denied}})
       when decision in ["template_review", "template_apply"] do
    invalidate(socket, "Check the change password, service permissions and local template grant.")
  end

  defp finish(socket, decision, {:ok, {:ok, %PDOverview{} = report}})
       when decision in ~w(pd_overview pd_apply) do
    if connected?(socket),
      do:
        send_update_after(
          socket.assigns.myself,
          [pd_expired: report.ref],
          PDOverview.remaining(report)
        )

    notice =
      case socket.assigns.review do
        "drain" -> "Routes withdrawn. Automatic checks are paused."
        "refresh" -> "Route refresh complete. Automatic checks are enabled."
        nil -> nil
      end

    socket |> invalidate(notice) |> assign(:pd, report)
  end

  defp finish(socket, decision, {:ok, {:ok, %WanOverview{} = report}})
       when decision in ~w(wan_overview wan_apply) do
    if connected?(socket),
      do:
        send_update_after(
          socket.assigns.myself,
          [wan_expired: report.ref],
          WanOverview.remaining(report)
        )

    notice =
      case socket.assigns.review do
        "drain" -> "Withdrawal complete. Automatic checks are paused."
        "refresh" -> "WAN check complete. Review the updated status."
        nil -> nil
      end

    socket |> invalidate(notice) |> assign(:wan, report)
  end

  defp finish(socket, decision, {:ok, {:error, reason}})
       when decision in ~w(wan_overview wan_apply pd_overview pd_apply) do
    notice =
      case reason do
        :stale when decision == "pd_apply" ->
          "The route review changed or expired. Read routes again."

        :stale ->
          "The WAN state changed. Read status and review the operation again."

        :denied ->
          "Access denied. Check the change password and local permissions."

        :busy ->
          message(:busy)

        :unavailable ->
          message(:unavailable)

        _ when decision == "wan_overview" ->
          "Cannot verify IPv6 status. Check the gateway."

        _ when decision == "pd_overview" ->
          "Cannot verify the downstream routes. Check the gateway."

        _ ->
          "Operation unconfirmed. Check the gateway and audit log before retrying."
      end

    invalidate(socket, notice)
  end

  defp finish(socket, "profile_plan", {:ok, {:ok, preview}}),
    do: socket |> invalidate() |> assign(review: socket.assigns.review, checked: preview)

  defp finish(socket, "profile_publish", {:ok, :ok}),
    do:
      invalidate(
        socket,
        "Saved #{socket.assigns.profile} to its private profile store. The running configuration is unchanged."
      )

  defp finish(socket, "leases", {:ok, {:ok, leases}}),
    do: socket |> invalidate() |> assign(leases: leases)

  defp finish(socket, "profile_history", {:ok, {:ok, history}}),
    do: socket |> invalidate() |> assign(history: history)

  # A different operator may have saved another profile after this list
  # was loaded. Show a comparison only for the exact selected version.
  defp finish(socket, decision, {:ok, {:ok, preview}})
       when decision in ~w(profile_preview batch_preview profile_compare) do
    a = socket.assigns

    matches =
      case a.review do
        :deploy ->
          preview.content == a.history.current

        {:batch, _} ->
          Enum.any?(preview.profiles, fn {name, parsed} ->
            name == a.profile and parsed.content == a.history.current
          end)

        {:revision, row} ->
          preview.previous == a.history.current and
            Base.encode16(:crypto.hash(:sha256, preview.content), case: :lower) == row.digest
      end

    if matches do
      socket |> invalidate() |> assign(review: a.review, checked: preview)
    else
      socket |> invalidate(message(:stale)) |> assign(history: nil)
    end
  end

  defp finish(socket, "profile_restore", {:ok, :ok}) do
    {:revision, row} = socket.assigns.review

    socket
    |> invalidate(
      "Restored revision #{row.id} as the private profile. The running configuration is unchanged."
    )
    |> assign(history: nil)
  end

  defp finish(socket, "profile_deploy", {:ok, :ok}) do
    Poller.refresh()

    socket
    |> invalidate(
      "Deployed the #{profile_label(socket.assigns.profile)} profile. The watchdog verified the service is running."
    )
    |> assign(history: nil)
  end

  defp finish(socket, "batch_deploy", {:ok, :ok}) do
    Poller.refresh()
    {:batch, dhcp} = socket.assigns.review

    names = ServicePlan.group(dhcp)
    label = Enum.map_join(names, " + ", &profile_label/1)
    checks = if length(names) == 2, do: "Both", else: "All three"

    socket
    |> invalidate("Deployed #{label}. #{checks} health checks passed.")
    |> assign(history: nil)
  end

  defp finish(socket, "service", {:ok, {:ok, state}}) do
    {name, verb} = socket.assigns.review
    Poller.refresh()
    invalidate(socket, "Verified #{name} is #{state} after #{verb}.")
  end

  defp finish(socket, "audit", {:ok, {:ok, rows}}),
    do: socket |> invalidate() |> assign(:audit, rows)

  defp finish(socket, _, {:ok, {:error, reason}}), do: failure(socket, reason)
  defp finish(socket, _, _), do: failure(socket, :unknown)

  defp failure(socket, reason),
    do: socket |> invalidate(message(reason)) |> assign(history: nil, leases: nil)

  defp message(:expired), do: "Trial window closed. Verify service health and the audit log."
  defp message(:denied), do: "Request denied. Check the action definition and change password."
  defp message(:busy), do: "The watchdog is busy or recovering. Check status before retrying."
  defp message(:stale), do: "The configuration changed. Review and validate the profile again."

  defp message(:validation),
    do: "Profile validation failed. Check the values against the installed configuration."

  defp message(:validator),
    do: "The service syntax checker is unavailable. Check the installed package."

  defp message(:rolled_back),
    do:
      "Deployment failed. The watchdog restored the previous configuration. Verify service health before retrying."

  defp message(:service_unavailable),
    do: "The requested service data or operation is unavailable. Check the gateway."

  defp message(:unavailable), do: "Cannot reach the local watchdog. Check the edit listener."
  defp message(:storage), do: "Storage error. Verify the profile and audit log before retrying."
  defp message(_), do: "Outcome unknown. Check the gateway and audit log before retrying."

  defp profile_label(name), do: elem(List.keyfind(@profiles, name, 0), 1)

  @impl true
  def render(assigns) do
    ~H"""
    <div class="planner service-panel" hidden={!@active} id="service-manager" phx-hook="OperatorPlan">
      <div :if={@active}>
        <div class="plan-top">
          <div class="plan-tabs" role="group" aria-label="Service management">
            <button
              :for={{key, label} <- @sections}
              phx-target={@myself}
              phx-click="section"
              phx-value-section={key}
              aria-pressed={to_string(@section == key)}
              disabled={!!@working or TemplatePlan.running?(@checked)}
            >{label}</button>
          </div>
          <span class="plan-mode">
            <span class="dot"></span>
            <%= cond do %>
              <% @live -> %>
                Local watchdog · Approval required
              <% @mode == :demo -> %>
                Sample data · Draft only
              <% true -> %>
                Session draft · Web approvals disabled
            <% end %>
          </span>
        </div>
        <ServiceActivity.summary
          :if={@section not in ~w(activity templates wan pd) and @available}
          processes={@processes}
          events={@events}
          busy={!!@working}
          target={@myself}
        />
        <ServiceActivity.activity
          :if={@section == "activity"}
          available={@available}
          demo={@mode == :demo}
          processes={@processes}
          restricted={@restricted}
          at={@sampled_at}
          events={@events}
        />
        <div :if={@working || @notice} class="edit-bar">
          <p role="status">
            {if @working, do: "Waiting for the watchdog. Keep this window open.", else: @notice}
          </p>
        </div>
        <div :if={
          (@section != "activity" and
             (@available or @section == "audit" or TemplatePlan.running?(@checked))) && !@working
        }>
          <%= case @section do %>
            <% "templates" -> %>
              <TemplatePanel.panel
                live={@live}
                profiles={@profiles}
                group={@review || @profile}
                plan={@checked}
                available={@available}
                gate={@gate}
                target={@myself}
              />
            <% "wan" -> %>
              <WanPanel.overview
                live={@live}
                report={@wan}
                review={@review}
                gate={@gate}
                target={@myself}
              />
            <% "pd" -> %>
              <PDPanel.overview
                live={@live}
                report={@pd}
                review={@review}
                gate={@gate}
                target={@myself}
              />
            <% "profile" -> %>
              <div class="plan-grid">
                <section class="panel plan-edit">
                  <h2>Service profile</h2>
                  <.picker profiles={@profiles} profile={@profile} target={@myself} />
                  <p :if={@live}>
                    To edit a saved profile, open Versions and read the current configuration.
                  </p>
                  <.editor
                    profile={@profile}
                    fields={@fields}
                    interfaces={@context.interfaces}
                    target={@myself}
                  />
                </section>

                <section class="panel plan-summary">
                  <div class="plan-head">
                    <h2>{profile_label(@profile)} review</h2>
                    <.dm_badge variant={if @checked, do: "success", else: "neutral"} soft pill>
                      {if @checked, do: "Syntax checked", else: "Draft"}
                    </.dm_badge>
                  </div>
                  <p>
                    {if @profile in ~w(kea kea6 radvd),
                      do: "A standalone configuration",
                      else: "An include file"} can be saved to the gateway’s private profile store. Saving leaves the system files and running service unchanged.
                  </p>
                  <p :if={is_nil(@review)}>Review the fields to see the request.</p>
                  <div :if={@review} id="service-review">
                    <%= if @checked do %>
                      <h3>Validated configuration</h3>
                      <pre class="profile-text">{@checked.content}</pre>
                      <p>Review SHA-256 <code>{@checked.digest}</code></p>
                      <p>
                        Save to <code>/usr/local/etc/gaosense-services/{@profile}/current.conf</code>
                      </p>
                    <% else %>
                      <h3>Profile request</h3>
                      <pre class="profile-text" id="profile-json">{Jason.encode!(JSON.decode!(@review), pretty: true)}</pre>
                      <button type="button" data-copy="profile-json">Copy JSON</button>
                      <p :if={@live}>
                        Check the rendered configuration with the installed service validator.
                      </p>
                      <p :if={!@live}>This draft has not been checked against the gateway.</p>
                    <% end %>
                    <.approval
                      :if={@live}
                      gate={@gate}
                      target={@myself}
                      actions={
                        if @checked,
                          do: [{"profile_publish", "Confirm and save"}],
                          else: [{"profile_plan", "Check profile"}]
                      }
                    />
                    <button type="button" phx-target={@myself} phx-click="discard">Dismiss review</button>
                  </div>
                </section>
              </div>
            <% "versions" -> %>
              <.versions
                profiles={@profiles}
                profile={@profile}
                label={profile_label(@profile)}
                history={@history}
                review={@review}
                checked={@checked}
                live={@live}
                gate={@gate}
                target={@myself}
              />
            <% "leases" -> %>
              <.leases
                profiles={Enum.filter(@profiles, &(elem(&1, 0) in ~w(kea dnsmasq)))}
                profile={@profile}
                label={profile_label(@profile)}
                leases={@leases}
                live={@live}
                gate={@gate}
                target={@myself}
              />
            <% "service" -> %>
              <div class="plan-grid">
                <section class="panel">
                  <h2>Service actions</h2>
                  <p>
                    Actions are limited to matching definitions. Unbound service control is available only through the local CLI.
                  </p>
                  <p :if={@context.operations == []}>
                    No matching actions. Run <code>gaosense-import</code> and refresh.
                  </p>
                  <div :for={{name, verbs} <- @context.operations} class="service-row">
                    <code>{name}</code>
                    <div class="plan-row-actions">
                      <button
                        :for={verb <- verbs}
                        type="button"
                        phx-click="prepare"
                        phx-target={@myself}
                        phx-value-verb={verb}
                        phx-value-name={name}
                        aria-label={"#{String.capitalize(verb)} #{name}"}
                      >
                        {String.capitalize(verb)}
                      </button>
                    </div>
                  </div>
                </section>
                <section class="panel">
                  <h2>Operator review</h2>
                  <p :if={is_nil(@review)}>
                    Choose an action to review its target before sending a command.
                  </p>
                  <div :if={@review} id="service-review">
                    <h3>{String.capitalize(elem(@review, 1))} <code>{elem(@review, 0)}</code></h3>
                    <p class="plan-error">
                      This action takes effect immediately and may interrupt clients. There is no automatic rollback.
                    </p>
                    <p>
                      The service uses its installed configuration. Private profiles stay separate.
                    </p>
                    <p :if={
                      Enum.join(Tuple.to_list(@review), ".") in GaoSense.Configd.ActionRegistry.web_grants()
                    }>
                      Root must list this exact action in <code>enable-service-web</code>
                      on the gateway.
                      The watchdog checks the grant again before executing.
                    </p>
                    <.approval
                      :if={@live}
                      gate={@gate}
                      target={@myself}
                      actions={[{"service", "Confirm #{elem(@review, 1)}"}]}
                    />
                    <button type="button" phx-target={@myself} phx-click="discard">Cancel</button>
                  </div>
                </section>
              </div>
            <% "audit" -> %>
              <section class="panel edit-active">
                <h2>Gateway audit log</h2>
                <p>
                  The latest 50 events are shown newest first. Request a fresh copy after each change.
                </p>
                <.approval
                  :if={@live}
                  gate={@gate}
                  target={@myself}
                  actions={[{"audit", if(@audit, do: "Refresh log", else: "Read log")}]}
                />
                <p :if={!@live}>Access requires local Web approvals and the change password.</p>
                <p :if={@audit == []}>No events recorded.</p>
                <ol :if={@audit} id="service-audit">
                  <li :for={row <- @audit}>
                    <div>
                      <strong>{row.action}</strong> · <code>{row.target}</code>
                      <span>#{row.seq} · {row.time} · {row.origin}</span>
                    </div>
                    <.dm_badge
                      variant={if row.outcome == "ok", do: "success", else: "warning"}
                      soft
                      pill
                    >
                      {row.outcome}
                    </.dm_badge>
                  </li>
                </ol>
              </section>
          <% end %>
        </div>
        <span class="plan-clipboard" aria-live="polite"></span>
      </div>
    </div>
    """
  end
end
