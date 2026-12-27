defmodule GaoSenseWeb.ServicePanel do
  @moduledoc "Session-local service edits. Every privileged step needs a fresh approval."
  use Phoenix.LiveComponent
  import DuskmoonPhoenix.Component.Action.Button, only: [dm_btn: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]
  alias GaoSenseWeb.{EditClient, Poller, ServicePlan, Source}

  @sections [{"profile", "DNS & DHCP"}, {"service", "Lifecycle"}, {"audit", "Audit log"}]
  @profiles [{"unbound", "Unbound"}, {"dnsmasq", "Dnsmasq"}, {"kea", "Kea"}]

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
  def update(%{mode: mode, active: active, snapshot: snapshot, error: error}, socket) do
    live = mode == :local and Source.edits?()
    context = ServicePlan.context(mode, snapshot)
    old = socket.assigns

    socket =
      assign(socket,
        mode: mode,
        live: live,
        active: active,
        context: context,
        error: error,
        available: is_nil(error) and not is_nil(snapshot)
      )

    if old[:context] != context or old[:live] != live or old[:mode] != mode or
         old.active != active or old[:error] != error do
      {:ok, reset(socket)}
    else
      {:ok, socket}
    end
  end

  defp reset(socket) do
    a = socket.assigns
    defaults = ServicePlan.defaults(a.profile, a.mode == :demo, a.context.interfaces)
    socket |> invalidate() |> assign(fields: defaults, audit: nil)
  end

  defp invalidate(socket, notice \\ nil) do
    assign(socket,
      gate: %{nonce: Base.url_encode64(:crypto.strong_rand_bytes(16))},
      review: nil,
      checked: nil,
      notice: notice
    )
  end

  @impl true
  def handle_event(_, _, %{assigns: %{active: false}} = socket), do: {:noreply, socket}

  def handle_event(_, _, %{assigns: %{working: op}} = socket) when not is_nil(op),
    do: {:noreply, socket}

  def handle_event("section", %{"section" => section}, socket)
      when section in ~w(profile service audit),
      do: {:noreply, socket |> assign(:section, section) |> reset()}

  def handle_event("profile", %{"profile" => profile}, %{assigns: %{section: "profile"}} = socket)
      when profile in ~w(unbound dnsmasq kea),
      do: {:noreply, socket |> assign(:profile, profile) |> reset()}

  def handle_event("discard", _, socket), do: {:noreply, invalidate(socket)}

  # The audit store belongs to the watchdog and remains readable during a sampler outage.
  def handle_event(_, _, %{assigns: %{available: false, section: section}} = socket)
      when section != "audit",
      do: {:noreply, socket}

  def handle_event(event, %{"fields" => fields}, %{assigns: %{section: "profile"} = a} = socket)
      when event in ~w(change review) do
    socket = invalidate(socket)

    valid =
      is_map(fields) and Enum.sort(Map.keys(fields)) == Enum.sort(ServicePlan.fields(a.profile)) and
        Enum.all?(fields, fn {_, value} -> is_binary(value) and byte_size(value) <= 254 end)

    socket = if valid, do: assign(socket, :fields, fields), else: socket

    cond do
      not valid ->
        {:noreply, assign(socket, notice: "Check the profile fields and lengths.")}

      event == "change" ->
        {:noreply, socket}

      true ->
        case ServicePlan.draft(a.profile, fields, a.context.interfaces) do
          {:ok, json} ->
            {:noreply, assign(socket, :review, json)}

          :error ->
            {:noreply,
             assign(socket, notice: "Check the hostname, IPv4 addresses, interface and duration.")}
        end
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
       |> assign(working: {decision, nonce}, notice: nil, audit: nil)
       |> start_async(:manage, fn -> EditClient.request(password, args) end)}
    else
      _ ->
        {:noreply,
         invalidate(socket, "Review the request again and use your separate change password.")}
    end
  end

  def handle_event(_, _, socket), do: {:noreply, socket}

  defp allowed?(a, name, verb) do
    Enum.any?(a.context.operations, fn {service, verbs} -> name == service and verb in verbs end)
  end

  # All operands come from the reviewed assigns, never from the password form.
  defp request("service", %{section: "service", review: {name, verb}} = a) do
    if allowed?(a, name, verb), do: {:ok, ["service", name, verb]}, else: :error
  end

  defp request(op, %{section: "profile", review: json} = a) when is_binary(json) do
    with {:ok, ^json} <- ServicePlan.draft(a.profile, a.fields, a.context.interfaces) do
      case {op, a.checked} do
        {"profile_plan", nil} -> {:ok, [op, a.profile, json]}
        {"profile_publish", %{digest: sha}} -> {:ok, [op, a.profile, sha, json]}
        _ -> :error
      end
    else
      _ -> :error
    end
  end

  defp request("audit", %{section: "audit"}), do: {:ok, ["audit"]}
  defp request(_, _), do: :error

  @impl true
  def handle_async(:manage, result, %{assigns: %{working: {decision, nonce}}} = socket) do
    socket = assign(socket, :working, nil)
    a = socket.assigns

    if a.active and a.live and (a.available or decision == "audit") and nonce == a.gate.nonce and
         Source.edits?() do
      {:noreply, finish(socket, decision, result)}
    else
      {:noreply, invalidate(socket, "View changed. Check the audit log before retrying.")}
    end
  end

  defp finish(socket, "profile_plan", {:ok, {:ok, preview}}),
    do: socket |> invalidate() |> assign(review: socket.assigns.review, checked: preview)

  defp finish(socket, "profile_publish", {:ok, :ok}),
    do:
      invalidate(
        socket,
        "Saved #{socket.assigns.profile} to its private profile store. The running configuration is unchanged."
      )

  defp finish(socket, "service", {:ok, {:ok, state}}) do
    {name, verb} = socket.assigns.review
    Poller.refresh()
    invalidate(socket, "Verified #{name} is #{state} after #{verb}.")
  end

  defp finish(socket, "audit", {:ok, {:ok, rows}}),
    do: socket |> invalidate() |> assign(:audit, rows)

  defp finish(socket, _, {:ok, {:error, reason}}), do: invalidate(socket, message(reason))
  defp finish(socket, _, _), do: invalidate(socket, message(:unknown))

  defp message(:denied), do: "Request denied. Check the action definition and change password."
  defp message(:busy), do: "The watchdog is busy or recovering. Check status before retrying."
  defp message(:stale), do: "The configuration changed. Review and validate the profile again."

  defp message(:validation),
    do: "Profile validation failed. Check the values against the installed configuration."

  defp message(:validator),
    do: "The service syntax checker is unavailable. Check the installed package."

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
              disabled={!!@working}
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
        <div :if={@working || @notice} class="edit-bar">
          <p role="status">
            {if @working, do: "Waiting for the watchdog. Keep this window open.", else: @notice}
          </p>
        </div>
        <div :if={(@available or @section == "audit") && !@working}>
          <%= case @section do %>
            <% "profile" -> %>
              <div class="plan-grid">
                <section class="panel plan-edit">
                  <h2>Service profile</h2>
                  <div class="plan-kinds" role="group" aria-label="Profile type">
                    <button
                      :for={{key, label} <- @profiles}
                      phx-click="profile"
                      phx-target={@myself}
                      phx-value-profile={key}
                      aria-pressed={to_string(@profile == key)}
                    >{label}</button>
                  </div>
                  <form
                    id={"service-#{@profile}"}
                    phx-no-unused-field
                    phx-change="change"
                    phx-submit="review"
                    phx-target={@myself}
                    autocomplete="off"
                  >
                    <%= if @profile == "unbound" do %>
                      <p>Define one local IPv4 record for the resolver.</p>
                      <label>
                        Fully qualified domain name
                        <input
                          type="text"
                          name="fields[domain]"
                          value={@fields["domain"]}
                          maxlength="254"
                          placeholder="printer.example.test"
                          required
                          spellcheck="false"
                        />
                      </label>
                      <div class="plan-pair">
                        <.ip
                          title="IPv4 address"
                          name="address"
                          example="192.0.2.10"
                          fields={@fields}
                        />
                        <label>
                          TTL in seconds
                          <input
                            name="fields[ttl]"
                            value={@fields["ttl"]}
                            type="number"
                            min="60"
                            max="86400"
                            required
                          />
                        </label>
                      </div>
                    <% else %>
                      <p>Choose a static IPv4 interface and an unused DHCP range on that subnet.</p>
                      <label>
                        DHCPv4 interface
                        <select name="fields[interface]" required>
                          <option
                            :for={i <- @context.interfaces}
                            value={i.id}
                            selected={i.id == @fields["interface"]}
                          >
                            {String.upcase(i.id)} · {i.device} · {i.addresses}
                          </option>
                        </select>
                      </label>
                      <p :if={@context.interfaces == []} class="plan-error">
                        No active LAN or OPT interface. Check assignments and run <code>gaosense-import</code>.
                      </p>
                      <div class="plan-pair">
                        <.ip title="First lease" name="start" example="192.0.2.210" fields={@fields} />
                        <.ip title="Last lease" name="end" example="192.0.2.229" fields={@fields} />
                        <.ip title="DNS server" name="dns" example="192.0.2.1" fields={@fields} />
                        <label>
                          Lease in seconds
                          <input
                            name="fields[lease]"
                            value={@fields["lease"]}
                            type="number"
                            min="600"
                            max="604800"
                            required
                          />
                        </label>
                      </div>
                    <% end %>
                    <div class="plan-buttons">
                      <.dm_btn
                        id="profile-review"
                        type="submit"
                        variant="primary"
                        disabled={@profile != "unbound" and @context.interfaces == []}
                      >
                        Review profile
                      </.dm_btn>
                    </div>
                  </form>
                </section>

                <section class="panel plan-summary">
                  <div class="plan-head">
                    <h2>{profile_label(@profile)} review</h2>
                    <.dm_badge variant={if @checked, do: "success", else: "neutral"} soft pill>
                      {if @checked, do: "Syntax checked", else: "Draft"}
                    </.dm_badge>
                  </div>
                  <p>
                    {if @profile == "kea",
                      do: "A standalone DHCPv4 configuration",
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

  defp ip(assigns) do
    ~H"""
    <label>
      {@title}
      <input
        name={"fields[#{@name}]"}
        type="text"
        value={@fields[@name]}
        maxlength="15"
        required
        placeholder={@example}
        spellcheck="false"
      />
    </label>
    """
  end
end
