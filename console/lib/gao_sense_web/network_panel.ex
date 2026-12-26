defmodule GaoSenseWeb.NetworkPanel do
  @moduledoc "Each LiveView owns its drafts and any active watchdog ticket."
  use Phoenix.LiveComponent

  import DuskmoonPhoenix.Component.Action.Button, only: [dm_btn: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  alias GaoSenseWeb.NetworkPlan, as: Plan
  alias GaoSenseWeb.{EditTrial, Source}

  @operations [
    {"address-set", "Change IPv4 address"},
    {"vlan-add", "Create VLAN"},
    {"vlan-delete", "Remove VLAN"},
    {"route-add", "Add static route"},
    {"route-delete", "Remove static route"}
  ]
  @groups [
    {"rules", "Filter rules"},
    {"aliases", "Aliases"},
    {"nat", "Outbound NAT"},
    {"forwards", "Port forwards"}
  ]
  @sections [{"network", "Network"}, {"policy", "Firewall"}, {"trial", "PF trials"}]

  @impl true
  def mount(socket) do
    {:ok,
     assign(socket,
       section: "network",
       gate: EditTrial.new(),
       live: false,
       op: "address-set",
       kind: "rules",
       trial: "firewall",
       plan: Plan.empty(),
       context: nil,
       fields: %{},
       editing: nil,
       command: nil,
       review: nil,
       notice: nil,
       operations: @operations,
       groups: @groups,
       sections: @sections
     )}
  end

  @impl true
  def update(%{expired: deadline}, %{assigns: %{gate: gate}} = socket) do
    if is_binary(gate.ticket) and gate.deadline == deadline and is_nil(gate.working) do
      {:ok, socket |> assign(:gate, EditTrial.finish(gate, {:error, :expired})) |> reset()}
    else
      {:ok, socket}
    end
  end

  def update(assigns, socket) do
    live = assigns.mode == :local and Source.edits?()
    was_live = socket.assigns.live
    context = Plan.context(assigns.mode, assigns.snapshot)
    previous = socket.assigns.context
    changed = previous != context or socket.assigns[:error] != assigns.error or was_live != live
    gate = socket.assigns.gate

    gate =
      cond do
        was_live != live -> EditTrial.new()
        gate.ticket || gate.working -> gate
        changed -> EditTrial.new()
        not assigns.active -> EditTrial.invalidate(gate)
        true -> gate
      end

    socket =
      assign(socket,
        active: assigns.active,
        live: live,
        gate: gate,
        trial: if(live, do: "restore", else: socket.assigns.trial),
        mode: assigns.mode,
        error: assigns.error,
        context: context,
        nics: Plan.physical(context.assignments)
      )

    {:ok,
     if(changed and is_nil(gate.working) and is_nil(gate.ticket), do: reset(socket), else: socket)}
  end

  defp reset(socket) do
    a = socket.assigns
    demo = a.mode == :demo
    rev = if demo, do: "0", else: a.gate.revision || ""

    fields =
      case a.section do
        "network" ->
          %{
            "revision" => rev,
            "device" => (List.first(a.nics) || %{})[:device] || "",
            "address" => if(demo, do: "192.0.2.9/24", else: ""),
            "tag" => if(demo, do: "37", else: ""),
            "prefix" => if(demo, do: "203.0.113.0/24", else: ""),
            "gateway" => if(demo, do: "192.0.2.2", else: "")
          }

        "trial" ->
          %{"revision" => rev, "digest" => ""}

        "policy" ->
          initial(a.kind, a.context.assignments, demo)
      end

    assign(socket,
      gate: EditTrial.invalidate(a.gate),
      fields: fields,
      editing: nil,
      command: nil,
      review: nil,
      notice: nil
    )
  end

  defp initial("aliases", _, demo),
    do: %{
      "name" => if(demo, do: "WebPorts", else: ""),
      "type" => "port",
      "values" => if(demo, do: "80, 443", else: "")
    }

  defp initial(kind, interfaces, demo) do
    preferred = if kind == "rules", do: "lan", else: "wan"
    nic = Enum.find(interfaces, List.first(interfaces), &(&1.id == preferred))
    id = if nic, do: nic.id, else: ""

    values =
      case kind do
        "rules" ->
          %{
            "action" => "block",
            "interface" => id,
            "protocol" => "tcp",
            "family" => "inet",
            "source" => id,
            "destination" => "any",
            "port" => if(demo, do: "23", else: "any")
          }

        "nat" ->
          %{"interface" => id, "source" => "lan", "destination" => "any", "target" => id <> "ip"}

        "forwards" ->
          %{
            "interface" => id,
            "protocol" => "tcp",
            "source" => "any",
            "port" => "8443",
            "target" => if(demo, do: "192.0.2.10", else: ""),
            "target_port" => "443"
          }
      end

    values
  end

  @impl true
  def handle_event(_, _, %{assigns: %{active: false}} = socket), do: {:noreply, socket}

  def handle_event(_, _, %{assigns: %{gate: %{working: op}}} = socket) when not is_nil(op),
    do: {:noreply, socket}

  def handle_event("approve", params, %{assigns: %{live: true} = a} = socket) do
    case EditTrial.prepare(a, params) do
      {:ok, gate, fun} ->
        {:noreply, socket |> assign(:gate, gate) |> start_async(:approval, fun)}

      :ignore ->
        gate = %{
          a.gate
          | nonce: EditTrial.new().nonce,
            feedback: "Check the separate change password and review the current action."
        }

        {:noreply, assign(socket, :gate, gate)}
    end
  end

  def handle_event(_, _, %{assigns: %{gate: %{ticket: id}}} = socket) when is_binary(id),
    do: {:noreply, socket}

  def handle_event("section", %{"section" => section}, socket)
      when section in ~w(network policy trial),
      do: {:noreply, socket |> assign(:section, section) |> reset()}

  def handle_event("kind", %{"kind" => kind}, %{assigns: %{section: "policy"}} = socket)
      when kind in ~w(rules aliases nat forwards),
      do: {:noreply, socket |> assign(:kind, kind) |> reset()}

  def handle_event("operation", %{"operation" => op}, %{assigns: %{section: "network"}} = socket)
      when op in ~w(address-set vlan-add vlan-delete route-add route-delete),
      do: {:noreply, socket |> assign(:op, op) |> reset()}

  def handle_event(
        "operation",
        %{"operation" => op},
        %{assigns: %{section: "trial", live: false}} = socket
      )
      when op in ~w(firewall restore),
      do: {:noreply, socket |> assign(:trial, op) |> reset()}

  def handle_event("reset", _, socket), do: {:noreply, reset(socket)}

  def handle_event(_, _, %{assigns: %{error: error}} = socket) when not is_nil(error),
    do: {:noreply, socket}

  def handle_event(_, _, %{assigns: %{context: %{assignments: []}}} = socket),
    do: {:noreply, socket}

  def handle_event(event, %{"fields" => input}, socket)
      when event in ~w(change submit) and is_map(input) do
    fields = Map.take(input, Map.keys(socket.assigns.fields))
    gate = EditTrial.invalidate(socket.assigns.gate)
    fields = if socket.assigns.live, do: Map.delete(fields, "revision"), else: fields
    socket = assign(socket, gate: gate, command: nil, notice: nil, review: nil)

    if Enum.all?(fields, fn {k, v} ->
         is_binary(v) and byte_size(v) <= if(k == "values", do: 2100, else: 64)
       end) do
      socket = assign(socket, fields: Map.merge(socket.assigns.fields, fields))
      {:noreply, if(event == "submit", do: submit(socket), else: socket)}
    else
      {:noreply, assign(socket, notice: "Check the field lengths.")}
    end
  end

  def handle_event("review", _, %{assigns: %{section: "policy"}} = socket) do
    a = socket.assigns

    socket = assign(socket, :gate, EditTrial.invalidate(a.gate))

    case Plan.export(a.plan, a.context.assignments) do
      {:ok, json} -> {:noreply, assign(socket, review: json, notice: nil)}
      {:error, reason} -> {:noreply, assign(socket, review: nil, notice: message(reason))}
    end
  end

  def handle_event(
        event,
        %{"kind" => kind, "index" => index},
        %{assigns: %{section: "policy"}} = socket
      )
      when event in ~w(edit remove up down) and kind in ~w(aliases rules nat forwards) and
             is_binary(index) and byte_size(index) in 1..2 do
    rows = socket.assigns.plan[kind]

    case Integer.parse(index) do
      {i, ""} when i >= 0 and i < length(rows) ->
        {:noreply, row_event(event, socket, kind, i, rows)}

      _ ->
        {:noreply, socket}
    end
  end

  def handle_event(_, _, socket), do: {:noreply, socket}

  @impl true
  def handle_async(:approval, result, socket) do
    previous = socket.assigns.gate

    reply =
      case result do
        {:ok, value} -> value
        _ -> {:error, :unknown}
      end

    gate = EditTrial.finish(previous, reply)
    socket = assign(socket, :gate, gate)

    cond do
      is_binary(gate.ticket) ->
        ms = max(gate.deadline - EditTrial.now(), 0)

        if connected?(socket),
          do: send_update_after(socket.assigns.myself, [expired: gate.deadline], ms)

        {:noreply, socket}

      gate.digest && socket.assigns.active && !socket.assigns.error ->
        {:noreply, socket}

      true ->
        {:noreply, reset(socket)}
    end
  end

  defp row_event("edit", socket, kind, i, rows) do
    fields = Enum.at(rows, i)

    values =
      if kind == "aliases", do: Map.update!(fields, "values", &Enum.join(&1, ", ")), else: fields

    socket |> reset() |> assign(kind: kind, fields: values, editing: i)
  end

  defp row_event(action, socket, kind, i, rows) do
    rows =
      case action do
        "remove" -> List.delete_at(rows, i)
        "up" when i > 0 -> Enum.slide(rows, i, i - 1)
        "down" when i + 1 < length(rows) -> Enum.slide(rows, i, i + 1)
        _ -> rows
      end

    plan = Map.put(socket.assigns.plan, kind, rows)
    socket |> assign(:plan, plan) |> reset()
  end

  defp submit(%{assigns: %{section: "policy"} = a} = socket) do
    case Plan.draft(a.plan, a.kind, a.fields, a.editing, a.context.assignments) do
      {:ok, plan} -> socket |> assign(:plan, plan) |> reset()
      {:error, reason} -> assign(socket, notice: message(reason))
    end
  end

  defp submit(%{assigns: a} = socket) do
    result =
      case a.section do
        "network" -> Plan.network(a.context, a.op, a.fields)
        "trial" -> Plan.trial(a.trial, a.fields)
      end

    case result do
      {:ok, command} -> assign(socket, command: command)
      {:error, text} -> assign(socket, notice: text)
    end
  end

  defp message(:too_large), do: "Limit each group to 64 entries and the JSON file to 64 KiB."

  defp message(:invalid_alias),
    do: "Use a unique alias name and 1–32 distinct values of the selected type."

  defp message(:invalid_rule),
    do:
      "Include a filter rule. Check address families, aliases and ports. Ports require TCP or UDP."

  defp message(:invalid_nat),
    do: "Check the IPv4 networks and the translation address for this interface."

  defp message(:invalid_forward), do: "Use an IPv4 target and numeric ports from 1 to 65535."
  defp message(:interface), do: "Use only active interfaces from the current snapshot."
  defp message(_), do: "Check the draft fields and referenced aliases."

  defp item("rules", r),
    do:
      "#{String.upcase(r["action"])} · #{r["interface"]} · #{r["family"]} · #{r["protocol"]} · #{r["source"]} → #{r["destination"]} · port #{r["port"]}"

  defp item("aliases", r), do: "#{r["name"]} · #{r["type"]} · #{Enum.join(r["values"], ", ")}"

  defp item("nat", r),
    do: "#{r["interface"]} · #{r["source"]} → #{r["destination"]} · via #{r["target"]}"

  defp item("forwards", r),
    do:
      "#{r["interface"]} · #{r["protocol"]} · #{r["source"]} → port #{r["port"]} → #{r["target"]}:#{r["target_port"]}"

  defp hint("rules"),
    do: "Inbound quick rules run in order. Use an IP, CIDR, interface, alias or any."

  defp hint("aliases"), do: "Use a unique name and up to 32 addresses, networks or ports."
  defp hint("nat"), do: "Translate IPv4 traffic leaving the selected interface."
  defp hint("forwards"), do: "Add a filter rule allowing the translated host and port separately."

  defp total(plan) do
    case Enum.sum(for {k, _} <- @groups, do: length(plan[k])) do
      1 -> "1 entry"
      n -> "#{n} entries"
    end
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div id="change-planner" hidden={!@active} class="planner" phx-hook="OperatorPlan">
      <div :if={@active}>
        <div class="plan-top">
          <div class="plan-tabs" role="group" aria-label="Change type">
            <button
              :for={{key, label} <- @sections}
              phx-click="section"
              phx-target={@myself}
              phx-value-section={key}
              aria-pressed={to_string(key == @section)}
            >{label}</button>
          </div>
          <span class="plan-mode">
            <span class="dot"></span>
            <%= if @live do %>
              Watchdog · {if @gate.revision,
                do: "Revision " <> @gate.revision,
                else: "Approval required"}
            <% else %>
              {if @mode == :demo, do: "Sample draft", else: "Session draft"} · Local approval
            <% end %>
          </span>
        </div>

        <div :if={@context.assignments == [] and is_nil(@error)} class="problem" role="status">
          No enabled assignments match an active interface. Run <code>gaosense-import</code>
          locally and refresh.
        </div>
        <div :if={@live} class="edit-bar">
          <p :if={@gate.feedback} role="status">{@gate.feedback}</p>
          <p :if={@gate.working} role="status">Waiting for the watchdog. Keep this window open.</p>
          <div :if={@gate.ticket} class="panel edit-active" id="active-trial">
            <h2>Trial in progress</h2>
            <p><code>{@gate.summary}</code></p>
            <p>
              Check reachability in a second session before confirming. Closing this view loses the approval. The watchdog rolls back after 60 seconds.
            </p>
            <.approval
              :if={!@gate.working}
              gate={@gate}
              target={@myself}
              actions={
                if @error,
                  do: [{"cancel", "Roll back"}],
                  else: [{"cancel", "Roll back"}, {"confirm", "Confirm change"}]
              }
            />
          </div>
          <section
            :if={!@gate.working and !@gate.revision and is_nil(@error) and @context.assignments != []}
            class="panel edit-active"
          >
            <h2>Check gateway status</h2>
            <p>
              Read the current revision before reviewing a change. Each action requires your separate change password.
            </p>
            <.approval gate={@gate} target={@myself} actions={[{"status", "Check status"}]} />
          </section>
          <p :if={@gate.revision && !@gate.ticket && @section != "network"}>
            {if @gate.durable,
              do: "Confirmed firewall changes persist across reboot.",
              else: "Firewall changes last until reboot."}
          </p>
        </div>
        <div
          :if={
            is_nil(@error) and @context.assignments != [] and
              (!@live or (!!@gate.revision and !@gate.ticket and !@gate.working))
          }
          class="plan-grid"
        >
          <section class="panel plan-edit">
            <h2>
              {case @section do
                "network" -> "Network change"
                "policy" -> if is_nil(@editing), do: "Add to policy", else: "Edit policy entry"
                "trial" -> "Firewall trial"
              end}
            </h2>
            <form
              :if={@section == "network"}
              id="change-operation"
              phx-change="operation"
              phx-target={@myself}
            >
              <.choice name="operation" title="Operation" options={@operations} value={@op} />
            </form>
            <form
              :if={@section == "trial" and !@live}
              id="firewall-operation"
              phx-change="operation"
              phx-target={@myself}
            >
              <.choice
                name="operation"
                title="Operation"
                options={[{"firewall", "Load checked policy"}, {"restore", "Restore previous policy"}]}
                value={@trial}
              />
            </form>
            <div :if={@section == "policy"} class="plan-kinds">
              <button
                :for={{key, title} <- @groups}
                phx-click="kind"
                phx-target={@myself}
                phx-value-kind={key}
                aria-pressed={to_string(@kind == key)}
              >{title}</button>
            </div>
            <form
              id={"change-#{@section}-#{@op}-#{@kind}-#{@trial}"}
              phx-target={@myself}
              phx-change="change"
              phx-submit="submit"
              autocomplete="off"
            >
              <%= case @section do %>
                <% "network" -> %>
                  <div :if={@op not in ["route-add", "route-delete"]}>
                    <.choice
                      name="fields[device]"
                      title={if @op == "address-set", do: "Interface", else: "Parent interface"}
                      options={for n <- @nics, do: {n.device, "#{String.upcase(n.id)} · #{n.device}"}}
                      value={@fields["device"]}
                    />
                    <p :for={n <- @nics} :if={n.device == @fields["device"]}>
                      Current · {n.addresses}
                    </p>
                  </div>
                  <.field
                    :if={@op == "address-set"}
                    name="address"
                    title="New IPv4 address / prefix"
                    example="192.0.2.9/24"
                    values={@fields}
                  />
                  <.field
                    :if={@op in ["vlan-add", "vlan-delete"]}
                    name="tag"
                    title="VLAN tag"
                    example="1–4094"
                    values={@fields}
                  />
                  <div :if={@op in ["route-add", "route-delete"]} class="plan-pair">
                    <.field
                      name="prefix"
                      title="Destination prefix"
                      example="203.0.113.0/24"
                      values={@fields}
                    />
                    <.field
                      name="gateway"
                      title="Existing gateway IP"
                      example="192.0.2.2"
                      values={@fields}
                    />
                  </div>
                <% "policy" -> %>
                  <p>{hint(@kind)}</p>
                  <.policy_fields kind={@kind} fields={@fields} interfaces={@context.assignments} />
                <% "trial" -> %>
                  <input :if={@live} type="hidden" name="fields[revision]" value={@gate.revision} />
                  <p :if={@trial == "firewall"}>
                    Run <code>gaosense-pf preview</code>
                    for installed XML or compile the exported policy locally. Use the SHA-256 from that command.
                  </p>
                  <.field
                    :if={@trial == "firewall"}
                    name="digest"
                    title="Compiled policy SHA-256"
                    example="64 hexadecimal characters"
                    values={@fields}
                  />
                  <p :if={@trial == "restore"}>
                    Start a timed trial of the previous managed ruleset.
                  </p>
              <% end %>
              <div :if={@section != "policy" and !@live}>
                <.field
                  name="revision"
                  title="Gateway revision"
                  example="Current revision"
                  values={@fields}
                />
                <p>Read with <code>gaosense-gateway status</code>.</p>
              </div>
              <p :if={@notice} class="plan-error" role="alert">{@notice}</p>
              <div class="plan-buttons">
                <.dm_btn type="submit" variant="primary" id="plan-submit">
                  {cond do
                    @section != "policy" -> "Review change"
                    is_nil(@editing) -> "Add to draft"
                    true -> "Save entry"
                  end}
                </.dm_btn>
                <button type="button" phx-click="reset" phx-target={@myself}>{if is_nil(@editing),
                  do: "Reset",
                  else: "Cancel edit"}</button>
              </div>
            </form>
          </section>

          <section :if={@section != "policy"} class="panel plan-summary">
            <div class="plan-head">
              <h2>Operator review</h2>
              <.dm_badge variant="success" soft pill>60s rollback</.dm_badge>
            </div>
            <div :if={@section == "network"} class="plan-interfaces">
              <div :for={n <- @context.assignments}>
                <strong>{String.upcase(n.id)}</strong><code>{n.device}</code><span>{n.addresses}</span>
              </div>
            </div>
            <p :if={is_nil(@command)}>
              {if @live,
                do: "Review the change before starting a timed trial.",
                else: "Review the change to prepare a command for the local root console."}
            </p>
            <div :if={@command} role="status">
              <h3>{if @live, do: "Proposed change", else: "Trial command"}</h3>
              <.copy id="trial-command" text={@command} />
            </div>
            <div class="plan-steps">
              <h3>Before confirming</h3>
              <p>
                {if @section == "network",
                  do:
                    "Check that the target, prefix and installed configuration agree. XML changes only on confirmation.",
                  else: "Review the full managed policy. A trial replaces the current managed anchor."}
              </p>
              <.approval
                :if={@live and !!@command}
                gate={@gate}
                target={@myself}
                actions={[
                  {if(@section == "network", do: "persist", else: "restore"), "Start 60s trial"}
                ]}
              />
              <p :if={!@live}>
                Verify connectivity from a second session. Use
                <code>gaosense-gateway confirm ID</code>
                within 60 seconds or <code>gaosense-gateway cancel ID</code> to revert.
              </p>
            </div>
          </section>
          <section :if={@section == "policy"} class="panel plan-summary">
            <div class="plan-head">
              <h2>Managed policy</h2>
              <.dm_badge variant="neutral" soft pill>
                {total(@plan)}
              </.dm_badge>
            </div>
            <p>
              Build a complete replacement for the managed anchor. Existing rules are not imported.
            </p>
            <div class="plan-list">
              <div :for={{k, title} <- @groups} :if={@plan[k] != []}>
                <h3>{title}</h3>
                <div :for={{r, i} <- Enum.with_index(@plan[k])} class="plan-row">
                  <span>{i + 1}. {item(k, r)}</span>
                  <div class="plan-row-actions">
                    <button
                      :for={
                        {event, label} <- [
                          {"up", "↑"},
                          {"down", "↓"},
                          {"edit", "Edit"},
                          {"remove", "Remove"}
                        ]
                      }
                      :if={event not in ["up", "down"] or (k != "aliases" and length(@plan[k]) > 1)}
                      disabled={
                        (event == "up" and i == 0) or (event == "down" and i == length(@plan[k]) - 1)
                      }
                      phx-target={@myself}
                      phx-click={event}
                      phx-value-index={i}
                      phx-value-kind={k}
                      aria-label={"#{String.capitalize(event)} #{title} #{i+1}"}
                    >{label}</button>
                  </div>
                </div>
              </div>
            </div>
            <p :if={@plan["rules"] == []}>Add at least one inbound filter rule to export.</p>
            <.dm_btn
              id="plan-review"
              variant="primary"
              disabled={@plan["rules"] == []}
              phx-click="review"
              phx-target={@myself}
            >
              Review policy
            </.dm_btn>
            <div :if={@review} class="plan-steps">
              <h3>{if @live, do: "Review and compile", else: "Local compilation"}</h3>
              <p :if={!@live}>
                Review the JSON and transfer <code>policy.json</code> to the root console.
              </p>
              <pre id="policy-json">{@review}</pre>
              <div class="plan-buttons">
                <button type="button" data-save-plan>Download policy.json</button>
                <button type="button" data-copy="policy-json">Copy JSON</button>
              </div>
              <p :if={@gate.digest}>Compiled SHA-256 <code>{@gate.digest}</code></p>
              <.approval
                :if={@live}
                gate={@gate}
                target={@myself}
                actions={
                  if @gate.digest,
                    do: [{"firewall", "Start 60s trial"}],
                    else: [{"plan", "Check policy"}]
                }
              />
              <.copy :if={!@live} id="policy-check" text="gaosense-pf plan < policy.json" />
              <button
                :if={!@live}
                class="plan-next"
                phx-click="section"
                phx-target={@myself}
                phx-value-section="trial"
              >Prepare PF trial →</button>
            </div>
          </section>
        </div>
        <span class="plan-clipboard" aria-live="polite"></span>
      </div>
    </div>
    """
  end

  defp approval(assigns) do
    ~H"""
    <form
      method="post"
      id={"approval-#{@gate.nonce}"}
      class="edit-approval"
      phx-submit="approve"
      phx-target={@target}
      autocomplete="off"
    >
      <input type="hidden" name="nonce" value={@gate.nonce} />
      <label>
        Change password
        <input
          type="password"
          name="_operator_password"
          minlength="24"
          maxlength="128"
          autocomplete="off"
          required
        />
      </label>
      <div class="plan-buttons">
        <button
          :for={{verb, label} <- @actions}
          type="submit"
          name="decision"
          value={verb}
          class="btn"
        >{label}</button>
      </div>
    </form>
    """
  end

  defp policy_fields(%{kind: "aliases"} = assigns) do
    ~H"""
    <div class="plan-pair">
      <.field name="name" title="Alias name" values={@fields} example="WebPorts" />
      <.choice
        name="fields[type]"
        title="Type"
        value={@fields["type"]}
        options={[{"host", "Host"}, {"network", "Network"}, {"port", "Port"}]}
      />
    </div>
    <label>
      Values <textarea
        name="fields[values]"
        rows="3"
        maxlength="2100"
        required
        placeholder="Separate values with commas or new lines"
      >{@fields["values"]}</textarea>
    </label>
    """
  end

  defp policy_fields(assigns) do
    ~H"""
    <div class="plan-pair">
      <.choice
        name="fields[interface]"
        title="Interface"
        value={@fields["interface"]}
        options={for n <- @interfaces, do: {n.id, "#{String.upcase(n.id)} · #{n.device}"}}
      />
      <.choice
        :if={@kind == "rules"}
        name="fields[action]"
        title="Action"
        value={@fields["action"]}
        options={[{"block", "Block"}, {"pass", "Pass"}]}
      />
      <.choice
        :if={@kind == "rules"}
        name="fields[family]"
        title="Family"
        value={@fields["family"]}
        options={[{"inet", "IPv4"}, {"inet6", "IPv6"}]}
      />
      <.choice
        :if={@kind != "nat"}
        name="fields[protocol]"
        title="Protocol"
        value={@fields["protocol"]}
        options={
          if @kind == "rules",
            do: [{"any", "Any"}, {"tcp", "TCP"}, {"udp", "UDP"}],
            else: [{"tcp", "TCP"}, {"udp", "UDP"}]
        }
      />
      <.field name="source" title="Source" values={@fields} example="lan or any" />
      <.field
        :if={@kind != "forwards"}
        name="destination"
        title="Destination"
        values={@fields}
        example="any"
      />
      <.field
        :if={@kind != "nat"}
        name="port"
        title={if @kind == "rules", do: "Destination port", else: "Listen port"}
        values={@fields}
        example={if @kind == "rules", do: "any, number or alias", else: "8443"}
      />
      <.field
        :if={@kind != "rules"}
        name="target"
        title={if @kind == "nat", do: "Translate to", else: "Target IPv4"}
        values={@fields}
        example={if @kind == "nat", do: "wanip", else: "192.0.2.10"}
      />
      <.field
        :if={@kind == "forwards"}
        name="target_port"
        title="Target port"
        example="443"
        values={@fields}
      />
    </div>
    """
  end

  defp field(assigns) do
    ~H"""
    <label>
      {@title}
      <input
        type="text"
        name={"fields[#{@name}]"}
        value={@values[@name]}
        placeholder={@example}
        maxlength="64"
        required
        spellcheck="false"
      />
    </label>
    """
  end

  defp choice(assigns) do
    ~H"""
    <label>
      {@title}
      <select name={@name} required>
        <option :for={{v, name} <- @options} value={v} selected={v == @value}>{name}</option>
      </select>
    </label>
    """
  end

  defp copy(assigns) do
    ~H"""
    <div class="plan-command">
      <code id={@id}>{@text}</code>
      <button type="button" data-copy={@id}>Copy</button>
    </div>
    """
  end
end
