defmodule GaoSenseWeb.NetworkPanel do
  @moduledoc "Each LiveView owns its drafts and any active watchdog ticket."
  use Phoenix.LiveComponent

  import DuskmoonPhoenix.Component.Action.Button, only: [dm_btn: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]
  alias GaoSenseWeb.NetworkPlan, as: Plan

  alias GaoSenseWeb.{
    DriftReport,
    EditTrial,
    NetworkBundle,
    NetworkTopology,
    PacketSuite,
    PolicyDraft,
    PolicyFlow,
    PolicyForwards,
    PolicyOrder,
    PolicyTrace,
    ServiceRecords,
    Source
  }

  @operations [
    {"address-set", "Change IPv4 address"},
    {"address6-add", "Add static IPv6 address"},
    {"address6-set", "Change static IPv6 address"},
    {"address6-delete", "Remove static IPv6 address"},
    {"vlan-add", "Create VLAN"},
    {"vlan-delete", "Remove VLAN"},
    {"vip-add", "Add IPv4 alias (VIP)"},
    {"vip-delete", "Remove IPv4 alias (VIP)"},
    {"bridge-add", "Create bridge"},
    {"bridge-delete", "Remove bridge"},
    {"lagg-add", "Create failover LAGG"},
    {"lagg-delete", "Remove failover LAGG"},
    {"gateway-add", "Add IPv4 gateway"},
    {"gateway-delete", "Remove IPv4 gateway"},
    {"gateway6-add", "Add IPv6 gateway"},
    {"gateway6-delete", "Remove IPv6 gateway"},
    {"route-add", "Add static IPv4 route"},
    {"route-delete", "Remove static IPv4 route"},
    {"route6-add", "Add static IPv6 route"},
    {"route6-delete", "Remove static IPv6 route"}
  ]
  @operation_ids Enum.map(@operations, &elem(&1, 0))
  @groups [
    {"rules", "Filter rules"},
    {"aliases", "Aliases"},
    {"nat", "Outbound NAT"},
    {"forwards", "Port forwards"}
  ]
  @sections [
    {"network", "Network"},
    {"policy", "Firewall"},
    {"deployment", "Deployment"},
    {"trial", "PF trials"}
  ]

  @impl true
  def mount(socket) do
    {:ok,
     assign(socket,
       section: "network",
       drift_filter: "all",
       gate: EditTrial.new(),
       live: false,
       op: "address-set",
       kind: "rules",
       trial: "firewall",
       plan: Plan.empty(),
       trace: nil,
       suite: %PacketSuite{},
       undo: nil,
       coverage: %{},
       forward_review: [],
       translations: PolicyOrder.translations(Plan.empty()),
       bundle: %NetworkBundle{},
       candidate: nil,
       obsolete: false,
       context: nil,
       fields: %{},
       editing: nil,
       command: nil,
       review: nil,
       notice: nil,
       operations: @operations,
       groups: @groups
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
        sections:
          if(live or assigns.mode == :demo,
            do: @sections ++ [{"drift", "Drift"}],
            else: @sections
          ),
        section:
          if(socket.assigns.section == "drift" and not live and assigns.mode != :demo,
            do: "network",
            else: socket.assigns.section
          ),
        candidate: if(assigns.active, do: socket.assigns.candidate),
        trace: if(assigns.active and not changed, do: socket.assigns.trace),
        suite: if(assigns.active and not changed, do: socket.assigns.suite, else: %PacketSuite{}),
        live: live,
        obsolete:
          gate.working in ~w(packet_read packet_save alias_read alias_save policy_current policy_history policy_version plan bundle_plan status drift drift_refresh repair_plan) and
            (socket.assigns.obsolete or changed or not assigns.active),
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
          kind = a.op |> String.split("-") |> hd()
          members = Map.get(a.context.members, kind, [])
          v6 = kind in ~w(address6 gateway6 route6)

          nic =
            if demo and a.op == "address6-add", do: Enum.at(a.nics, 1), else: List.first(a.nics)

          %{
            "revision" => rev,
            "device" => (nic || %{})[:device] || "",
            "address" =>
              cond do
                not demo -> ""
                a.op == "address6-delete" -> "2001:db8::1/64"
                a.op == "address6-add" -> "2001:db8:1::1/64"
                v6 -> "2001:db8::9/64"
                true -> "192.0.2.9/24"
              end,
            "tag" => if(demo, do: "37", else: ""),
            "alias" => if(demo, do: "192.0.2.5/32", else: ""),
            "link" => kind <> if(demo, do: "0", else: ""),
            "first" => elem(Enum.at(members, 0, {"", ""}), 0),
            "second" => elem(Enum.at(members, 1, {"", ""}), 0),
            "name" => if(demo, do: if(v6, do: "GS_LAN6", else: "GS_LAN"), else: "GS_"),
            "prefix" =>
              if(demo, do: if(v6, do: "2001:db8:2::/64", else: "203.0.113.0/24"), else: ""),
            "gateway" => if(demo, do: if(v6, do: "2001:db8::2", else: "192.0.2.2"), else: "")
          }

        "drift" ->
          %{}

        "deployment" ->
          %{
            "revision" => rev,
            "services" => a.bundle.services,
            "policy" => to_string(a.bundle.include_policy)
          }

        "trial" ->
          %{"revision" => rev, "digest" => ""}

        "policy" ->
          initial(a.kind, a.context.assignments, demo)
      end

    assign(socket,
      gate: EditTrial.invalidate(a.gate),
      fields: fields,
      trace: if(a.section == "policy", do: a.trace),
      suite: if(a.section in ~w(policy deployment), do: a.suite, else: %PacketSuite{}),
      drift_filter: "all",
      editing: nil,
      candidate: nil,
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

    Map.merge(Plan.defaults(kind), values)
  end

  @impl true
  def handle_event(_, _, %{assigns: %{active: false}} = socket), do: {:noreply, socket}

  def handle_event(_, _, %{assigns: %{gate: %{working: op}}} = socket) when not is_nil(op),
    do: {:noreply, socket}

  def handle_event("approve", params, %{assigns: %{live: true} = a} = socket) do
    case EditTrial.prepare(a, params) do
      {:ok, gate, fun} ->
        {:noreply, socket |> assign(gate: gate, obsolete: false) |> start_async(:approval, fun)}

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

  def handle_event("section", %{"section" => "drift"}, %{assigns: a} = socket)
      when a.live or a.mode == :demo do
    {:noreply, socket |> assign(section: "drift", gate: EditTrial.new()) |> reset()}
  end

  def handle_event(
        "repair-select",
        %{"kind" => kind, "target" => target, "nonce" => nonce},
        %{assigns: %{section: "drift", live: true, error: nil, gate: gate, drift_filter: filter}} =
          socket
      )
      when filter in ~w(all drift) and is_nil(gate.repair) and nonce == gate.nonce do
    if row = DriftReport.repair(gate.drift, kind, target) do
      {:noreply, assign(socket, :gate, %{EditTrial.new() | drift: gate.drift, repair: row})}
    else
      {:noreply, socket}
    end
  end

  def handle_event("repair-discard", _, %{assigns: %{section: "drift", gate: gate}} = socket)
      when not is_nil(gate.repair),
      do: {:noreply, assign(socket, :gate, %{EditTrial.new() | drift: gate.drift})}

  def handle_event(
        "drift-filter",
        %{"filter" => filter},
        %{assigns: %{section: "drift"}} = socket
      )
      when filter in ~w(all drift unknown ok),
      do: {:noreply, assign(socket, :drift_filter, filter)}

  def handle_event("section", %{"section" => section}, socket)
      when section in ~w(network policy deployment trial),
      do: {:noreply, socket |> assign(:section, section) |> reset()}

  def handle_event("kind", %{"kind" => kind}, %{assigns: %{section: "policy"}} = socket)
      when kind in ~w(rules aliases nat forwards),
      do: {:noreply, socket |> assign(:kind, kind) |> reset()}

  def handle_event("operation", %{"operation" => op}, %{assigns: %{section: "network"}} = socket)
      when op in @operation_ids,
      do: {:noreply, socket |> assign(:op, op) |> reset()}

  def handle_event(
        "operation",
        %{"operation" => op},
        %{assigns: %{section: "trial", live: false}} = socket
      )
      when op in ~w(firewall restore),
      do: {:noreply, socket |> assign(:trial, op) |> reset()}

  def handle_event(_, _, %{assigns: %{section: "drift"}} = socket), do: {:noreply, socket}

  def handle_event("reset", _, socket), do: {:noreply, reset(socket)}

  def handle_event(_, _, %{assigns: %{error: error}} = socket) when not is_nil(error),
    do: {:noreply, socket}

  def handle_event(_, _, %{assigns: %{context: %{assignments: []}}} = socket),
    do: {:noreply, socket}

  def handle_event(
        "order-gateways",
        %{"nonce" => nonce},
        %{assigns: %{section: "deployment", gate: %{nonce: nonce}, bundle: bundle}} = socket
      ) do
    case NetworkBundle.reorder(bundle) do
      {:ok, updated} when updated != bundle ->
        {:noreply, socket |> assign(:bundle, updated) |> reset()}

      _ ->
        {:noreply, socket}
    end
  end

  def handle_event(
        "queue-row",
        %{"move" => move, "index" => i, "nonce" => nonce},
        %{assigns: %{section: "deployment", gate: %{nonce: nonce}} = a} = socket
      )
      when move in ~w(up down remove) and is_binary(i) and byte_size(i) == 1 do
    {:noreply, socket |> assign(:bundle, NetworkBundle.move(a.bundle, move, i)) |> reset()}
  end

  def handle_event(
        "packet-forward",
        %{"index" => index, "nonce" => nonce},
        %{
          assigns:
            %{
              section: "policy",
              candidate: nil,
              gate: %{nonce: nonce},
              plan: %{"rules" => [_ | _]}
            } = a
        } = socket
      )
      when is_binary(index) and byte_size(index) in 1..3 do
    with {i, ""} when i >= 0 <- Integer.parse(index),
         {:ok, row} <- Enum.fetch(a.forward_review, i),
         %PolicyTrace{} = trace <- PolicyTrace.from_forward(a.plan, a.context.assignments, row) do
      {:noreply, assign(socket, trace: trace)}
    else
      _ -> {:noreply, socket}
    end
  end

  def handle_event(
        "packet-toggle",
        %{"nonce" => nonce},
        %{
          assigns:
            %{
              section: "policy",
              candidate: nil,
              gate: %{nonce: nonce},
              plan: %{"rules" => [_ | _]}
            } = a
        } = socket
      ) do
    trace =
      if is_nil(a.trace), do: PolicyTrace.new(a.plan, a.context.assignments, a.mode == :demo)

    {:noreply, assign(socket, trace: trace)}
  end

  def handle_event(
        event,
        %{"packet" => fields, "nonce" => nonce},
        %{
          assigns:
            %{section: "policy", candidate: nil, trace: %PolicyTrace{}, gate: %{nonce: nonce}} = a
        } = socket
      )
      when event in ~w(packet-change packet-test) do
    trace = PolicyTrace.input(a.trace, fields, event, a.plan, a.context.assignments)
    {:noreply, assign(socket, trace: trace)}
  end

  def handle_event(
        "packet-suite",
        %{"nonce" => nonce} = params,
        %{
          assigns:
            %{
              section: "policy",
              candidate: nil,
              gate: %{nonce: nonce},
              plan: %{"rules" => [_ | _]}
            } = a
        } = socket
      ) do
    nics = a.context.assignments

    suite =
      case {params, a.trace} do
        {%{"op" => "capture"}, %PolicyTrace{steps: steps}} when is_list(steps) ->
          PacketSuite.capture(a.suite, a.trace, a.plan, nics)

        {%{"op" => "load", "json" => json}, _} ->
          PacketSuite.load(a.suite, json, a.plan, nics)

        {%{"op" => "run"}, _} when a.suite.cases != [] ->
          PacketSuite.run(a.suite, a.plan, nics)

        {%{"op" => "remove", "index" => i}, _} ->
          PacketSuite.remove(a.suite, i)

        _ ->
          a.suite
      end

    if suite.cases == a.suite.cases do
      {:noreply, assign(socket, suite: suite)}
    else
      {:noreply,
       assign(socket, suite: suite, gate: EditTrial.invalidate(a.gate), review: nil, notice: nil)}
    end
  end

  def handle_event(
        "load-gateway-tests",
        %{"nonce" => nonce},
        %{
          assigns:
            %{
              section: "policy",
              live: true,
              candidate: nil,
              review: nil,
              editing: nil,
              gate: %{nonce: nonce, packets: %{"cases" => tests}}
            } = a
        } = socket
      ) do
    suite = PacketSuite.run(%PacketSuite{cases: tests}, a.plan, a.context.assignments)
    {:noreply, assign(socket, suite: suite, gate: EditTrial.invalidate(a.gate), notice: nil)}
  end

  def handle_event(
        "inspect-policy",
        %{"json" => data},
        %{assigns: %{section: "policy"} = a} = socket
      ) do
    socket = reset(socket)

    case PolicyDraft.parse(data, a.context.assignments) do
      {:ok, candidate} -> {:noreply, assign(socket, :candidate, candidate)}
      {:error, reason} -> {:noreply, assign(socket, notice: message(reason))}
    end
  end

  def handle_event(
        "replace-aliases",
        %{"nonce" => nonce},
        %{
          assigns:
            %{
              section: "policy",
              kind: "aliases",
              live: true,
              editing: nil,
              candidate: nil,
              review: nil,
              gate: %{nonce: nonce, library: %{"aliases" => saved}}
            } = a
        } = socket
      ) do
    case GaoSense.AliasCatalog.replace(a.plan, saved) do
      {:ok, plan} -> {:noreply, replace_plan(socket, plan)}
      {:error, reason} -> {:noreply, assign(socket, notice: message(reason))}
    end
  end

  def handle_event(
        "replace-policy",
        %{"nonce" => nonce},
        %{assigns: %{section: "policy", candidate: %{plan: plan}, gate: %{nonce: nonce}}} = socket
      ) do
    {:noreply, replace_plan(socket, plan)}
  end

  def handle_event(
        "promote-rule",
        %{"index" => index, "nonce" => nonce} = params,
        %{assigns: %{section: "policy", candidate: nil, gate: %{nonce: nonce}} = a} = socket
      )
      when is_binary(index) and byte_size(index) in 1..2 do
    kind = Map.get(params, "kind", "rules")

    with true <- kind in ~w(rules nat forwards),
         {i, ""} <- Integer.parse(index),
         %{prior: before, conflict: true} <- issue(kind, i, a.coverage, a.translations) do
      plan = Map.update!(a.plan, kind, &Enum.slide(&1, i, before))
      {:noreply, replace_plan(socket, plan)}
    else
      _ -> {:noreply, socket}
    end
  end

  def handle_event(
        "undo-policy",
        %{"nonce" => nonce},
        %{assigns: %{section: "policy", undo: prior, candidate: nil, gate: %{nonce: nonce}}} =
          socket
      )
      when is_map(prior) do
    {:noreply, socket |> replace_plan(prior) |> assign(:undo, nil)}
  end

  def handle_event(event, %{"fields" => input} = params, socket)
      when event in ~w(change submit) and is_map(input) do
    fields = Map.take(input, Map.keys(socket.assigns.fields))
    gate = EditTrial.invalidate(socket.assigns.gate)
    fields = if socket.assigns.live, do: Map.delete(fields, "revision"), else: fields
    socket = assign(socket, gate: gate, command: nil, notice: nil, review: nil, candidate: nil)

    if Enum.all?(fields, fn {k, v} ->
         is_binary(v) and byte_size(v) <= if(k == "values", do: 2100, else: 64)
       end) do
      merged = Map.merge(socket.assigns.fields, fields)

      fields =
        if event == "change" and socket.assigns.section == "policy" and
             socket.assigns.kind in ~w(rules nat),
           do: filter_fields(merged),
           else: merged

      socket = assign(socket, fields: fields)

      next =
        case {socket.assigns.section, event, params["intent"]} do
          {"deployment", event, _} ->
            case NetworkBundle.options(socket.assigns.bundle, socket.assigns.fields) do
              {:ok, bundle} ->
                socket = assign(socket, :bundle, bundle)
                if event == "submit", do: submit(socket), else: socket

              :error ->
                assign(
                  socket,
                  :notice,
                  "Select one firewall mode and a valid combination of services."
                )
            end

          {"network", "submit", "queue"} ->
            queue(socket)

          {_, "submit", _} ->
            submit(socket)

          _ ->
            socket
        end

      {:noreply, next}
    else
      {:noreply, assign(socket, notice: "Check the field lengths.")}
    end
  end

  def handle_event("review", _, %{assigns: %{section: "policy"}} = socket) do
    a = socket.assigns

    socket = assign(socket, gate: EditTrial.invalidate(a.gate), candidate: nil)

    suite = PacketSuite.run(a.suite, a.plan, a.context.assignments)
    socket = assign(socket, suite: suite)

    with {:ok, json} <- Plan.export(a.plan, a.context.assignments),
         true <- PacketSuite.matched?(suite) do
      {:noreply, assign(socket, review: json, notice: nil)}
    else
      false ->
        {:noreply,
         assign(socket, review: nil, notice: "Review the failed packet tests before continuing.")}

      {:error, reason} ->
        {:noreply, assign(socket, review: nil, notice: message(reason))}
    end
  end

  def handle_event(
        event,
        %{"kind" => kind, "index" => index},
        %{assigns: %{section: "policy"}} = socket
      )
      when event in ~w(edit remove up down copy) and kind in ~w(aliases rules nat forwards) and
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

    gate =
      if socket.assigns.obsolete, do: EditTrial.new(), else: EditTrial.finish(previous, reply)

    socket =
      if socket.assigns.section == "deployment" and previous.working == "confirm" and reply == :ok do
        assign(socket, :bundle, %NetworkBundle{})
      else
        socket
      end

    socket = assign(socket, :gate, gate)

    cond do
      previous.working in ~w(drift drift_refresh) ->
        {:noreply, assign(socket, drift_filter: "all")}

      is_binary(gate.ticket) ->
        ms = max(gate.deadline - EditTrial.now(), 0)

        if connected?(socket),
          do: send_update_after(socket.assigns.myself, [expired: gate.deadline], ms)

        {:noreply, socket}

      previous.working in ~w(packet_read packet_save) and is_map(gate.packets) ->
        {:noreply, assign(socket, notice: nil)}

      previous.working in ~w(alias_read alias_save) and is_map(gate.library) ->
        {:noreply, assign(socket, notice: nil)}

      previous.working == "policy_history" and is_list(gate.versions) ->
        {:noreply, socket}

      previous.working in ~w(policy_current policy_version) and gate.revision != nil and
          match?({:ok, _}, reply) ->
        {:ok, %{policy: plan, digest: sha}} = reply

        case Plan.export(plan, socket.assigns.context.assignments) do
          {:ok, bytes} ->
            {:noreply,
             assign(socket, notice: nil, candidate: %{normalized: bytes, plan: plan, digest: sha})}

          {:error, reason} ->
            {:noreply, assign(socket, notice: message(reason))}
        end

      (gate.digest || gate.bundle) && socket.assigns.active && !socket.assigns.error ->
        {:noreply, socket}

      true ->
        {:noreply, reset(socket)}
    end
  end

  defp policy_actions(nil),
    do: [{"policy_current", "Read confirmed policy"}, {"policy_history", "Browse versions"}]

  defp policy_actions(rows) do
    open =
      if Enum.any?(rows, &(&1.kind == "portable")),
        do: [{"policy_version", "Open selected version"}],
        else: []

    open ++ [{"policy_history", "Refresh versions"}]
  end

  defp filter_fields(%{"protocol" => protocol, "family" => family} = fields)
       when protocol in ~w(icmp ipv6-icmp) do
    %{
      fields
      | "protocol" => if(family == "inet6", do: "ipv6-icmp", else: "icmp"),
        "port" => "any",
        "source_port" => "any"
    }
  end

  defp filter_fields(%{"protocol" => "any"} = fields),
    do: %{fields | "port" => "any", "source_port" => "any"}

  defp filter_fields(fields), do: fields

  defp issue("rules", index, coverage, _), do: coverage[index]
  defp issue(kind, index, _, translations), do: get_in(translations, [kind, index])

  # Cache containment once per accepted plan, independently of poll ticks
  # and form input. Every edit, including undo, invalidates old approvals.
  defp replace_plan(socket, plan) do
    socket
    |> assign(
      plan: plan,
      undo: socket.assigns.plan,
      trace: if(plan["rules"] != [], do: PolicyTrace.invalidate(socket.assigns.trace)),
      suite: PacketSuite.invalidate(socket.assigns.suite),
      coverage: PolicyOrder.check(plan),
      forward_review: PolicyForwards.analyze(plan),
      translations: PolicyOrder.translations(plan)
    )
    |> reset()
  end

  defp row_event("remove", socket, "aliases", i, rows) do
    alias_name = Enum.fetch!(rows, i)["name"]

    if PolicyDraft.references(socket.assigns.plan, alias_name) > 0 do
      socket
      |> reset()
      |> assign(:notice, "Update references to #{alias_name} before removing this alias.")
    else
      replace_plan(socket, Map.put(socket.assigns.plan, "aliases", List.delete_at(rows, i)))
    end
  end

  defp row_event(action, socket, kind, i, rows) when action in ~w(edit copy) do
    fields = Enum.at(rows, i)

    values =
      if kind == "aliases",
        do: Map.update!(fields, "values", &Enum.join(&1, ", ")),
        else: Map.merge(Plan.defaults(kind), fields)

    socket |> reset() |> assign(kind: kind, fields: values, editing: if(action == "edit", do: i))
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
    replace_plan(socket, plan)
  end

  defp queue(%{assigns: a} = socket) do
    with {:ok, row} <- NetworkBundle.item(a.context, a.op, a.fields),
         {:ok, bundle} <- NetworkBundle.append(a.bundle, row) do
      socket |> assign(:bundle, bundle) |> reset()
    else
      {:error, text} -> assign(socket, notice: text)
    end
  end

  defp submit(%{assigns: %{section: "network", op: op} = a} = socket) do
    if NetworkBundle.queue_only?(op),
      do: queue(socket),
      else: command(socket, Plan.network(a.context, op, a.fields))
  end

  defp submit(
         %{
           assigns: %{
             section: "deployment",
             live: true,
             bundle: %{include_policy: true},
             gate: %{durable: false}
           }
         } = socket
       ) do
    assign(
      socket,
      :notice,
      "Enable PF persistence or keep the current anchor before reviewing this deployment."
    )
  end

  defp submit(%{assigns: %{section: "deployment"} = a} = socket) do
    with {:ok, _revision} <- Plan.revision(a.fields["revision"]),
         {:ok, bundle} <- NetworkBundle.reorder(a.bundle),
         {:ok, bytes} <- NetworkBundle.export(bundle, a.plan, a.context),
         true <-
           not bundle.include_policy or
             PacketSuite.matched?(PacketSuite.run(a.suite, a.plan, a.context.assignments)) do
      notice = if bundle != a.bundle, do: "Reordered the queue to satisfy gateway dependencies."
      assign(socket, bundle: bundle, review: bytes, notice: notice)
    else
      false ->
        assign(socket,
          review: nil,
          notice: "Review the failed packet tests in Firewall before deploying this policy."
        )

      {:error, text} ->
        assign(socket, notice: text)
    end
  end

  defp submit(%{assigns: %{section: "policy"} = a} = socket) do
    case Plan.draft(a.plan, a.kind, a.fields, a.editing, a.context.assignments) do
      {:ok, plan} -> replace_plan(socket, plan)
      {:error, reason} -> assign(socket, notice: message(reason))
    end
  end

  defp submit(%{assigns: %{section: "trial"} = a} = socket),
    do: command(socket, Plan.trial(a.trial, a.fields))

  defp command(socket, {:ok, command}), do: assign(socket, command: command)
  defp command(socket, {:error, text}), do: assign(socket, notice: text)

  defp message(:invalid_plan), do: "Paste a complete policy.json with unique keys and version 1."

  defp message(:too_large),
    do: "Limit each group to 64 entries, all forwards to 256 mapped ports and JSON to 64 KiB."

  defp message(:invalid_alias),
    do:
      "Use a unique alias name and 1–32 distinct values of the selected type. Port ranges must not overlap."

  defp message(:invalid_rule),
    do:
      "Include a filter rule. Check address families, aliases and ports. Ports require TCP or UDP."

  defp message(:invalid_nat),
    do:
      "Check the IPv4 networks and use a single IPv4 host, host alias or the interface IP. Ports require TCP or UDP."

  defp message(:invalid_forward),
    do:
      "Use one IPv4 host and equal-length port ranges (1–64 ports each). Each target or mapping alias must have exactly one value."

  defp message(:interface), do: "Use only active interfaces from the current snapshot."
  defp message(_), do: "Check the draft fields and referenced aliases."

  defp hint("rules"),
    do:
      "Inbound quick rules run in order. TCP and UDP accept any, a port, a range (8000:8010) or a port alias."

  defp hint("aliases"),
    do:
      "Use a unique name and up to 32 addresses, networks or ports. Enter port ranges as 8000:8010."

  defp hint("nat"),
    do:
      "Translate to the interface IP, an IPv4 address or a single-host IPv4 alias. Choose TCP or UDP to match ports. Preserving the original source port can cause collisions."

  defp hint("forwards"),
    do:
      "Map equal-length ranges in order, e.g. 9440:9443 to 8440:8443. Use up to 64 ports per mapping and 256 total. Review the translated destination in a separate filter rule."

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
            >{label}<span :if={key == "deployment" and @bundle.queue != []} class="queued-count">{length(
              @bundle.queue
            )}</span></button>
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

        <div
          :if={@section != "drift" and @context.assignments == [] and is_nil(@error)}
          class="problem"
          role="status"
        >
          No enabled assignments match an active interface. Run <code>gaosense-import</code>
          locally and refresh.
        </div>
        <div :if={@live} class="edit-bar">
          <p :if={@gate.feedback} role="status">{@gate.feedback}</p>
          <p :if={@gate.working} role="status">Waiting for the watchdog. Keep this window open.</p>
          <div :if={@gate.ticket} class="panel edit-active" id="active-trial">
            <div class="plan-head">
              <h2>Trial in progress</h2>
              <strong
                id="trial-clock"
                phx-hook="TrialClock"
                phx-update="ignore"
                data-remaining={max(0, @gate.deadline - EditTrial.now())}
              >
                Automatic rollback pending
              </strong>
            </div>
            <p><code>{@gate.summary}</code></p>
            <p>
              Check reachability in a second session before confirming. Closing this view loses the approval. The watchdog enforces the 60-second limit.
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
            :if={
              @section != "drift" and !@gate.working and !@gate.revision and is_nil(@error) and
                @context.assignments != []
            }
            class="panel edit-active"
          >
            <h2>Check gateway status</h2>
            <p>
              Read the current revision before reviewing a change. Each action requires your separate change password.
            </p>
            <.approval gate={@gate} target={@myself} actions={[{"status", "Check status"}]} />
          </section>
          <p :if={@gate.revision && !@gate.ticket && @section not in ~w(network drift)}>
            {if @gate.durable,
              do: "Confirmed firewall changes persist across reboot.",
              else: "Firewall changes last until reboot."}
          </p>
        </div>
        <DriftReport.panel
          :if={@section == "drift" and is_nil(@error) and is_nil(@gate.ticket)}
          gate={@gate}
          live={@live}
          target={@myself}
          filter={@drift_filter}
          report={if @live, do: @gate.drift, else: DriftReport.sample()}
        />
        <div
          :if={
            @section != "drift" and is_nil(@error) and @context.assignments != [] and
              (!@live or (!!@gate.revision and !@gate.ticket and !@gate.working))
          }
          class="plan-grid"
        >
          <section class="panel plan-edit">
            <h2>
              {case @section do
                "network" -> "Network change"
                "policy" -> if is_nil(@editing), do: "Add to policy", else: "Edit policy entry"
                "deployment" -> "Deployment queue"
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
            <.queue_rows
              :if={@section == "deployment"}
              operations={@operations}
              rows={@bundle.queue}
              nonce={@gate.nonce}
              target={@myself}
            />
            <form
              id={"change-#{@section}-#{@op}-#{@kind}-#{@trial}"}
              phx-target={@myself}
              phx-change="change"
              phx-submit="submit"
              autocomplete="off"
            >
              <%= case @section do %>
                <% "network" -> %>
                  <div :if={
                    @op in ~w(address-set address6-add address6-set address6-delete vlan-add vlan-delete vip-add vip-delete)
                  }>
                    <.choice
                      name="fields[device]"
                      title={
                        if @op in ~w(vlan-add vlan-delete), do: "Parent interface", else: "Interface"
                      }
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
                  <div :if={@op in ~w(address6-add address6-set address6-delete)}>
                    <.field
                      name="address"
                      title={
                        if @op == "address6-delete",
                          do: "Current IPv6 address /64",
                          else: "New IPv6 address /64"
                      }
                      example="2001:db8::9/64"
                      values={@fields}
                    />
                    <p>
                      Use compressed lowercase IPv6. Changes must stay in the same /64. Link-local addresses are preserved.
                    </p>
                  </div>
                  <.field
                    :if={@op in ["vlan-add", "vlan-delete"]}
                    name="tag"
                    title="VLAN tag"
                    example="1–4094"
                    values={@fields}
                  />
                  <div :if={@op in ~w(vip-add vip-delete)}>
                    <.field
                      name="alias"
                      title="IPv4 alias /32"
                      example="192.0.2.5/32"
                      values={@fields}
                    />
                    <p>
                      Use the static subnet of the selected interface. The watchdog checks alias ownership before removal.
                    </p>
                  </div>
                  <.link_fields
                    :if={@op in ~w(bridge-add bridge-delete lagg-add lagg-delete)}
                    kind={hd(String.split(@op, "-"))}
                    fields={@fields}
                    members={@context.members}
                  />
                  <.routing_fields
                    :if={
                      @op in ~w(gateway-add gateway-delete gateway6-add gateway6-delete route-add route-delete route6-add route6-delete)
                    }
                    fields={@fields}
                    route={String.starts_with?(@op, "route")}
                    v6={@op in ~w(route6-add route6-delete gateway6-add gateway6-delete)}
                  />
                <% "policy" -> %>
                  <p>{hint(@kind)}</p>
                  <PolicyFlow.alias_impact
                    :if={@kind == "aliases" and is_integer(@editing)}
                    plan={@plan}
                    index={@editing}
                  />
                  <.policy_fields
                    kind={@kind}
                    fields={@fields}
                    interfaces={@context.assignments}
                    suggestions={PolicyDraft.suggestions(@plan, @context.assignments, @fields)}
                  />
                <% "deployment" -> %>
                  <.choice
                    name="fields[policy]"
                    title="Firewall"
                    value={@fields["policy"]}
                    options={[
                      {"false", "Keep current anchor"},
                      {"true", "Replace with draft · " <> total(@plan)}
                    ]}
                  />
                  <.choice
                    name="fields[services]"
                    required={false}
                    title="Saved profiles"
                    value={@fields["services"]}
                    options={NetworkBundle.choices()}
                  />
                  <p>
                    To replace the anchor, enable PF persistence. Each saved profile requires its own live deployment marker.
                  </p>
                  <p :if={@fields["services"] in ~w(kea6.radvd unbound.kea6.radvd)}>
                    Use the same interface and DNS server for DHCPv6 and managed or assisted advertisements.
                    The watchdog checks DHCPv6 before starting RA. Clients may retain leases and advertisements after rollback.
                  </p>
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
              <div :if={
                @section != "policy" and !@live and
                  !(@section == "network" and NetworkBundle.queue_only?(@op))
              }>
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
                    @section == "deployment" -> "Review deployment"
                    @section == "network" and NetworkBundle.queue_only?(@op) -> "Queue change"
                    @section != "policy" -> "Review change"
                    is_nil(@editing) -> "Add to draft"
                    true -> "Save entry"
                  end}
                </.dm_btn>
                <button
                  :if={
                    @section == "network" and @op in ~w(route-add route-delete vlan-add vlan-delete)
                  }
                  type="submit"
                  name="intent"
                  value="queue"
                  formnovalidate
                >Queue change</button>
                <button type="button" phx-click="reset" phx-target={@myself}>{if is_nil(@editing),
                  do: "Reset",
                  else: "Cancel edit"}</button>
              </div>
            </form>
            <div
              :if={
                @section == "policy" and @live and @gate.durable and is_nil(@review) and
                  is_nil(@candidate) and @kind != "aliases"
              }
              class="plan-import"
            >
              <strong>Confirmed firewall policies</strong>
              <p>
                Inspect a saved version before replacing this draft. Only portable policies can be reopened.
              </p>
              <.approval gate={@gate} target={@myself} actions={policy_actions(@gate.versions)}>
                <fieldset :if={is_list(@gate.versions)} class="policy-history">
                  <legend>Recent versions</legend>
                  <p :if={@gate.versions == []}>No confirmed policies yet.</p>
                  <label :for={{row, i} <- Enum.with_index(@gate.versions)}>
                    <input
                      type="radio"
                      name="version"
                      value={row.sha}
                      disabled={row.kind != "portable"}
                    />
                    <span>
                      {if i == 0, do: "Current", else: "Earlier #{i}"} ·
                      <code title={row.sha}>{String.slice(row.sha, 0, 12)}</code>
                      <small :if={row.kind == "portable"}>
                        {Enum.at(row.counts, 0)} aliases · {Enum.at(row.counts, 1)} rules · {Enum.at(
                          row.counts,
                          2
                        )} NAT · {Enum.at(row.counts, 3)} forwards
                      </small>
                      <small :if={row.kind == "empty"}>Empty anchor</small>
                      <small :if={row.kind == "generated"}>Generated policy</small>
                    </span>
                  </label>
                </fieldset>
              </.approval>
            </div>
            <PolicyFlow.library
              :if={
                @section == "policy" and @live and @gate.durable and @kind == "aliases" and
                  is_nil(@review) and is_nil(@candidate) and is_nil(@editing)
              }
              plan={@plan}
              gate={@gate}
              target={@myself}
            />
            <details :if={@section == "policy"} class="plan-import" id="policy-import">
              <summary>Import policy.json</summary>
              <form
                id="policy-source"
                phx-submit="inspect-policy"
                phx-target={@myself}
                autocomplete="off"
              >
                <label>Portable policy JSON<textarea
                  rows="5"
                  name="json"
                  required
                  maxlength="65536"
                  spellcheck="false"
                ></textarea></label>
                <button type="submit">Check import</button>
              </form>
            </details>
          </section>

          <.deployment
            :if={@section == "deployment"}
            queue={@bundle.queue}
            steps={if @review, do: NetworkBundle.steps(@bundle)}
            policy={if @bundle.include_policy, do: @plan}
            interfaces={@context.assignments}
            gate={@gate}
            target={@myself}
            live={@live}
            review={@review}
            revision={@fields["revision"]}
          />
          <section :if={@section in ~w(network trial)} class="panel plan-summary">
            <div class="plan-head">
              <h2>Operator review</h2>
              <.dm_badge variant="success" soft pill>60s rollback</.dm_badge>
            </div>
            <NetworkTopology.diagram
              :if={@section == "network"}
              interfaces={@context.assignments}
              rows={draft_links(assigns)}
              policy={@plan}
              address={draft_address(assigns)}
            />
            <button
              :if={@section == "network" and @bundle.queue != []}
              class="queued-link"
              phx-click="section"
              phx-value-section="deployment"
              phx-target={@myself}
            >
              Open deployment · {length(@bundle.queue)} queued →
            </button>
            <p :if={is_nil(@command) and !(@section == "network" and NetworkBundle.queue_only?(@op))}>
              {if @live,
                do: "Review the change before starting a timed trial.",
                else: "Review the change to prepare a command for the local root console."}
            </p>
            <div :if={@command} role="status">
              <h3>{if @live, do: "Proposed change", else: "Trial command"}</h3>
              <.copy id="trial-command" text={@command} />
            </div>
            <div
              :if={@section == "trial" or not NetworkBundle.queue_only?(@op)}
              class="plan-steps"
            >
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
              Build a complete replacement for the managed anchor. Import an exported policy to resume editing.
            </p>
            <div :if={@candidate} class="plan-steps" id="policy-preview">
              <h3>Replace draft with {total(@candidate.plan)}</h3>
              <p :if={@candidate[:digest]}>Confirmed PF SHA-256 <code>{@candidate.digest}</code></p>
              <p>Confirm the entire replacement below. Live policy stays unchanged.</p>
              <PolicyFlow.conflicts coverage={PolicyOrder.check(@candidate.plan)} />
              <PolicyFlow.translations
                plan={@candidate.plan}
                coverage={PolicyOrder.translations(@candidate.plan)}
                jump={false}
              />
              <pre>{@candidate.normalized}</pre>
              <div class="plan-buttons">
                <button
                  type="button"
                  phx-click="replace-policy"
                  phx-value-nonce={@gate.nonce}
                  phx-target={@myself}
                >Replace draft</button>
                <button type="button" phx-click="reset" phx-target={@myself}>Discard import</button>
              </div>
            </div>
            <PolicyFlow.summary plan={@plan} interfaces={@context.assignments} />
            <PolicyFlow.forward_review
              :if={@forward_review != [] and is_nil(@candidate)}
              rows={@forward_review}
              test={@plan["rules"] != []}
              target={@myself}
              nonce={@gate.nonce}
            />
            <PolicyFlow.packet
              :if={@plan["rules"] != [] and is_nil(@candidate)}
              trace={@trace}
              interfaces={@context.assignments}
              nonce={@gate.nonce}
              target={@myself}
            />
            <PolicyFlow.suite
              :if={@plan["rules"] != [] and is_nil(@candidate)}
              suite={@suite}
              gate={@gate}
              durable={@live and @gate.durable == true and is_nil(@review) and is_nil(@editing)}
              nonce={@gate.nonce}
              target={@myself}
            />
            <PolicyFlow.order plan={@plan} coverage={@coverage} />
            <PolicyFlow.translations plan={@plan} coverage={@translations} jump={true} />
            <button
              :if={@undo && is_nil(@candidate)}
              class="pf-undo"
              type="button"
              phx-click="undo-policy"
              phx-target={@myself}
              phx-value-nonce={@gate.nonce}
            >Undo last draft change</button>
            <div class="plan-list">
              <div :for={{k, title} <- @groups} :if={@plan[k] != []}>
                <h3>{title}</h3>
                <div
                  :for={{r, i} <- Enum.with_index(@plan[k])}
                  class="plan-row"
                  id={"pf-#{k}-#{i}"}
                  tabindex="-1"
                >
                  <PolicyFlow.alias_row :if={k == "aliases"} row={r} index={i} plan={@plan} />
                  <PolicyFlow.entry
                    :if={k != "aliases"}
                    kind={k}
                    row={r}
                    index={i}
                    aliases={@plan["aliases"]}
                  />
                  <PolicyFlow.coverage
                    :if={is_map(issue(k, i, @coverage, @translations))}
                    kind={k}
                    issue={issue(k, i, @coverage, @translations)}
                    index={i}
                    target={@myself}
                    nonce={@gate.nonce}
                    movable={is_nil(@candidate)}
                  />
                  <div class="plan-row-actions">
                    <button
                      :for={
                        {event, label} <- [
                          {"up", "↑"},
                          {"down", "↓"},
                          {"edit", "Edit"},
                          {"copy", "Copy"},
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

  defp draft_address(%{command: cmd, op: op, fields: fields})
       when is_binary(cmd) and op in ~w(address-set address6-add address6-set address6-delete),
       do: %{device: fields["device"], value: fields["address"], remove: op == "address6-delete"}

  defp draft_address(_), do: nil

  defp draft_links(%{command: command, context: ctx, fields: fields, op: op, bundle: bundle})
       when is_binary(command) do
    case NetworkBundle.item(ctx, op, fields) do
      {:ok, row} -> [row]
      _ -> bundle.queue
    end
  end

  defp draft_links(a), do: a.bundle.queue

  defp queue_rows(assigns) do
    ~H"""
    <div class="plan-list network-queue">
      <p :if={@rows == []}>Queue one to eight network operations to start a deployment.</p>
      <div
        :for={{row, i} <- Enum.with_index(@rows)}
        class="plan-row"
        id={"network-row-#{i}"}
        tabindex="-1"
      >
        <strong>{i + 1}. {elem(List.keyfind(@operations, row["action"], 0), 1)}</strong>
        <div class="queue-detail"><code>{row["target"]}</code> · <code>{row["address"]}</code></div>
        <div class="plan-row-actions">
          <button
            :for={{move, label} <- [{"up", "↑"}, {"down", "↓"}, {"remove", "Remove"}]}
            type="button"
            phx-click="queue-row"
            phx-target={@target}
            phx-value-nonce={@nonce}
            phx-value-index={i}
            phx-value-move={move}
            aria-label={"#{String.capitalize(move)} operation #{i+1}"}
            disabled={(move == "up" and i == 0) or (move == "down" and i + 1 == length(@rows))}
          >{label}</button>
        </div>
      </div>
      <button type="button" phx-click="section" phx-value-section="network" phx-target={@target}>+ Add network operation</button>
    </div>
    """
  end

  defp step_title("network/" <> position, rows) do
    row = Enum.at(rows, String.to_integer(position) - 1)
    {_, label} = List.keyfind(@operations, row["action"], 0)
    label <> " · " <> row["target"]
  end

  defp step_title("firewall", _), do: "Load firewall policy"
  defp step_title("publish", _), do: "Publish config.xml on confirmation"

  defp step_title("service/" <> name, _) do
    {_, label} = List.keyfind(NetworkBundle.choices(), name, 0)
    "Activate " <> label
  end

  defp deployment(assigns) do
    ~H"""
    <section class="panel plan-summary">
      <div class="plan-head">
        <h2>Deployment review</h2>
        <.dm_badge variant="success" soft pill>60s rollback</.dm_badge>
      </div>
      <NetworkTopology.diagram
        interfaces={@interfaces}
        rows={@queue}
        address={nil}
        policy={@policy}
        target={@target}
        nonce={@gate.nonce}
      />
      <PolicyFlow.summary :if={@policy} plan={@policy} interfaces={@interfaces} />
      <PolicyFlow.conflicts :if={@policy} coverage={PolicyOrder.check(@policy)} />
      <PolicyFlow.translations
        :if={@policy}
        plan={@policy}
        coverage={PolicyOrder.translations(@policy)}
        jump={false}
      />
      <p :if={
        Enum.any?(
          @queue,
          &(&1["action"] in ~w(route-add route-delete gateway-add gateway-delete route6-add route6-delete gateway6-add gateway6-delete))
        )
      }>
        Review places each gateway before its new routes and removes dependent routes before deleting the gateway.
      </p>
      <p :if={Enum.any?(@queue, &(&1["action"] in ~w(bridge-add bridge-delete lagg-add lagg-delete)))}>
        Check port membership and failover order. A reload can bring the new device up.
      </p>
      <div :if={@review} class="plan-steps" id="deployment-review">
        <h3>Execution order · revision {@revision}</h3>
        <ol id="deployment-order">
          <li :for={step <- @steps}>
            <strong>{step_title(step["id"], @queue)}</strong> <code>{step["id"]}</code>
            <span :if={step["requires"] != []}> · requires {Enum.join(step["requires"], ", ")}</span>
          </li>
        </ol>
        <p>
          Network numbers match the queue. Rollback restores attempted changes in reverse order.
        </p>
        <pre id="bundle-json">{@review}</pre>
        <div class="plan-buttons">
          <button type="button" data-save-plan data-copy="bundle-json">Download bundle.json</button>
          <button type="button" data-copy="bundle-json">Copy JSON</button>
        </div>
        <div :if={!@live}>
          <.copy id="bundle-check" text={"gaosense-gateway bundle_plan #{@revision} < bundle.json"} />
          <p>Inspect the plan and set SHA256 to the returned digest before running the trial.</p>
          <.copy
            id="bundle-apply"
            text={~s(gaosense-gateway bundle_trial #{@revision} "$SHA256" < bundle.json)}
          />
        </div>
        <div :if={@gate.bundle} id="bundle-preflight">
          <p :if={@gate.bundle.policy}>Compiled PF SHA-256 <code>{@gate.bundle.policy}</code></p>
          <div :for={{name, profile} <- @gate.bundle.profiles}>
            <h3>{String.capitalize(name)} · Live → proposed</h3>
            <ServiceRecords.comparison id={"deployment-diff-" <> name} change={profile} />
          </div>
          <p>Deployment SHA-256 <code>{@gate.bundle.digest}</code></p>
        </div>
        <p class="plan-error">
          Network, firewall and service changes may interrupt clients. Keep an independent recovery console and check connectivity before confirming.
        </p>
        <.approval
          :if={@live}
          gate={@gate}
          target={@target}
          actions={
            if @gate.bundle,
              do: [{"bundle_trial", "Start 60s trial"}],
              else: [{"bundle_plan", "Validate deployment"}]
          }
        />
      </div>
    </section>
    """
  end

  defp routing_fields(assigns) do
    ~H"""
    <div>
      <div class="plan-pair">
        <.field
          :if={!@route}
          name="name"
          title="Gateway name"
          example={if @v6, do: "GS_LAN6", else: "GS_LAN"}
          values={@fields}
        />
        <.field
          :if={@route}
          name="prefix"
          title="Destination prefix"
          example={if @v6, do: "2001:db8:2::/64", else: "203.0.113.0/24"}
          values={@fields}
        />
        <.field
          name="gateway"
          title={if @v6, do: "Gateway IPv6", else: "Gateway IPv4"}
          example={if @v6, do: "2001:db8::2", else: "192.0.2.2"}
          values={@fields}
        />
      </div>
      <p :if={!@route}>
        Use an on-link gateway with a GS_ name. Deployment review sorts its dependent routes automatically.
      </p>
      <p :if={@route and @v6}>
        Use a canonical /16–/124 prefix and a gateway on a directly connected /64. Review both in Deployment.
      </p>
    </div>
    """
  end

  defp link_fields(assigns) do
    assigns =
      assign(assigns, choices: assigns.members[assigns.kind], bridge: assigns.kind == "bridge")

    ~H"""
    <div>
      <.field
        name="link"
        title={if @bridge, do: "Bridge name", else: "LAGG name"}
        example={@kind <> "0"}
        values={@fields}
      />
      <p :if={@bridge}>Choose two unnumbered OPT ports. Keep management links off this bridge.</p>
      <p :if={!@bridge}>
        Choose two unassigned ports without addresses. The first is the primary failover member.
      </p>
    </div>
    <div :if={length(@choices) >= 2} class="plan-pair">
      <.choice
        name="fields[first]"
        title={if @bridge, do: "First member", else: "Primary"}
        options={@choices}
        value={@fields["first"]}
      />
      <.choice
        name="fields[second]"
        title={if @bridge, do: "Second member", else: "Standby"}
        options={@choices}
        value={@fields["second"]}
      />
    </div>
    <p :if={length(@choices) < 2} class="plan-error">
      The snapshot has fewer than two eligible ports.
    </p>
    <p>
      Use isolated links. The watchdog checks both ports and keeps the new device down during the trial. A later reload may bring it up.
    </p>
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
    icmp =
      if assigns.fields["family"] == "inet6", do: {"ipv6-icmp", "ICMPv6"}, else: {"icmp", "ICMP"}

    targets =
      if assigns.kind == "nat",
        do: [assigns.fields["interface"] <> "ip" | assigns.suggestions.hosts],
        else: assigns.suggestions.hosts

    assigns = assign(assigns, icmp: icmp, targets: targets)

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
        name="fields[protocol]"
        title="Protocol"
        value={@fields["protocol"]}
        options={
          case @kind do
            "rules" -> [{"any", "Any"}, {"tcp", "TCP"}, {"udp", "UDP"}, @icmp]
            "nat" -> [{"any", "Any"}, {"tcp", "TCP"}, {"udp", "UDP"}]
            "forwards" -> [{"tcp", "TCP"}, {"udp", "UDP"}]
          end
        }
      />
      <.choice
        :if={@kind == "nat"}
        name="fields[port_mode]"
        title="Source port translation"
        value={@fields["port_mode"]}
        options={[{"auto", "Automatic"}, {"static", "Preserve original"}]}
      />
      <datalist id="policy-addresses"><option :for={option <- @suggestions.addresses} value={option}>
      </option></datalist>
      <datalist :if={@kind != "rules"} id="policy-targets"><option
        :for={option <- @targets}
        value={option}
      >
      </option></datalist>
      <datalist id="policy-source-ports"><option :for={option <- @suggestions.ports} value={option}>
      </option></datalist>
      <datalist id="policy-ports"><option
        :for={
          option <- if @kind == "forwards", do: @suggestions.single_ports, else: @suggestions.ports
        }
        value={option}
      >
      </option></datalist>
      <.field
        name="source"
        title="Source"
        values={@fields}
        example="lan or any"
        options="policy-addresses"
      />
      <.field
        :if={@fields["protocol"] in ~w(tcp udp)}
        name="source_port"
        title="Source port"
        values={@fields}
        example="any, 4000:4999 or alias"
        options="policy-source-ports"
      />
      <.field
        :if={@kind != "forwards"}
        name="destination"
        title="Destination"
        options="policy-addresses"
        values={@fields}
        example="any"
      />
      <.field
        :if={@fields["protocol"] in ~w(tcp udp)}
        name="port"
        options="policy-ports"
        title={if @kind == "forwards", do: "Listen port", else: "Destination port"}
        values={@fields}
        example={if @kind == "forwards", do: "9440:9443", else: "any, port, range or alias"}
      />
      <label :if={@kind == "rules" and @fields["protocol"] not in ~w(tcp udp)}>
        Destination port <input type="text" name="fields[port]" value="any" readonly />
      </label>
      <.field
        :if={@kind != "rules"}
        name="target"
        options="policy-targets"
        title={if @kind == "nat", do: "Translate to", else: "Target IPv4"}
        values={@fields}
        example={if @kind == "nat", do: "wanip", else: "192.0.2.10"}
      />
      <.field
        :if={@kind == "forwards"}
        name="target_port"
        options="policy-ports"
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
        list={assigns[:options]}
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
      <select name={@name} required={Map.get(assigns, :required, true)}>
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
