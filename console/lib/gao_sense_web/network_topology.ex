defmodule GaoSenseWeb.NetworkTopology do
  @moduledoc "Trace the proposed links, explicit PF references and routing dependencies of a draft."
  use Phoenix.Component

  alias GaoSenseWeb.NetworkBundle
  alias Phoenix.LiveView.JS

  def diagram(assigns) do
    indexed = Enum.with_index(assigns.rows)
    dependencies = NetworkBundle.dependencies(assigns.rows)

    links =
      Enum.filter(indexed, fn {r, _} ->
        r["action"] in ~w(bridge-add bridge-delete lagg-add lagg-delete)
      end)

    routing =
      indexed
      |> Enum.filter(fn {r, _} -> String.starts_with?(r["action"], ["gateway", "route"]) end)
      |> Enum.group_by(fn {r, _} -> r["address"] end)
      |> Enum.sort_by(fn {_, [{_, index} | _]} -> index end)

    assigns =
      assign(assigns,
        deployment: Map.has_key?(assigns, :target),
        attached:
          Enum.group_by(
            Enum.filter(indexed, fn {r, _} ->
              r["action"] in ~w(vlan-add vlan-delete vip-add vip-delete)
            end),
            fn {r, _} -> r["target"] end
          ),
        links: links,
        routing: routing,
        dependencies: Map.new(dependencies, &{&1.route, &1}),
        blocked: Enum.any?(dependencies, &(&1.state == :incompatible)),
        reversed: Enum.any?(dependencies, &(&1.state == :reversed))
      )

    ~H"""
    <figure class="network-tree" aria-label="Network topology">
      <figcaption>
        <span>Network topology</span>
        <small><i></i> Active <i class="proposed"></i> Draft</small>
      </figcaption>
      <div class="topology-root">
        <svg
          viewBox="0 0 24 24"
          width="20"
          height="20"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
          aria-hidden="true"
        >
          <rect x="2.5" y="10" width="19" height="10" rx="2" /><path d="M6 10V3m12 7V3M6 15h2m2 0h2m3 0h3" />
        </svg>
        OPNsense
      </div>
      <ul class="network-branches">
        <li :for={nic <- @interfaces}>
          <.interface nic={nic} policy={@policy} links={@links} deployment={@deployment} />
          <div :if={@address && @address.device == nic.device} class="draft-node">
            {if @address.remove, do: "Remove address", else: "New address"}
            <code>{@address.value}</code>
          </div>
          <div :for={{row, i} <- Map.get(@attached, nic.device, [])} class="draft-node">
            <.jump :if={@deployment} index={i} />
            <%= if String.starts_with?(row["action"], "vip-") do %>
              {change(row)} VIP <code>{row["address"]}</code>
            <% else %>
              {change(row)} VLAN <code>vlan0.{row["address"]}</code>
            <% end %>
          </div>
        </li>
        <li :for={{row, i} <- @links}>
          <div class="link-node">
            <div class="route-edge">
              <.jump :if={@deployment} index={i} />
              <span>{change(row)} {if bridge?(row), do: "bridge", else: "failover LAGG"}</span>
              <code>{row["target"]}</code>
            </div>
            <div class="link-members">
              <span :for={{member, j} <- Enum.with_index(String.split(row["address"], ","))}>
                <small>{if bridge?(row),
                  do: "Member #{j + 1}",
                  else: Enum.at(["Primary", "Standby"], j)}</small>
                <code>{member}</code>
              </span>
            </div>
          </div>
        </li>
      </ul>
      <div :if={@routing != []} class="route-nodes">
        <h3>Next hops</h3>
        <div :for={{ip, group} <- @routing} class="hop">
          <strong>{if String.contains?(ip, ":"), do: "IPv6", else: "IPv4"}</strong>
          <code>{ip}</code>
          <div :for={{row, i} <- group} class="route-edge">
            <.jump :if={@deployment} index={i} />
            <span>{change(row)} {if gateway?(row), do: "gateway", else: "route"}</span>
            <code>{row["target"]}</code>
            <small :if={!gateway?(row)} class={@dependencies[i] && @dependencies[i].state}>
              {dependency(row, @dependencies[i])}
            </small>
          </div>
        </div>
        <p :if={@blocked} class="plan-error">Resolve opposing changes on the same next hop.</p>
        <button
          :if={@deployment and @reversed and not @blocked}
          type="button"
          phx-click="order-gateways"
          phx-target={@target}
          phx-value-nonce={@nonce}
        >Reorder gateways and routes</button>
      </div>
    </figure>
    """
  end

  defp interface(assigns) do
    nic = assigns.nic

    policy =
      for {kind, label} <- [{"rules", "Rule"}, {"nat", "NAT"}, {"forwards", "Forward"}],
          {row, i} <- Enum.with_index((assigns.policy && assigns.policy[kind]) || []),
          fields =
            Enum.filter(
              ~w(interface source destination target),
              &(row[&1] in [nic.id, nic.id <> "ip"])
            ),
          fields != [],
          do: "#{label} #{i + 1} · #{Enum.join(fields, ", ")}"

    members =
      for {r, i} <- assigns.links, nic.device in String.split(r["address"], ","), do: {r, i}

    assigns =
      assign(assigns, entries: policy, members: members, count: length(policy) + length(members))

    ~H"""
    <details id={"topology-#{@nic.id}"} class="nic-dependencies">
      <summary class="interface-node">
        <strong>{String.upcase(@nic.id)}</strong>
        <code>{@nic.device}</code>
        <span>{@nic.addresses}</span>
        <small>Draft references · {@count}</small>
      </summary>
      <div class="related-entries">
        <small :if={@count == 0}>No explicit PF or link references in this draft.</small>
        <div :for={{r, i} <- @members}>
          <.jump :if={@deployment} index={i} />
          {change(r)} membership · <code>{r["target"]}</code>
        </div>
        <div :for={entry <- @entries}>PF · {entry}</div>
      </div>
    </details>
    """
  end

  defp jump(assigns) do
    ~H"""
    <button
      type="button"
      class="topology-jump"
      aria-label={"Go to operation #{@index + 1}"}
      phx-click={JS.focus(to: "#network-row-#{@index}")}
    >{@index + 1}</button>
    """
  end

  defp dependency(_, nil), do: "Verify the existing gateway on the appliance"
  defp dependency(_, %{state: :incompatible}), do: "Conflicting gateway operation"

  defp dependency(row, edge) do
    relative = if change(row) == "Add", do: "after", else: "before"
    status = if edge.state == :ordered, do: "Ordered", else: "Move route"
    "#{status} · #{relative} gateway #{edge.gateway + 1}"
  end

  defp change(row), do: if(String.ends_with?(row["action"], "-add"), do: "Add", else: "Remove")
  defp gateway?(row), do: String.starts_with?(row["action"], "gateway")
  defp bridge?(row), do: String.starts_with?(row["action"], "bridge-")
end
