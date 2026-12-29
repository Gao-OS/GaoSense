defmodule GaoSenseWeb.NetworkTopology do
  @moduledoc "Separate observed assignments from proposed links, interface aliases and next hops."
  use Phoenix.Component

  def diagram(assigns) do
    assigns =
      assign(assigns,
        attached:
          Enum.group_by(
            Enum.filter(
              assigns.rows,
              &(&1["action"] in ~w(vlan-add vlan-delete vip-add vip-delete))
            ),
            & &1["target"]
          ),
        links:
          Enum.filter(
            assigns.rows,
            &(&1["action"] in ~w(bridge-add bridge-delete lagg-add lagg-delete))
          ),
        routing:
          Enum.filter(
            assigns.rows,
            &(&1["action"] in ~w(gateway-add gateway-delete route-add route-delete gateway6-add gateway6-delete route6-add route6-delete))
          )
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
          <div class="interface-node">
            <strong>{String.upcase(nic.id)}</strong>
            <code>{nic.device}</code>
            <span>{nic.addresses}</span>
          </div>
          <div :if={@address && @address.device == nic.device} class="draft-node">
            {if @address.remove, do: "Remove address", else: "New address"}
            <code>{@address.value}</code>
          </div>
          <div :for={row <- Map.get(@attached, nic.device, [])} class="draft-node">
            <%= if String.starts_with?(row["action"], "vip-") do %>
              {change(row)} VIP <code>{row["address"]}</code>
            <% else %>
              {change(row)} VLAN <code>vlan0.{row["address"]}</code>
            <% end %>
          </div>
        </li>
        <li :for={row <- @links}>
          <div class="link-node">
            <div class="route-edge">
              <span>{change(row)} {if bridge?(row), do: "bridge", else: "failover LAGG"}</span>
              <code>{row["target"]}</code>
            </div>
            <div class="link-members">
              <span :for={{member, i} <- Enum.with_index(String.split(row["address"], ","))}>
                <small>{if bridge?(row),
                  do: "Member #{i + 1}",
                  else: Enum.at(["Primary", "Standby"], i)}</small>
                <code>{member}</code>
              </span>
            </div>
          </div>
        </li>
      </ul>
      <div :if={@routing != []} class="route-nodes">
        <div :for={row <- @routing} class="route-edge">
          <span>{change(row)} {if gateway?(row), do: "gateway", else: "route"}</span>
          <code>{row["target"]}</code>
          <span>{if gateway?(row), do: "at", else: "via"}</span>
          <code>{row["address"]}</code>
        </div>
      </div>
    </figure>
    """
  end

  defp change(row), do: if(String.ends_with?(row["action"], "-add"), do: "Add", else: "Remove")
  defp gateway?(row), do: String.starts_with?(row["action"], "gateway")
  defp bridge?(row), do: String.starts_with?(row["action"], "bridge-")
end
