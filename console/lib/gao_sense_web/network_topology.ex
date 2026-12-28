defmodule GaoSenseWeb.NetworkTopology do
  @moduledoc "Show observed interfaces separately from proposed links and next hops."
  use Phoenix.Component

  def diagram(assigns) do
    assigns =
      assign(assigns,
        vlans: Enum.filter(assigns.rows, &String.starts_with?(&1["action"], "vlan-")),
        routing: Enum.reject(assigns.rows, &String.starts_with?(&1["action"], "vlan-"))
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
            New address <code>{@address.value}</code>
          </div>
          <div :for={vlan <- @vlans} :if={vlan["target"] == nic.device} class="draft-node">
            {change(vlan)} VLAN <code>vlan0.{vlan["address"]}</code>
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
  defp gateway?(row), do: String.starts_with?(row["action"], "gateway-")
end
