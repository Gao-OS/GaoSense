defmodule GaoSenseWeb.ServiceEditor do
  @moduledoc false
  use Phoenix.Component

  import DuskmoonPhoenix.Component.Action.Button, only: [dm_btn: 1]
  alias GaoSenseWeb.ServiceDraft

  def editor(assigns) do
    ~H"""
    <form
      id={"service-#{@profile}"}
      phx-no-unused-field
      phx-change="change"
      phx-submit="review"
      phx-target={@target}
      autocomplete="off"
    >
      <%= if @profile == "unbound" do %>
        <p>
          Add one A and one AAAA record per name, or forward a domain to an IPv4 or IPv6 resolver.
        </p>
      <% else %>
        <label>
          {if @profile == "radvd", do: "Advertising interface", else: "DHCP interface"}
          <select name="fields[interface]" required>
            <option
              :if={!Enum.any?(@interfaces, &(&1.id == @fields["interface"]))}
              value=""
              selected
              disabled
            >
              Choose an active interface
            </option>
            <option
              :for={i <- @interfaces}
              value={i.id}
              selected={i.id == @fields["interface"]}
            >
              {String.upcase(i.id)} · {i.device} · {i.addresses}
            </option>
          </select>
        </label>
        <p :if={@interfaces == []} class="plan-error">
          No active LAN or OPT interface. Check assignments and run <code>gaosense-import</code>.
        </p>
        <p :if={@profile in ~w(kea6 radvd)}>
          Choose an interface with a static IPv6 /64. Saving a profile does not start the service.
        </p>
        <div :if={@profile == "radvd"} class="plan-pair">
          <label>
            Address configuration
            <select name="fields[mode]" required>
              <option
                :for={
                  {key, text} <- [
                    {"managed", "Managed · DHCPv6"},
                    {"assisted", "Assisted · DHCPv6 + SLAAC"},
                    {"slaac", "SLAAC only"}
                  ]
                }
                value={key}
                selected={@fields["mode"] == key}
              >
                {text}
              </option>
            </select>
          </label>
          <label>
            IPv6 DNS server (RDNSS)
            <input
              type="text"
              name="fields[dns6]"
              value={@fields["dns6"]}
              maxlength="39"
              placeholder="2001:db8:1::53"
              required
            />
          </label>
        </div>
        <p :if={@profile == "radvd"}>
          Managed and assisted modes require a separate DHCPv6 server on the link.
        </p>
        <div :if={@profile != "radvd"} class="plan-pair">
          <label :if={@profile != "kea6"}>
            DNS server
            <input
              type="text"
              name="fields[dns]"
              value={@fields["dns"]}
              maxlength="15"
              required
              placeholder="192.0.2.1"
            />
          </label>
          <label>
            Lease in seconds
            <input
              type="number"
              name="fields[lease]"
              value={@fields["lease"]}
              min="600"
              max="604800"
              required
            />
          </label>
        </div>
        <label :if={@profile in ~w(kea dnsmasq)}>
          DHCP domain name · optional
          <input
            type="text"
            name="fields[domain]"
            value={@fields["domain"]}
            maxlength="254"
            placeholder="lan.example.test"
            spellcheck="false"
          />
        </label>
      <% end %>
      <p :if={@profile == "kea"}>
        Once Kea is running, save static binding changes separately from other edits.
        Apply them under Service trials → Edit Kea IPv4 reservations.
      </p>
      <p :if={@profile == "kea6"}>
        Start Kea DHCPv6 with an empty binding list. Save binding changes separately, then
        use Service trials → Edit Kea IPv6 reservations.
      </p>
      <.group
        :for={name <- ServiceDraft.groups(@profile)}
        name={name}
        required={@profile == "kea6" and name == "dhcp6"}
        rows={@fields[name]}
        target={@target}
      />
      <div class="plan-buttons">
        <.dm_btn
          id="profile-review"
          type="submit"
          variant="primary"
          disabled={
            if @profile == "unbound",
              do: @fields["hosts"] == [] and @fields["forwards"] == [],
              else: @interfaces == []
          }
        >
          Review profile
        </.dm_btn>
      </div>
    </form>
    """
  end

  defp labels("hosts"), do: {"Host records", "host", nil}

  defp labels("forwards"),
    do:
      {"Domain overrides", "override",
       "Forward all queries for this domain to the specified resolver."}

  defp labels("blocked"),
    do:
      {"Blocked domains", "block",
       "Each domain includes its subdomains. Start with a deployed profile, change only this list and save the draft. Use Service trials to try it."}

  defp labels("pools"),
    do: {"Address pools", "pool", "Choose unused ranges on this interface’s static IPv4 subnet."}

  defp labels("dhcp6"),
    do:
      {"Stateful DHCPv6 · optional", "IPv6 pool",
       "Use the same interface’s static /64 and lease duration. Configure router advertisements separately."}

  defp labels("delegation"),
    do:
      {"Prefix delegation · optional", "routed pool",
       "Use a separate routed aggregate (/48 to /63). Each downstream router receives a longer prefix, up to /64. Arrange routing separately."}

  defp labels("reservations6"),
    do:
      {"Static IPv6 bindings", "IPv6 binding",
       "Reserve one address per DUID on this /64 outside the dynamic range. Use colon-separated hexadecimal bytes. Prefix delegation is separate."}

  defp labels("reservations"),
    do:
      {"Static bindings", "binding",
       "Reserve an address on this subnet outside every dynamic pool."}

  defp inputs("hosts"),
    do: [
      {"domain", "Fully qualified domain name", 254, "printer.example.test"},
      {"address", "IPv4 or IPv6 address", 39, "2001:db8::10"},
      {"ttl", "TTL in seconds", nil, "300"}
    ]

  defp inputs("forwards"),
    do: [
      {"domain", "Domain", 254, "corp.example.org"},
      {"address", "Resolver IPv4 or IPv6", 39, "2001:db8::53"}
    ]

  defp inputs("blocked"), do: [{"domain", "Domain to block", 254, "ads.example.test"}]

  defp inputs("pools"),
    do: [
      {"start", "First lease", 15, "192.0.2.210"},
      {"end", "Last lease", 15, "192.0.2.229"}
    ]

  defp inputs("dhcp6"),
    do: [
      {"start", "First IPv6 lease", 39, "2001:db8::100"},
      {"end", "Last IPv6 lease", 39, "2001:db8::1ff"},
      {"dns", "IPv6 DNS server", 39, "2001:db8::53"}
    ]

  defp inputs("delegation"),
    do: [
      {"prefix", "Network address", 39, "2001:db8:2::"},
      {"length", "Pool prefix length", 2, "56"},
      {"size", "Delegated prefix length", 2, "64"}
    ]

  defp inputs("reservations6"),
    do: [
      {"duid", "Client DUID", 383, "00:03:00:01:02:00:00:00:00:42"},
      {"address", "Reserved IPv6", 39, "2001:db8:1::42"},
      {"hostname", "Hostname", 63, "printer"}
    ]

  defp inputs("reservations"),
    do: [
      {"mac", "MAC address", 17, "02:00:00:00:00:42"},
      {"address", "Reserved IPv4", 15, "192.0.2.42"},
      {"hostname", "Hostname", 63, "printer"}
    ]

  defp group(assigns) do
    {title, item, hint} =
      if assigns.required,
        do:
          {"Stateful DHCPv6", "IPv6 pool",
           "Choose a range on this interface’s /64. Configure router advertisements separately."},
        else: labels(assigns.name)

    assigns = assign(assigns, title: title, item: item, hint: hint, inputs: inputs(assigns.name))

    ~H"""
    <section class="profile-group" aria-label={@title}>
      <div class="plan-head">
        <h3>{@title} <span>{length(@rows)} / {ServiceDraft.limit(@name)}</span></h3>
        <button
          type="button"
          phx-click="add"
          phx-target={@target}
          phx-value-group={@name}
          disabled={length(@rows) >= ServiceDraft.limit(@name)}
        >+ Add {@item}</button>
      </div>
      <p :if={@hint}>{@hint}</p>
      <div
        :for={{row, index} <- Enum.with_index(@rows)}
        class="profile-entry"
        id={"#{@name}-#{index}"}
      >
        <div class="plan-pair">
          <label :for={{key, label, max, placeholder} <- @inputs}>
            {label}
            <input
              type={if key == "ttl", do: "number", else: "text"}
              name={"fields[#{@name}][#{index}][#{key}]"}
              value={row[key]}
              maxlength={max}
              min={if key == "ttl", do: 60}
              max={if key == "ttl", do: 86400}
              required
              placeholder={placeholder}
              spellcheck="false"
            />
          </label>
        </div>
        <button
          :if={not @required and (@name != "pools" or length(@rows) > 1)}
          type="button"
          phx-click="remove"
          phx-target={@target}
          phx-value-group={@name}
          phx-value-index={index}
          aria-label={"Remove #{@item} #{index + 1}"}
        >Remove {@item}</button>
      </div>
    </section>
    """
  end
end
