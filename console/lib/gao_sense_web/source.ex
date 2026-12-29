defmodule GaoSenseWeb.Source do
  @moduledoc "Select a server-side source. Never fall back to demo data on an appliance failure."

  def mode, do: Application.fetch_env!(:gao_sense_web, :mode)

  def configd?, do: mode() == :local and Application.fetch_env!(:gao_sense_web, :use_configd)

  def edits?, do: configd?() and Application.get_env(:gao_sense_web, :web_edits, false)

  def restart_enabled?,
    do: mode() == :gateway and Application.fetch_env!(:gao_sense_web, :allow_restart)

  def fetch, do: fetch(mode())

  def fetch(source) do
    case source do
      :local ->
        if configd?(), do: GaoSense.Configd.Client.snapshot(), else: GaoSense.Local.snapshot()

      :gateway ->
        GaoSense.OPNsense.snapshot(
          base_url: System.fetch_env!("OPNSENSE_URL"),
          key: System.fetch_env!("OPNSENSE_KEY"),
          secret: System.fetch_env!("OPNSENSE_SECRET"),
          cacertfile: System.get_env("OPNSENSE_CA_FILE")
        )

      :demo ->
        rows = [
          {"configd", "System configuration daemon", :running},
          {"dhcrelay", "DHCP relay", :stopped},
          {"dnsmasq", "DNS and DHCP", :running},
          {"dpinger", "Gateway monitoring", :running},
          {"kea-dhcp4", "Kea DHCPv4", :stopped},
          {"ntpd", "Network time", :running},
          {"openssh", "Secure shell", :stopped},
          {"openvpn/client1", "VPN client", :unknown},
          {"syslog-ng", "System logging", :running},
          {"unbound", "DNS resolver", :running}
        ]

        services = for {n, d, s} <- rows, do: %{name: n, description: d, status: s}

        interfaces = [
          %{name: "igb0", description: "192.0.2.1, 2001:db8::1", status: :running},
          %{name: "igb1", description: "198.51.100.1", status: :running},
          %{name: "igb2", description: "No addresses", status: :stopped},
          %{name: "igb3", description: "No addresses", status: :stopped},
          %{name: "igb4", description: "No addresses", status: :stopped},
          %{name: "igb5", description: "No addresses", status: :stopped}
        ]

        {:ok, %{version: "26.7 · sample", services: services, interfaces: interfaces}}
    end
  end
end
