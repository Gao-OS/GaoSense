defmodule GaoSenseWeb.LocalTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.{Source, DashboardLive}

  @runtime Path.expand("../config/runtime.exs", __DIR__)
  @vars ~w(GAOSENSE_LOCAL GAOSENSE_CONFIGD GAOSENSE_CONSOLE_PASSWORD GAOSENSE_ENABLE_NTP_RESTART GAOSENSE_DEMO
           OPNSENSE_URL OPNSENSE_KEY OPNSENSE_SECRET GAOSENSE_PORT)
  @sample %{
    services: [%{name: "ntpd", description: "Network time", status: :unknown, locked: true}],
    visibility: :restricted,
    interfaces: [
      %{name: "igb0", description: "192.0.2.1", status: :running},
      %{name: "igb1", description: "No addresses", status: :stopped}
    ],
    version: "26.7"
  }

  setup do
    previous = for name <- @vars, do: {name, System.get_env(name)}
    mode = Source.mode()
    allow_restart = Application.fetch_env!(:gao_sense_web, :allow_restart)

    on_exit(fn ->
      for {name, value} <- previous do
        if value, do: System.put_env(name, value), else: System.delete_env(name)
      end

      Application.put_env(:gao_sense_web, :mode, mode)
      Application.put_env(:gao_sense_web, :allow_restart, allow_restart)
    end)

    Enum.each(@vars, &System.delete_env/1)
    System.put_env("GAOSENSE_LOCAL", "1")
    Application.put_env(:gao_sense_web, :mode, :local)
    :ok
  end

  defp read_config, do: Config.Reader.read!(@runtime, env: :prod)[:gao_sense_web]

  test "appliance startup needs a password and no API key, even with demo disabled" do
    for password <- ["", "short"] do
      System.put_env("GAOSENSE_CONSOLE_PASSWORD", password)
      assert_raise RuntimeError, ~r/at least 16 bytes/, &read_config/0
    end

    System.put_env("GAOSENSE_CONSOLE_PASSWORD", Base.encode64(:crypto.strong_rand_bytes(24)))
    cfg = read_config()
    assert cfg[:mode] == :local
    refute cfg[:allow_restart]
    assert cfg[GaoSenseWeb.Endpoint][:http][:ip] == {127, 0, 0, 1}

    System.put_env("GAOSENSE_DEMO", "1")
    assert_raise RuntimeError, ~r/Select only one/, &read_config/0
    System.delete_env("GAOSENSE_DEMO")
    System.put_env("GAOSENSE_ENABLE_NTP_RESTART", "1")
    assert_raise RuntimeError, ~r/does not support NTP/, &read_config/0
  end

  test "the separate daemon requires explicit selection in local mode" do
    System.put_env("GAOSENSE_CONSOLE_PASSWORD", Base.encode64(:crypto.strong_rand_bytes(24)))
    refute read_config()[:use_configd]
    System.put_env("GAOSENSE_CONFIGD", "1")
    assert read_config()[:use_configd]
    System.delete_env("GAOSENSE_LOCAL")
    System.put_env("GAOSENSE_DEMO", "1")
    assert_raise RuntimeError, ~r/requires local mode/, &read_config/0
    System.delete_env("GAOSENSE_DEMO")
    for var <- ~w(OPNSENSE_URL OPNSENSE_KEY OPNSENSE_SECRET), do: System.put_env(var, "fixture")
    assert_raise RuntimeError, ~r/requires local mode/, &read_config/0
  end

  test "local mode cannot fall through to demo, remote reads or NTP actions" do
    Application.put_env(:gao_sense_web, :allow_restart, true)
    refute Source.restart_enabled?()
    assert GaoSenseWeb.Ntp.restart() == :disabled
    if :os.type() != {:unix, :freebsd}, do: assert(Source.fetch() == {:error, :unsupported})
  end

  test "the local console separates OS interfaces from process observations" do
    {:ok, socket} = DashboardLive.mount(%{}, %{}, %Phoenix.LiveView.Socket{})
    assert socket.assigns.page == "interfaces"
    data = %{socket.assigns.data | snapshot: @sample, refreshing: false, error: nil}
    {:noreply, socket} = DashboardLive.handle_info({:gateway, data}, socket)
    assert socket.assigns.rows == @sample.interfaces
    assert socket.assigns.counts == %{"running" => 1, "stopped" => 1, "all" => 2}
    html = render(socket)
    assert html =~ "Network interfaces"
    assert html =~ "Admin state"
    assert html =~ "192.0.2.1"
    refute html =~ "ntpd"
    refute html =~ "OPNsense API"

    {:noreply, socket} = DashboardLive.handle_event("search", %{"query" => "192."}, socket)
    assert [%{name: "igb0"}] = socket.assigns.rows
    {:noreply, socket} = DashboardLive.handle_event("filter", %{"filter" => "stopped"}, socket)
    assert socket.assigns.rows == []
    {:noreply, socket} = DashboardLive.handle_event("page", %{"page" => "services"}, socket)
    assert socket.assigns.rows == @sample.services
    assert socket.assigns.query == ""
    assert socket.assigns.filter == "all"
    html = render(socket)
    assert html =~ "Process visibility is restricted"
    assert html =~ "ntpd"
    assert html =~ "Unknown"
    refute html =~ "Restart ntpd"
    assert {:noreply, ^socket} = DashboardLive.handle_event("prepare-ntp", %{}, socket)
    assert {:noreply, ^socket} = DashboardLive.handle_event("page", %{"page" => "bogus"}, socket)
  end

  defp render(socket) do
    socket.assigns
    |> Map.put(:__changed__, nil)
    |> DashboardLive.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end
end
