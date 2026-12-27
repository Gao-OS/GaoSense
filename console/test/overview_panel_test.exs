defmodule GaoSenseWeb.OverviewPanelTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.OverviewPanel

  @overview %{
    "os" => "FreeBSD",
    "release" => "15.1-RELEASE",
    "cpu_count" => 8,
    "cpu_percent" => 31.25,
    "memory_bytes" => 8 * 1_073_741_824,
    "free_bytes" => 512 * 1_048_576,
    "uptime_seconds" => 93_780
  }
  @services [%{"name" => "dnsmasq", "operations" => ~w(status start stop restart)}]

  setup do
    old = Application.get_all_env(:gao_sense_web)
    Application.put_env(:gao_sense_web, :mode, :local)
    Application.put_env(:gao_sense_web, :use_configd, true)

    on_exit(fn ->
      for key <- [:mode, :use_configd], do: Application.put_env(:gao_sense_web, key, old[key])
    end)

    {:ok, socket} = OverviewPanel.mount(%Phoenix.LiveView.Socket{})
    {:ok, socket} = OverviewPanel.update(%{active: true, error: nil}, socket)
    %{socket: socket}
  end

  test "explicit overview reads render selected measurements and no service commands", %{
    socket: socket
  } do
    html = render(socket)
    assert html =~ "Read system overview"
    refute html =~ "Installed service scripts"
    {:noreply, reading} = OverviewPanel.handle_event("read", %{}, socket)
    assert is_reference(reading.assigns.pending)
    assert render(reading) =~ "Reading…"
    assert {:noreply, ^reading} = OverviewPanel.handle_event("read", %{}, reading)

    result = complete(reading, {:ok, Map.put(@overview, "raw", "hidden")}, {:ok, @services})
    html = render(result)

    for value <- [
          "FreeBSD 15.1-RELEASE",
          "31.3%",
          "8 logical CPUs",
          "512.0 MiB free of 8.0 GiB",
          "1d 2h 3m",
          "dnsmasq",
          "status",
          "local operator"
        ] do
      assert html =~ value
    end

    refute html =~ "hidden"
    refute html =~ ~s(phx-click="restart")

    assert {:noreply, ^result} =
             OverviewPanel.handle_event("restart", %{"name" => "dnsmasq"}, result)
  end

  test "partial and malformed replies keep failures isolated", %{socket: socket} do
    {:noreply, reading} = OverviewPanel.handle_event("read", %{}, socket)
    service_only = complete(reading, {:error, :unavailable}, {:ok, @services}) |> render()
    assert service_only =~ "System measurements unavailable"
    assert service_only =~ "dnsmasq"
    summary_only = complete(reading, {:ok, @overview}, {:error, :timeout}) |> render()
    assert summary_only =~ "FreeBSD"
    assert summary_only =~ "Service discovery unavailable"
    empty = complete(reading, {:ok, @overview}, {:ok, []}) |> render()
    assert empty =~ "No supported service scripts"

    malformed =
      complete(
        reading,
        {:ok, %{@overview | "cpu_percent" => 110}},
        {:ok, [%{"name" => "dnsmasq", "operations" => ["arbitrary"]}]}
      )
      |> render()

    assert malformed =~ "System measurements unavailable"
    assert malformed =~ "Service discovery unavailable"
    refute malformed =~ "arbitrary"
  end

  test "switching tabs, losing the daemon or changing mode cannot show late reads", %{
    socket: socket
  } do
    {:noreply, pending} = OverviewPanel.handle_event("read", %{}, socket)
    response = {:ok, {{:ok, @overview}, {:ok, @services}}}
    ref = pending.assigns.pending

    for assigns <- [%{active: false, error: nil}, %{active: true, error: :unavailable}] do
      {:ok, inactive} = OverviewPanel.update(assigns, pending)
      assert inactive.assigns.pending == nil

      assert {:noreply, ^inactive} =
               OverviewPanel.handle_async({:overview, ref}, response, inactive)

      assert {:noreply, ^inactive} = OverviewPanel.handle_event("read", %{}, inactive)
    end

    Application.put_env(:gao_sense_web, :use_configd, false)
    assert {:noreply, ^socket} = OverviewPanel.handle_event("read", %{}, socket)
    {:noreply, result} = OverviewPanel.handle_async({:overview, ref}, response, pending)
    assert result.assigns.result == nil
  end

  defp complete(socket, system, services) do
    {:noreply, updated} =
      OverviewPanel.handle_async(
        {:overview, socket.assigns.pending},
        {:ok, {system, services}},
        socket
      )

    updated
  end

  defp render(socket) do
    socket.assigns
    |> Map.put(:__changed__, nil)
    |> Map.put(:myself, %Phoenix.LiveComponent.CID{cid: 1})
    |> OverviewPanel.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end
end
