defmodule GaoSenseWeb.ConfigdPanelTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.ConfigdPanel
  import Phoenix.LiveViewTest, only: [render_component: 2]
  @endpoint GaoSenseWeb.Endpoint

  @initial %{revision: 0, confirmed: 30, interval: 30, pending: false, remaining_ms: 0}
  @trial %{@initial | interval: 10, pending: true, remaining_ms: 59_001}

  @current Map.merge(@initial, %{revision: 2, counters: true, confirmed_counters: true})
  @history [
    %{revision: 2, interval: 30, counters: true},
    %{revision: 1, interval: 15, counters: false},
    %{revision: 0, interval: 30, counters: true}
  ]

  setup do
    old = Application.get_all_env(:gao_sense_web)
    Application.put_env(:gao_sense_web, :mode, :local)
    Application.put_env(:gao_sense_web, :use_configd, true)

    on_exit(fn ->
      for key <- [:mode, :use_configd], do: Application.put_env(:gao_sense_web, key, old[key])
    end)

    {:ok, socket} = ConfigdPanel.mount(%Phoenix.LiveView.Socket{})
    %{socket: update(socket, @initial)}
  end

  test "a late pre-trial snapshot preserves ownership and the ticket never renders", %{
    socket: viewer
  } do
    ticket = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
    {:noreply, owner} = ConfigdPanel.handle_async(:change, {:ok, {:ok, ticket}}, viewer)
    owner = owner |> update(@initial) |> update(@trial)
    viewer = update(viewer, @trial)
    assert owner.assigns.ticket == ticket
    assert render(owner) =~ "Confirm interval"
    assert render(owner) =~ "Roll back"
    refute render(owner) =~ ticket
    refute render(viewer) =~ "Confirm interval"
    assert render(viewer) =~ "Only the session"

    for op <- ["confirm", "cancel"] do
      assert {:noreply, ^viewer} = ConfigdPanel.handle_event(op, %{"ticket" => ticket}, viewer)
    end

    expired = update(owner, @initial)
    assert expired.assigns.ticket == nil
    refute render(update(expired, @trial)) =~ "Confirm interval"
  end

  test "stale revisions, unavailable data and unsupported choices cannot stage a change", %{
    socket: socket
  } do
    valid = %{"interval" => "5", "revision" => "0"}

    for {state, payload} <- [
          {socket, %{valid | "revision" => "1"}},
          {socket, %{valid | "interval" => "2"}},
          {update(socket, @trial), valid},
          {update(socket, @initial, :unavailable), valid},
          {update(socket, nil), valid}
        ] do
      assert {:noreply, ^state} = ConfigdPanel.handle_event("stage", payload, state)
    end
  end

  test "unknown outcomes are explicit and storage errors clear the ticket", %{socket: socket} do
    {:noreply, owner} = ConfigdPanel.handle_async(:change, {:ok, {:ok, "secret"}}, socket)
    owner = update(owner, @trial)
    {:noreply, unknown} = ConfigdPanel.handle_async(:change, {:ok, {:error, :unconfirmed}}, owner)
    assert render(unknown) =~ "Outcome unknown"
    {:noreply, failed} = ConfigdPanel.handle_async(:change, {:ok, {:error, :storage}}, unknown)
    assert failed.assigns.ticket == nil
    assert render(failed) =~ "Could not save"
  end

  test "older snapshots retain interval changes without advertising new controls", %{
    socket: socket
  } do
    html = render(socket)
    assert html =~ ~s(phx-click="stage")
    refute html =~ "Version history"
    refute html =~ "Collect network counters"

    assert {:noreply, ^socket} =
             ConfigdPanel.handle_event(
               "counters",
               %{"enabled" => "false", "revision" => "0"},
               socket
             )

    assert {:noreply, ^socket} =
             ConfigdPanel.handle_event("restore", %{"target" => "0", "revision" => "0"}, socket)
  end

  test "history can only stage known earlier revisions that change the current values", %{
    socket: socket
  } do
    socket = update(socket, @current, nil, @history)
    html = render(socket)
    assert html =~ "Version history · 3"
    assert html =~ "Try revision 1"
    assert html =~ ~s(phx-value-target="1")
    refute html =~ "Try revision 0"
    refute html =~ "Try revision 2"
    assert html =~ "Same settings"

    for target <- ["2", "0", "3", "01", "1x", -1, nil] do
      assert {:noreply, ^socket} =
               ConfigdPanel.handle_event(
                 "restore",
                 %{"target" => target, "revision" => "2"},
                 socket
               )
    end

    valid = %{"target" => "1", "revision" => "2"}

    assert {:noreply, ^socket} =
             ConfigdPanel.handle_event("restore", %{valid | "revision" => "1"}, socket)

    assert {:noreply, working} = ConfigdPanel.handle_event("restore", valid, socket)
    assert working.assigns.working
    assert {:noreply, ^working} = ConfigdPanel.handle_event("restore", valid, working)

    assert {:noreply, expired} =
             ConfigdPanel.handle_async(:change, {:ok, {:error, :unknown_revision}}, working)

    refute expired.assigns.working
    assert render(expired) =~ "no longer available"
  end

  test "counter trials are explicit, owned and protected against stale events", %{socket: socket} do
    socket = update(socket, @current, nil, @history)
    html = render(socket)
    assert html =~ ~s(role="switch")
    assert html =~ ~s(aria-checked="true")
    assert html =~ ~s(phx-value-enabled="false")

    for {rev, value} <- [{"2", "true"}, {"1", "false"}, {"2", "0"}, {"2", nil}] do
      assert {:noreply, ^socket} =
               ConfigdPanel.handle_event(
                 "counters",
                 %{"enabled" => value, "revision" => rev},
                 socket
               )
    end

    disable = %{"enabled" => "false", "revision" => "2"}
    assert {:noreply, working} = ConfigdPanel.handle_event("counters", disable, socket)
    assert working.assigns.working

    assert {:noreply, owner} =
             ConfigdPanel.handle_async(:change, {:ok, {:ok, "private-ticket"}}, working)

    trial = %{@current | counters: false, pending: true, remaining_ms: 12_000}
    live = update(owner, trial, nil, @history)
    html = render(live)
    assert html =~ "Confirm changes"
    assert html =~ "Counters off"
    assert html =~ "Network counter collection is off"
    assert html =~ "12s until automatic rollback"
    refute html =~ "private-ticket"
    refute html =~ "counters unavailable"
    refute render(update(socket, trial, nil, @history)) =~ "Confirm changes"

    for blocked <- [live, update(socket, @current, :unavailable, @history)] do
      assert {:noreply, ^blocked} =
               ConfigdPanel.handle_event(
                 "restore",
                 %{"target" => "1", "revision" => "2"},
                 blocked
               )

      assert {:noreply, ^blocked} = ConfigdPanel.handle_event("counters", disable, blocked)
    end
  end

  defp update(socket, settings, error \\ nil, history \\ nil) do
    {:ok, socket} =
      ConfigdPanel.update(
        %{
          active: true,
          error: error,
          snapshot: settings && %{settings: settings, history: history, traffic: nil, mbuf: nil}
        },
        socket
      )

    socket
  end

  defp render(socket) do
    assigns =
      socket.assigns
      |> Map.put(:__changed__, nil)
      |> Map.put(:myself, %Phoenix.LiveComponent.CID{cid: 1})

    render_component(&ConfigdPanel.render/1, assigns)
  end
end
