defmodule GaoSenseWeb.ConfigdPanelTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.ConfigdPanel

  @initial %{revision: 0, confirmed: 30, interval: 30, pending: false, remaining_ms: 0}
  @trial %{@initial | interval: 10, pending: true, remaining_ms: 59_001}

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

  defp update(socket, settings, error \\ nil) do
    {:ok, socket} =
      ConfigdPanel.update(
        %{
          active: true,
          error: error,
          snapshot: settings && %{settings: settings, traffic: nil, mbuf: nil}
        },
        socket
      )

    socket
  end

  defp render(socket) do
    socket.assigns
    |> Map.put(:__changed__, nil)
    |> Map.put(:myself, %Phoenix.LiveComponent.CID{cid: 1})
    |> ConfigdPanel.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end
end
