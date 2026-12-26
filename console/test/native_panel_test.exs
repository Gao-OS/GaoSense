defmodule GaoSenseWeb.NativePanelTest do
  use ExUnit.Case, async: true
  alias GaoSenseWeb.{NativePanel, ConfigdPanel}

  @config %{
    hostname: "gateway",
    domain: "lan.example",
    sections: 12,
    interfaces: [
      %{id: "wan", device: "igb0", enabled: true},
      %{id: "opt1", device: nil, enabled: false}
    ]
  }
  @native %{name: "system.show.mbuf", type: "script_output", parameterized: false, native: true}
  @catalog for i <- 1..16,
               do: %{name: "example.item#{i}", type: "script", parameterized: true, native: false}
  @snapshot %{
    config: @config,
    imported_at: ~U[2026-12-26 09:00:00Z],
    actions: [@native | @catalog]
  }

  setup do
    {:ok, socket} = NativePanel.mount(%Phoenix.LiveView.Socket{})
    {:ok, socket} = NativePanel.update(%{compat: @snapshot}, socket)
    %{socket: socket}
  end

  test "the summary uses imported mappings, escapes labels and omits raw definitions", %{
    socket: socket
  } do
    html = render(socket)

    for text <- [
          "OPNsense snapshot",
          "2026-12-26 09:00:00 UTC",
          "gateway",
          "lan.example",
          "12 configuration sections",
          "wan",
          "igb0",
          "Enabled",
          "opt1",
          "Unassigned",
          "Disabled",
          "Catalog only",
          "Native"
        ] do
      assert html =~ text
    end

    action =
      Map.merge(@native, %{
        name: "sample.<tag>",
        command: "secret-value",
        description: "secret-value"
      })

    {:ok, socket} = NativePanel.update(%{compat: %{@snapshot | actions: [action]}}, socket)
    html = render(socket)
    assert html =~ "sample.&lt;tag&gt;"
    refute html =~ "secret-value"
    refute html =~ "phx-click=\"execute\""

    assert {:noreply, ^socket} =
             NativePanel.handle_event("execute", %{"name" => @native.name}, socket)
  end

  test "pagination is bounded and survives unchanged monitor polls", %{socket: socket} do
    assert render(socket) =~ "17 actions · Page 1 of 3"
    assert length(socket.assigns.rows) == 8
    assert event(socket, "previous").assigns.page == 1
    last = socket |> event("next") |> event("next") |> event("next")
    assert render(last) =~ "17 actions · Page 3 of 3"
    assert [%{name: "example.item16"}] = last.assigns.rows
    assert {:ok, ^last} = NativePanel.update(%{compat: @snapshot}, last)
    {:ok, next} = NativePanel.update(%{compat: %{@snapshot | actions: []}}, last)
    assert next.assigns.page == 1
    assert render(next) =~ "No action definitions imported."
  end

  test "search by type or name and support filters are scoped to a single viewer", %{
    socket: socket
  } do
    first = socket |> event("next") |> event("scope", %{"scope" => "native"})
    assert [@native] = first.assigns.rows
    assert first.assigns.page == 1
    result = event(first, "search", %{"query" => " SYSTEM.show "})
    assert [@native] = result.assigns.rows
    empty = event(result, "scope", %{"scope" => "catalog"})
    assert render(empty) =~ "No matching actions."
    assert event(empty, "search", %{"query" => "script"}).assigns.count == 16
    assert event(empty, "reset").assigns.count == 17
    assert event(socket, "search", %{"query" => "OUTPUT"}).assigns.rows == [@native]

    assert event(socket, "search", %{"query" => String.duplicate("a", 100)}).assigns.query ==
             String.duplicate("a", 80)

    assert socket.assigns.count == 17
    assert socket.assigns.scope == "all"
    assert event(socket, "scope", %{"scope" => "bad"}) == socket
  end

  test "older daemons, invalid imports and missing samples stay distinct" do
    {:ok, socket} = ConfigdPanel.mount(%Phoenix.LiveView.Socket{})
    sample = %{settings: nil, traffic: nil, mbuf: nil}

    render_panel = fn snapshot ->
      {:ok, panel} = ConfigdPanel.update(%{active: true, snapshot: snapshot, error: nil}, socket)
      render(panel, ConfigdPanel)
    end

    assert render_panel.(sample) =~ "gaosense-import"
    assert render_panel.(Map.put(sample, :compat, :invalid)) =~ "could not be read"
    refute render_panel.(nil) =~ "gaosense-import"
  end

  defp event(socket, name, params \\ %{}) do
    {:noreply, socket} = NativePanel.handle_event(name, params, socket)
    socket
  end

  defp render(socket, module \\ NativePanel) do
    socket.assigns
    |> Map.put(:__changed__, nil)
    |> Map.put(:myself, %Phoenix.LiveComponent.CID{cid: 2})
    |> module.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end
end
