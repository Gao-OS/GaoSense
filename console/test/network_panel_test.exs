defmodule GaoSenseWeb.NetworkPanelTest do
  use ExUnit.Case, async: true
  alias GaoSenseWeb.{NetworkPanel, NetworkPlan, Source}

  setup do
    {:ok, snapshot} = Source.fetch(:demo)
    %{snapshot: snapshot, panel: panel(snapshot)}
  end

  defp panel(snapshot, mode \\ :demo) do
    {:ok, socket} = NetworkPanel.mount(%Phoenix.LiveView.Socket{})

    socket = %{
      socket
      | assigns: Map.put(socket.assigns, :myself, %Phoenix.LiveComponent.CID{cid: 1})
    }

    update(socket, snapshot, mode)
  end

  defp update(socket, snapshot, mode, error \\ nil, active \\ true) do
    {:ok, socket} =
      NetworkPanel.update(%{active: active, snapshot: snapshot, mode: mode, error: error}, socket)

    socket
  end

  defp event(socket, action, params \\ %{}) do
    {:noreply, updated} = NetworkPanel.handle_event(action, params, socket)
    updated
  end

  defp render(socket) do
    socket.assigns
    |> Map.put(:__changed__, nil)
    |> NetworkPanel.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end

  defp section(socket, name), do: event(socket, "section", %{"section" => name})
  defp submit(socket, fields), do: event(socket, "submit", %{"fields" => fields})

  defp add(socket, kind, fields \\ %{}),
    do: socket |> event("kind", %{"kind" => kind}) |> submit(fields)

  test "all five operations prepare scoped commands and never request a ticket", %{panel: p} do
    for {op, args} <- [
          {"address-set", "igb0 192.0.2.9/24"},
          {"vlan-add", "igb0 37"},
          {"vlan-delete", "igb0 37"},
          {"route-add", "203.0.113.0/24 192.0.2.2"},
          {"route-delete", "203.0.113.0/24 192.0.2.2"}
        ] do
      s = p |> event("operation", %{"operation" => op}) |> submit(%{"revision" => "17"})
      assert s.assigns.command == "gaosense-gateway persist 17 #{op} #{args}"
      assert render(s) =~ "Trial command"
      refute Map.has_key?(s.assigns, :ticket)
      assert is_nil(event(s, "change", %{"fields" => %{"revision" => "18"}}).assigns.command)
    end
  end

  test "only unambiguous enabled and active imported interfaces and local definitions qualify", %{
    snapshot: base
  } do
    [%{name: dev} | _] = base.interfaces
    row = %{device: dev, id: "lan", enabled: true}

    compat = %{
      imported_at: 1,
      config: %{interfaces: [row]},
      actions: [%{name: "interface.reconfigure", support: "local"}]
    }

    snapshot = Map.put(base, :compat, compat)
    fields = %{"revision" => "2", "address" => "192.0.2.9/24"}
    s = panel(snapshot, :local) |> submit(fields)
    assert s.assigns.command == "gaosense-gateway persist 2 address-set igb0 192.0.2.9/24"
    assert update(s, snapshot, :local).assigns.command == s.assigns.command

    for altered <- [
          put_in(snapshot.compat.config.interfaces, [row, row]),
          put_in(snapshot.compat.config.interfaces, [%{row | enabled: false}]),
          put_in(snapshot.compat.config.interfaces, [%{row | device: "igb2"}]),
          put_in(snapshot.compat.config.interfaces, [%{row | device: "igb0;echo"}]),
          put_in(snapshot.compat, :invalid),
          put_in(snapshot.compat, nil)
        ] do
      blocked = update(s, altered, :local)
      assert render(blocked) =~ "gaosense-import"
      assert is_nil(submit(blocked, fields).assigns.command)
    end

    unavailable = update(s, put_in(snapshot.compat.actions, []), :local)
    assert render(submit(unavailable, fields)) =~ "Reimport"
    stale = update(s, snapshot, :local, :unavailable)
    assert is_nil(submit(stale, fields).assigns.command)
    refute render(stale) =~ "Trial command"
    hidden = update(s, base, :demo, nil, false)
    assert submit(hidden, fields) == hidden
  end

  test "malformed values, foreign devices, host bits and control characters cannot enter a command",
       %{panel: p} do
    for {op, key, values} <- [
          {"address-set", "address",
           [
             "192.0.2.1/24",
             "192.0.2.0/24",
             "192.0.2.255/24",
             "192.0.2.9/32",
             "192.0.2.9/24\nid",
             "192.0.2.9/024",
             "127.0.0.1/24"
           ]},
          {"address-set", "device", ["eth0", "igb0;id", %{}, "igb2"]},
          {"address-set", "revision",
           ["-1", "01", "1;id", "9223372036854775807", String.duplicate("2", 80)]},
          {"vlan-delete", "tag", ["0", "4095", "01", "1 && id"]},
          {"route-add", "prefix", ["198.51.100.123/24", "0.0.0.0/0", "$(id)"]},
          {"route-delete", "gateway",
           ["203.0.113.1", "127.0.0.1", "::1", "192.0.2.001", "1.1.1.1\n"]}
        ],
        v <- values do
      s = p |> event("operation", %{"operation" => op}) |> submit(%{key => v})
      assert is_nil(s.assigns.command), inspect({op, key, v})
      assert s.assigns.notice
    end
  end

  test "a complete per-viewer draft exports the portable firewall contract", %{panel: p} do
    s =
      p
      |> section("policy")
      |> add("aliases")
      |> add("aliases", %{"type" => "network", "values" => "192.0.2.0/24", "name" => "Clients"})
      |> add("nat")
      |> add("forwards")
      |> add("rules", %{"action" => "pass", "source" => "Clients", "port" => "WebPorts"})
      |> event("review")

    plan = Jason.decode!(s.assigns.review)
    assert :ok = GaoSense.FirewallPlan.validate(plan)
    assert [%{"values" => ["80", "443"]}, %{"name" => "Clients"}] = plan["aliases"]
    assert [%{"port" => "WebPorts", "action" => "pass", "source" => "Clients"}] = plan["rules"]
    assert [%{"target" => "wanip"}] = plan["nat"]
    assert [%{"target_port" => "443"}] = plan["forwards"]
    assert render(s) =~ "Download policy.json"
    assert render(s) =~ "gaosense-pf plan &lt; policy.json"
    assert p.assigns.plan == NetworkPlan.empty()
    refute render(s) =~ "/conf/config.xml"
    changed = event(s, "remove", %{"kind" => "aliases", "index" => "0"})
    refute event(changed, "review").assigns.review
  end

  test "edits, order and removal invalidate the exported bytes", %{panel: p} do
    s =
      p
      |> section("policy")
      |> add("rules")
      |> add("rules", %{"port" => "995"})
      |> event("review")

    assert s.assigns.review
    first = %{"kind" => "rules", "index" => "0"}
    moved = event(s, "down", first)
    refute moved.assigns.review
    assert [%{"port" => "995"}, %{"port" => "23"}] = moved.assigns.plan["rules"]
    edited = moved |> event("edit", first) |> submit(%{"port" => "80"})
    assert [%{"port" => "80"}, %{"port" => "23"}] = edited.assigns.plan["rules"]
    removed = event(edited, "remove", first)
    assert [%{"port" => "23"}] = removed.assigns.plan["rules"]
    assert event(removed, "remove", %{"kind" => "aliases", "index" => "-1"}) == removed
    assert event(removed, "edit", %{"kind" => "version", "index" => "0"}) == removed
  end

  test "invalid policies cannot be exported or substituted by an event", %{panel: p} do
    policy = section(p, "policy")
    refute event(policy, "review").assigns.review

    for {kind, fields} <- [
          {"aliases", %{"values" => "99999"}},
          {"rules", %{"port" => "80", "protocol" => "any"}},
          {"rules", %{"source" => "$bad"}},
          {"rules", %{"interface" => "opt99"}},
          {"nat", %{"target" => "lanip"}},
          {"forwards", %{"target_port" => "0"}}
        ] do
      rejected = add(policy, kind, fields)
      assert rejected.assigns.notice
      assert rejected.assigns.plan == NetworkPlan.empty()
      refute event(rejected, "review", %{"plan" => %{}}).assigns.review
    end

    s = policy |> add("rules", %{"source" => "opt99"}) |> event("review")
    refute s.assigns.review
  end

  test "a firewall trial needs the root compiler digest, restore takes only a revision", %{
    panel: p
  } do
    s = section(p, "trial")
    digest = String.duplicate("2f", 32)

    for invalid <- [digest <> "x", String.upcase(digest), String.duplicate("a", 63) <> ";"] do
      refute submit(s, %{"digest" => invalid}).assigns.command
    end

    assert submit(s, %{"digest" => digest}).assigns.command ==
             "gaosense-gateway firewall 0 #{digest}"

    restore = event(s, "operation", %{"operation" => "restore"})

    assert submit(restore, %{"revision" => "1", "digest" => ";bad"}).assigns.command ==
             "gaosense-gateway restore 1"
  end
end
