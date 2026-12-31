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

  test "demo drift reports never offer or accept a repair", %{panel: panel} do
    drift = section(panel, "drift")
    html = render(drift)
    assert html =~ "vlan0.37"
    refute html =~ "Review repair"
    refute html =~ "Change password"

    assert event(drift, "repair-select", %{
             "target" => "vlan0.37",
             "kind" => "vlan",
             "nonce" => drift.assigns.gate.nonce
           }) == drift

    assert event(drift, "approve", %{"decision" => "repair_plan"}) == drift
  end

  test "static IPv6 trials check interface, family, canonical form and prefix", %{panel: p} do
    for {op, args} <- [
          {"address6-add", "igb1 2001:db8:1::1/64"},
          {"address6-set", "igb0 2001:db8::9/64"},
          {"address6-delete", "igb0 2001:db8::1/64"}
        ] do
      s = p |> event("operation", %{"operation" => op}) |> submit(%{"revision" => "17"})
      assert s.assigns.command == "gaosense-gateway persist 17 #{op} #{args}"
      assert render(s) =~ if(op == "address6-delete", do: "Remove address", else: "New address")
    end

    for {op, fields} <- [
          {"address6-add", %{"device" => "igb0"}},
          {"address6-add", %{"address" => "2001:db8::5/64"}},
          {"address6-set", %{"address" => "2001:db8:1::1/64"}},
          {"address6-set", %{"address" => "2001:db8::1/64"}},
          {"address6-delete", %{"address" => "2001:db8::2/64"}},
          {"address6-delete", %{"device" => "igb1"}}
        ] do
      s = p |> event("operation", %{"operation" => op}) |> submit(fields)
      refute s.assigns.command
      assert s.assigns.notice
    end

    add = event(p, "operation", %{"operation" => "address6-add"})

    for addr <-
          ~w(2001:DB8::1/64 2001:db8::/64 2001:db8::1/63 2001:db8::1/064 fe80::2/64 ::1/64 ff02::1/64 192.0.2.9/24) ++
            ["fd00::1/64\n"] do
      refute submit(add, %{"address" => addr}).assigns.command
    end

    assert submit(add, %{"address" => "fd00::1/64"}).assigns.command
  end

  test "IPv6 routes require on-link gateways, canonical prefixes and ordered deployment", %{
    panel: p
  } do
    for {first, second} <- [{"gateway6-add", "route6-add"}, {"route6-delete", "gateway6-delete"}] do
      jobs = p |> queue(first) |> queue(second)
      deploy = jobs |> section("deployment") |> submit(%{})
      assert render(deploy) =~ "2001:db8:2::/64"
      assert render(deploy) =~ "2001:db8::2"

      assert [%{"action" => ^first}, %{"action" => ^second}] =
               JSON.decode!(deploy.assigns.review)["network"]

      refute jobs.assigns.command
      out_of_order = p |> queue(second) |> queue(first) |> section("deployment") |> submit(%{})
      assert out_of_order.assigns.review == deploy.assigns.review
      assert out_of_order.assigns.bundle == deploy.assigns.bundle
      assert out_of_order.assigns.notice =~ "Reordered the queue"
      assert render(out_of_order) =~ "requires network/1"
    end

    for ip <- ~w(2001:db8::1 2001:db8:1::2 fe80::2 2001:db8::2/64 2001:DB8::2 ::1) do
      assert queue(p, "gateway6-add", %{"gateway" => ip}).assigns.notice
      assert queue(p, "route6-add", %{"gateway" => ip}).assigns.notice
    end

    for prefix <-
          ~w(::/0 2001:db8::/64 2001:db8::100/120 2001:db8:2::/125 2001:db8:2::1/64 2001:db8:2::/064) do
      assert queue(p, "route6-add", %{"prefix" => prefix}).assigns.notice
    end

    assert p
           |> queue("route6-add")
           |> queue("route6-add", %{"prefix" => "2001:db8:2::/80"})
           |> then(& &1.assigns.notice)

    assert p
           |> queue("gateway-add")
           |> queue("gateway6-add", %{"name" => "GS_LAN"})
           |> then(& &1.assigns.notice)

    mixed =
      p
      |> queue("gateway6-add")
      |> queue("gateway-add")
      |> queue("route-add")
      |> queue("route6-add")

    assert length(mixed.assigns.bundle.queue) == 4
  end

  test "deployment exports only supported IPv6 service groups", %{panel: p} do
    deploy = p |> queue("gateway6-add") |> queue("route6-add") |> section("deployment")

    for services <- ~w(kea6 radvd kea6.radvd unbound.kea6.radvd) do
      reviewed = submit(deploy, %{"services" => services})
      assert JSON.decode!(reviewed.assigns.review)["services"] == String.split(services, ".")
    end

    for bad <- ~w(radvd.kea6 kea6.kea6 unbound.radvd.kea6 unbound.kea6 dnsmasq.radvd) do
      refute submit(deploy, %{"services" => bad}).assigns.review
    end
  end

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
    refute changed.assigns.review
    assert changed.assigns.plan == s.assigns.plan
    assert render(changed) =~ "Update references to WebPorts"
  end

  test "port-forward review follows edits, undo, and primes only a server-selected packet", %{
    panel: p
  } do
    draft =
      p
      |> section("policy")
      |> add("rules", %{
        "interface" => "wan",
        "action" => "pass",
        "destination" => "192.0.2.10",
        "source" => "any",
        "port" => "443"
      })
      |> add("forwards", %{
        "interface" => "wan",
        "source" => "203.0.113.7",
        "source_port" => "5050"
      })
      |> event("review")

    assert [%{status: "pass"}] = draft.assigns.forward_review
    assert render(draft) =~ "Filters after forwarding"
    args = %{"nonce" => draft.assigns.gate.nonce, "index" => "0", "port" => "1"}

    for i <- ["-1", "1", "1a", "1000", [], nil] do
      assert event(draft, "packet-forward", %{args | "index" => i}) == draft
    end

    assert event(draft, "packet-forward", %{args | "nonce" => "stale"}) == draft

    form = event(draft, "packet-forward", args)
    assert form.assigns.gate == draft.assigns.gate
    assert form.assigns.review == draft.assigns.review
    assert form.assigns.plan == draft.assigns.plan

    assert %{
             "ingress" => "wan",
             "egress" => "",
             "source" => "203.0.113.7",
             "source_port" => "5050",
             "destination" => "198.51.100.1",
             "port" => "8443"
           } =
             fields = form.assigns.trace.fields

    assert is_nil(form.assigns.trace.steps)
    checked = event(form, "packet-test", Map.put(args, "packet", fields))
    assert [%{status: :redirect}, %{status: "pass"}, _] = checked.assigns.trace.steps

    removed = event(checked, "remove", %{"kind" => "rules", "index" => "0"})
    assert [%{status: :unmatched}] = removed.assigns.forward_review
    assert is_nil(removed.assigns.trace)
    refute render(removed) =~ "Test port 8443"
    restored = event(removed, "undo-policy", %{"nonce" => removed.assigns.gate.nonce})
    assert restored.assigns.forward_review == draft.assigns.forward_review
    assert event(restored, "packet-forward", args) == restored
    importing = event(draft, "inspect-policy", %{"json" => draft.assigns.review})
    refute render(importing) =~ "Filters after forwarding"

    assert event(importing, "packet-forward", %{args | "nonce" => importing.assigns.gate.nonce}) ==
             importing
  end

  test "testing a packet stays local, follows draft order and invalidates on edits and snapshot changes",
       %{panel: p, snapshot: snapshot} do
    draft =
      p
      |> section("policy")
      |> add("rules", %{"source" => "any"})
      |> add("rules", %{"source" => "any", "action" => "pass"})
      |> event("review")

    gate = draft.assigns.gate
    assert event(draft, "packet-toggle", %{"nonce" => "wrong"}) == draft
    form = event(draft, "packet-toggle", %{"nonce" => gate.nonce})
    assert render(form) =~ "No traffic sent"

    args = %{
      "nonce" => gate.nonce,
      "packet" => form.assigns.trace.fields,
      "plan" => NetworkPlan.empty()
    }

    checked = event(form, "packet-test", args)
    assert checked.assigns.gate == gate
    assert checked.assigns.review == draft.assigns.review
    assert checked.assigns.plan == draft.assigns.plan
    assert [_, %{status: "block", index: 0}, _] = checked.assigns.trace.steps
    assert render(checked) =~ "Inbound filter 1"
    refute event(checked, "packet-change", args).assigns.trace.steps
    refute section(checked, "network").assigns.trace
    refute update(checked, snapshot, :demo, nil, false).assigns.trace

    changed =
      update_in(snapshot, [:interfaces, Access.at(0), :description], fn _ -> "192.0.2.55" end)

    refute update(checked, changed, :demo).assigns.trace
    moved = event(checked, "down", %{"kind" => "rules", "index" => "0"})
    refute moved.assigns.trace.steps
    assert event(moved, "packet-test", args) == moved
    again = event(moved, "packet-test", %{args | "nonce" => moved.assigns.gate.nonce})
    assert [_, %{status: "pass", index: 0}, _] = again.assigns.trace.steps

    assert is_nil(
             event(again, "packet-toggle", %{"nonce" => moved.assigns.gate.nonce}).assigns.trace
           )
  end

  test "a packet suite follows draft order, never accepts client verdicts at capture and invalidates an open review",
       %{panel: p, snapshot: snapshot} do
    draft =
      p
      |> section("policy")
      |> add("rules", %{"source" => "any"})
      |> add("rules", %{"source" => "any", "action" => "pass"})
      |> event("review")

    gate = draft.assigns.gate
    form = event(draft, "packet-toggle", %{"nonce" => gate.nonce})
    capture = %{"nonce" => gate.nonce, "op" => "capture", "expect" => %{"filter" => "pass"}}
    assert event(form, "packet-suite", capture) == form
    packet = %{"nonce" => gate.nonce, "packet" => form.assigns.trace.fields}
    checked = event(form, "packet-test", packet)
    assert event(checked, "packet-suite", %{capture | "nonce" => "wrong"}) == checked
    assert render(checked) =~ "Save this path as a test"

    saved = event(checked, "packet-suite", capture)
    refute saved.assigns.gate.nonce == gate.nonce
    refute saved.assigns.review
    assert saved.assigns.plan == draft.assigns.plan
    assert [%{"expect" => %{"filter" => "block"}}] = saved.assigns.suite.cases
    assert render(saved) =~ "1 of 1 matched"
    bytes = JSON.encode!(saved.assigns.suite.cases)
    load = %{"nonce" => gate.nonce, "op" => "load", "json" => bytes}
    assert event(draft, "packet-suite", load).assigns.suite == saved.assigns.suite

    assert event(saved, "packet-toggle", %{capture | "nonce" => saved.assigns.gate.nonce}).assigns.suite ==
             saved.assigns.suite

    moved = event(saved, "down", %{"kind" => "rules", "index" => "0"})
    assert moved.assigns.suite.cases == saved.assigns.suite.cases
    assert is_nil(moved.assigns.suite.results)
    assert render(moved) =~ "Run again"
    assert event(moved, "packet-suite", load) == moved
    run = %{"nonce" => moved.assigns.gate.nonce, "op" => "run"}
    blocked = event(moved, "review")
    refute blocked.assigns.review
    assert render(blocked) =~ "failed packet tests"
    assert render(blocked) =~ "0 of 1 matched"
    failed = event(moved, "packet-suite", run)
    html = render(failed)
    assert html =~ "0 of 1 matched"
    assert html =~ "Expected block · Got pass"
    assert html =~ "Inbound filter 1"
    undone = event(failed, "undo-policy", run)
    assert is_nil(undone.assigns.suite.results)

    assert event(undone, "packet-suite", %{run | "nonce" => undone.assigns.gate.nonce}).assigns.suite ==
             saved.assigns.suite

    assert event(failed, "packet-suite", Map.merge(run, %{"op" => "remove", "index" => "0"})).assigns.suite.cases ==
             []

    assert event(undone, "review").assigns.review == draft.assigns.review
    preview = event(saved, "inspect-policy", %{"json" => draft.assigns.review})
    refute render(preview) =~ "Packet tests ·"

    assert event(preview, "packet-suite", %{run | "nonce" => preview.assigns.gate.nonce}) ==
             preview

    replaced = event(preview, "replace-policy", %{"nonce" => preview.assigns.gate.nonce})
    assert is_nil(replaced.assigns.suite.results)
    assert replaced.assigns.suite.cases == saved.assigns.suite.cases

    changed =
      update_in(snapshot, [:interfaces, Access.at(0), :description], fn _ -> "192.0.2.55" end)

    for left <- [
          section(saved, "network"),
          update(saved, snapshot, :demo, nil, false),
          update(saved, changed, :demo),
          update(saved, snapshot, :demo, :error)
        ] do
      assert left.assigns.suite.cases == []
      assert is_nil(left.assigns.suite.results)
    end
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

  test "portable policy import is validated and only replaces the reviewed session draft", %{
    panel: p
  } do
    p = p |> section("policy") |> add("rules")
    file = File.read!(Path.expand("../../test/freebsd/policy.json", __DIR__))
    draft = event(p, "inspect-policy", %{"json" => file})
    assert render(draft) =~ "Replace draft with 8 entries"
    assert draft.assigns.plan == p.assigns.plan
    refute draft.assigns.review

    key = draft.assigns.gate.nonce
    assert event(draft, "replace-policy", %{"nonce" => p.assigns.gate.nonce}) == draft
    stale = event(draft, "change", %{"fields" => %{"port" => "55"}})
    assert event(stale, "replace-policy", %{"nonce" => key}) == stale
    imported = event(draft, "replace-policy", %{"nonce" => key, "plan" => %{}})
    assert imported.assigns.plan == Jason.decode!(file)
    assert Jason.decode!(event(imported, "review").assigns.review) == Jason.decode!(file)
    assert event(imported, "replace-policy", %{"nonce" => key}) == imported

    for invalid <- [
          "{",
          "null",
          %{},
          file <> "{}",
          String.duplicate(" ", 65_537),
          String.replace(file, ~s("version": 1), ~s("version": 9, "version": 1)),
          String.replace(file, ~s("interface": "lan"), ~s("interface": "opt99")),
          String.replace(file, ~s("pass"), ~s("unsafe"))
        ] do
      failed = event(p, "inspect-policy", %{"json" => invalid})
      assert failed.assigns.notice
      refute failed.assigns.candidate
      assert failed.assigns.plan == p.assigns.plan
    end
  end

  test "renaming a referenced alias repairs dependent filter and NAT fields in the same edit", %{
    panel: p
  } do
    draft =
      p
      |> section("policy")
      |> add("aliases", %{"type" => "host", "name" => "Printer", "values" => "192.0.2.10"})
      |> add("rules", %{"destination" => "Printer"})
      |> add("nat", %{"source" => "Printer"})
      |> add("forwards", %{"source" => "Printer"})

    assert render(draft) =~ "References · 3"
    editing = event(draft, "edit", %{"kind" => "aliases", "index" => "0"})
    assert submit(editing, %{"name" => "lan"}).assigns.plan == draft.assigns.plan
    renamed = submit(editing, %{"name" => "Office"})
    plan = Jason.decode!(event(renamed, "review").assigns.review)
    assert hd(plan["rules"])["destination"] == "Office"
    assert hd(plan["nat"])["source"] == "Office"
    assert hd(plan["forwards"])["source"] == "Office"
    assert hd(plan["forwards"])["target"] == "192.0.2.10"
  end

  test "translation aliases are resolved, renamed and revalidated as one change", %{panel: p} do
    draft =
      p
      |> section("policy")
      |> add("aliases", %{"name" => "Web", "type" => "host", "values" => "192.0.2.10"})
      |> add("aliases", %{"name" => "TLS", "values" => "443"})
      |> add("aliases")
      |> add("rules", %{"destination" => "Web", "port" => "TLS"})
      |> add("nat", %{"target" => "Web"})
      |> add("forwards", %{"target" => "Web", "port" => "TLS", "target_port" => "TLS"})

    html = render(draft)
    assert html =~ "443 → 192.0.2.10:443"
    assert html =~ "WAN → 192.0.2.10"
    assert html =~ "Forward 1 · WAN · port, target port"
    assert html =~ "References · 3"

    suggestions = GaoSenseWeb.PolicyDraft.suggestions(draft.assigns.plan, [], %{})
    assert suggestions.hosts == ["Web"]
    assert suggestions.single_ports == ["TLS"]
    assert "WebPorts" in suggestions.ports
    assert add(draft, "forwards", %{"port" => "WebPorts"}).assigns.notice

    host = event(draft, "edit", %{"kind" => "aliases", "index" => "0"})
    assert render(host) =~ "Editing Web affects these draft entries"

    for invalid <- ["2001:db8::1", "192.0.2.10, 192.0.2.11", "192.0.2.10, 2001:db8::1"] do
      assert submit(host, %{"values" => invalid}).assigns.plan == draft.assigns.plan
    end

    port =
      host
      |> submit(%{"name" => "Server"})
      |> event("edit", %{"kind" => "aliases", "index" => "1"})

    assert submit(port, %{"values" => "80,443"}).assigns.plan == port.assigns.plan
    saved = port |> submit(%{"name" => "Secure"}) |> event("review")
    plan = JSON.decode!(saved.assigns.review)
    assert [%{"target" => "Server"}] = plan["nat"]

    assert [%{"target" => "Server", "port" => "Secure", "target_port" => "Secure"}] =
             plan["forwards"]

    assert [%{"destination" => "Server", "port" => "Secure"}] = plan["rules"]
    assert event(saved, "remove", %{"kind" => "aliases", "index" => "0"}).assigns.notice
  end

  test "NAT and redirect coverage uses normalized match keys and resolved targets", %{panel: p} do
    draft =
      p
      |> section("policy")
      |> add("aliases", %{"name" => "Web", "type" => "host", "values" => "192.0.2.10"})
      |> add("aliases", %{"name" => "TLS", "values" => "443"})
      |> add("rules")
      |> add("nat", %{"source" => "192.0.2.0/24"})
      |> add("nat", %{"source" => "192.0.2.3", "target" => "Web"})
      |> add("nat", %{"source" => "192.0.2.3", "interface" => "lan", "target" => "lanip"})
      |> add("forwards", %{"port" => "TLS", "target" => "Web"})
      |> add("forwards", %{"port" => "443", "source" => "198.51.100.8", "target_port" => "TLS"})
      |> add("forwards", %{"port" => "443", "target_port" => "8443"})
      |> add("forwards", %{"port" => "443", "protocol" => "udp"})
      |> add("forwards")
      |> event("review")

    assert draft.assigns.translations == %{
             "nat" => %{1 => %{prior: 0, conflict: true}},
             "forwards" => %{1 => %{prior: 0, conflict: false}, 2 => %{prior: 0, conflict: true}}
           }

    assert render(draft) =~ "Move NAT 2 before 1"
    assert render(draft) =~ "Move forward 3 before 1"
    assert render(draft) =~ "Redundant translation"

    assert render(event(draft, "inspect-policy", %{"json" => draft.assigns.review})) =~
             "Covered translations"

    for {kind, i} <- [{"nat", "1"}, {"forwards", "2"}] do
      params = %{
        "kind" => kind,
        "index" => i,
        "nonce" => draft.assigns.gate.nonce,
        "before" => "2"
      }

      assert event(draft, "promote-rule", %{params | "kind" => "aliases"}) == draft
      assert event(draft, "promote-rule", %{params | "nonce" => "old"}) == draft
      updated = event(draft, "promote-rule", params)
      refute updated.assigns.review

      assert hd(updated.assigns.plan[kind]) ==
               Enum.at(draft.assigns.plan[kind], String.to_integer(i))

      assert event(updated, "promote-rule", params) == updated

      assert event(updated, "undo-policy", %{"nonce" => updated.assigns.gate.nonce}).assigns.plan ==
               draft.assigns.plan
    end
  end

  test "source and destination ranges track aliases and translate by offset", %{panel: p} do
    draft =
      p
      |> section("policy")
      |> add("aliases", %{"name" => "Clients", "values" => "2000:2010, 2011, 2012:2200"})
      |> add("aliases", %{"name" => "Public", "values" => "9440:9443"})
      |> add("aliases", %{"name" => "Private", "values" => "8440:8443"})
      |> add("rules", %{"source_port" => "Clients", "port" => "Private"})
      |> add("rules", %{"source_port" => "2010:2013", "port" => "8443"})
      |> add("rules", %{"source_port" => "2001:2201", "port" => "8443"})
      |> add("nat", %{
        "protocol" => "tcp",
        "source_port" => "Clients",
        "port" => "Private",
        "port_mode" => "static"
      })
      |> add("nat", %{"protocol" => "tcp", "source_port" => "2011", "port" => "8440"})
      |> add("nat", %{"protocol" => "udp", "source_port" => "2011", "port" => "8440"})
      |> add("nat", %{"protocol" => "tcp", "port" => "8440"})
      |> add("forwards", %{
        "source_port" => "Clients",
        "port" => "Public",
        "target_port" => "Private"
      })
      |> add("forwards", %{"source_port" => "2011", "port" => "9442", "target_port" => "8442"})
      |> add("forwards", %{
        "source_port" => "2011",
        "port" => "9440:9441",
        "target_port" => "8442:8443"
      })
      |> add("forwards", %{"port" => "9441", "target_port" => "8441"})

    assert draft.assigns.coverage == %{1 => %{prior: 0, conflict: false}}

    assert draft.assigns.translations == %{
             "nat" => %{1 => %{prior: 0, conflict: true}},
             "forwards" => %{1 => %{prior: 0, conflict: false}, 2 => %{prior: 0, conflict: true}}
           }

    assert render(draft) =~ "9440–9443 → 192.0.2.10:8440–8443"
    assert render(draft) =~ "Preserve original port"

    renamed =
      draft
      |> event("edit", %{"kind" => "aliases", "index" => "0"})
      |> submit(%{"name" => "Sources"})
      |> event("edit", %{"kind" => "aliases", "index" => "2"})
      |> submit(%{"name" => "Backend"})
      |> event("review")

    plan = JSON.decode!(renamed.assigns.review)
    for group <- ~w(rules nat forwards), do: assert(hd(plan[group])["source_port"] == "Sources")
    assert hd(plan["nat"])["port"] == "Backend"
    assert hd(plan["forwards"])["target_port"] == "Backend"
    assert renamed.assigns.translations == draft.assigns.translations
  end

  test "legacy NAT can be narrowed and reset without retaining hidden ports", %{panel: p} do
    original = p |> section("policy") |> add("nat")

    edit =
      original
      |> event("edit", %{"kind" => "nat", "index" => "0"})
      |> event("change", %{"fields" => %{"protocol" => "udp"}})

    assert render(edit) =~ "fields[source_port]"
    assert render(edit) =~ "fields[port_mode]"

    narrowed =
      submit(edit, %{"source_port" => "5000:5005", "port" => "53", "port_mode" => "static"})

    assert [
             %{
               "source_port" => "5000:5005",
               "port" => "53",
               "port_mode" => "static",
               "protocol" => "udp"
             }
           ] = narrowed.assigns.plan["nat"]

    changed =
      narrowed
      |> event("edit", %{"kind" => "nat", "index" => "0"})
      |> event("change", %{"fields" => %{"protocol" => "any", "port_mode" => "auto"}})

    refute render(changed) =~ "fields[source_port]"
    assert submit(changed, %{"source_port" => "53"}).assigns.notice
    assert submit(changed, %{}).assigns.plan == original.assigns.plan
  end

  test "ICMP controls track the address family and reject mismatched protocol or port", %{
    panel: p
  } do
    policy = section(p, "policy")
    ipv4 = event(policy, "change", %{"fields" => %{"protocol" => "icmp"}})
    assert ipv4.assigns.fields["port"] == "any"
    assert render(ipv4) =~ "readonly"
    ipv6 = event(ipv4, "change", %{"fields" => %{"family" => "inet6"}})
    assert ipv6.assigns.fields["protocol"] == "ipv6-icmp"
    assert render(ipv6) =~ "ICMPv6"
    assert submit(ipv6, %{"port" => "443"}).assigns.plan["rules"] == []
    assert submit(ipv6, %{"protocol" => "icmp"}).assigns.notice
    assert submit(ipv4, %{"protocol" => "ipv6-icmp"}).assigns.notice
    draft = ipv6 |> submit(%{}) |> add("rules", %{"protocol" => "icmp", "port" => "any"})
    assert draft.assigns.coverage == %{}
    assert length(draft.assigns.plan["rules"]) == 2
    assert event(draft, "review").assigns.review
  end

  test "copy uses a fresh row and flags an earlier quick match until reordered", %{panel: p} do
    first = %{"kind" => "rules", "index" => "0"}
    draft = p |> section("policy") |> add("rules", %{"port" => "any"}) |> event("review")
    copy = event(draft, "copy", first)
    refute copy.assigns.review
    refute copy.assigns.editing
    assert copy.assigns.fields == Map.put(hd(draft.assigns.plan["rules"]), "source_port", "any")
    appended = submit(copy, %{"port" => "443", "action" => "pass"})
    assert length(appended.assigns.plan["rules"]) == 2
    assert render(appended) =~ "Rule 1 already matches this traffic"
    refute render(event(appended, "down", first)) =~ "already matches"
  end

  test "filter order covers static aliases by family, supports an exception and one undo", %{
    panel: p
  } do
    draft =
      p
      |> section("policy")
      |> add("aliases")
      |> add("aliases", %{
        "name" => "Office",
        "type" => "network",
        "values" => "192.0.2.0/24, 2001:db8::/32"
      })
      |> add("aliases", %{
        "name" => "Hosts",
        "type" => "host",
        "values" => "192.0.2.4, 2001:db8:2::8"
      })
      |> add("rules", %{"source" => "Office", "port" => "WebPorts"})
      |> add("rules", %{"source" => "Office", "port" => "WebPorts", "family" => "inet6"})
      |> add("rules", %{
        "source" => "Hosts",
        "port" => "443",
        "family" => "inet6",
        "action" => "pass"
      })
      |> add("rules", %{"source" => "192.0.2.0/25", "port" => "80"})
      |> event("review")

    assert draft.assigns.coverage == %{
             2 => %{prior: 1, conflict: true},
             3 => %{prior: 0, conflict: false}
           }

    page = render(draft)
    assert page =~ "Action conflict"
    assert page =~ "Redundant rule"
    assert page =~ "Move rule 3 before 2"
    assert page =~ "1 with a different action"
    assert draft.assigns.review
    args = %{"nonce" => draft.assigns.gate.nonce, "index" => "2", "before" => "0"}
    assert event(draft, "promote-rule", %{args | "index" => "3"}) == draft
    moved = event(draft, "promote-rule", args)
    refute moved.assigns.review
    assert Enum.at(moved.assigns.plan["rules"], 1)["action"] == "pass"
    refute render(moved) =~ "Action conflict"
    assert event(moved, "undo-policy", args) == moved
    undo = event(moved, "undo-policy", %{"nonce" => moved.assigns.gate.nonce})
    assert undo.assigns.plan == draft.assigns.plan
    refute undo.assigns.undo
    refute undo.assigns.review
    assert event(undo, "promote-rule", args) == undo
  end

  test "partial address overlap, distinct devices and dynamic networks never imply coverage", %{
    panel: p
  } do
    draft =
      p
      |> section("policy")
      |> add("aliases", %{
        "name" => "Clients",
        "type" => "host",
        "values" => "192.0.2.1, 198.51.100.2"
      })
      |> add("rules", %{"source" => "192.0.2.0/24", "port" => "443"})

    for fields <- [
          %{"source" => "Clients"},
          %{"source" => "192.0.2.1", "interface" => "wan"},
          %{"source" => "192.0.2.1", "port" => "any"},
          %{"source" => "192.0.2.1", "protocol" => "udp"},
          %{"source" => "lan"},
          %{"source" => "any"}
        ] do
      next = add(draft, "rules", Map.merge(%{"action" => "pass", "port" => "443"}, fields))
      assert length(next.assigns.plan["rules"]) == 2
      assert next.assigns.coverage == %{}
    end
  end

  defp queue(p, operation, fields \\ %{}) do
    p
    |> event("operation", %{"operation" => operation})
    |> event("submit", %{"intent" => "queue", "fields" => fields})
  end

  test "deployment keeps draft links separate from active assignments and exports a typed bundle",
       %{panel: p} do
    draft =
      p
      |> section("policy")
      |> add("rules")
      |> section("network")
      |> queue("vlan-add")
      |> queue("gateway-add")
      |> queue("route-add")

    assert render(draft) =~ "vlan0.37"
    assert render(draft) =~ "GS_LAN"
    assert render(draft) =~ "203.0.113.0/24"
    assert draft.assigns.context == p.assigns.context
    refute draft.assigns.command

    bundle =
      draft
      |> section("deployment")
      |> submit(%{"policy" => "true", "services" => "unbound.kea", "revision" => "5"})

    assert render(bundle) =~ "gaosense-gateway bundle_plan 5"
    assert render(bundle) =~ "bundle_trial 5"

    assert %{
             "services" => ["unbound", "kea"],
             "network" => [vlan, gateway, route],
             "policy" => policy
           } = Jason.decode!(bundle.assigns.review)

    assert policy == draft.assigns.plan
    assert vlan == %{"action" => "vlan-add", "target" => "igb0", "address" => "37"}
    assert gateway == %{"action" => "gateway-add", "target" => "GS_LAN", "address" => "192.0.2.2"}
    assert route["target"] == "203.0.113.0/24"
    move = %{"move" => "up", "index" => "2", "nonce" => bundle.assigns.gate.nonce}
    moved = event(bundle, "queue-row", move)
    refute moved.assigns.review
    reviewed = submit(moved, %{})
    assert reviewed.assigns.review == bundle.assigns.review
    assert render(reviewed) =~ "requires network/1, network/2, network/3"
    assert render(reviewed) =~ "requires service/unbound"
    assert render(reviewed) =~ "Activate Kea DHCPv4"
    assert render(reviewed) =~ "Publish config.xml on confirmation"
    remove = %{"move" => "remove", "index" => "1", "nonce" => moved.assigns.gate.nonce}
    assert event(reviewed, "queue-row", remove) == reviewed
    assert event(reviewed, "queue-row", move) == reviewed
    removed = event(moved, "queue-row", remove)
    assert removed.assigns.bundle.queue == [vlan, gateway]
    assert removed.assigns.bundle.services == "unbound.kea"
    assert p.assigns.bundle.queue == []
  end

  test "topology traces references and repairs interleaved route dependencies using the current queue",
       %{panel: p} do
    draft =
      p
      |> section("policy")
      |> add("rules")
      |> add("nat")
      |> section("network")
      |> queue("route-add")
      |> queue("gateway6-delete")
      |> queue("vlan-add")
      |> queue("route6-delete")
      |> queue("route-add", %{"prefix" => "203.0.114.0/24"})
      |> queue("gateway-add")
      |> queue("route6-delete", %{"prefix" => "2001:db8:3::/64"})
      |> section("deployment")
      |> event("change", %{"fields" => %{"policy" => "true", "services" => "unbound"}})

    html = render(draft)
    assert html =~ "Reorder gateways and routes"
    assert html =~ "PF · NAT 1 · source"
    assert html =~ "PF · Rule 1 · interface, source"
    assert html =~ "Move route · after gateway 6"
    assert html =~ "Move route · before gateway 2"
    refute draft.assigns.review
    args = %{"nonce" => draft.assigns.gate.nonce, "queue" => []}
    assert event(draft, "order-gateways", %{"nonce" => "old"}) == draft
    ordered = event(draft, "order-gateways", args)
    refute render(ordered) =~ "Reorder gateways and routes"
    assert event(ordered, "order-gateways", args) == ordered
    reviewed = submit(ordered, %{})
    bytes = JSON.decode!(reviewed.assigns.review)
    assert bytes["policy"] == draft.assigns.plan
    assert bytes["services"] == ["unbound"]

    assert Enum.map(bytes["network"], & &1["action"]) ==
             ~w(vlan-add route6-delete gateway-add route-add route-add route6-delete gateway6-delete)

    assert Enum.sort(bytes["network"]) == Enum.sort(draft.assigns.bundle.queue)
    auto = submit(draft, %{})
    assert auto.assigns.review == reviewed.assigns.review
    assert render(auto) =~ "requires network/2, network/6"
  end

  test "opposing gateway and route changes require manual resolution", %{panel: p} do
    draft = p |> queue("gateway-add") |> queue("route-delete") |> section("deployment")
    assert render(draft) =~ "Conflicting gateway operation"
    refute render(draft) =~ "Reorder gateways and routes"
    assert event(draft, "order-gateways", %{"nonce" => draft.assigns.gate.nonce}) == draft
    refute submit(draft, %{}).assigns.review
  end

  test "invalid or conflicting proposals cannot produce a deployment", %{panel: p} do
    p = section(p, "network")

    for {op, fields} <- [
          {"address-set", %{}},
          {"gateway-add", %{"name" => "LAN"}},
          {"gateway-delete", %{"name" => "GS_a"}},
          {"gateway-add", %{"gateway" => "192.0.2.1"}},
          {"gateway-add", %{"gateway" => "127.0.0.1"}},
          {"vlan-add", %{"tag" => "0"}}
        ] do
      refused = queue(p, op, fields)
      assert refused.assigns.notice
      assert refused.assigns.bundle.queue == []
    end

    route = queue(p, "route-add")
    overlap = queue(route, "route-add", %{"prefix" => "203.0.113.0/25"})
    assert overlap.assigns.notice
    assert overlap.assigns.bundle == route.assigns.bundle
    deploy = section(route, "deployment")
    refute submit(deploy, %{"services" => "dnsmasq.kea"}).assigns.review
    refute submit(deploy, %{"policy" => "true"}).assigns.review
    refute submit(deploy, %{"revision" => "0;whoami"}).assigns.review
    full = Enum.reduce(1..8, p, fn i, s -> queue(s, "vlan-add", %{"tag" => to_string(i)}) end)
    assert queue(full, "vlan-add").assigns.notice =~ "eight network operations"
    assert render(p |> submit(%{})) =~ "New address"
  end

  test "ordered bridge, failover and alias changes produce only typed bundle entries", %{panel: p} do
    s = p |> queue("bridge-add") |> queue("lagg-add") |> queue("vip-add") |> queue("vlan-add")
    refute s.assigns.command
    assert render(s) =~ "Add VIP"
    assert render(s) =~ "Primary"
    assert render(s) =~ "Standby"
    refute render(s) =~ "igb4,igb5"

    assert [
             %{"action" => "bridge-add", "target" => "bridge0", "address" => "igb2,igb3"},
             %{"action" => "lagg-add", "target" => "lagg0", "address" => "igb4,igb5"},
             %{"action" => "vip-add", "target" => "igb0", "address" => "192.0.2.5/32"},
             %{"action" => "vlan-add"}
           ] = s.assigns.bundle.queue

    deployment = s |> section("deployment") |> submit(%{})
    assert JSON.decode!(deployment.assigns.review)["network"] == s.assigns.bundle.queue
    refute render(deployment) =~ "gaosense-gateway persist"
    # An empty profile selection is valid in a network-only deployment.
    assert render(deployment) =~ ~s(<select name="fields[services]">)
  end

  test "link members are distinct, role-checked and revalidated on a fresh snapshot", %{
    panel: p,
    snapshot: snapshot
  } do
    for {op, fields} <- [
          {"bridge-add", %{"first" => "igb0"}},
          {"lagg-add", %{"first" => "igb2"}},
          {"lagg-delete", %{"link" => "lagg01"}},
          {"lagg-add", %{"first" => "igb5"}},
          {"bridge-delete", %{"link" => "bridge1000"}},
          {"bridge-add", %{"link" => "bridge1\n"}},
          {"vip-add", %{"alias" => "192.0.2.1/32"}},
          {"vip-add", %{"alias" => "192.0.2.10/24"}},
          {"vip-delete", %{"alias" => "192.0.2.1/32"}},
          {"vip-delete", %{"alias" => "192.0.2.10/32"}}
        ] do
      s = queue(p, op, fields)
      assert s.assigns.notice
      assert s.assigns.bundle.queue == []
    end

    link = queue(p, "lagg-add")
    assert queue(link, "lagg-delete", %{"link" => "lagg2"}).assigns.notice
    altered = put_in(snapshot.interfaces, List.delete_at(snapshot.interfaces, 4))
    stale = link |> update(altered, :demo) |> section("deployment") |> submit(%{})
    assert stale.assigns.notice =~ "out of date"
    refute stale.assigns.review

    alias_snapshot =
      put_in(
        snapshot.interfaces,
        List.update_at(snapshot.interfaces, 0, &%{&1 | description: "192.0.2.1, 192.0.2.5"})
      )

    removal =
      panel(alias_snapshot)
      |> queue("vip-delete")
      |> queue("bridge-delete")
      |> queue("lagg-delete")

    assert length(removal.assigns.bundle.queue) == 3
  end

  test "VIPs cannot collide with each other or next hops in either order", %{panel: p} do
    vip = queue(p, "vip-add", %{"alias" => "192.0.2.2/32"})
    assert queue(vip, "vip-add").assigns.notice
    assert queue(vip, "gateway-add").assigns.notice
    assert queue(vip, "route-add").assigns.notice

    for op <- ["gateway-add", "route-add"] do
      assert queue(queue(p, op), "vip-add", %{"alias" => "192.0.2.2/32"}).assigns.notice
    end
  end

  test "policy paths expose per-interface counts and alias references without changing the draft",
       %{panel: p} do
    draft =
      p
      |> section("policy")
      |> add("aliases")
      |> add("rules", %{"port" => "WebPorts"})
      |> add("nat")
      |> add("forwards")

    page = render(draft)
    assert page =~ "Draft by interface"
    assert page =~ "1 Block"
    assert page =~ "1 NAT"
    assert page =~ "1 Forward"
    assert page =~ "Show referenced aliases (1)"
    assert page =~ "192.0.2.10:443"
    with_policy = draft |> section("network") |> queue("vlan-add") |> section("deployment")
    refute render(with_policy) =~ "Draft by interface"
    reviewed = submit(with_policy, %{"policy" => "true"})
    assert render(reviewed) =~ "Draft by interface"
    assert JSON.decode!(reviewed.assigns.review)["policy"] == draft.assigns.plan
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
