defmodule GaoSenseWeb.EditTrialTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.{EditClient, EditTrial, NetworkBundle, NetworkPanel, Source}

  @login String.duplicate("a", 28)
  @secret String.duplicate("s", 28)
  @ticket String.duplicate("e", 48)
  @digest String.duplicate("4", 64)
  @trial {:ok, %{revision: "7", id: @ticket, remaining_ms: 50_000}}

  setup do
    env = Application.get_all_env(:gao_sense_web)
    before = System.get_env("GAOSENSE_CONSOLE_PASSWORD")

    on_exit(fn ->
      for key <- [:mode, :web_edits, :use_configd],
          do: Application.put_env(:gao_sense_web, key, env[key])

      if before,
        do: System.put_env("GAOSENSE_CONSOLE_PASSWORD", before),
        else: System.delete_env("GAOSENSE_CONSOLE_PASSWORD")
    end)

    System.put_env("GAOSENSE_CONSOLE_PASSWORD", @login)
    Application.put_env(:gao_sense_web, :mode, :local)
    Application.put_env(:gao_sense_web, :use_configd, true)
    Application.put_env(:gao_sense_web, :web_edits, true)
    {:ok, panel} = NetworkPanel.mount(%Phoenix.LiveView.Socket{})

    panel = %{
      panel
      | assigns: Map.put(panel.assigns, :myself, %Phoenix.LiveComponent.CID{cid: 1})
    }

    {:ok, sample} = Source.fetch(:demo)

    compat = %{
      config: %{interfaces: [%{id: "lan", device: "igb0", enabled: true}]},
      actions:
        for(
          name <-
            ~w(interface.reconfigure interface.vlan.configure interface.routes.configure filter.reload),
          do: %{support: "local", name: name}
        ),
      imported_at: 1
    }

    state = %{mode: :local, snapshot: Map.put(sample, :compat, compat), error: nil, active: true}
    {:ok, panel} = NetworkPanel.update(state, panel)
    %{panel: panel, state: state}
  end

  defp render(p) do
    p.assigns
    |> Map.put(:__changed__, nil)
    |> NetworkPanel.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end

  defp event(p, verb, data) do
    {:noreply, next} = NetworkPanel.handle_event(verb, data, p)
    next
  end

  defp decision(p, action, opts \\ %{}) do
    event(
      p,
      "approve",
      Map.merge(
        %{"nonce" => p.assigns.gate.nonce, "decision" => action, "_operator_password" => @secret},
        opts
      )
    )
  end

  defp reply(p, value) do
    assert p.assigns.gate.working
    {:noreply, next} = NetworkPanel.handle_async(:approval, {:ok, value}, p)
    next
  end

  defp ready(p), do: p |> decision("status") |> reply({:ok, %{revision: "7", durable: true}})
  defp section(p, name), do: event(p, "section", %{"section" => name})
  defp submit(p, fields), do: event(p, "submit", %{"fields" => fields})

  test "edits are opt-in, delegated, authenticated and rechecked on every submission", %{panel: p} do
    assert render(p) =~ "Check gateway status"

    for invalid <- [@login, "", String.duplicate("s", 129), @secret <> "\n", %{}] do
      next = decision(p, "status", %{"_operator_password" => invalid})
      refute next.assigns.gate.working
      refute next.assigns.gate.nonce == p.assigns.gate.nonce
      refute render(next) =~ @secret
    end

    for {name, value} <- [web_edits: false, use_configd: false, mode: :gateway, mode: :demo] do
      old = Application.get_env(:gao_sense_web, name)
      Application.put_env(:gao_sense_web, name, value)
      refute Source.edits?()
      refute decision(p, "status").assigns.gate.working
      Application.put_env(:gao_sense_web, name, old)
    end
  end

  test "only this viewer may close the reviewed trial even when interface polling updates", %{
    panel: p,
    state: state
  } do
    s = ready(p)
    refute decision(s, "persist").assigns.gate.working
    reviewed = submit(s, %{"revision" => "20", "address" => "192.0.2.9/24"})
    assert reviewed.assigns.command == "gaosense-gateway persist 7 address-set igb0 192.0.2.9/24"
    refute decision(reviewed, "persist", %{"nonce" => s.assigns.gate.nonce}).assigns.gate.working
    working = decision(reviewed, "persist", %{"operation" => "route-delete"})
    assert decision(working, "persist") == working
    pending = reply(working, @trial)
    assert render(pending) =~ "Confirm change"
    refute render(pending) =~ @ticket
    refute inspect(pending.assigns.gate) =~ @ticket
    refute render(pending) =~ @secret
    refute decision(s, "confirm", %{"id" => @ticket}).assigns.gate.working

    changed =
      put_in(state.snapshot.interfaces, [
        %{name: "igb0", status: :running, description: "192.0.2.9"}
      ])

    {:ok, pending} = NetworkPanel.update(changed, pending)
    assert pending.assigns.gate.ticket == @ticket
    rejected = pending |> decision("confirm") |> reply({:error, :denied})
    assert rejected.assigns.gate.ticket == @ticket
    confirmed = rejected |> decision("confirm") |> reply(:ok)
    refute confirmed.assigns.gate.ticket
    assert render(confirmed) =~ "Change confirmed"
    refute decision(confirmed, "cancel").assigns.gate.working
  end

  test "stale data permits only rollback and expiration discards ownership", %{
    panel: p,
    state: state
  } do
    review = p |> ready() |> section("trial") |> submit(%{})
    assert review.assigns.command == "gaosense-gateway restore 7"
    pending = review |> decision("restore") |> reply(@trial)
    {:ok, stale} = NetworkPanel.update(%{state | error: :unavailable}, pending)
    refute decision(stale, "confirm").assigns.gate.working
    refute render(stale) =~ "Confirm change"
    assert render(stale |> decision("cancel") |> reply(:ok)) =~ "Trial cancelled"
    {:ok, expired} = NetworkPanel.update(%{expired: pending.assigns.gate.deadline}, pending)
    refute expired.assigns.gate.ticket
    refute decision(expired, "confirm").assigns.gate.working
  end

  test "PF digest comes from the watchdog, binds a reviewed draft and is invalidated on edit", %{
    panel: p
  } do
    review =
      p |> ready() |> section("policy") |> submit(%{"port" => "23"}) |> event("review", %{})

    assert review.assigns.review
    refute decision(review, "firewall", %{"sha256" => @digest}).assigns.gate.working
    compiled = review |> decision("plan") |> reply({:ok, @digest})
    assert render(compiled) =~ @digest
    changed = event(compiled, "change", %{"fields" => %{"port" => "443"}})
    refute changed.assigns.gate.digest
    refute decision(changed, "firewall").assigns.gate.working
    trial = decision(compiled, "firewall")
    assert reply(trial, @trial).assigns.gate.ticket == @ticket
    failed = reply(trial, {:error, :stale})
    refute failed.assigns.gate.revision
    assert render(failed) =~ "Configuration changed"
    assert render(reply(trial, {:error, "private gateway output"})) =~ "Outcome unknown"
    refute render(reply(trial, {:error, "private gateway output"})) =~ "private gateway output"
  end

  test "independent packet library requires comparison, authenticated replacement and fresh validation",
       %{panel: p, state: state} do
    panel = p |> ready() |> section("policy") |> submit(%{"source" => "any", "port" => "23"})

    test = %{
      "ingress" => "lan",
      "egress" => "",
      "protocol" => "tcp",
      "source" => "192.0.2.15",
      "destination" => "192.0.2.8",
      "source_port" => "12345",
      "port" => "23",
      "expect" => %{"filter" => "block"}
    }

    {:ok, catalog} = GaoSense.PacketTests.snapshot(5, [test])
    assert render(panel) =~ "Compare gateway tests"
    approval = %{"replace_saved" => "yes"}
    refute decision(panel, "packet_save", approval).assigns.gate.working
    waiting = decision(panel, "packet_read")
    assert waiting.assigns.gate.working == "packet_read"
    {:ok, away} = NetworkPanel.update(%{state | active: false}, waiting)
    refute reply(away, {:ok, catalog}).assigns.gate.packets
    saved = reply(waiting, exchange(["packet_read"], [1, "ok", catalog]))
    refute inspect(saved.assigns.gate) =~ "192.0.2.15"
    assert render(saved) =~ "Clear gateway tests"
    refute decision(saved, "packet_save").assigns.gate.working
    assert event(saved, "load-gateway-tests", %{"nonce" => "stale"}) == saved
    loaded = event(saved, "load-gateway-tests", %{"nonce" => saved.assigns.gate.nonce})
    assert loaded.assigns.suite.results == [[]]
    assert loaded.assigns.suite.cases == [test]
    refute loaded.assigns.gate.packets
    refute decision(loaded, "packet_save", approval).assigns.gate.working
    reviewed = event(loaded, "review", %{})
    assert reviewed.assigns.review
    refute reviewed.assigns.review =~ "192.0.2.15"
    compiled = reviewed |> decision("plan") |> reply({:ok, @digest})
    # A cached green result must never suffice to admit a mismatched draft.
    swap = put_in(compiled.assigns.suite.cases, [put_in(test, ["expect", "filter"], "pass")])
    assert swap.assigns.suite.results == [[]]
    refute decision(swap, "firewall").assigns.gate.working

    denied =
      reply(
        decision(compiled, "firewall"),
        exchange(["firewall"], [1, "error", "packet_tests_failed"])
      )

    assert render(denied) =~ "Saved packet tests failed"
    clear = decision(saved, "packet_save", Map.put(approval, "cases", [test]))
    assert clear.assigns.gate.working == "packet_save"
    assert render(reply(clear, {:error, :stale})) =~ "Compare them again"
    {:ok, empty} = GaoSense.PacketTests.snapshot(6, [])
    assert clear.assigns.gate.summary == empty["sha256"]
    assert render(reply(clear, {:ok, empty})) =~ "Gateway tests updated"
    refute reply(clear, {:ok, catalog}).assigns.gate.packets
    assert {:error, :unknown} = exchange(["packet_read"], [1, "ok", Map.put(catalog, "extra", 1)])
    compared = reply(decision(loaded, "packet_read"), {:ok, empty})
    assert render(compared) =~ "Save to gateway"
    {:ok, updated} = GaoSense.PacketTests.snapshot(7, [test])
    write = decision(compared, "packet_save", approval)
    assert write.assigns.gate.summary == updated["sha256"]
    assert reply(write, {:ok, updated}).assigns.gate.packets == updated
  end

  test "reading a checkpoint requires separate approval and explicit draft replacement", %{
    panel: p
  } do
    p = p |> ready() |> section("policy")
    assert render(p) =~ "Read confirmed policy"
    plan = submit(p, %{"action" => "pass", "port" => "443"}).assigns.plan
    loading = decision(p, "policy_current", %{"policy" => plan})
    assert loading.assigns.gate.working == "policy_current"
    failed = reply(loading, {:error, :snapshot})
    assert render(failed) =~ "No editable confirmed policy"
    refute failed.assigns.candidate
    stale = reply(loading, {:error, :stale})
    refute stale.assigns.gate.revision
    wrong = put_in(plan, ["rules", Access.at(0), "interface"], "opt99")
    rejected = reply(loading, {:ok, %{policy: wrong, digest: @digest}})
    assert rejected.assigns.notice
    refute rejected.assigns.candidate

    candidate = reply(loading, {:ok, %{policy: plan, digest: @digest}})
    assert candidate.assigns.plan == p.assigns.plan
    refute candidate.assigns.review
    refute candidate.assigns.gate.digest
    assert render(candidate) =~ "Confirmed PF SHA-256"
    assert render(candidate) =~ @digest
    refute decision(candidate, "firewall").assigns.gate.working
    imported = event(candidate, "replace-policy", %{"nonce" => candidate.assigns.gate.nonce})
    assert imported.assigns.plan == plan
    refute imported.assigns.candidate
    refute imported.assigns.gate.digest
    reviewed = event(imported, "review", %{})
    assert render(reviewed) =~ "Check policy"
    refute decision(reviewed, "firewall").assigns.gate.working
    assert decision(reviewed, "plan").assigns.gate.working == "plan"
  end

  test "history requires per-read approval and offers only known portable versions as drafts", %{
    panel: p,
    state: state
  } do
    p = p |> ready() |> section("policy")
    plan = submit(p, %{"action" => "pass", "port" => "443"}).assigns.plan
    other = String.duplicate("2", 64)
    entry = %{"sha256" => @digest, "kind" => "portable", "counts" => [0, 1, 0, 0]}
    undo = %{"sha256" => other, "kind" => "empty", "counts" => []}
    history = exchange(["policy_history"], [1, "ok", [undo, entry]])
    assert {:ok, [_, _]} = history
    assert render(p) =~ "Browse versions"
    refute decision(p, "policy_version", %{"version" => @digest}).assigns.gate.working
    waiting = decision(p, "policy_history")
    p = reply(waiting, history)
    assert render(p) =~ "Empty anchor"
    assert render(p) =~ "Open selected version"
    assert render(p) =~ @digest

    for sha <- [other, String.duplicate("a", 64), "bad", nil] do
      refute decision(p, "policy_version", %{"version" => sha}).assigns.gate.working
    end

    loaded = decision(p, "policy_version", %{"version" => @digest})
    assert loaded.assigns.gate.working == "policy_version"
    result = %{"policy" => plan, "sha256" => @digest}
    assert {:error, :unknown} = exchange(["policy_version", other], [1, "ok", result])
    refute reply(loaded, {:ok, %{policy: plan, digest: other}}).assigns.candidate
    response = exchange(["policy_version", @digest], [1, "ok", result])
    assert {:ok, %{digest: @digest}} = response
    candidate = reply(loaded, response)
    assert candidate.assigns.candidate.plan == plan
    assert candidate.assigns.plan == p.assigns.plan
    refute candidate.assigns.gate.versions
    refute decision(candidate, "firewall").assigns.gate.working
    refute decision(candidate, "policy_trial").assigns.gate.working
    {:ok, away} = NetworkPanel.update(%{state | active: false}, loaded)
    refute reply(away, response).assigns.candidate
    changed = event(p, "change", %{"fields" => %{"port" => "22"}})
    refute changed.assigns.gate.versions
    refute decision(changed, "policy_version", %{"version" => @digest}).assigns.gate.working

    for malformed <- [
          [entry, entry],
          [Map.put(entry, "extra", "private")],
          [%{entry | "counts" => [0, 0, 0, 0]}],
          [%{entry | "counts" => [0, 1, 0, 65]}],
          [%{entry | "kind" => "generated"}],
          [%{entry | "sha256" => "bad"}],
          Enum.map(1..9, &Map.put(entry, "sha256", String.duplicate(to_string(&1), 64)))
        ] do
      assert {:error, :unknown} = exchange(["policy_history"], [1, "ok", malformed])
    end
  end

  test "the alias library saves a compared set independently of the running rules", %{panel: p} do
    p = p |> ready() |> section("policy")
    refute decision(p, "alias_read").assigns.gate.working
    p = event(p, "kind", %{"kind" => "aliases"})
    assert render(p) =~ "Compare saved aliases"
    p = submit(p, %{"name" => "web", "type" => "port", "values" => "443"})
    assert p.assigns.plan["rules"] == []
    assert [row] = p.assigns.plan["aliases"]
    {:ok, empty} = GaoSense.AliasCatalog.snapshot(0, [])
    {:ok, saved} = GaoSense.AliasCatalog.snapshot(1, [row])
    approve = %{"replace_saved" => "yes"}
    refute decision(p, "alias_save", approve).assigns.gate.working
    compared = p |> decision("alias_read") |> reply(exchange(["alias_read"], [1, "ok", empty]))
    assert render(compared) =~ "Save draft aliases"
    refute decision(compared, "alias_save").assigns.gate.working
    refute decision(compared, "alias_trial").assigns.gate.working
    write = decision(compared, "alias_save", Map.put(approve, "aliases", []))
    assert write.assigns.gate.summary == saved["sha256"]
    refute inspect(write.assigns.gate) =~ "aliases\" =>"
    assert render(reply(write, {:error, :stale})) =~ "library changed"
    assert render(reply(write, {:ok, empty})) =~ "Outcome unknown"
    saved_panel = reply(write, {:ok, saved})
    assert saved_panel.assigns.gate.library == saved
    assert saved_panel.assigns.plan == p.assigns.plan
    assert render(saved_panel) =~ "Running policy unchanged"
    refute render(saved_panel) =~ "Save draft aliases"

    changed = event(compared, "change", %{"fields" => %{"values" => "80"}})
    refute changed.assigns.gate.library
    refute decision(changed, "alias_save", approve).assigns.gate.working

    for bad <- [
          Map.put(saved, "other", "unsafe"),
          %{saved | "aliases" => []},
          %{saved | "revision" => 2}
        ] do
      assert {:error, :unknown} = exchange(["alias_read"], [1, "ok", bad])
    end
  end

  test "importing aliases checks each reference and supports undo without loading PF", %{
    panel: p,
    state: state
  } do
    p = p |> ready() |> section("policy") |> event("kind", %{"kind" => "aliases"})
    row = %{"name" => "web", "type" => "port", "values" => "443"}

    p =
      p
      |> submit(row)
      |> event("kind", %{"kind" => "rules"})
      |> submit(%{"port" => "web"})
      |> event("kind", %{"kind" => "aliases"})

    old = p.assigns.plan
    assert [_] = old["rules"]
    loading = decision(p, "alias_read")
    {:ok, missing} = GaoSense.AliasCatalog.snapshot(2, [])
    refused = reply(loading, {:ok, missing})
    assert render(refused) =~ "Resolve missing"
    assert render(refused) =~ "Rule 1 · LAN · port"
    refute render(refused) =~ "Replace draft aliases with saved set"

    assert event(refused, "replace-aliases", %{"nonce" => refused.assigns.gate.nonce}).assigns.plan ==
             old

    replacement = %{row | "values" => ["80"]}
    {:ok, library} = GaoSense.AliasCatalog.snapshot(3, [replacement])
    compared = reply(loading, {:ok, library})
    assert compared.assigns.plan == old
    assert render(compared) =~ "Replace draft aliases with saved set"

    assert event(compared, "replace-aliases", %{"nonce" => p.assigns.gate.nonce}).assigns.plan ==
             old

    loaded = event(compared, "replace-aliases", %{"nonce" => compared.assigns.gate.nonce})
    assert loaded.assigns.plan == %{old | "aliases" => [replacement]}
    refute loaded.assigns.gate.library
    refute loaded.assigns.gate.digest

    assert event(loaded, "undo-policy", %{"nonce" => loaded.assigns.gate.nonce}).assigns.plan ==
             old

    {:ok, away} = NetworkPanel.update(%{state | active: false}, loading)
    refute reply(away, {:ok, library}).assigns.gate.library
  end

  test "checkpoint reads reject unconfirmed plans and unexpected fields on the wire", %{panel: p} do
    plan =
      p
      |> ready()
      |> section("policy")
      |> submit(%{"port" => "443"})
      |> Map.fetch!(:assigns)
      |> Map.fetch!(:plan)

    good = %{"policy" => plan, "sha256" => @digest}

    for {result, expected} <- [
          {good, {:ok, %{policy: plan, digest: @digest}}},
          {%{good | "sha256" => "bad"}, {:error, :unknown}},
          {Map.put(good, "unexpected", "extra"), {:error, :unknown}},
          {put_in(good["policy"]["rules"], []), {:error, :unknown}}
        ] do
      assert exchange(["policy_current"], [1, "ok", result]) == expected
    end

    transient =
      p
      |> decision("status")
      |> reply({:ok, %{revision: "7", durable: false}})
      |> section("policy")

    refute render(transient) =~ "Read confirmed policy"
    refute decision(transient, "policy_current").assigns.gate.working
  end

  test "watchdog drift reads require approval, clear on navigation and cannot authorize a trial",
       %{panel: p, state: state} do
    report = GaoSenseWeb.DriftReport.sample() |> Map.put("checked_at", 1_700_000_000)
    refute decision(ready(p), "drift").assigns.gate.working
    open = section(p, "drift")
    assert render(open) =~ "Read snapshot"
    refute render(open) =~ "Check gateway status"
    refute decision(open, "status").assigns.gate.working
    check = decision(open, "drift")
    assert check.assigns.gate.working == "drift"
    reading = reply(check, {:ok, report})
    assert render(reading) =~ "Differences detected"
    assert render(reading) =~ "2023-11-14 22:13:20 UTC"
    assert render(reading) =~ "192.0.2.3"
    refute inspect(reading.assigns.gate) =~ "192.0.2.3"
    refute reading.assigns.gate.revision
    refute decision(reading, "drift", %{"nonce" => open.assigns.gate.nonce}).assigns.gate.working
    filtered = event(reading, "drift-filter", %{"filter" => "unknown"})
    refute render(filtered) =~ "192.0.2.3"
    assert render(filtered) =~ "Unavailable"
    refute section(reading, "network").assigns.gate.drift
    {:ok, inactive} = NetworkPanel.update(%{state | active: false}, reading)
    refute inactive.assigns.gate.drift
    {:ok, changed} = NetworkPanel.update(put_in(state.snapshot.compat.imported_at, 2), check)
    refute reply(changed, {:ok, report}).assigns.gate.drift
    refresh = decision(filtered, "drift_refresh")
    assert refresh.assigns.gate.working == "drift_refresh"
    checking = reply(refresh, {:ok, %{report | "status" => "checking", "items" => []}})
    assert render(checking) =~ "Check in progress"
    assert checking.assigns.drift_filter == "all"
  end

  test "drift reads remain available for missing assignments but never expose invalid responses",
       %{panel: p, state: state} do
    empty = put_in(state.snapshot.compat.config.interfaces, [])
    {:ok, p} = NetworkPanel.update(empty, p)
    assert render(section(p, "drift")) =~ "Request check"
    assert decision(section(p, "drift"), "drift").assigns.gate.working
    report = GaoSenseWeb.DriftReport.sample()
    assert exchange(["drift"], [1, "ok", report]) == {:ok, report}
    pending = %{report | "status" => "pending", "items" => []}
    assert exchange(["drift_refresh"], [1, "ok", pending]) == {:ok, pending}
    [item | _] = report["items"]

    for bad <- [
          Map.put(report, "xml", @secret),
          %{report | "status" => "unchecked"},
          %{report | "status" => "ok"},
          %{report | "status" => "ok", "items" => []},
          %{report | "status" => "ok", "items" => [%{item | "state" => "ok"}]},
          %{report | "checked_at" => -1},
          %{report | "items" => List.duplicate(item, 129)},
          %{report | "items" => [Map.put(item, "secret", @secret)]},
          %{report | "items" => [%{item | "actual" => "bad\noutput"}]},
          %{report | "items" => [%{item | "target" => String.duplicate("a", 65)}]},
          %{report | "items" => [%{item | "state" => "done"}]},
          %{report | "items" => [%{item | "kind" => "unrecognized"}]}
        ] do
      assert exchange(["drift"], [1, "ok", bad]) == {:error, :unknown}
    end
  end

  defp bundle(p) do
    p
    |> ready()
    |> section("policy")
    |> submit(%{"port" => "23"})
    |> section("network")
    |> event("operation", %{"operation" => "gateway-add"})
    |> submit(%{"name" => "GS_LAN", "gateway" => "192.0.2.2"})
    |> section("deployment")
    |> submit(%{"revision" => "99", "policy" => "true", "services" => "unbound.kea"})
  end

  defp preview(p) do
    %{"network" => queue} = JSON.decode!(p.assigns.review)

    %{
      "sha256" => @digest,
      "revision" => 7,
      "network" => queue,
      "steps" => NetworkBundle.steps(p.assigns.bundle),
      "policy" => String.duplicate("3", 64),
      "profiles" => [
        %{"service" => "unbound", "previous" => "", "content" => "resolver-configuration"},
        %{"service" => "kea", "previous" => "old", "content" => "new"}
      ]
    }
  end

  test "deployment binds the exact queue, PF plan, services, server revision and one-use approval",
       %{panel: p} do
    review = bundle(p)
    assert JSON.decode!(review.assigns.review)["services"] == ~w(unbound kea)
    assert render(review) =~ "Validate deployment"
    refute decision(review, "bundle_trial", %{"sha256" => @digest}).assigns.gate.working
    checked = NetworkBundle.decode(["bundle_plan", "7", review.assigns.review], preview(review))
    verified = review |> decision("bundle_plan") |> reply(checked)
    assert render(verified) =~ "Start 60s trial"
    assert render(verified) =~ "resolver-configuration"
    refute inspect(verified.assigns.gate) =~ "resolver-configuration"

    refute decision(verified, "bundle_trial", %{"nonce" => review.assigns.gate.nonce}).assigns.gate.working

    stale = event(verified, "change", %{"fields" => %{"services" => "dnsmasq"}})
    refute stale.assigns.gate.bundle
    refute decision(stale, "bundle_trial").assigns.gate.working

    trial = verified |> decision("bundle_trial") |> reply(@trial)
    assert trial.assigns.gate.ticket == @ticket
    refute render(trial) =~ @ticket
    refute trial.assigns.gate.bundle
    assert trial |> decision("cancel") |> reply(:ok) |> render() =~ "Trial cancelled"
    confirmed = trial |> decision("confirm") |> reply(:ok)
    assert confirmed.assigns.bundle.queue == []
    assert render(confirmed) =~ "Change confirmed"
  end

  test "the trial review requires each DNS, DHCPv6 and RA diff in the approved order", %{panel: p} do
    reviewed = p |> bundle() |> submit(%{"services" => "unbound.kea6.radvd"})
    assert render(reviewed) =~ "same interface and DNS"
    args = ["bundle_plan", "7", reviewed.assigns.review]
    names = ~w(unbound kea6 radvd)
    assert JSON.decode!(reviewed.assigns.review)["services"] == names

    rows =
      for name <- names, do: %{"service" => name, "previous" => "", "content" => "new " <> name}

    good = Map.put(preview(reviewed), "profiles", rows)

    assert {:error, :unknown} =
             NetworkBundle.decode(args, %{good | "profiles" => Enum.reverse(rows)})

    assert {:error, :unknown} =
             NetworkBundle.decode(args, %{good | "profiles" => Enum.drop(rows, -1)})

    checked = reviewed |> decision("bundle_plan") |> reply(NetworkBundle.decode(args, good))
    for name <- names, do: assert(render(checked) =~ "deployment-diff-#{name}")
    assert render(checked) =~ "Start 60s trial"
    trial = checked |> decision("bundle_trial") |> reply(@trial)
    assert trial |> decision("cancel") |> reply(:ok) |> render() =~ "Trial cancelled"
  end

  test "mismatched deployments and incomplete or malformed profile projections are unusable", %{
    panel: p
  } do
    reviewed = bundle(p)
    args = ["bundle_plan", "7", reviewed.assigns.review]
    good = preview(reviewed)
    assert {:ok, _} = NetworkBundle.decode(args, good)
    [first, second] = good["profiles"]

    for mismatch <- [
          %{good | "revision" => 8},
          %{good | "sha256" => "raw"},
          %{good | "network" => []},
          Map.delete(good, "steps"),
          %{good | "steps" => Enum.reverse(good["steps"])},
          put_in(good, ["steps", Access.at(1), "requires"], []),
          %{good | "policy" => nil},
          %{good | "profiles" => [second, first]},
          %{good | "profiles" => [first]},
          %{good | "profiles" => [first, second, first]},
          %{good | "profiles" => [first, %{second | "content" => "old"}]},
          %{good | "profiles" => [first, %{second | "content" => "\0"}]},
          %{good | "profiles" => [first, Map.put(second, "private", @secret)]}
        ] do
      assert {:error, :unknown} == NetworkBundle.decode(args, mismatch)
    end
  end

  test "leaving the page or refreshing the import during deployment review discards the reply", %{
    panel: p,
    state: state
  } do
    review = bundle(p)
    waiting = decision(review, "bundle_plan")
    checked = NetworkBundle.decode(["bundle_plan", "7", review.assigns.review], preview(review))

    for changed <- [%{state | active: false}, put_in(state.snapshot.compat.imported_at, 2)] do
      {:ok, changed} = NetworkPanel.update(changed, waiting)
      {:ok, returned} = NetworkPanel.update(state, changed)
      stale = reply(returned, checked)
      refute stale.assigns.gate.bundle
      refute stale.assigns.review
      refute decision(stale, "bundle_trial").assigns.gate.working
    end
  end

  test "one framed request with strict reply validation and no retry after lost acknowledgement" do
    for {result, expected} <- [
          {[1, "ok", %{id: @ticket, remaining_ms: 50_000, revision: 7}], @trial},
          {[1, "ok", %{id: "malformed", remaining_ms: 50_000, revision: 7}], {:error, :unknown}},
          {[1, "error", "denied"], {:error, :denied}},
          {nil, {:error, :unknown}}
        ] do
      assert exchange(["restore", "7"], result) == expected
    end

    assert EditTrial.finish(EditTrial.new(), {:error, :unknown}).feedback
  end

  defp repair(p) do
    report = %{GaoSenseWeb.DriftReport.sample() | "revision" => 7}
    open = p |> section("drift") |> decision("drift") |> reply({:ok, report})
    row = hd(report["items"])
    args = Map.put(Map.take(row, ~w(kind target)), "nonce", open.assigns.gate.nonce)
    plan = row |> Map.delete("state") |> Map.merge(%{"revision" => 7, "sha256" => @digest})
    {open, args, plan}
  end

  test "a repair is bound to one missing resource, a checked plan and a private trial", %{
    panel: p
  } do
    {open, args, plan} = repair(p)
    assert render(open) =~ "Review repair"
    refute decision(open, "repair_plan", args).assigns.gate.working
    selected = event(open, "repair-select", args)
    assert render(selected) =~ "Check repair plan"
    refute decision(selected, "repair_trial", %{"sha256" => @digest}).assigns.gate.working
    waiting = decision(selected, "repair_plan")
    checked = reply(waiting, {:ok, plan})
    assert render(checked) =~ "Start 60s trial"
    assert render(checked) =~ @digest

    refute decision(checked, "repair_trial", %{"nonce" => selected.assigns.gate.nonce}).assigns.gate.working

    discarded = event(checked, "repair-discard", %{})
    refute decision(discarded, "repair_trial").assigns.gate.working
    refute decision(section(checked, "network"), "persist").assigns.gate.working
    trial = checked |> decision("repair_trial") |> reply(@trial)
    html = render(trial)
    assert html =~ "Restore vlan vlan0.37"
    assert html =~ "Roll back"
    refute html =~ @ticket
    refute html =~ @secret
    refute html =~ "Read snapshot"
    assert trial |> decision("cancel") |> reply(:ok) |> render() =~ "Trial cancelled"
    assert trial |> decision("confirm") |> reply(:ok) |> render() =~ "Change confirmed"
  end

  test "missing links, static IPv6 addresses and routes require an exact approved repair", %{
    panel: p
  } do
    for {kind, target, expected} <- [
          {"loopback", "lo37", "Unassigned loopback"},
          {"bridge", "bridge0", "igb2,igb3"},
          {"lagg", "lagg0", "igb4,igb5"},
          {"interface6", "igb0", "2001:db8::1/64"},
          {"route6", "2001:db8:2::/64", "2001:db8::2 via igb0"}
        ] do
      row = %{
        "kind" => kind,
        "target" => target,
        "actual" => "Absent",
        "expected" => expected,
        "state" => "drift"
      }

      report = %{GaoSenseWeb.DriftReport.sample() | "revision" => 7, "items" => [row]}
      assert {:ok, ^report} = GaoSenseWeb.DriftReport.decode(report)
      open = p |> section("drift") |> decision("drift") |> reply({:ok, report})
      args = Map.put(Map.take(row, ~w(kind target)), "nonce", open.assigns.gate.nonce)
      selected = event(open, "repair-select", args)

      case kind do
        "loopback" -> assert render(selected) =~ "unnumbered loopback"
        "interface6" -> assert render(selected) =~ "saved IPv6 address"
        "route6" -> assert render(selected) =~ "IPv6 destination"
        _ -> assert render(selected) =~ "down state"
      end

      waiting = decision(selected, "repair_plan")
      plan = row |> Map.delete("state") |> Map.merge(%{"revision" => 7, "sha256" => @digest})
      refute reply(waiting, {:ok, %{plan | "expected" => "other"}}).assigns.gate.digest

      assert exchange(["repair_plan", "7", kind, target], [1, "ok", plan]) == {:ok, plan}

      assert reply(waiting, {:ok, plan})
             |> decision("repair_trial")
             |> reply(@trial)
             |> render() =~ "Restore #{kind} #{target}"
    end
  end

  test "loopback repair only offers an absent, unassigned clone" do
    for {name, expected} <- [
          {"lo0", "Unassigned loopback"},
          {"lo01", "Unassigned loopback"},
          {"lo1", "Assigned loopback"},
          {"lo1000", "Unassigned loopback"},
          {"em0", "Unassigned loopback"}
        ] do
      row = %{
        "kind" => "loopback",
        "target" => name,
        "state" => "drift",
        "actual" => "Absent",
        "expected" => expected
      }

      report = %{GaoSenseWeb.DriftReport.sample() | "items" => [row]}
      refute GaoSenseWeb.DriftReport.repair(report, "loopback", name)
    end
  end

  test "IPv6 repair rejects changed, duplicate, partial or unsupported observations", %{panel: p} do
    for {kind, target, expected} <- [
          {"interface6", "igb0", "2001:db8::1/64"},
          {"route6", "2001:db8:2::/64", "2001:db8::2 via igb0"}
        ] do
      row = %{
        "kind" => kind,
        "target" => target,
        "actual" => "Absent",
        "expected" => expected,
        "state" => "drift"
      }

      report = %{GaoSenseWeb.DriftReport.sample() | "revision" => 7, "items" => [row]}

      for bad <- [
            %{report | "truncated" => true},
            %{report | "items" => [row, row]},
            %{report | "items" => [%{row | "actual" => "Changed"}]},
            %{report | "items" => [%{row | "expected" => "invalid"}]},
            %{
              report
              | "items" => [
                  %{
                    row
                    | "target" => if(kind == "route6", do: "2001:db8:2::1/64", else: "igb0;other")
                  }
                ]
            }
          ] do
        assert {:ok, ^bad} = GaoSenseWeb.DriftReport.decode(bad)
        open = p |> section("drift") |> decision("drift") |> reply({:ok, bad})

        args =
          Map.put(Map.take(hd(bad["items"]), ~w(kind target)), "nonce", open.assigns.gate.nonce)

        refute event(open, "repair-select", args).assigns.gate.repair
        refute render(open) =~ "Review repair"
      end
    end
  end

  test "IPv6 change uses the revalidated revision and one-use approval", %{panel: p} do
    reviewed =
      p
      |> ready()
      |> event("operation", %{"operation" => "address6-set"})
      |> submit(%{"address" => "2001:db8::9/64", "revision" => "21"})

    assert reviewed.assigns.command ==
             "gaosense-gateway persist 7 address6-set igb0 2001:db8::9/64"

    pending = reviewed |> decision("persist") |> reply(@trial)
    assert render(pending) =~ "Confirm change"
    assert render(pending) =~ "2001:db8::9/64"
  end

  test "missing, mismatched, stale and unsupported repairs cannot advance", %{
    panel: p,
    state: state
  } do
    {open, args, plan} = repair(p)

    for bad <- [
          %{args | "target" => "other"},
          %{args | "nonce" => "stale"},
          %{args | "kind" => "route", "target" => "203.0.113.0/24"},
          %{args | "kind" => "service", "target" => "unbound"}
        ] do
      refute event(open, "repair-select", bad).assigns.gate.repair
    end

    waiting = open |> event("repair-select", args) |> decision("repair_plan")

    for bad <- [
          %{plan | "target" => "other"},
          %{plan | "kind" => "route"},
          %{plan | "revision" => 8},
          %{plan | "expected" => "different"},
          %{plan | "actual" => "present"},
          %{plan | "sha256" => "raw"},
          Map.put(plan, "extra", @secret)
        ] do
      rejected = reply(waiting, {:ok, bad})
      refute decision(rejected, "repair_trial").assigns.gate.working
      refute render(rejected) =~ @secret
    end

    {:ok, away} = NetworkPanel.update(%{state | active: false}, waiting)
    {:ok, back} = NetworkPanel.update(state, away)
    refute reply(back, {:ok, plan}).assigns.gate.digest
    refute reply(waiting, {:error, :stale}).assigns.gate.repair

    assert exchange(["repair_plan", "7", "vlan", "vlan0.37"], [
             1,
             "error",
             "network_config_conflict"
           ]) == {:error, :stale}

    assert exchange(["repair_plan", "7", "vlan", "vlan0.37"], [1, "ok", plan]) == {:ok, plan}

    assert exchange(["repair_plan", "8", "vlan", "vlan0.37"], [1, "ok", plan]) ==
             {:error, :unknown}

    assert exchange(
             ["repair_trial", "7", "vlan", "vlan0.37", @digest],
             [1, "ok", %{id: @ticket, remaining_ms: 50_000, revision: 7}]
           ) == @trial
  end

  defp exchange(args, result) do
    opts = [:binary, active: false, packet: 4, ip: {127, 0, 0, 1}]
    {:ok, listener} = :gen_tcp.listen(0, opts)
    {:ok, port} = :inet.port(listener)

    server =
      Task.async(fn ->
        {:ok, peer} = :gen_tcp.accept(listener, 1500)
        {:ok, packet} = :gen_tcp.recv(peer, 0, 1500)
        assert [1, @secret, ^args] = JSON.decode!(packet)
        if result, do: :ok = :gen_tcp.send(peer, JSON.encode!(result))
        :gen_tcp.close(peer)
      end)

    {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, opts, 1500)
    decoded = EditClient.exchange(client, @secret, args)
    :gen_tcp.close(client)
    Task.await(server)
    :gen_tcp.close(listener)
    decoded
  end
end
