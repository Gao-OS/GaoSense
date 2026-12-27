defmodule GaoSenseWeb.ServicePanelTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.{EditClient, ServicePanel, ServicePlan, Source}

  @secret String.duplicate("s", 32)
  @login String.duplicate("p", 32)
  @digest String.duplicate("f", 64)
  @record %{"domain" => "printer.example.test", "ttl" => "300", "address" => "192.0.2.10"}
  @pool %{
    "interface" => "lan",
    "start" => "192.0.2.210",
    "end" => "192.0.2.229",
    "dns" => "192.0.2.1",
    "lease" => "3600"
  }
  @preview %{digest: @digest, content: "server:\n  local-zone: \"example.test.\" transparent\n"}
  @entry %{
    "seq" => 8,
    "time" => 1_700_000_000,
    "action" => "service.restart",
    "target" => "kea",
    "origin" => "web",
    "outcome" => "ok"
  }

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
    Application.put_env(:gao_sense_web, :web_edits, true)
    Application.put_env(:gao_sense_web, :use_configd, true)

    {:ok, panel} = ServicePanel.mount(%Phoenix.LiveView.Socket{})

    panel = %{
      panel
      | assigns: Map.put(panel.assigns, :myself, %Phoenix.LiveComponent.CID{cid: 2})
    }

    {:ok, base} = Source.fetch(:demo)

    compat = %{
      imported_at: 1,
      config: %{
        interfaces: [
          %{id: "lan", device: "igb0", enabled: true},
          %{id: "wan", device: "igb1", enabled: true}
        ]
      },
      actions: [
        %{name: "kea.restart", support: "local"},
        %{name: "kea.start", support: "partial"},
        %{name: "kea.status", support: "local"},
        %{name: "unbound.start", support: "local"},
        %{name: "unbound.stop", support: "local"},
        %{name: "unbound.restart", support: "local"},
        %{name: "unknown.restart", support: "local"}
      ]
    }

    state = %{mode: :local, snapshot: Map.put(base, :compat, compat), error: nil, active: true}
    {:ok, panel} = ServicePanel.update(state, panel)
    %{panel: panel, state: state}
  end

  defp render(p) do
    p.assigns
    |> Map.put(:__changed__, nil)
    |> ServicePanel.render()
    |> Phoenix.HTML.Safe.to_iodata()
    |> IO.iodata_to_binary()
  end

  defp event(p, action, inputs) do
    {:noreply, p} = ServicePanel.handle_event(action, inputs, p)
    p
  end

  defp section(p, section), do: event(p, "section", %{"section" => section})
  defp review(p, fields \\ @record), do: event(p, "review", %{"fields" => fields})
  defp prepare(p, name, verb), do: event(p, "prepare", %{"name" => name, "verb" => verb})

  defp approve(p, op, opts \\ %{}) do
    event(
      p,
      "approve",
      Map.merge(
        %{"decision" => op, "nonce" => p.assigns.gate.nonce, "_operator_password" => @secret},
        opts
      )
    )
  end

  defp reply(p, result) do
    assert p.assigns.working
    {:noreply, p} = ServicePanel.handle_async(:manage, {:ok, result}, p)
    p
  end

  test "validation and publication need separate approvals bound to the same reviewed fields", %{
    panel: p
  } do
    assert render(p) =~ "phx-no-unused-field"
    form = review(p)
    assert render(form) =~ "printer.example.test"
    refute approve(form, "profile_publish", %{"sha256" => @digest}).assigns.working
    checking = approve(form, "profile_plan")
    refute render(checking) =~ @secret
    checked = reply(checking, {:ok, @preview})
    assert render(checked) =~ "Syntax checked"
    assert render(checked) =~ @digest
    assert render(checked) =~ "unbound/current.conf"

    refute approve(checked, "profile_publish", %{"nonce" => form.assigns.gate.nonce}).assigns.working

    changed = event(checked, "change", %{"fields" => Map.put(@record, "ttl", "60")})
    refute changed.assigns.checked
    refute approve(changed, "profile_publish").assigns.working
    refute approve(checked, "service").assigns.working

    publishing = approve(checked, "profile_publish")
    assert approve(publishing, "profile_publish") == publishing
    published = reply(publishing, :ok)
    assert render(published) =~ "running configuration is unchanged"
    refute published.assigns.checked
    refute approve(published, "profile_publish").assigns.working
  end

  test "review allows only current LAN or OPT assignments and typed profile fields", %{panel: p} do
    for svc <- ["kea", "dnsmasq"] do
      s = event(p, "profile", %{"profile" => svc})
      assert JSON.decode!(review(s, @pool).assigns.review) == @pool

      for {key, value} <- [
            {"interface", "wan"},
            {"interface", "opt1"},
            {"lease", "599"},
            {"lease", "604801"},
            {"start", "192.0.2.010"},
            {"dns", "1.1.1.1\n"},
            {"end", ["192.0.2.10"]},
            {"raw", "include"}
          ] do
        refute review(s, Map.put(@pool, key, value)).assigns.review
      end
    end

    for {key, value} <- [
          {"domain", "192.0.2.1"},
          {"domain", "bad"},
          {"domain", "dns..test"},
          {"domain", "a.\ntest"},
          {"ttl", "59"},
          {"ttl", "86401"},
          {"address", "192.0.2.256"},
          {"address", "127.0.0.1"},
          {"address", "224.0.0.1"},
          {"command", "/bin/sh"}
        ] do
      refute review(p, Map.put(@record, key, value)).assigns.review
    end
  end

  test "changing page, source, service, import or freshness invalidates approval", %{
    panel: p,
    state: state
  } do
    checked = p |> review() |> approve("profile_plan") |> reply({:ok, @preview})
    assert {:ok, same} = ServicePanel.update(state, checked)
    assert same.assigns.checked

    for next <- [
          %{state | active: false},
          %{state | mode: :demo},
          %{state | error: :timeout},
          put_in(state.snapshot.compat.imported_at, 2)
        ] do
      {:ok, panel} = ServicePanel.update(next, checked)
      refute panel.assigns.checked
      refute approve(panel, "profile_publish").assigns.working
    end

    switched = event(checked, "profile", %{"profile" => "kea"})
    refute approve(switched, "profile_publish").assigns.working

    {:ok, stale} =
      ServicePanel.update(%{state | error: :timeout}, p |> review() |> approve("profile_plan"))

    refute reply(stale, {:ok, @preview}).assigns.checked
    {:ok, demo} = ServicePanel.update(%{state | mode: :demo}, p)
    assert render(review(demo)) =~ "Profile request"
    refute render(review(demo)) =~ "password"
    refute approve(review(demo), "profile_plan").assigns.working
  end

  test "lifecycle requires matching local definitions, visible review and a separate password", %{
    panel: p
  } do
    s = section(p, "service")
    assert s.assigns.context.operations == [{"kea", ["restart"]}]
    assert render(s) =~ "Unbound service control"
    refute approve(s, "service").assigns.working

    for {name, op} <- [
          {"kea", "start"},
          {"kea", "status"},
          {"unbound", "start"},
          {"unbound", "restart"},
          {"unbound", "stop"},
          {"unknown", "restart"},
          {"kea", "stop"}
        ] do
      refute prepare(s, name, op).assigns.review
    end

    prepared = prepare(s, "kea", "restart")
    assert render(prepared) =~ "Confirm restart"
    assert render(prepared) =~ "no automatic rollback"

    for bad <- [@login, "", nil, @secret <> "\n"] do
      refute approve(prepared, "service", %{"_operator_password" => bad}).assigns.working
    end

    assert prepared
           |> approve("service", %{"name" => "other", "verb" => "stop"})
           |> reply({:ok, "running"})
           |> render() =~ "Verified kea is running after restart"

    assert render(prepared |> approve("service") |> reply({:error, :unknown})) =~
             "Outcome unknown"

    Application.put_env(:gao_sense_web, :web_edits, false)
    refute approve(prepared, "service").assigns.working
  end

  test "audit read needs approval and only renders bounded event projections", %{panel: p} do
    {:ok, rows} = ServicePlan.decode(["audit"], [Map.put(@entry, "secret", @secret)])
    refute inspect(rows) =~ @secret
    s = section(p, "audit")
    refute render(s) =~ "service.restart"
    loaded = s |> approve("audit") |> reply({:ok, rows})
    assert render(loaded) =~ "service.restart"
    assert render(loaded) =~ "2023-11-14 22:13:20 UTC"
    assert render(loaded) =~ "Refresh log"
    refute render(loaded) =~ @secret
    refute section(loaded, "profile").assigns.audit

    for bad <- [
          List.duplicate(@entry, 51),
          [%{}],
          [%{@entry | "time" => -1}],
          [%{@entry | "action" => "<script>"}],
          [%{@entry | "target" => "raw output"}],
          [%{@entry | "outcome" => "unexpected"}]
        ] do
      assert {:error, :unknown} = ServicePlan.decode(["audit"], bad)
    end
  end

  test "monitoring outages block all changes but keep the independent audit log readable", %{
    panel: p,
    state: state
  } do
    {:ok, stale} = ServicePanel.update(%{state | snapshot: nil, error: :timeout}, p)
    refute review(stale).assigns.review

    refute stale
           |> section("service")
           |> prepare("kea", "restart")
           |> approve("service")
           |> Map.fetch!(:assigns)
           |> Map.fetch!(:working)

    audit = stale |> section("audit") |> approve("audit") |> reply({:ok, []})
    assert render(audit) =~ "No events recorded"
    refute approve(audit, "service").assigns.working
  end

  test "the framed edit client rejects invalid profile and mismatched service replies" do
    plan = ["profile_plan", "unbound", "{}"]
    publish = ["profile_publish", "unbound", @digest, "{}"]
    service = ["service", "kea", "restart"]
    profile = %{service: "unbound", sha256: @digest, content: @preview.content, validated: true}
    operation = %{service: "kea", operation: "restart", status: "running"}
    opts = [:binary, active: false, packet: 4, ip: {127, 0, 0, 1}]
    {:ok, listener} = :gen_tcp.listen(0, opts)
    {:ok, port} = :inet.port(listener)

    for {args, data, expected} <- [
          {plan, profile, {:ok, @preview}},
          {plan, %{profile | validated: false}, {:error, :unknown}},
          {plan, %{profile | content: "\0"}, {:error, :unknown}},
          {plan, %{profile | service: "kea"}, {:error, :unknown}},
          {publish, %{service: "unbound", sha256: @digest}, :ok},
          {publish, %{profile | sha256: String.duplicate("a", 64)}, {:error, :unknown}},
          {service, operation, {:ok, "running"}},
          {service, %{operation | operation: "stop"}, {:error, :unknown}},
          {service, %{operation | status: "stopped"}, {:error, :unknown}},
          {["audit"], [], {:ok, []}}
        ] do
      server =
        Task.async(fn ->
          {:ok, peer} = :gen_tcp.accept(listener, 2_000)
          {:ok, packet} = :gen_tcp.recv(peer, 0, 2_000)
          assert [1, @secret, ^args] = JSON.decode!(packet)
          :ok = :gen_tcp.send(peer, JSON.encode!([1, "ok", data]))
          :gen_tcp.close(peer)
        end)

      {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, opts, 2_000)
      assert EditClient.exchange(client, @secret, args) == expected
      :gen_tcp.close(client)
      Task.await(server)
    end

    :gen_tcp.close(listener)
  end
end
