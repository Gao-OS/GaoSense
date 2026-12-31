defmodule GaoSenseWeb.ServicePanelTest do
  use ExUnit.Case, async: false

  alias GaoSenseWeb.{
    EditClient,
    PDOverview,
    ServiceActivity,
    ServicePanel,
    ServicePlan,
    Source,
    TemplatePlan,
    WanOverview
  }

  @secret String.duplicate("s", 32)
  @login String.duplicate("p", 32)
  @digest String.duplicate("f", 64)
  @host %{"domain" => "printer.example.test", "ttl" => "300", "address" => "192.0.2.10"}
  @record %{"hosts" => %{"0" => @host}}
  @forward %{"domain" => "corp.example.org", "address" => "192.0.2.2"}
  @range %{"start" => "192.0.2.210", "end" => "192.0.2.229"}
  @binding %{"mac" => "02:00:00:00:00:42", "address" => "192.0.2.42", "hostname" => "printer"}
  @pool %{
    "interface" => "lan",
    "pools" => %{"0" => @range},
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

  @group "unbound,dnsmasq"
  @proof String.duplicate("b", 64)
  @ticket String.duplicate("e", 48)
  @files [
    %{"service" => "unbound", "previous" => "", "content" => "server:\n  # <danger>"},
    %{"service" => "dnsmasq", "previous" => "old", "content" => "new"}
  ]
  @template %{"revision" => 5, "review" => @proof, "profiles" => @files, "sha256" => @digest}
  @trial %{"revision" => 5, "remaining_ms" => 59_000, "id" => @ticket}

  defp reviewed(p) do
    p
    |> section("templates")
    |> event("template-select", %{"group" => @group})
    |> approve("template_review")
    |> reply(TemplatePlan.decode(["template_review", @group], @template))
  end

  defp running(p) do
    p
    |> reviewed()
    |> approve("template_apply")
    |> reply(TemplatePlan.decode(["template_apply", @group, @digest, @proof], @trial))
  end

  test "service trials require a fresh approval at each step and keep proofs off the page", %{
    panel: p
  } do
    selected = section(p, "templates")
    assert render(selected) =~ "Compare service files"
    refute approve(selected, "template_apply").assigns.working
    refute approve(selected, "template_review", %{"_operator_password" => @login}).assigns.working
    reviewed = reviewed(p)
    html = render(reviewed)
    assert html =~ "Start 60s trial"
    assert html =~ "template-diff-unbound"
    assert html =~ "template-diff-dnsmasq"
    assert html =~ "&lt;danger&gt;"
    assert html =~ @digest
    refute html =~ @proof
    refute inspect(reviewed.assigns.checked) =~ @proof

    refute approve(reviewed, "template_apply", %{"nonce" => selected.assigns.gate.nonce}).assigns.working

    refute approve(reviewed, "confirm").assigns.working

    assert {:ok, ["template_apply", @group, @digest, @proof]} =
             TemplatePlan.command("template_apply", @group, reviewed.assigns.checked)

    live = running(p)
    assert render(live) =~ "template-clock"
    refute render(live) =~ @ticket
    refute inspect(live.assigns.checked) =~ @ticket
    assert live.assigns.checked.proof == nil
    assert section(live, "profile") == live
    denied = live |> approve("confirm") |> reply({:error, :denied})
    assert denied.assigns.gate.nonce != live.assigns.gate.nonce

    assert {:ok, ["confirm", @ticket]} =
             TemplatePlan.command("confirm", @group, denied.assigns.checked)

    confirmed = denied |> approve("confirm") |> reply(:ok)
    assert render(confirmed) =~ "Service deployment confirmed"
    assert confirmed.assigns.checked == nil
  end

  test "rollback survives telemetry errors, expiry clears only the current trial", %{
    panel: p,
    state: state
  } do
    plan = reviewed(p)
    {:ok, expired} = ServicePanel.update(%{template_expired: plan.assigns.checked.ref}, plan)
    assert render(expired) =~ "Review expired"
    refute approve(expired, "template_apply").assigns.working
    live = running(p)
    assert {:ok, ^live} = ServicePanel.update(%{template_expired: plan.assigns.checked.ref}, live)
    {:ok, down} = ServicePanel.update(%{state | error: :unavailable, snapshot: nil}, live)
    assert render(down) =~ "Roll back"
    refute render(down) =~ "Confirm changes"
    refused = approve(down, "confirm")
    refute refused.assigns.working
    assert refused.assigns.checked.ticket == @ticket
    cancelled = refused |> approve("cancel") |> reply(:ok)
    assert render(cancelled) =~ "Trial cancelled"
    {:ok, expired} = ServicePanel.update(%{template_expired: live.assigns.checked.ref}, live)
    assert expired.assigns.checked == nil
    refute approve(expired, "confirm").assigns.working
    {:ok, demo} = ServicePanel.update(%{state | mode: :demo}, plan)
    refute render(demo) =~ "Compare service files"
    refute approve(demo, "template_review").assigns.working
  end

  test "DNS block changes require the dedicated operation and reject unrelated edits", %{panel: p} do
    fields = Map.put(@record, "blocked", %{"0" => %{"domain" => "ads.example.test"}})
    panel = event(p, "add", %{"group" => "blocked"})
    assert render(panel) =~ "Blocked domains"

    assert %{"blocked" => [%{"domain" => "ads.example.test"}]} =
             JSON.decode!(review(panel, fields).assigns.review)

    for name <- [
          "example.test",
          "printer.example.test",
          "x.localhost",
          "home.arpa",
          "*",
          "bad\nentry.test"
        ] do
      refute review(panel, put_in(fields, ["blocked", "0", "domain"], name)).assigns.review
    end

    previous = "server:\n    local-data: \"printer.example.test. 300 IN A 192.0.2.10\"\n"
    block = "    local-zone: \"ads.example.test.\" always_nxdomain\n"

    row = %{
      "service" => "unbound",
      "previous" => previous,
      "content" => previous <> "server:\n" <> block
    }

    group = "unbound-quick"
    args = ["template_review", group]
    data = %{@template | "profiles" => [row]}
    plan = p |> section("templates") |> event("template-select", %{"group" => group})
    assert render(plan) =~ "exactly one blocked domain"
    checked = plan |> approve("template_review") |> reply(TemplatePlan.decode(args, data))
    assert render(checked) =~ "Block × 1"
    assert render(checked) =~ "NXDOMAIN"
    assert approve(checked, "template_apply").assigns.working
    assert :error = TemplatePlan.command("template_apply", "unbound", checked.assigns.checked)
    assert {:error, :unknown} = TemplatePlan.decode(["template_review", "unbound"], data)
    two = %{row | "content" => row["content"] <> String.replace(block, "ads.", "other.")}
    assert {:error, :unknown} = TemplatePlan.decode(args, %{data | "profiles" => [two]})

    assert {:ok, _} =
             TemplatePlan.decode(~w(template_review unbound-blocklist), %{
               data
               | "profiles" => [two]
             })

    mixed = %{row | "previous" => String.replace(previous, "300", "900")}

    assert {:error, :unknown} =
             TemplatePlan.decode(~w(template_review unbound-blocklist), %{
               data
               | "profiles" => [mixed]
             })
  end

  test "a Kea trial reviews only binding edits and keeps review credentials private", %{panel: p} do
    group = "kea-reservations"
    selected = p |> section("templates") |> event("template-select", %{"group" => group})
    assert render(selected) =~ "separate reservation grant"
    assert render(selected) =~ "Edit Kea IPv4 reservations"

    host = %{
      "hw-address" => @binding["mac"],
      "ip-address" => @binding["address"],
      "hostname" => "printer"
    }

    subnet = %{"pools" => [%{"pool" => "192.0.2.210 - 192.0.2.229"}], "reservations" => [host]}
    old = JSON.encode!(%{"Dhcp4" => %{"subnet4" => [subnet], "valid-lifetime" => 3600}})
    new = String.replace(old, "printer", "lab-printer")
    row = %{"service" => "kea", "previous" => old, "content" => new}
    data = %{@template | "profiles" => [row]}
    args = ["template_review", group]
    checked = selected |> approve("template_review") |> reply(TemplatePlan.decode(args, data))
    html = render(checked)
    assert html =~ "Edit binding × 1"
    assert html =~ "Before · 192.0.2.42 · printer"
    assert html =~ "After · 192.0.2.42 · lab-printer"
    assert html =~ "Kea will restart"
    refute html =~ @proof
    assert {:error, :unknown} = TemplatePlan.decode(["template_review", "kea"], data)

    for bad <- [
          %{row | "previous" => ""},
          %{row | "content" => old},
          %{row | "service" => "kea6"},
          %{row | "content" => String.replace(new, "3600", "7200")},
          %{row | "content" => String.replace(new, "229", "230")},
          %{row | "content" => String.replace(new, ~s("subnet4":), ~s("subnet4":[],"subnet4":))},
          %{row | "content" => String.replace(new, @binding["mac"], "unknown")}
        ] do
      assert {:error, :unknown} = TemplatePlan.decode(args, %{data | "profiles" => [bad]})
    end

    applied =
      checked
      |> approve("template_apply")
      |> reply(TemplatePlan.decode(["template_apply", group, @digest, @proof], @trial))

    assert render(applied) =~ "cannot revoke an issued lease"
    refute render(applied) =~ @ticket
    assert approve(applied, "cancel").assigns.working
  end

  test "DHCP capacity review counts inclusive ranges without counting reservations as leases" do
    alias GaoSenseWeb.ServiceImpact
    old = "dhcp-range=tag:igb0,set:gaosense,192.0.2.100,192.0.2.199,255.255.255.0,600\n"

    new =
      old <>
        "dhcp-range=tag:igb0,set:gaosense6,2001:db8:1::100,2001:db8:1::1ff,64,600\ndhcp-host=02:00:00:00:00:01,set:gaosense,tag:igb0,192.0.2.35,host,600\n"

    assert ["IPv6 capacity 0 → 256", "Reservations 0 → 1"] ==
             ServiceImpact.compare("dnsmasq", %{previous: old, content: new})

    kea =
      JSON.encode!(%{
        "Dhcp4" => %{
          "subnet4" => [
            %{
              "pools" => [
                %{"pool" => "192.0.2.10 - 192.0.2.19"},
                %{"pool" => "192.0.2.30 - 192.0.2.39"}
              ]
            }
          ]
        }
      })

    assert ["IPv4 capacity 0 → 20"] == ServiceImpact.compare("kea", %{previous: "", content: kea})
    assert [] == ServiceImpact.compare("kea", %{previous: "bad data", content: kea})
  end

  test "DNS withdrawal only accepts a nonempty deployed Unbound fragment and no replacement", %{
    panel: p
  } do
    group = "unbound-withdraw"
    selected = p |> section("templates") |> event("template-select", %{"group" => group})
    assert render(selected) =~ "Review removal"
    assert render(selected) =~ "Withdraw Unbound overrides"
    args = ["template_review", group]
    previous = "server:\n    # local.test"
    row = %{"service" => "unbound", "previous" => previous, "content" => ""}
    data = %{@template | "profiles" => [row]}

    for invalid <- [
          %{row | "service" => "kea"},
          %{row | "previous" => ""},
          %{row | "content" => "new"}
        ] do
      assert {:error, :unknown} = TemplatePlan.decode(args, %{data | "profiles" => [invalid]})
    end

    assert {:error, :unknown} = TemplatePlan.decode(["template_review", "unbound"], data)
    checked = selected |> approve("template_review") |> reply(TemplatePlan.decode(args, data))
    assert render(checked) =~ "Withdraw for 60s"
    assert render(checked) =~ "local.test"
    assert :error = TemplatePlan.command("template_apply", "unbound", checked.assigns.checked)

    live =
      checked
      |> approve("template_apply")
      |> reply(TemplatePlan.decode(["template_apply", group, @digest, @proof], @trial))

    assert render(live) =~ "old DNS overrides should stay removed"
    refute render(live) =~ @ticket
    assert approve(live, "cancel").assigns.working
  end

  test "reject malformed, reordered and stale template plans" do
    args = ["template_review", @group]

    for bad <- [
          %{@template | "profiles" => Enum.reverse(@files)},
          %{@template | "profiles" => tl(@files)},
          %{@template | "revision" => -1},
          %{@template | "review" => @digest},
          %{@template | "sha256" => "invalid"},
          Map.put(@template, "ticket", @ticket)
        ] do
      assert {:error, :unknown} = TemplatePlan.decode(args, bad)
    end

    assert {:ok, plan} = TemplatePlan.decode(args, @template)
    assert :error = TemplatePlan.command("template_apply", "unbound", plan)

    assert :error =
             TemplatePlan.command("template_apply", @group, %{
               plan
               | deadline: System.monotonic_time(:millisecond)
             })

    assert :error = TemplatePlan.started(plan, %{revision: 6, id: @ticket, remaining_ms: 59_000})
    apply = ["template_apply", @group, @digest, @proof]

    for bad <- [%{@trial | "remaining_ms" => 60_001}, %{@trial | "id" => "bad"}] do
      assert {:error, :unknown} = TemplatePlan.decode(apply, bad)
    end
  end

  @route %{
    "device" => "em1",
    "via" => "2001:db8:1::2",
    "prefix" => "2001:db8:2:7::/64",
    "expires" => 1_700_000_180
  }
  @pd %{
    "status" => "enabled",
    "checked_at" => 1_700_000_000,
    "changes" => 1,
    "routes" => [@route],
    "leases" => [%{@route | "expires" => 1_700_003_600}],
    "controls" => true,
    "sha256" => @digest
  }
  @read_only %{@pd | "controls" => false, "leases" => []}
  @drained %{@read_only | "routes" => [], "status" => "paused"}

  defp read_pd(p, data \\ @pd) do
    p
    |> section("pd")
    |> approve("pd_overview")
    |> reply(PDOverview.decode(["pd_overview"], data))
  end

  defp pd_review(p, action), do: event(p, "pd-review", %{"action" => action})

  test "downstream route selection, read, review and apply all use the current operator context",
       %{panel: p, state: state} do
    initial = section(p, "pd")
    assert render(initial) =~ "Read routes"
    refute render(initial) =~ @route["via"]
    refute approve(initial, "pd_overview", %{"_operator_password" => @login}).assigns.working
    refute approve(initial, "pd_apply").assigns.working
    refute approve(section(p, "wan"), "pd_overview").assigns.working

    readonly = read_pd(p, @read_only)
    assert render(readonly) =~ "Read only"
    refute pd_review(readonly, "drain").assigns.review
    refute render(readonly) =~ "Matching Kea leases"
    refute render(readonly) =~ "Review withdrawal"

    loaded = read_pd(p)
    html = render(loaded)

    for value <- [
          @route["via"],
          @route["prefix"],
          "Verified routes",
          "Matching Kea leases",
          "Lease expiry",
          "Kernel expiry"
        ] do
      assert html =~ value
    end

    refute html =~ @digest
    refute html =~ @secret
    refute inspect(loaded.assigns.pd) =~ @digest
    assert html =~ ~r/\b1 route\b/
    assert render(read_pd(p, @drained)) =~ "0 routes"
    refute pd_review(loaded, "delete").assigns.review

    refute approve(loaded, "pd_apply", %{"sha256" => @digest, "action" => "refresh"}).assigns.working

    for {action, response} <- [{"drain", @drained}, {"refresh", @read_only}] do
      reviewed = pd_review(loaded, action)
      assert render(reviewed) =~ "without a rollback timer"

      assert PDOverview.command(reviewed.assigns.pd, reviewed.assigns.review) ==
               {:ok, ["pd_apply", action, @digest]}

      refute approve(reviewed, "wan_apply").assigns.working

      refute approve(reviewed, "pd_apply", %{"nonce" => loaded.assigns.gate.nonce}).assigns.working

      refute approve(reviewed, "pd_apply", %{"_operator_password" => @login}).assigns.working
      refute approve(event(reviewed, "discard", %{}), "pd_apply").assigns.working
      pending = approve(reviewed, "pd_apply")
      refute pending.assigns.pd
      assert pending == approve(pending, "pd_apply")
      fresh = reply(pending, PDOverview.decode(["pd_apply", action, @digest], response))
      assert fresh.assigns.pd.status == response["status"]
      refute fresh.assigns.pd.controls
      refute approve(fresh, "pd_apply").assigns.working
      {:ok, hidden} = ServicePanel.update(%{state | active: false}, pending)
      refute reply(hidden, {:ok, loaded.assigns.pd}).assigns.pd
      assert render(reply(pending, {:error, :stale})) =~ "Read routes again"
    end
  end

  test "switching sections, expiration and losing Web access invalidate downstream approvals", %{
    panel: p,
    state: state
  } do
    review = read_pd(p) |> pd_review("refresh")
    assert {:ok, ^review} = ServicePanel.update(%{pd_expired: make_ref()}, review)
    {:ok, expired} = ServicePanel.update(%{pd_expired: review.assigns.pd.ref}, review)
    refute expired.assigns.pd
    refute expired.assigns.review
    refute approve(expired, "pd_apply").assigns.working
    late = put_in(review.assigns.pd.deadline, System.monotonic_time(:millisecond) - 1)
    refute approve(late, "pd_apply").assigns.working
    refute section(review, "wan").assigns.pd
    {:ok, demo} = ServicePanel.update(%{state | mode: :demo}, review)
    refute demo.assigns.pd
    refute render(demo) =~ "Read routes"
    Application.put_env(:gao_sense_web, :web_edits, false)
    refute approve(review, "pd_apply").assigns.working
  end

  test "downstream status rejects unknown keys, duplicate routes, misaligned prefixes and unexpected replies" do
    for data <- [
          Map.put(@pd, "duid", @secret),
          Map.delete(@pd, "routes"),
          %{@pd | "leases" => List.duplicate(@route, 9)},
          %{@pd | "routes" => [@route, @route]},
          %{@pd | "status" => "unknown"},
          %{@pd | "controls" => false},
          %{@pd | "checked_at" => 0},
          %{@pd | "changes" => 17},
          %{@pd | "sha256" => String.upcase(@digest)}
        ] do
      assert {:error, :unknown} = PDOverview.decode(["pd_overview"], data)
    end

    for row <- [
          Map.put(@route, "iaid", 1),
          %{@route | "device" => "em0\n"},
          %{@route | "via" => "fe80::1"},
          %{@route | "via" => "2001:db8:2:7::2"},
          %{@route | "prefix" => "2001:db8:2::/48"},
          %{@route | "prefix" => "2001:db8:2:7::1/64"},
          %{@route | "expires" => -1}
        ] do
      assert {:error, :unknown} = PDOverview.decode(["pd_overview"], %{@pd | "routes" => [row]})
      assert {:error, :unknown} = PDOverview.decode(["pd_overview"], %{@pd | "leases" => [row]})
    end

    for args <- [
          ["pd_overview", @digest],
          ["pd_apply", "drain", @digest],
          ["pd_apply", "refresh", "bad"],
          ["pd_apply", "remove", @digest]
        ] do
      assert {:error, :unknown} = PDOverview.decode(args, @read_only)
    end
  end

  @wan_lan %{
    "device" => "igb0",
    "address" => "2001:db8:101::1/64",
    "preferred_until" => 1_700_000_120,
    "kernel_expires" => 1_700_000_240
  }
  @wan_old %{@wan_lan | "address" => "2001:db8:100::1/64", "preferred_until" => 1_699_999_999}
  @wan %{
    "status" => "bound",
    "checked_at" => 1_700_000_000,
    "renew_at" => 1_700_000_600,
    "expires" => 1_700_001_200,
    "services" => true,
    "controls" => true,
    "lans" => [@wan_lan],
    "deprecated" => [@wan_old],
    "sha256" => @digest
  }
  @paused %{
    @wan
    | "status" => "paused",
      "lans" => [],
      "deprecated" => [],
      "renew_at" => nil,
      "expires" => nil
  }

  defp read_wan(p, data \\ @wan) do
    p
    |> section("wan")
    |> approve("wan_overview")
    |> reply(WanOverview.decode(["wan_overview"], data))
  end

  defp review_wan(p, action), do: event(p, "wan-review", %{"action" => action})

  test "IPv4 policy status is independent from prefix delegation and hides monitor identifiers",
       %{panel: p} do
    route = %{
      "status" => "backup",
      "checked_at" => 1_700_000_000,
      "primary" => "down",
      "backup" => "up"
    }

    view = Map.put(@paused, "routing", route)
    html = render(read_wan(p, view))
    assert html =~ "IPv4 policy routing"
    assert html =~ "Backup monitor"

    for bad <- [Map.put(route, "device", "em0"), %{route | "primary" => "em0"}, nil] do
      assert {:error, :unknown} = WanOverview.decode(["wan_overview"], %{view | "routing" => bad})
    end

    assert {:error, :unknown} = WanOverview.decode(["wan_overview"], Map.put(view, "unknown", 1))

    assert {:ok, _} =
             WanOverview.decode(
               ["wan_overview"],
               Map.merge(@wan, %{"upstream" => "primary", "routing" => route})
             )
  end

  test "WAN uplink projection accepts only an active role and no provider identity", %{panel: p} do
    html = render(read_wan(p, Map.put(@wan, "upstream", "backup")))
    assert html =~ "Active uplink"
    assert html =~ "Backup"
    refute html =~ @digest

    for bad <- [
          Map.put(@wan, "upstream", "em0"),
          Map.put(@paused, "upstream", "primary"),
          Map.put(@wan, "client", "duid")
        ] do
      assert {:error, :unknown} = WanOverview.decode(["wan_overview"], bad)
    end
  end

  test "WAN status is private, password protected and read-only without a separate grant", %{
    panel: p,
    state: state
  } do
    initial = section(p, "wan")
    assert render(initial) =~ "Read status"
    refute render(initial) =~ @wan_lan["address"]
    refute approve(initial, "wan_overview", %{"_operator_password" => @login}).assigns.working
    refute approve(initial, "wan_apply").assigns.working
    refute approve(p, "wan_overview").assigns.working

    loaded = read_wan(p, %{@wan | "controls" => false})
    html = render(loaded)
    assert html =~ "Read only"
    assert html =~ "2023-11-14 22:13:20 UTC"
    assert html =~ "Managed services"
    assert html =~ "Deprecated"
    assert html =~ @wan_old["address"]
    assert html =~ @wan_lan["address"]
    refute html =~ "Review withdrawal"
    refute html =~ @secret
    refute html =~ @digest
    refute inspect(loaded.assigns.wan) =~ @digest
    refute review_wan(loaded, "drain").assigns.review

    refute approve(loaded, "wan_apply", %{"action" => "refresh", "sha256" => @digest}).assigns.working

    {:ok, demo} = ServicePanel.update(%{state | mode: :demo}, loaded)
    refute demo.assigns.wan
    refute render(demo) =~ "Read status"
    refute approve(demo, "wan_overview").assigns.working
    Application.put_env(:gao_sense_web, :web_edits, false)
    refute approve(loaded, "wan_overview").assigns.working
  end

  test "WAN operations bind the second approval to the reviewed action, digest and current view",
       %{panel: p, state: state} do
    read = read_wan(p)
    refute approve(read, "wan_apply").assigns.working
    refute review_wan(read, "restart").assigns.review

    for {action, label, result} <- [
          {"drain", "Confirm withdrawal", @paused},
          {"refresh", "Confirm refresh", @wan}
        ] do
      reviewed = review_wan(read, action)
      assert render(reviewed) =~ label
      assert render(reviewed) =~ "immediately"
      refute render(reviewed) =~ @digest

      assert WanOverview.command(reviewed.assigns.wan, reviewed.assigns.review) ==
               {:ok, ["wan_apply", action, @digest]}

      refute approve(reviewed, "wan_apply", %{"nonce" => read.assigns.gate.nonce}).assigns.working
      refute approve(reviewed, "wan_apply", %{"_operator_password" => @login}).assigns.working
      refute approve(reviewed, "wan_overview").assigns.working
      cancelled = event(reviewed, "discard", %{})
      refute cancelled.assigns.review
      assert cancelled.assigns.wan == read.assigns.wan
      refute approve(cancelled, "wan_apply").assigns.working

      pending = approve(reviewed, "wan_apply")
      refute pending.assigns.wan
      assert pending == approve(pending, "wan_apply")
      new = reply(pending, WanOverview.decode(["wan_apply", action, @digest], result))
      assert new.assigns.wan.status == result["status"]
      refute new.assigns.review
      refute approve(new, "wan_apply").assigns.working
      assert render(reply(pending, {:error, :stale})) =~ "WAN state changed"
      assert render(reply(pending, {:error, :unknown})) =~ "Operation unconfirmed"
      {:ok, hidden} = ServicePanel.update(%{state | active: false}, pending)
      refute reply(hidden, {:ok, read.assigns.wan}).assigns.wan
    end
  end

  test "WAN expiry drops the overview and confirmation and cannot clear a newer read", %{
    panel: p,
    state: state
  } do
    old = read_wan(p)
    current = read_wan(p)
    review = review_wan(current, "drain")
    assert {:ok, ^review} = ServicePanel.update(%{wan_expired: old.assigns.wan.ref}, review)
    {:ok, expired} = ServicePanel.update(%{wan_expired: current.assigns.wan.ref}, review)
    refute expired.assigns.wan
    refute expired.assigns.review
    refute render(expired) =~ @wan_lan["address"]
    assert render(expired) =~ "snapshot expired"
    refute approve(expired, "wan_apply").assigns.working
    late = put_in(review.assigns.wan.deadline, System.monotonic_time(:millisecond) - 1)
    refute approve(late, "wan_apply").assigns.working
    refute section(review, "leases").assigns.wan
    {:ok, outage} = ServicePanel.update(%{state | error: :timeout}, review)
    refute outage.assigns.wan
    refute approve(outage, "wan_apply").assigns.working
  end

  test "WAN decoding rejects malformed and oversharing responses before rendering" do
    for status <- ~w(pending disabled paused withdrawn error) do
      assert {:ok, %{status: ^status}} =
               WanOverview.decode(["wan_overview"], %{@paused | "status" => status})
    end

    assert {:ok, %{checked_at: nil}} =
             WanOverview.decode(["wan_overview"], %{
               @paused
               | "status" => "pending",
                 "checked_at" => nil
             })

    for data <- [
          Map.put(@wan, "client", @secret),
          Map.delete(@wan, "controls"),
          %{@wan | "services" => "true"},
          %{@wan | "controls" => 1},
          %{@wan | "status" => "error"},
          %{@wan | "checked_at" => nil},
          %{@wan | "expires" => 0},
          %{@wan | "renew_at" => -1},
          %{@wan | "sha256" => String.upcase(@digest)},
          %{@wan | "sha256" => @digest <> "\n"},
          %{@wan | "lans" => []},
          %{@wan | "lans" => [@wan_lan, @wan_lan]},
          %{@wan | "deprecated" => [@wan_lan]},
          %{@wan | "deprecated" => [%{@wan_old | "device" => "igb2"}]},
          %{@wan | "deprecated" => List.duplicate(@wan_old, 5)},
          %{@paused | "status" => @secret},
          %{@paused | "renew_at" => 100}
        ] do
      assert {:error, :unknown} = WanOverview.decode(["wan_overview"], data)
    end

    for row <- [
          Map.put(@wan_lan, "mac", @secret),
          %{@wan_lan | "device" => "igb0\n"},
          %{@wan_lan | "device" => nil},
          %{@wan_lan | "address" => "fe80::1/64"},
          %{@wan_lan | "address" => "2001:db8::2/64"},
          %{@wan_lan | "address" => "2001:db8::1/48"},
          %{@wan_lan | "preferred_until" => "soon"},
          %{@wan_lan | "kernel_expires" => 50},
          %{@wan_lan | "kernel_expires" => 1_700_001_201}
        ] do
      assert {:error, :unknown} = WanOverview.decode(["wan_overview"], %{@wan | "lans" => [row]})
    end

    for args <- [
          ["wan_apply", "drain", @digest],
          ["wan_apply", "refresh", "bad"],
          ["wan_apply", "restart", @digest],
          ["wan_overview", "extra"]
        ] do
      assert {:error, :unknown} = WanOverview.decode(args, @wan)
    end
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

    changed =
      event(checked, "change", %{"fields" => put_in(@record, ["hosts", "0", "ttl"], "60")})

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

      assert JSON.decode!(review(s, @pool).assigns.review) ==
               Map.merge(@pool, %{"pools" => [@range], "reservations" => []})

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
        path = if key in ~w(start end), do: ["pools", "0", key], else: [key]
        refute review(s, put_in(@pool, path, value)).assigns.review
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
      refute review(p, put_in(@record, ["hosts", "0", key], value)).assigns.review
    end
  end

  test "dual-stack records and optional DHCP domains survive profile review", %{panel: p} do
    hosts = event(p, "add", %{"group" => "hosts"})
    aaaa = %{@host | "address" => "2001:db8::10"}
    form = %{"hosts" => %{"0" => @host, "1" => aaaa}}
    assert %{"hosts" => [@host, ^aaaa]} = JSON.decode!(review(hosts, form).assigns.review)
    assert review(hosts, put_in(form, ["hosts", "1", "address"], "fd00::1")).assigns.review

    for bad <- [
          "192.0.2.2",
          "fe80::1",
          "::1",
          "ff02::1",
          "2001:db8::g",
          "::ffff:192.0.2.1",
          "2001:db8::192.0.2.1"
        ] do
      refute review(hosts, put_in(form, ["hosts", "1", "address"], bad)).assigns.review
    end

    for name <- ~w(dnsmasq kea) do
      editor = event(p, "profile", %{"profile" => name})
      assert render(editor) =~ "DHCP domain name"
      draft = review(editor, Map.put(@pool, "domain", "lan.example.test"))
      params = JSON.decode!(draft.assigns.review)
      assert params["domain"] == "lan.example.test"
      assert GaoSenseWeb.ServiceDraft.load(name, params) == draft.assigns.fields

      legacy = Map.merge(Map.drop(params, ~w(pools reservations)), @range)
      assert GaoSenseWeb.ServiceDraft.load(name, legacy) == draft.assigns.fields

      for key <- ~w(pools reservations) do
        mixed = legacy |> Map.delete("domain") |> Map.put(key, [])
        refute GaoSenseWeb.ServiceDraft.load(name, mixed)
      end

      refute Map.has_key?(
               JSON.decode!(review(editor, Map.put(@pool, "domain", "")).assigns.review),
               "domain"
             )

      for bad <- ["bad", ".example.test", "a..test", "example.test\n", "192.0.2.1"] do
        refute review(editor, Map.put(@pool, "domain", bad)).assigns.review
      end
    end
  end

  test "the server owns row order, limits and review invalidation", %{panel: p} do
    first = p |> review() |> approve("profile_plan") |> reply({:ok, @preview})
    hosts = event(first, "add", %{"group" => "hosts"})
    refute hosts.assigns.checked
    refute approve(hosts, "profile_publish").assigns.working
    refute review(hosts).assigns.review
    refute review(hosts, put_in(@record, ["hosts", "2"], @host)).assigns.review

    second = %{@host | "domain" => "nas.example.test"}
    form = %{"hosts" => %{"0" => @host, "1" => second}, "forwards" => %{"0" => @forward}}
    all = hosts |> event("add", %{"group" => "forwards"}) |> review(form)

    assert JSON.decode!(all.assigns.review) == %{
             "hosts" => [@host, second],
             "forwards" => [@forward]
           }

    refute review(all, put_in(form, ["forwards", "0", "address"], "::1")).assigns.review

    one = event(all, "remove", %{"group" => "hosts", "index" => "0"})
    refute one.assigns.review
    assert one.assigns.fields["hosts"] == [second]
    forwards = event(one, "remove", %{"group" => "hosts", "index" => "0"})
    assert review(forwards, Map.delete(form, "hosts")).assigns.review
    empty = event(forwards, "remove", %{"group" => "forwards", "index" => "0"})
    refute review(empty, %{}).assigns.review

    full = Enum.reduce(1..18, p, fn _, s -> event(s, "add", %{"group" => "hosts"}) end)
    assert length(full.assigns.fields["hosts"]) == 16
    domain = Enum.join(List.duplicate(String.duplicate("a", 60), 4), ".")
    entries = Map.new(0..15, &{to_string(&1), %{@host | "domain" => "#{&1}.#{domain}"}})
    assert render(review(full, %{"hosts" => entries})) =~ "exceeds 4 KiB"
  end

  @duid "00:03:00:01:02:00:00:00:00:42"
  @ip6 "2001:db8:1::42"

  test "Kea6 drafts round-trip typed address reservations and keep empty historical profiles", %{
    panel: p
  } do
    kea = event(p, "profile", %{"profile" => "kea6"})
    assert render(kea) =~ "Static IPv6 bindings"
    row = %{"start" => "2001:db8:1::100", "end" => "2001:db8:1::1ff", "dns" => "2001:db8:1::53"}
    form = %{"interface" => "lan", "lease" => "3600", "dhcp6" => %{"0" => row}}
    fields = JSON.decode!(review(kea, form).assigns.review)
    refute Map.has_key?(fields, "reservations")
    binding = %{"duid" => @duid, "address" => @ip6, "hostname" => "printer"}
    draft = event(kea, "add", %{"group" => "reservations6"})
    assert render(draft) =~ "Client DUID"
    post = Map.put(form, "reservations6", %{"0" => binding})
    refute review(kea, post).assigns.review

    for {key, bad} <- [
          {"duid", "00:xx"},
          {"address", "192.0.2.11"},
          {"hostname", "untrusted.name"}
        ] do
      refute review(draft, put_in(post, ["reservations6", "0", key], bad)).assigns.review
    end

    checked = review(draft, post)
    params = JSON.decode!(checked.assigns.review)
    assert params == Map.put(fields, "reservations", [binding])
    assert GaoSenseWeb.ServiceDraft.load("kea6", params) == checked.assigns.fields
    assert GaoSenseWeb.ServiceDraft.load("kea6", fields)["reservations6"] == []
    refute GaoSenseWeb.ServiceDraft.load("kea6", Map.put(fields, "reservations", [@binding]))
    removed = event(checked, "remove", %{"group" => "reservations6", "index" => "0"})
    refute removed.assigns.review
    assert JSON.decode!(review(removed, form).assigns.review) == fields
  end

  test "Kea6 trial checks the family and compares DUIDs independently of prefix delegation", %{
    panel: p
  } do
    group = "kea6-reservations"
    selected = p |> section("templates") |> event("template-select", %{"group" => group})
    assert render(selected) =~ "Edit Kea IPv6 reservations"
    subnet = %{"pools" => [%{"pool" => "2001:db8:1::100 - 2001:db8:1::1ff"}], "pd-pools" => []}
    encode = fn subnet -> JSON.encode!(%{"Dhcp6" => %{"subnet6" => [subnet]}}) end
    host = %{"duid" => @duid, "ip-addresses" => [@ip6], "hostname" => "printer"}
    old = encode.(subnet)
    new = encode.(Map.put(subnet, "reservations", [host]))
    row = %{"service" => "kea6", "previous" => old, "content" => new}
    data = %{@template | "profiles" => [row]}
    args = ["template_review", group]
    checked = selected |> approve("template_review") |> reply(TemplatePlan.decode(args, data))
    html = render(checked)
    assert html =~ "Add binding × 1"
    assert html =~ "After · 2001:db8:1::42 · printer"
    assert html =~ @duid
    refute html =~ @proof

    for other <- ["kea6", "kea-reservations"] do
      assert {:error, :unknown} = TemplatePlan.decode(["template_review", other], data)
    end

    for bad <- [
          %{row | "previous" => ""},
          %{row | "content" => String.replace(new, "pd-pools", "pd-other")},
          %{row | "content" => String.replace(new, @duid, "invalid")},
          %{row | "content" => String.replace(new, @ip6, "192.0.2.1")}
        ] do
      assert {:error, :unknown} = TemplatePlan.decode(args, %{data | "profiles" => [bad]})
    end

    applied =
      checked
      |> approve("template_apply")
      |> reply(TemplatePlan.decode(["template_apply", group, @digest, @proof], @trial))

    assert render(applied) =~ "cannot revoke an issued lease"
    refute render(applied) =~ @ticket
    assert approve(applied, "cancel").assigns.working
  end

  test "Kea DHCPv6 requires one pool and accepts one optional routed aggregate", %{panel: p} do
    kea = event(p, "profile", %{"profile" => "kea6"})
    assert render(kea) =~ "Prefix delegation"
    refute render(kea) =~ "DHCP domain name"
    row = %{"start" => "2001:db8:1::100", "end" => "2001:db8:1::1ff", "dns" => "2001:db8:1::53"}
    base = %{"interface" => "lan", "lease" => "3600", "dhcp6" => %{"0" => row}}

    assert %{"delegation" => [], "dhcp6" => [^row]} =
             JSON.decode!(review(kea, base).assigns.review)

    assert [_] =
             event(kea, "remove", %{"group" => "dhcp6", "index" => "0"}).assigns.fields["dhcp6"]

    pd = %{"prefix" => "2001:db8:2::", "length" => "56", "size" => "64"}
    with_pd = Map.put(base, "delegation", %{"0" => pd})
    refute review(kea, with_pd).assigns.review
    draft = event(kea, "add", %{"group" => "delegation"})
    assert render(draft) =~ "Delegated prefix length"
    assert [_] = event(draft, "add", %{"group" => "delegation"}).assigns.fields["delegation"]
    refute review(draft, put_in(with_pd, ["delegation", "0", "size"], "56")).assigns.review
    result = review(draft, with_pd)
    assert %{"delegation" => [^pd]} = params = JSON.decode!(result.assigns.review)
    assert GaoSenseWeb.ServiceDraft.load("kea6", params) == result.assigns.fields
    refute GaoSenseWeb.ServiceDraft.load("kea", params)
    assert approve(result, "profile_plan").assigns.working
    assert section(result, "leases").assigns.profile == "dnsmasq"
  end

  test "router advertisements expose only typed fields and honor the operator marker", %{
    panel: p
  } do
    ra = event(p, "profile", %{"profile" => "radvd"})
    assert render(ra) =~ "RDNSS"
    refute render(ra) =~ "Lease in seconds"
    params = %{"interface" => "lan", "dns6" => "2001:db8:1::53", "mode" => "managed"}
    assert params == JSON.decode!(review(ra, params).assigns.review)

    for bad <- [
          %{params | "mode" => "custom"},
          %{params | "dns6" => "fe80::1"},
          Map.put(params, "file", "/tmp/test")
        ] do
      refute review(ra, bad).assigns.review
    end

    assert {:ok, %{deployable: true, fields: ^params}} =
             GaoSenseWeb.ServicePlan.decode(["profile_history", "radvd"], %{
               "service" => "radvd",
               "current" => "interface igb0 {}",
               "params" => params,
               "revisions" => [],
               "deployable" => true
             })

    assert section(ra, "leases").assigns.profile == "dnsmasq"
  end

  test "Dnsmasq can add a stateful IPv6 range, keep it on reload and explicitly remove it",
       %{panel: p} do
    row = %{"start" => "2001:db8::100", "end" => "2001:db8::1ff", "dns" => "2001:db8::53"}
    form = Map.put(@pool, "dhcp6", %{"0" => row})
    dns = event(p, "profile", %{"profile" => "dnsmasq"})
    kea = event(p, "profile", %{"profile" => "kea"})
    assert render(dns) =~ "Stateful DHCPv6"
    refute render(kea) =~ "Stateful DHCPv6"
    refute review(kea, form).assigns.review
    refute review(dns, form).assigns.review
    draft = event(dns, "add", %{"group" => "dhcp6"})
    assert render(draft) =~ "IPv6 DNS server"

    for invalid <- ["192.0.2.1", "fe80::1", "2001:db8::2\n"] do
      refute review(draft, put_in(form, ["dhcp6", "0", "dns"], invalid)).assigns.review
    end

    checked = review(draft, form)
    params = JSON.decode!(checked.assigns.review)
    assert params["dhcp6"] == [row]
    assert GaoSenseWeb.ServiceDraft.load("dnsmasq", params) == checked.assigns.fields
    refute GaoSenseWeb.ServiceDraft.load("kea", params)
    deleted = event(checked, "remove", %{"group" => "dhcp6", "index" => "0"})
    refute deleted.assigns.review
    refute Map.has_key?(JSON.decode!(review(deleted, @pool).assigns.review), "dhcp6")

    ipv6 = %{@forward | "address" => "2001:db8::42"}
    dns_form = Map.put(@record, "forwards", %{"0" => ipv6})
    result = p |> event("add", %{"group" => "forwards"}) |> review(dns_form)
    assert %{"forwards" => [^ipv6]} = JSON.decode!(result.assigns.review)
  end

  test "both DHCP editors publish typed pools and bindings and require a pool", %{panel: p} do
    for name <- ~w(kea dnsmasq) do
      s = event(p, "profile", %{"profile" => name})

      assert event(s, "remove", %{"group" => "pools", "index" => "0"}).assigns.fields ==
               s.assigns.fields

      added =
        s |> event("add", %{"group" => "reservations"}) |> event("add", %{"group" => "pools"})

      range = %{"start" => "192.0.2.231", "end" => "192.0.2.235"}

      inputs =
        @pool |> put_in(["pools", "1"], range) |> Map.put("reservations", %{"0" => @binding})

      assert %{"pools" => [@range, ^range], "reservations" => [@binding]} =
               JSON.decode!(review(added, inputs).assigns.review)

      for {field, invalid} <- [
            {"mac", "01:00:00:00:00:03"},
            {"mac", "00:00:00:00:00:00"},
            {"hostname", "ignore"},
            {"hostname", "wpad"},
            {"hostname", "123h"},
            {"hostname", "foo.bar"},
            {"address", "192.0.2.00"}
          ] do
        refute review(added, put_in(inputs, ["reservations", "0", field], invalid)).assigns.review
      end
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

  test "Lifecycle displays scoped verbs and labels the extra root grant", %{
    state: state,
    panel: panel
  } do
    actions =
      for name <-
            ~w(cron.restart syslog.stop syslog.reload netflow.aggregate.start openssh.start),
          do: %{name: name, support: "local"}

    {:ok, panel} =
      ServicePanel.update(put_in(state, [:snapshot, :compat, :actions], actions), panel)

    ready = section(panel, "service")

    assert ready.assigns.context.operations == [
             {"cron", ["restart"]},
             {"netflow.aggregate", ["start"]},
             {"syslog", ["reload"]}
           ]

    for {name, verb} <- [
          {"cron", "restart"},
          {"netflow.aggregate", "start"},
          {"syslog", "reload"}
        ] do
      review = prepare(ready, name, verb)
      assert render(review) =~ "enable-service-web"
      assert approve(review, "service").assigns.working
    end

    refute prepare(ready, "syslog", "stop").assigns.review
    refute prepare(ready, "openssh", "start").assigns.review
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

  @current "dhcp-range=192.0.2.210,192.0.2.229\n"
  @older "dhcp-range=192.0.2.200,192.0.2.209\n"
  @hash Base.encode16(:crypto.hash(:sha256, @older), case: :lower)
  @saved %{
    "service" => "dnsmasq",
    "current" => @current,
    "params" => Map.merge(Map.delete(@pool, "pools"), @range),
    "revisions" => [%{"id" => "7", "sha256" => @hash}],
    "deployable" => true
  }
  @comparison %{
    "service" => "dnsmasq",
    "id" => "7",
    "current" => @current,
    "content" => @older,
    "sha256" => @digest,
    "restorable" => true
  }

  defp history(p, data \\ @saved) do
    response = ServicePlan.decode(["profile_history", "dnsmasq"], data)

    p
    |> section("versions")
    |> event("profile", %{"profile" => "dnsmasq"})
    |> approve("profile_history")
    |> reply(response)
  end

  test "version selection binds both sides, rejects stale replies and restores only after comparison",
       %{panel: p} do
    versions = history(p)
    assert render(versions) =~ "Revision 7"
    draft = event(versions, "edit-current", %{})
    assert render(draft) =~ "192.0.2.210"
    refute draft.assigns.history
    refute draft.assigns.checked
    refute approve(draft, "profile_publish").assigns.working
    refute approve(versions, "profile_restore").assigns.working
    refute event(versions, "revision", %{"id" => "6"}).assigns.review

    picked = event(versions, "revision", %{"id" => "7"})
    refute approve(picked, "profile_restore").assigns.working
    reading = approve(picked, "profile_compare")
    decode = &ServicePlan.decode(["profile_compare", "dnsmasq", "7"], &1)
    review = reply(reading, decode.(@comparison))
    assert render(review) =~ "+ dhcp-range=192.0.2.200"
    assert render(review) =~ "- dhcp-range=192.0.2.210"
    refute approve(review, "profile_deploy").assigns.working

    refute approve(review, "profile_restore", %{"nonce" => picked.assigns.gate.nonce}).assigns.working

    confirmed = review |> approve("profile_restore", %{"id" => "9", "sha" => @hash}) |> reply(:ok)
    assert render(confirmed) =~ "Restored revision 7"
    refute confirmed.assigns.history

    for stale <- [
          %{@comparison | "current" => "changed"},
          %{@comparison | "content" => "different revision"}
        ] do
      response = reply(reading, decode.(stale))
      refute response.assigns.history
      refute approve(response, "profile_restore").assigns.working
    end

    readonly = reply(reading, decode.(%{@comparison | "restorable" => false}))
    assert render(readonly) =~ "Comparison only"
    refute approve(readonly, "profile_restore").assigns.working
  end

  test "live deployment requires opt-in, the saved bytes, a separate preview and a new nonce", %{
    panel: p
  } do
    off = history(p, %{@saved | "deployable" => false})
    refute render(off) =~ "Review deployment"
    refute event(off, "deploy", %{}).assigns.review
    pending = p |> history() |> event("deploy", %{})
    assert render(pending) =~ "Clients may lose DNS or DHCP access"
    refute approve(pending, "profile_deploy").assigns.working
    reading = approve(pending, "profile_preview")
    data = %{"service" => "dnsmasq", "previous" => "", "content" => @current, "sha256" => @digest}
    decode = &ServicePlan.decode(["profile_preview", "dnsmasq"], &1)
    preview = reply(reading, decode.(data))
    assert render(preview) =~ "Deploy profile"

    refute approve(preview, "profile_deploy", %{"nonce" => pending.assigns.gate.nonce}).assigns.working

    refute approve(preview, "profile_restore").assigns.working

    refute preview
           |> section("profile")
           |> approve("profile_deploy")
           |> Map.fetch!(:assigns)
           |> Map.fetch!(:working)

    deploying = approve(preview, "profile_deploy")
    assert render(reply(deploying, :ok)) =~ "verified the service is running"

    assert render(reply(deploying, {:error, :rolled_back})) =~
             "restored the previous configuration"

    assert render(reply(deploying, {:error, :unknown})) =~ "Outcome unknown"

    for invalid <- [%{data | "previous" => @current}, %{data | "content" => @older}] do
      refute approve(reply(reading, decode.(invalid)), "profile_deploy").assigns.working
    end
  end

  @lease %{
    "mac" => "02:00:00:00:00:42",
    "hostname" => "printer",
    "address" => "192.0.2.42",
    "expires" => 1_700_000_000
  }
  test "only Dnsmasq can show global and ULA DHCPv6 leases with no client identifiers" do
    entry = %{@lease | "address" => "fd00::42", "mac" => ""}
    data = %{"service" => "dnsmasq", "leases" => [entry], "truncated" => false}

    assert {:ok, %{rows: [%{address: "fd00::42"}]}} =
             ServicePlan.decode(["leases", "dnsmasq"], data)

    assert {:error, :unknown} =
             ServicePlan.decode(["leases", "kea"], %{data | "service" => "kea"})

    assert {:error, :unknown} =
             ServicePlan.decode(["leases", "dnsmasq"], %{
               data
               | "leases" => [%{entry | "mac" => @lease["mac"]}]
             })
  end

  test "bounded lease reads strip unapproved data and clear when switching daemons", %{panel: p} do
    for name <- ~w(dnsmasq kea) do
      s = p |> section("leases") |> event("profile", %{"profile" => name})
      assert event(s, "profile", %{"profile" => "unbound"}).assigns.profile == name

      data = %{
        "service" => name,
        "leases" => [
          Map.put(@lease, "context", @secret),
          %{@lease | "expires" => 0, "hostname" => "", "mac" => ""}
        ],
        "truncated" => true
      }

      decode = &ServicePlan.decode(["leases", name], &1)
      read = s |> approve("leases") |> reply(decode.(data))
      html = render(read)
      assert html =~ "printer"
      assert html =~ "2023-11-14 22:13:20 UTC"
      assert html =~ "Unlimited"
      assert html =~ "first 128 leases"
      refute inspect(read.assigns.leases) =~ @secret
      refute section(read, "versions").assigns.leases

      for rows <- [
            List.duplicate(@lease, 129),
            [%{@lease | "hostname" => "<script>"}],
            [%{@lease | "address" => "::1"}],
            [%{@lease | "expires" => -1}]
          ] do
        assert {:error, :unknown} = decode.(%{data | "leases" => rows})
      end
    end
  end

  test "history and comparison projections reject malformed rows and unexpected targets" do
    for data <- [
          %{@saved | "service" => "kea"},
          %{@saved | "current" => "\0"},
          %{@saved | "params" => %{"private" => @secret}},
          %{@saved | "revisions" => @saved["revisions"] ++ @saved["revisions"]}
        ] do
      assert {:error, :unknown} = ServicePlan.decode(["profile_history", "dnsmasq"], data)
    end

    for data <- [
          %{@comparison | "id" => "6"},
          %{@comparison | "sha256" => "short"},
          %{@comparison | "current" => String.duplicate("x", 16_385)}
        ] do
      assert {:error, :unknown} = ServicePlan.decode(["profile_compare", "dnsmasq", "7"], data)
    end

    current = %{
      @saved
      | "service" => "unbound",
        "params" => %{"hosts" => [@host], "forwards" => [@forward]}
    }

    assert {:ok, %{deployable: true, fields: %{"hosts" => [@host]}}} =
             ServicePlan.decode(["profile_history", "unbound"], current)
  end

  @unbound %{
    "service" => "unbound",
    "current" => @preview.content,
    "params" => @host,
    "deployable" => true,
    "revisions" => []
  }

  defp from_versions(panel, data) do
    name = data["service"]

    panel
    |> section("versions")
    |> event("profile", %{"profile" => name})
    |> approve("profile_history")
    |> reply(ServicePlan.decode(["profile_history", name], data))
  end

  defp joint(name) do
    %{
      "sha256" => @digest,
      "profiles" => [
        %{"service" => "unbound", "previous" => "", "content" => @preview.content},
        %{"service" => name, "previous" => @older, "content" => @current}
      ]
    }
  end

  test "the selected private profile determines the approved service", %{panel: p} do
    pool6 = %{"start" => "2001:db8:1::100", "end" => "2001:db8:1::1ff", "dns" => "2001:db8:1::53"}
    kea6 = %{"interface" => "lan", "lease" => "3600", "dhcp6" => [pool6], "delegation" => []}
    ra = %{"interface" => "lan", "dns6" => "2001:db8:1::53", "mode" => "managed"}

    for data <- [
          @unbound,
          %{@saved | "service" => "kea"},
          %{@saved | "service" => "kea6", "params" => kea6},
          %{@saved | "service" => "radvd", "params" => ra}
        ] do
      name = data["service"]
      pending = p |> from_versions(data) |> event("deploy", %{})

      warning =
        case name do
          "kea" -> "exclusive lab mode"
          "unbound" -> "local DNS answers"
          "kea6" -> "exclusive control of DHCPv6"
          "radvd" -> "default router"
        end

      assert render(pending) =~ warning

      reading = approve(pending, "profile_preview")

      preview = %{
        "service" => name,
        "previous" => "",
        "content" => data["current"],
        "sha256" => @digest
      }

      review = reply(reading, ServicePlan.decode(["profile_preview", name], preview))
      assert render(review) =~ "Deploy profile"
      refute approve(review, "batch_deploy").assigns.working

      response =
        ServicePlan.decode(
          ["profile_deploy", name, @digest],
          %{"service" => name, "sha256" => @digest, "status" => "running"}
        )

      assert render(review |> approve("profile_deploy") |> reply(response)) =~
               "verified the service"

      refute event(from_versions(p, %{data | "deployable" => false}), "deploy", %{}).assigns.review
    end
  end

  test "one approval covers exactly the two changes shown in the joint review", %{panel: p} do
    for name <- ~w(dnsmasq kea), data <- [@unbound, %{@saved | "service" => name}] do
      start = p |> from_versions(data) |> event("batch", %{"dhcp" => name})
      assert render(start) =~ "Compare both profiles"
      refute approve(start, "batch_deploy").assigns.working
      refute approve(start, "profile_preview").assigns.working
      reading = approve(start, "batch_preview")
      decode = &ServicePlan.decode(["batch_preview", "unbound", name], &1)
      checked = reply(reading, decode.(joint(name)))
      assert render(checked) =~ "profile-diff-unbound"
      assert render(checked) =~ "profile-diff-#{name}"
      assert render(checked) =~ "Deploy both services"
      refute approve(checked, "profile_deploy").assigns.working

      refute approve(checked, "batch_deploy", %{"nonce" => start.assigns.gate.nonce}).assigns.working

      deploying = approve(checked, "batch_deploy", %{"dhcp" => "ignored", "sha" => @hash})
      assert deploying.assigns.review == {:batch, name}
      assert render(reply(deploying, :ok)) =~ "Both health checks passed"
      assert render(reply(deploying, {:error, :rolled_back})) =~ "restored the previous"
      assert render(reply(deploying, {:error, :unknown})) =~ "Outcome unknown"

      refute checked
             |> section("leases")
             |> approve("batch_deploy")
             |> Map.fetch!(:assigns)
             |> Map.fetch!(:working)

      unchanged =
        update_in(joint(name), ["profiles", Access.at(1)], &Map.put(&1, "previous", @current))

      read_only = reply(reading, decode.(unchanged))
      assert render(read_only) =~ "Both profiles must change"
      refute approve(read_only, "batch_deploy").assigns.working
      index = if data["service"] == "unbound", do: 0, else: 1
      stale = put_in(joint(name), ["profiles", Access.at(index), "content"], "changed")
      refute reply(reading, decode.(stale)).assigns.history
    end
  end

  test "an IPv6 deployment binds the approved list, order and digest to every saved profile", %{
    panel: p
  } do
    ra = %{
      @saved
      | "service" => "radvd",
        "params" => %{"interface" => "lan", "dns6" => "2001:db8:1::53", "mode" => "managed"}
    }

    for group <- [~w(kea6 radvd), ~w(unbound kea6 radvd)] do
      start = p |> from_versions(ra) |> event("batch", %{"dhcp" => Enum.join(group, ".")})
      assert render(start) =~ "managed or assisted"
      refute approve(start, "batch_deploy").assigns.working
      rows = for name <- group, do: %{"service" => name, "previous" => "", "content" => @current}
      args = ["batch_preview" | group]
      response = %{"sha256" => @digest, "profiles" => rows}

      assert {:error, :unknown} =
               ServicePlan.decode(args, %{response | "profiles" => Enum.reverse(rows)})

      assert {:error, :unknown} = ServicePlan.decode(args, %{response | "profiles" => tl(rows)})
      approved = start |> approve("batch_preview") |> reply(ServicePlan.decode(args, response))
      for name <- group, do: assert(render(approved) =~ "profile-diff-#{name}")
      deploy = approved |> approve("batch_deploy")
      output = %{"services" => group, "sha256" => @digest, "status" => "running"}
      request = ["batch_deploy" | group] ++ [@digest]
      assert {:error, :unknown} = ServicePlan.decode(request, %{output | "sha256" => @hash})

      assert {:error, :unknown} =
               ServicePlan.decode(request, %{output | "services" => Enum.reverse(group)})

      assert render(reply(deploy, ServicePlan.decode(request, output))) =~ "health checks passed"
    end
  end

  test "unknown pairs and unauthorized profiles cannot enter a joint review", %{panel: p} do
    for {data, target} <- [
          {@saved, "kea"},
          {@unbound, "unbound"},
          {@unbound, "custom"},
          {%{@unbound | "deployable" => false}, "kea"}
        ] do
      rejected = p |> from_versions(data) |> event("batch", %{"dhcp" => target})
      refute rejected.assigns.review
      refute approve(rejected, "batch_preview").assigns.working
    end

    input = joint("kea")

    for bad <- [
          joint("dnsmasq"),
          Map.delete(input, "profiles"),
          put_in(input, ["profiles", Access.at(0), "content"], "\0"),
          put_in(input, ["profiles", Access.at(1), "previous"], String.duplicate("x", 16_385)),
          update_in(input, ["profiles"], &Enum.reverse/1),
          Map.put(input, "sha256", "bad")
        ] do
      assert {:error, :unknown} = ServicePlan.decode(~w(batch_preview unbound kea), bad)
    end
  end

  test "activity updates preserve drafts, approvals and independent outage states", %{
    panel: p,
    state: state
  } do
    checked = p |> review() |> approve("profile_plan") |> reply({:ok, @preview})

    event = %{
      "action" => "profile.batch",
      "target" => "unbound.kea",
      "seq" => 15,
      "time" => 1_700_000_000,
      "outcome" => "ok",
      "private" => @secret
    }

    {:ok, events} = ServiceActivity.events([event])
    refute inspect(events) =~ @secret

    next =
      state
      |> Map.put(:events, events)
      |> put_in([:snapshot, :services], [%{name: "kea-dhcp4", status: :running}])

    assert {:ok, updated} = ServicePanel.update(next, checked)
    assert updated.assigns.gate == checked.assigns.gate
    assert updated.assigns.checked == checked.assigns.checked
    assert render(updated) =~ "Unbound + Kea · Joint deployment · Succeeded"
    board = section(updated, "activity")
    html = render(board)
    assert html =~ "2023-11-14 22:13:20 UTC"
    assert html =~ "Kea DHCPv4"
    assert html =~ "Running"
    assert html =~ "Unknown"
    refute html =~ @secret
    refute html =~ "Change password"
    refute approve(board, "audit").assigns.working
    {:ok, outage} = ServicePanel.update(%{next | error: :timeout}, board)
    assert render(outage) =~ "Stale"
    assert render(outage) =~ "Joint deployment"
    {:ok, down} = ServicePanel.update(%{next | events: :unavailable}, board)
    assert render(down) =~ "Event feed unavailable"
    assert render(down) =~ "Running"
    {:ok, demo} = ServicePanel.update(%{next | mode: :demo}, board)
    refute render(demo) =~ "Joint deployment"

    for rows <- [
          [event, event],
          List.duplicate(event, 17),
          [%{event | "time" => -1}],
          [%{event | "target" => "untrusted"}],
          [%{event | "action" => "service.restart"}],
          [%{event | "outcome" => "other"}],
          [%{event | "seq" => 1}, event]
        ] do
      assert {:error, :unavailable} = ServiceActivity.events(rows)
    end
  end

  test "the event frame excludes login and change credentials" do
    opts = [:binary, active: false, packet: 4, ip: {127, 0, 0, 1}]
    {:ok, listener} = :gen_tcp.listen(0, opts)
    {:ok, port} = :inet.port(listener)

    server =
      Task.async(fn ->
        {:ok, peer} = :gen_tcp.accept(listener, 2_000)
        {:ok, packet} = :gen_tcp.recv(peer, 0, 2_000)
        assert [1, "events"] = JSON.decode!(packet)
        row = %{@entry | "action" => "profile.restore"}
        :ok = :gen_tcp.send(peer, JSON.encode!([1, "ok", [row]]))
        :gen_tcp.close(peer)
      end)

    {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, opts, 2_000)

    assert {:ok, [%{action: "Version restore", target: "Kea"} = row]} =
             EditClient.read_events(client)

    refute Map.has_key?(row, :origin)
    :gen_tcp.close(client)
    Task.await(server)
    :gen_tcp.close(listener)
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
          {["leases", "kea"], %{"service" => "kea", "leases" => [], "truncated" => false},
           {:ok, %{rows: [], truncated: false}}},
          {["profile_history", "dnsmasq"], @saved,
           ServicePlan.decode(["profile_history", "dnsmasq"], @saved)},
          {["profile_compare", "dnsmasq", "7"], @comparison,
           ServicePlan.decode(["profile_compare", "dnsmasq", "7"], @comparison)},
          {["profile_restore", "dnsmasq", "7", @digest], %{service: "dnsmasq", sha256: @digest},
           :ok},
          {["profile_preview", "dnsmasq"],
           %{service: "dnsmasq", sha256: @digest, previous: "", content: @current},
           {:ok, %{digest: @digest, previous: "", content: @current, allowed: true}}},
          {["profile_deploy", "dnsmasq", @digest],
           %{service: "dnsmasq", sha256: @digest, status: "running"}, :ok},
          {["profile_deploy", "dnsmasq", @digest],
           %{service: "dnsmasq", sha256: @digest, status: "stopped"}, {:error, :unknown}},
          {["profile_deploy", "dnsmasq", @digest],
           %{service: "dnsmasq", sha256: @hash, status: "running"}, {:error, :unknown}},
          {~w(batch_preview unbound kea), joint("kea"),
           ServicePlan.decode(~w(batch_preview unbound kea), joint("kea"))},
          {["batch_deploy", "unbound", "kea", @digest],
           %{sha256: @digest, services: ["unbound", "kea"], status: "running"}, :ok},
          {["batch_deploy", "unbound", "kea", @digest],
           %{sha256: @digest, services: ["unbound", "dnsmasq"], status: "running"},
           {:error, :unknown}},
          {["batch_deploy", "unbound", "kea", @digest],
           %{sha256: @hash, services: ["unbound", "kea"], status: "running"}, {:error, :unknown}},
          {["pd_overview"], Map.put(@pd, "duid", @secret), {:error, :unknown}},
          {["pd_apply", "drain", @digest], @read_only, {:error, :unknown}},
          {["wan_overview"], Map.put(@wan, "raw", @secret), {:error, :unknown}},
          {["wan_apply", "drain", @digest], @wan, {:error, :unknown}},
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
