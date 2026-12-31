defmodule GaoSenseWeb.NativePanelTest do
  use ExUnit.Case, async: false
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
    previous = Application.get_all_env(:gao_sense_web)
    Application.put_env(:gao_sense_web, :mode, :local)
    Application.put_env(:gao_sense_web, :use_configd, true)

    on_exit(fn ->
      for key <- [:mode, :use_configd, :web_edits],
          do: Application.put_env(:gao_sense_web, key, previous[key])
    end)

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

  test "network XML operations are labeled and cannot run from the console", %{socket: socket} do
    actions =
      for name <-
            ~w(interface.reconfigure interface.vlan.configure interface.route.del interface.routes.configure) do
        %{
          name: name,
          type: "script",
          parameterized: name in ~w(interface.reconfigure interface.route.del),
          native: false,
          support: "local"
        }
      end

    {:ok, socket} =
      NativePanel.update(%{compat: %{@snapshot | actions: actions}, active: true}, socket)

    html = render(socket)
    assert length(String.split(html, "XML on confirm · 60s")) == 5
    refute html =~ "Read interface."

    for action <- actions do
      assert event(socket, "read", %{"name" => action.name}) == socket
    end
  end

  test "topic totals distinguish local change previews from trials and reset across imports", %{
    socket: socket
  } do
    root = %{
      name: "filter.refresh_aliases",
      type: "script_output",
      parameterized: false,
      native: false,
      support: "local"
    }

    trial = %{root | name: "filter.add.table", parameterized: true, type: "script"}
    compat = %{@snapshot | actions: [@native, root, trial]}
    {:ok, socket} = NativePanel.update(%{compat: compat, active: true}, socket)
    one = event(socket, "search", %{"query" => "", "topic" => "filter"})
    assert one.assigns.rows == [root, trial]
    assert {"local", "Local CLI", 2} in one.assigns.filters
    html = render(one)
    assert html =~ "Gateway trial · 60s"
    assert html =~ "Local preview · Separate watchdog operation"
    refute html =~ "Read filter."
    assert event(one, "read", %{"name" => trial.name}) == one
    assert one == event(one, "search", %{"query" => "", "topic" => "invalid"})
    assert event(one, "reset").assigns.topic == ""
    {:ok, updated} = NativePanel.update(%{compat: @snapshot}, one)
    assert updated.assigns.topic == ""
  end

  test "audit offers a completed count and cannot start a live job", %{socket: socket} do
    row = %{@native | name: "firmware.audit", type: "script", parameterized: false}

    {:ok, ready} =
      NativePanel.update(%{compat: %{@snapshot | actions: [row]}, active: true}, socket)

    html = render(ready)
    assert html =~ "Completed audit only"
    assert html =~ "Read firmware.audit"
    refute html =~ "Live read firmware.audit"
  end

  test "Legacy impact reviews are never offered as native reads", %{
    socket: socket
  } do
    rows =
      for name <-
            ~w(openvpn.kill interface.legacy.apply) do
        %{options: opts} = GaoSense.Configd.ActionRegistry.lookup(name)

        %{
          name: name,
          type: opts["type"],
          parameterized: String.contains?(opts["parameters"], "%s"),
          native: false,
          support: "local"
        }
      end

    {:ok, socket} =
      NativePanel.update(%{compat: %{@snapshot | actions: rows}, active: true}, socket)

    html = render(socket)
    assert html =~ "Local preview"

    for row <- rows do
      refute html =~ "Read #{row.name}"
      assert event(socket, "read", %{"name" => row.name}) == socket
    end
  end

  test "published reports show their group and freshness separately from local cache reads", %{
    socket: socket
  } do
    for {name, label} <- [
          {"interface.portprobe", "Offline import · probe · 5 min"},
          {"interface.traceroute", "Offline import · trace · 5 min"},
          {"firmware.feed", "Offline import · feed · 30 min"},
          {"system.ha.services_cached", "Offline import · ha · 5 s"},
          {"filter.diag.state_size", "Published · pf · 30 s"},
          {"interface.gateways.list", "Published · policy · 5 min"},
          {"filter.list.legacy_rules", "Published · policy · 5 min"},
          {"unbound.stats", "Published · unbound · 30 s"},
          {"filter.diag.top", "Published · states · 30 s"},
          {"system.diag.log", "Published · events · 30 s"},
          {"unbound.qstats.query", "Published · queries · 30 s"},
          {"wireguard.show", "Published · wireguard · 30 s"},
          {"ipsec.list.status", "Published · ipsec · 30 s"},
          {"monit.fetch", "Published · monitor · 30 s"},
          {"auth.list.groups", "Published · membership · 30 s"},
          {"interface.capture.view", "Operator only · capture · 30 s"},
          {"dns.query", "Operator only · dns · 30 s"},
          {"unbound.domain.test", "Operator only · dnsbl · 30 s"},
          {"firmware.check", "Local firmware cache"}
        ] do
      %{options: opts} = GaoSense.Configd.ActionRegistry.lookup(name)

      row = %{
        @native
        | name: name,
          type: opts["type"],
          parameterized: String.contains?(opts["parameters"], "%s")
      }

      {:ok, ready} =
        NativePanel.update(%{compat: %{@snapshot | actions: [row]}, active: true}, socket)

      assert render(ready) =~ label
      assert render(ready) =~ "Read #{name}"
      waiting = event(ready, "read", %{"name" => name, "args" => ["ignored"]})
      ref = waiting.assigns.pending.ref

      for {origin, caption} <- [{"operator", "Operator export"}, {"sampler", "Gateway sampler"}],
          name != "firmware.check" do
        sample = %{value: [], sampled_at: @snapshot.imported_at, origin: origin}
        {:noreply, done} = NativePanel.handle_async({:read, ref}, {:ok, {:ok, sample}}, waiting)
        assert render(done) =~ caption
      end

      {:noreply, failed} =
        NativePanel.handle_async({:read, ref}, {:ok, {:error, :unavailable}}, waiting)

      assert render(failed) =~
               if(name == "firmware.check", do: "cache unavailable", else: "publish a fresh")
    end
  end

  test "live approvals bind one visible report to a one-use nonce and discard stale replies", %{
    socket: socket
  } do
    name = "filter.diag.info"
    %{options: opts} = GaoSense.Configd.ActionRegistry.lookup(name)

    row = %{
      @native
      | name: name,
        type: opts["type"],
        parameterized: String.contains?(opts["parameters"], "%s")
    }

    compat = %{@snapshot | actions: [row, @native]}
    Application.put_env(:gao_sense_web, :web_edits, false)
    {:ok, ready} = NativePanel.update(%{compat: compat, active: true}, socket)
    refute render(ready) =~ "Live read"
    assert event(ready, "live", %{"name" => name}) == ready
    Application.put_env(:gao_sense_web, :web_edits, true)
    {:ok, ready} = NativePanel.update(%{compat: compat, active: true}, ready)
    assert render(ready) =~ "Live read #{name}"
    assert event(ready, "live", %{"name" => @native.name}) == ready
    assert event(ready, "live", %{"name" => "unbound.stats"}) == ready
    reviewing = event(ready, "live", %{"name" => name})
    assert render(reviewing) =~ "Read now"

    params = %{
      "decision" => "report_live",
      "nonce" => reviewing.assigns.gate.nonce,
      "_operator_password" => "invalid"
    }

    assert event(reviewing, "approve", %{params | "nonce" => "expired"}) == reviewing
    rejected = event(reviewing, "approve", params)
    assert is_nil(rejected.assigns.gate)
    assert event(rejected, "approve", params) == rejected
    assert is_nil(event(reviewing, "next").assigns.gate)
    refute inspect(rejected.assigns) =~ "_operator_password"

    args = ["report_live", name]

    reply = %{
      "name" => name,
      "origin" => "live",
      "value" => %{"states" => 12},
      "sampled_at" => System.system_time(:millisecond)
    }

    assert {:ok, %{origin: "live"}} = GaoSenseWeb.EditClient.live_report(args, reply)

    for bad <- [
          %{reply | "origin" => "operator"},
          %{reply | "sampled_at" => 0},
          %{reply | "name" => "unbound.stats"}
        ] do
      assert {:error, :unknown} = GaoSenseWeb.EditClient.live_report(args, bad)
    end
  end

  test "bounded sample progress is tied to a visible action and cannot replace a later read", %{
    socket: socket
  } do
    for name <- ["system.cpu.stream", "interface.stream.traffic"] do
      row = %{@native | name: name, type: "stream_output", parameterized: true}

      {:ok, ready} =
        NativePanel.update(%{compat: %{@snapshot | actions: [row]}, active: true}, socket)

      assert render(ready) =~ "5 samples"
      pending = event(ready, "read", %{"name" => name, "count" => 999})
      ref = pending.assigns.pending.ref
      sample = %{value: %{"total" => 17}, sampled_at: ~U[2026-12-26 10:01:00Z]}
      update = %{stream: {ref, 1, sample}}
      {:ok, progress} = NativePanel.update(update, pending)
      assert render(progress) =~ "1 of 5 samples"
      assert progress.assigns.result.body =~ "17"
      clear = event(progress, "clear-result")
      assert {:ok, ^clear} = NativePanel.update(update, clear)
      renewed = event(clear, "read", %{"name" => name})
      assert {:ok, ^renewed} = NativePanel.update(update, renewed)
    end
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

  test "the read console distinguishes native tables from WAN transaction prerequisites", %{
    socket: socket
  } do
    rows =
      for name <-
            ~w(interface.routes.list interface.list.arp plugins.configure.dns plugins.configure.dhcp interface.loopback.configure) do
        %{options: opts, mode: mode} = GaoSense.Configd.ActionRegistry.lookup(name)

        row = %{
          name: name,
          type: opts["type"],
          parameterized: String.contains?(opts["parameters"], "%s"),
          native: mode == :native
        }

        if mode == :native, do: row, else: Map.put(row, :support, "local")
      end

    {:ok, socket} =
      NativePanel.update(
        %{compat: %{@snapshot | actions: rows}, active: true, error: nil},
        socket
      )

    html = render(socket)
    assert html =~ "Read interface.routes.list"
    assert html =~ "Read interface.list.arp"
    assert length(Regex.scan(~r/Separate watchdog operation/, html)) == 3

    for row <- Enum.drop(rows, 2),
        do: assert(event(socket, "read", %{"name" => row.name}) == socket)
  end

  test "the read console only exposes template inventory", %{socket: socket} do
    rows =
      for name <- ~w(template.list template.reload template.cleanup) do
        %{mode: mode} = GaoSense.Configd.ActionRegistry.lookup(name)

        %{
          name: name,
          native: mode == :native,
          type: "inline",
          parameterized: name != "template.list",
          support: Atom.to_string(mode)
        }
      end

    {:ok, ready} =
      NativePanel.update(%{compat: %{@snapshot | actions: rows}, active: true}, socket)

    assert render(ready) =~ "Read template.list"

    for row <- tl(rows) do
      refute render(ready) =~ "Read #{row.name}"
      assert event(ready, "read", %{"name" => row.name}) == ready
    end
  end

  test "support filters separate native, partial, CLI and reference actions", %{socket: socket} do
    top = %{
      name: "interface.show.top",
      type: "script_output",
      parameterized: true,
      native: true
    }

    local = %{
      name: "monit.stop",
      type: "script",
      parameterized: false,
      native: false,
      support: "local"
    }

    template =
      %{top | name: "template.reload", type: "inline", native: false}
      |> Map.put(:support, "partial")

    reference = hd(@catalog)
    compat = %{@snapshot | actions: [@native, top, local, reference, template]}
    {:ok, socket} = NativePanel.update(%{compat: compat, active: true, error: nil}, socket)

    assert socket.assigns.filters == [
             {"all", "All", 5},
             {"native", "Native", 2},
             {"partial", "Partial", 1},
             {"local", "Local CLI", 1},
             {"catalog", "Catalog only", 1}
           ]

    assert event(socket, "scope", %{"scope" => "partial"}).assigns.rows == [template]
    assert event(socket, "scope", %{"scope" => "local"}).assigns.rows == [local]
    assert event(socket, "scope", %{"scope" => "catalog"}).assigns.rows == [reference]
    html = render(socket)
    assert html =~ "Read interface.show.top"
    assert html =~ "Top hosts · 5 min"
    assert html =~ "Host rates · 30 s"
    assert event(socket, "top-recent", %{"name" => @native.name}) == socket
    assert event(socket, "top-recent", %{"name" => top.name}).assigns.pending.name == top.name
    assert event(socket, "top-hosts", %{"name" => @native.name}) == socket

    assert event(socket, "top-hosts", %{"name" => top.name}).assigns.pending.name ==
             top.name

    assert html =~ "Read system.show.mbuf"

    for name <- [local.name, reference.name, template.name, "unknown"] do
      refute html =~ "Read #{name}"
      assert event(socket, "read", %{"name" => name}) == socket
    end

    assert event(socket, "read", %{"name" => top.name}).assigns.pending.name == top.name
  end

  test "reads require a healthy active Configd view and a visible action", %{socket: socket} do
    request = %{"name" => @native.name}
    assert event(socket, "read", request) == socket

    for {active, error} <- [{false, nil}, {true, :unavailable}] do
      {:ok, disabled} =
        NativePanel.update(%{compat: @snapshot, active: active, error: error}, socket)

      assert event(disabled, "read", request) == disabled
    end

    {:ok, ready} = NativePanel.update(%{compat: @snapshot, active: true, error: nil}, socket)
    next_page = event(ready, "next")
    assert event(next_page, "read", request) == next_page
    pending = event(ready, "read", request)
    assert pending.assigns.pending.name == @native.name
    assert event(pending, "read", request) == pending
    assert render(pending) =~ "Reading…"
    Application.put_env(:gao_sense_web, :use_configd, false)
    assert event(ready, "read", request) == ready
  end

  test "discard late results after navigation, clear, new import or failure", %{socket: socket} do
    {:ok, ready} = NativePanel.update(%{compat: @snapshot, active: true}, socket)
    pending = event(ready, "read", %{"name" => @native.name})
    ref = pending.assigns.pending.ref
    assert {:ok, ^pending} = NativePanel.update(%{compat: @snapshot, active: true}, pending)

    {:ok, offline} =
      NativePanel.update(%{compat: @snapshot, active: true, error: :unavailable}, pending)

    {:ok, replaced} =
      NativePanel.update(
        %{compat: %{@snapshot | imported_at: ~U[2026-12-26 10:00:00Z]}, active: true},
        pending
      )

    late = {:ok, {:ok, %{value: "outdated", sampled_at: @snapshot.imported_at}}}

    for state <- [offline, replaced, event(pending, "next"), event(pending, "clear-result")] do
      assert is_nil(state.assigns.pending)
      assert {:noreply, ^state} = NativePanel.handle_async({:read, ref}, late, state)
    end

    again = event(event(pending, "clear-result"), "read", %{"name" => @native.name})
    assert {:noreply, ^again} = NativePanel.handle_async({:read, ref}, late, again)
  end

  test "result previews bound UTF-8 text, escape it, clear it and hide raw errors", %{
    socket: socket
  } do
    {:ok, ready} = NativePanel.update(%{compat: @snapshot, active: true}, socket)
    pending = event(ready, "read", %{"name" => @native.name})
    ref = pending.assigns.pending.ref
    value = "<tag>" <> String.duplicate("界", 4000)
    reply = {:ok, {:ok, %{value: value, sampled_at: @snapshot.imported_at}}}
    {:noreply, done} = NativePanel.handle_async({:read, ref}, reply, pending)
    assert byte_size(done.assigns.result.body) <= 8192
    assert String.valid?(done.assigns.result.body)
    assert render(done) =~ "&lt;tag&gt;"
    assert render(done) =~ "Showing the first 8 KiB"
    assert render(done) =~ "Sampled 2026-12-26 09:00:00 UTC"
    assert is_nil(event(done, "clear-result").assigns.result)
    {:noreply, failed} = NativePanel.handle_async({:read, ref}, {:exit, "private data"}, pending)
    assert render(failed) =~ "Could not read this action."
    refute render(failed) =~ "private data"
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
