defmodule GaoSense.Configd.DelegatedPrefixesTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ChangeAudit,
    DelegatedPrefixes,
    DelegatedRoutes,
    EditControl,
    Gateway,
    PrivateFiles,
    ServiceProfile
  }

  @moduletag :tmp_dir
  @xml """
  <opnsense><interfaces><lan><if>em0</if><enable>1</enable>
  <ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>
  <ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces></opnsense>
  """
  @draft %{
    "interface" => "lan",
    "lease" => "3600",
    "dhcp6" => [
      %{"start" => "2001:db8:1::100", "end" => "2001:db8:1::1ff", "dns" => "2001:db8:1::53"}
    ],
    "delegation" => [%{"prefix" => "2001:db8:7::", "length" => "56", "size" => "64"}]
  }
  @now 1_798_000_000
  @via "2001:db8:1::2"
  @duid "00:03:00:01:02:00:00:01:02:03"
  @pin %{"duid" => @duid, "iaid" => 17, "via" => @via}
  @cfg %{"version" => 1, "device" => "em0", "routers" => [@pin]}
  @prefix "2001:db8:7:2::/64"
  @lease %{
    "type" => "IA_PD",
    "ip-address" => "2001:db8:7:2::",
    "prefix-len" => 64,
    "subnet-id" => 1,
    "state" => 0,
    "cltt" => @now,
    "valid-lft" => 3600,
    "duid" => @duid,
    "iaid" => 17
  }
  @desired %{"prefix" => @prefix, "via" => @via, "device" => "em0", "expires" => @now + 3600}
  @initial %{@desired | "expires" => @now + 180}

  defp leases(rows), do: JSON.encode!(%{"result" => 0, "arguments" => %{"leases" => rows}})

  defp plan(ctx, pins, rows),
    do: DelegatedPrefixes.plan(JSON.encode!(pins), ctx.profile, fn _ -> leases(rows) end, @now)

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    {:ok, %{content: active}} = ServiceProfile.render("kea6", JSON.encode!(@draft), @xml)

    fixture =
      start_supervised!(
        {Agent, fn -> %{now: @now, leases: [@lease], routes: [], commands: [], fault: nil} end}
      )

    run = fn path, args -> Agent.get_and_update(fixture, &command(&1, path, args)) end
    config = Path.join(dir, "bindings.json")
    :ok = PrivateFiles.replace(config, JSON.encode!(@cfg))

    store = %{
      file: Path.join(dir, "journal"),
      config: config,
      uid: File.stat!(dir).uid,
      audit: nil,
      clock: fn -> Agent.get(fixture, & &1.now) end,
      run: run,
      active: fn -> {:ok, active} end,
      leases: fn _ -> leases(Agent.get(fixture, & &1.leases)) end
    }

    %{store: store, env: fixture, profile: active}
  end

  defp row(prefix, next, flags),
    do: %{
      "destination" => prefix,
      "gateway" => next,
      "flags" => flags,
      "mtu" => 1500,
      "weight" => 1,
      "interface-name" => "em0"
    }

  defp command(s, "/sbin/ifconfig", ~w(-f inet:cidr -a)) do
    nic = """
    em0: flags=8843<UP,BROADCAST> metric 0 mtu 1500
    \tether 02:01:02:03:04:05
    \tinet 192.0.2.1/24 broadcast 192.0.2.255
    \tinet6 fe80::1%em0 prefixlen 64 scopeid 0x2
    \tinet6 2001:db8:1::1 prefixlen 64
    """

    {{:ok, nic}, s}
  end

  defp command(s, "/usr/bin/netstat", ~w(-rWn -f inet6 --libxo json)) do
    entries =
      for r <- s.routes do
        if r["expire-time"], do: Map.update!(r, "expire-time", &(&1 - s.now)), else: r
      end

    family = %{
      "address-family" => "Internet6",
      "rt-entry" => [row("2001:db8:1::/64", "link#2", "U") | entries]
    }

    result =
      JSON.encode!(%{
        "statistics" => %{"route-information" => %{"route-table" => %{"rt-family" => [family]}}}
      })

    {{:ok, result}, s}
  end

  defp command(s, "/sbin/route", ["-n", verb, "-inet6", dest, via | rest]) do
    left = Enum.reject(s.routes, &(&1["destination"] == dest))

    routes =
      case {verb, rest} do
        {"delete", []} ->
          left

        {op, ["-proto2", "-expire", ttl]} when op in ~w(add change) ->
          [Map.put(row(dest, via, "UGS2"), "expire-time", String.to_integer(ttl)) | left]
      end

    response = if s.fault, do: {:error, :unavailable}, else: {:ok, ""}

    {response,
     %{
       s
       | routes: if(s.fault == :no_write, do: s.routes, else: routes),
         commands: [verb | s.commands]
     }}
  end

  test "only live bound IA_PD assignments leave the planner", ctx do
    assert {:ok, [@desired]} = plan(ctx, @cfg, [@lease, %{"type" => "IA_NA"}])

    assert {:ok, []} =
             DelegatedPrefixes.plan(
               JSON.encode!(@cfg),
               ctx.profile,
               fn _ -> ~s({"result":3}) end,
               @now
             )

    assert {:error, :unavailable} =
             DelegatedPrefixes.plan(
               JSON.encode!(@cfg),
               ctx.profile,
               fn _ -> ~s({"result":3,"arguments":{"leases":[{}]}}) end,
               @now
             )

    for attrs <- [
          %{"iaid" => 99},
          %{"state" => 1},
          %{"state" => 2},
          %{"valid-lft" => 0},
          %{"cltt" => @now - 3600},
          %{"subnet-id" => 2}
        ] do
      assert {:ok, []} = plan(ctx, @cfg, [Map.merge(@lease, attrs)])
    end
  end

  test "each router is queried once, even when multiple IAIDs are pinned", ctx do
    cfg = %{@cfg | "routers" => [@pin, %{@pin | "iaid" => 18}]}

    query = fn duid ->
      send(self(), {:lookup, duid})
      leases([@lease])
    end

    assert {:ok, [@desired]} = DelegatedPrefixes.plan(JSON.encode!(cfg), ctx.profile, query, @now)
    assert_received {:lookup, @duid}
    refute_received {:lookup, _}

    assert {:error, :unavailable} =
             DelegatedPrefixes.plan(
               JSON.encode!(cfg),
               ctx.profile,
               fn _ -> String.duplicate(" ", 131_073) end,
               @now
             )
  end

  test "reject shifted prefixes, unknown shapes, duplicate grants and future clocks", ctx do
    for attrs <- [
          %{"ip-address" => "2001:db8:8::"},
          %{"ip-address" => "2001:db8:7::1"},
          %{"prefix-len" => 63},
          %{"cltt" => @now + 1},
          %{"type" => "other"},
          %{"valid-lft" => 4_294_967_295}
        ] do
      assert {:error, _} = plan(ctx, @cfg, [Map.merge(@lease, attrs)])
    end

    assert {:error, _} = plan(ctx, @cfg, [@lease, @lease])

    assert {:error, _} =
             DelegatedPrefixes.plan(
               JSON.encode!(@cfg),
               ctx.profile,
               fn _ -> ~s({"result":1}) end,
               @now
             )

    assert {:error, _} =
             DelegatedPrefixes.plan(
               ~s({"version":1,"version":1}),
               ctx.profile,
               fn _ -> leases([]) end,
               @now
             )
  end

  test "a pin cannot supply a command, dynamic-pool address, different NIC or another link",
       ctx do
    for via <- [
          "2001:db8:1::100",
          "2001:db8:1::1ff",
          "2001:db8:2::1",
          "fe80::1%em0",
          "-iface",
          "::"
        ] do
      assert {:error, _} = plan(ctx, %{@cfg | "routers" => [%{@pin | "via" => via}]}, [@lease])
    end

    assert {:error, _} = plan(ctx, %{@cfg | "device" => "em1"}, [@lease])
    assert {:error, _} = plan(ctx, %{@cfg | "routers" => [@pin, @pin]}, [@lease])
    assert {:error, _} = plan(ctx, Map.put(@cfg, "command", "ignored"), [@lease])
  end

  test "a renewal, changed next hop and release change only the recorded kernel row", ctx do
    s = ctx.store
    assert {:ok, %{changes: 1, routes: [@initial]}} = DelegatedPrefixes.run(s, :refresh)
    refute File.read!(s.file) =~ @duid
    assert {:ok, %{changes: 0}} = DelegatedPrefixes.run(s, :refresh)
    Agent.update(ctx.env, &%{&1 | now: @now + 100})
    assert {:ok, %{changes: 1, routes: [%{"expires" => t}]}} = DelegatedPrefixes.run(s, :refresh)
    assert t == @now + 280

    :ok =
      PrivateFiles.replace(
        s.config,
        JSON.encode!(%{@cfg | "routers" => [%{@pin | "via" => "2001:db8:1::3"}]})
      )

    assert {:ok, %{changes: 2, routes: [%{"via" => "2001:db8:1::3"}]}} =
             DelegatedPrefixes.run(s, :refresh)

    Agent.update(ctx.env, &%{&1 | leases: []})
    assert {:ok, %{changes: 1, routes: []}} = DelegatedPrefixes.run(s, :refresh)
    assert ~w(delete add delete change add) == Agent.get(ctx.env, & &1.commands)
  end

  test "unavailable source, unsafe files and changed policy do not extend a route", ctx do
    s = ctx.store
    assert {:ok, _} = DelegatedPrefixes.run(s, :refresh)

    assert {:error, _} =
             DelegatedPrefixes.run(%{s | active: fn -> {:error, :unavailable} end}, :refresh)

    assert {:error, _} =
             DelegatedPrefixes.run(%{s | leases: fn _ -> throw(:unavailable) end}, :refresh)

    swap = fn _ ->
      File.write!(s.config, "{}")
      leases([@lease])
    end

    assert {:error, _} = DelegatedPrefixes.run(%{s | leases: swap}, :refresh)
    File.chmod!(Path.dirname(s.config), 0o770)
    assert {:error, :storage} = DelegatedPrefixes.run(s, :refresh)
    File.chmod!(Path.dirname(s.config), 0o700)
    File.chmod!(s.config, 0o644)
    assert {:error, :storage} = DelegatedPrefixes.run(s, :refresh)
    assert ["add"] == Agent.get(ctx.env, & &1.commands)
    File.rm!(s.config)
    assert {:ok, %{status: :disabled, changes: 1}} = DelegatedPrefixes.run(s, :refresh)
    assert [] == Agent.get(ctx.env, & &1.routes)
  end

  test "an inconsistent Kea response or changed profile cannot withdraw a live route", ctx do
    s = ctx.store
    assert {:ok, %{changes: 1}} = DelegatedPrefixes.run(s, :refresh)

    for data <- [
          leases([%{@lease | "duid" => "00:01:02:03"}]),
          leases([Map.delete(@lease, "iaid")]),
          leases([%{@lease | "state" => -1}]),
          ~s({"result":0,"arguments":{"leases":[],"leases":[]}}),
          ~s({"result":3,"arguments":{"leases":null}}),
          ~s({"result":0)
        ] do
      assert {:error, _} = DelegatedPrefixes.run(%{s | leases: fn _ -> data end}, :refresh)
    end

    lookup = fn _ ->
      send(self(), :changed)
      leases([])
    end

    active = fn ->
      receive do
        :changed -> {:ok, "changed"}
      after
        0 -> {:ok, ctx.profile}
      end
    end

    assert {:error, :unavailable} =
             DelegatedPrefixes.run(%{s | active: active, leases: lookup}, :refresh)

    assert ["add"] == Agent.get(ctx.env, & &1.commands)
    assert {:ok, %{changes: 0, routes: [@initial]}} = DelegatedPrefixes.run(s, :refresh)
  end

  test "a shortened lease is capped immediately and withdrawn at the guard interval", ctx do
    s = ctx.store
    assert {:ok, %{changes: 1}} = DelegatedPrefixes.run(s, :refresh)
    Agent.update(ctx.env, &%{&1 | leases: [%{@lease | "valid-lft" => 40}]})

    assert {:ok, %{changes: 1, routes: [%{"expires" => end_time}]}} =
             DelegatedPrefixes.run(s, :refresh)

    assert end_time == @now + 40
    Agent.update(ctx.env, &%{&1 | now: @now + 35})
    assert {:ok, %{changes: 1, routes: []}} = DelegatedPrefixes.run(s, :refresh)
    assert {:ok, %{changes: 0, routes: []}} = DelegatedPrefixes.run(s, :refresh)
    assert ~w(delete change add) == Agent.get(ctx.env, & &1.commands)
  end

  test "unknown ownership, foreign replacements, overlap and multipath block writes", ctx do
    s = ctx.store
    own = Map.put(row(@prefix, @via, "UGS2"), "expire-time", @now + 180)

    for routes <- [[row(@prefix, @via, "UGS")], [own], [row("2001:db8:7::/56", @via, "UGS")]] do
      Agent.update(ctx.env, &%{&1 | routes: routes})
      assert {:error, :pd_conflict} = DelegatedRoutes.sync(s, [@desired])
    end

    Agent.update(ctx.env, &%{&1 | routes: []})
    assert {:ok, _} = DelegatedRoutes.sync(s, [@desired])

    for routes <- [
          [row(@prefix, @via, "UGS")],
          [own, own],
          [Map.put(own, "nhg-kidx", 1)],
          [Map.put(own, "expire-time", @now + 900)],
          [Map.put(own, "interface-name", "em3")]
        ] do
      Agent.update(ctx.env, &%{&1 | routes: routes})
      assert {:error, :pd_conflict} = DelegatedRoutes.sync(s, [])
    end

    assert ["add"] == Agent.get(ctx.env, & &1.commands)
  end

  test "recover after intent with and without the route reaching the kernel", ctx do
    s = ctx.store
    Agent.update(ctx.env, &%{&1 | fault: :no_write})
    assert {:error, :unconfirmed} = DelegatedRoutes.sync(s, [@desired])
    Agent.update(ctx.env, &%{&1 | fault: :lost_ack})
    assert {:ok, %{changes: 1}} = DelegatedRoutes.sync(s, [@desired])
    assert {:ok, %{changes: 0}} = DelegatedRoutes.sync(s, [@desired])
    Agent.update(ctx.env, &%{&1 | routes: [], now: @now + 200})
    assert {:ok, %{changes: 0, routes: []}} = DelegatedRoutes.sync(s, [])
    :ok = PrivateFiles.replace(s.file, ~s([1,[{"prefix":"default"}]]))
    assert {:error, :pd_conflict} = DelegatedRoutes.sync(s, [@desired])
    assert ~w(add add) == Agent.get(ctx.env, & &1.commands)
  end

  test "a renewal intent recognizes either lifetime but rejects unrelated candidates", ctx do
    s = ctx.store
    assert {:ok, _} = DelegatedRoutes.sync(s, [@desired])
    newer = %{@initial | "expires" => @now + 240}
    :ok = PrivateFiles.replace(s.file, JSON.encode!([1, [newer, @initial]]))
    assert {:ok, %{changes: 0, routes: [@initial]}} = DelegatedRoutes.sync(s, [@desired])

    for rows <- [
          [@initial, @initial],
          [@initial, newer, @initial],
          [%{newer | "via" => "2001:db8:1::3"}, @initial]
        ] do
      :ok = PrivateFiles.replace(s.file, JSON.encode!([1, rows]))
      assert {:error, :pd_conflict} = DelegatedRoutes.sync(s, [])
    end

    assert ["add"] == Agent.get(ctx.env, & &1.commands)
  end

  test "gateway serializes PD and honors pause, busy, resume and graceful drain", ctx do
    path = Path.join(ctx.tmp_dir, "gateway")
    pid = start_supervised!({Gateway, path: path, pd: ctx.store})
    assert {:error, _} = Gateway.request(pid, ["pd_refresh"], :web)
    send(pid, :pd_tick)
    assert {:ok, %{status: :enabled, routes: [@initial]}} = Gateway.request(pid, ["pd_status"])
    assert {:ok, %{status: :paused}} = Gateway.request(pid, ["pd_drain"])
    send(pid, :pd_tick)
    assert {:ok, %{status: :paused}} = Gateway.request(pid, ["pd_status"])
    File.chmod!(ctx.store.config, 0o644)
    assert {:error, :storage} = Gateway.request(pid, ["pd_refresh"])
    File.chmod!(ctx.store.config, 0o600)
    send(pid, :pd_tick)
    assert {:ok, %{status: :error, reason: :storage}} = Gateway.request(pid, ["pd_status"])
    assert [] == Agent.get(ctx.env, & &1.routes)
    :sys.replace_state(pid, &put_in(&1, [:record, :pending], %{}))
    assert {:error, :busy} = Gateway.request(pid, ["pd_refresh"])
    :sys.replace_state(pid, &put_in(&1, [:record, :pending], nil))
    assert {:ok, %{status: :enabled}} = Gateway.request(pid, ["pd_refresh"])
    assert {:ok, :draining} = Gateway.request(pid, ["drain"])
    assert {:error, :draining} = Gateway.request(pid, ["pd_refresh"])
    assert [] == Agent.get(ctx.env, & &1.routes)
  end

  defp reviewer(ctx) do
    dir = ctx.tmp_dir
    audit = %{uid: ctx.store.uid, dir: Path.join(dir, "audit")}
    path = Path.join(dir, "gateway")
    pd = %{ctx.store | audit: audit}
    pid = start_supervised!({Gateway, path: path, pd: pd, audit: audit})
    {pid, Path.join(dir, "enable-pd-web"), audit}
  end

  defp report(pid) do
    assert {:ok, status} = Gateway.request(pid, ["pd_overview"], :web)
    status
  end

  defp apply_review(pid, report, verb \\ "refresh"),
    do: Gateway.request(pid, ["pd_apply", verb, report.sha256], :web)

  test "the operator reviews only the selected downstream routes and can drain without deleting leases",
       ctx do
    {pid, grant, audit} = reviewer(ctx)
    refute report(pid).controls
    :ok = PrivateFiles.replace(grant, "pd-web-v1\n")
    view = report(pid)
    assert %{controls: true, leases: [@desired], routes: []} = view
    refute JSON.encode!(view) =~ @duid
    refute JSON.encode!(view) =~ "iaid"
    refute File.exists?(ctx.store.file)
    assert [] == Agent.get(ctx.env, & &1.commands)

    assert {:ok, %{status: :enabled, changes: 1, routes: [@initial], controls: false}} =
             apply_review(pid, view)

    assert {:error, :stale_preview} = apply_review(pid, view, "drain")
    assert %{routes: [@initial], leases: [@desired]} = view = report(pid)
    assert {:ok, %{status: :paused, changes: 1, routes: []}} = apply_review(pid, view, "drain")
    send(pid, :pd_tick)
    assert {:ok, %{status: :paused}} = Gateway.request(pid, ["pd_status"])
    assert [%{"type" => "IA_PD"}] = Agent.get(ctx.env, & &1.leases)
    assert {:ok, %{status: :enabled}} = apply_review(pid, report(pid))
    assert ~w(add delete add) == Agent.get(ctx.env, & &1.commands)

    assert {:ok, rows} = ChangeAudit.list(audit)

    assert ~w(pd.refresh pd.drain pd.refresh) ==
             for(%{"origin" => "web", "outcome" => "ok", "action" => op} <- rows, do: op)

    refute JSON.encode!(rows) =~ @duid
  end

  test "control requires a fresh private grant, unchanged lease plan and verified kernel ownership",
       ctx do
    {pid, grant, _} = reviewer(ctx)
    :ok = PrivateFiles.replace(Path.join(ctx.tmp_dir, "enable-wan-web"), "wan-web-v1\n")
    refute report(pid).controls
    :ok = PrivateFiles.replace(grant, "wan-web-v1\n")
    refute report(pid).controls
    :ok = PrivateFiles.replace(grant, "pd-web-v1\n")
    File.chmod!(grant, 0o640)
    refute report(pid).controls
    File.chmod!(grant, 0o600)
    File.ln!(grant, grant <> ".other")
    refute report(pid).controls
    File.rm!(grant <> ".other")
    first = report(pid)
    second = report(pid)
    assert {:error, :stale_preview} = apply_review(pid, first)
    assert {:error, :stale_preview} = apply_review(pid, second)
    view = report(pid)

    :sys.replace_state(pid, fn s ->
      put_in(s.pd_review, put_elem(s.pd_review, 1, System.monotonic_time(:millisecond)))
    end)

    assert {:error, :stale_preview} = apply_review(pid, view)
    view = report(pid)
    Agent.update(ctx.env, &%{&1 | leases: [%{@lease | "valid-lft" => 30}]})
    assert {:error, :stale_preview} = apply_review(pid, view)
    view = report(pid)
    :ok = PrivateFiles.replace(ctx.store.config, JSON.encode!(@cfg) <> "\n")
    assert {:error, :stale_preview} = apply_review(pid, view)
    view = report(pid)
    File.rm!(grant)
    assert {:error, :stale_preview} = apply_review(pid, view)
    assert [] == Agent.get(ctx.env, & &1.commands)
    :ok = PrivateFiles.replace(grant, "pd-web-v1\n")
    assert {:ok, _} = Gateway.request(pid, ["pd_refresh"])
    view = report(pid)
    assert view.controls
    Agent.update(ctx.env, &%{&1 | routes: [row(@prefix, @via, "UGS")]})
    assert {:error, :stale_preview} = apply_review(pid, view, "drain")
    refute report(pid).controls
    assert ["add"] == Agent.get(ctx.env, & &1.commands)
  end

  test "a revoked Web grant between lease lookup and route add blocks the write", ctx do
    run = ctx.store.run
    path = Path.join(ctx.tmp_dir, "enable-pd-web")

    probe = fn command, args ->
      if command == "/sbin/ifconfig", do: File.rm!(path)
      run.(command, args)
    end

    {pid, grant, _} = reviewer(put_in(ctx.store.run, probe))
    :ok = PrivateFiles.replace(grant, "pd-web-v1\n")
    assert {:error, :unconfirmed} = apply_review(pid, report(pid))
    assert [] == Agent.get(ctx.env, & &1.commands)
    assert {[], []} == DelegatedRoutes.snapshot(ctx.store)
  end

  test "a changed route journal during revalidation cannot silently pause renewal", ctx do
    probe = fn command, args ->
      result = ctx.store.run.(command, args)

      if command == "/usr/bin/netstat" and Agent.get(ctx.env, & &1.fault) == :journal do
        :ok = PrivateFiles.replace(ctx.store.file, JSON.encode!([1, []]))
      end

      result
    end

    {pid, grant, _} = reviewer(put_in(ctx.store.run, probe))
    :ok = PrivateFiles.replace(grant, "pd-web-v1\n")
    assert {:ok, _} = Gateway.request(pid, ["pd_refresh"])
    view = report(pid)
    assert view.controls and view.routes == [@initial]
    Agent.update(ctx.env, &%{&1 | fault: :journal})
    assert {:error, :stale_preview} = apply_review(pid, view, "drain")
    assert {:ok, %{status: :enabled}} = Gateway.request(pid, ["pd_status"])
    refute :sys.get_state(pid).pd_paused
    assert ["add"] == Agent.get(ctx.env, & &1.commands)
  end

  test "route controls are unavailable during recovery, pending trials or without authentication",
       ctx do
    {pid, grant, _} = reviewer(ctx)
    :ok = PrivateFiles.replace(grant, "pd-web-v1\n")

    call = fn password, args ->
      [1, code, result] =
        EditControl.handle(
          JSON.encode!([1, password, args]),
          &(&1 == "change"),
          &Gateway.request(pid, &1, :web),
          fn _ -> flunk() end
        )
        |> JSON.decode!()

      {code, result}
    end

    assert {"error", "denied"} = call.("login", ["pd_overview"])
    assert {"ok", %{"controls" => true, "sha256" => sha}} = call.("change", ["pd_overview"])
    assert {"error", "denied"} = call.("login", ["pd_apply", "refresh", sha])

    for args <- [
          ["pd_status"],
          ["pd_refresh"],
          ["pd_drain"],
          ["pd_overview", "other"],
          ["pd_apply", "add", sha],
          ["pd_apply", "refresh", sha, @prefix],
          ["pd_apply", "drain", String.duplicate("G", 64)]
        ] do
      assert {"error", "invalid_request"} = call.("change", args)
    end

    :sys.replace_state(pid, &put_in(&1, [:record, :pending], %{}))
    assert {"error", "stale_preview"} = call.("change", ["pd_apply", "refresh", sha])
    refute report(pid).controls
    :sys.replace_state(pid, &%{put_in(&1, [:record, :pending], nil) | wan_recovery: true})
    refute report(pid).controls
    assert [] == Agent.get(ctx.env, & &1.commands)
  end
end
