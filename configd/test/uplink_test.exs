defmodule GaoSense.Configd.UplinkTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{Uplink, UplinkPolicy, PrivateFiles, Gateway, ChangeAudit}

  @moduletag :tmp_dir
  @policy %{
    "version" => 1,
    "lan" => "em0",
    "source" => "192.168.1.2",
    "destination" => "203.0.113.8",
    "protocol" => "tcp",
    "port" => 8080,
    "primary" => %{"device" => "em1", "gateway" => "192.0.2.9", "monitor" => "GW_A"},
    "backup" => %{"device" => "em2", "gateway" => "198.51.100.9", "monitor" => "GW_B"}
  }
  @normal "anchor \"gaosense\" all\n"
  @uplink "anchor \"gaosense_uplink\" all\n"
  @hook @normal <> @uplink
  @up %{primary: :up, backup: :up}
  @down %{primary: :down, backup: :up}

  defp listing do
    for {i, net} <- [{0, "192.168.1"}, {1, "192.0.2"}, {2, "198.51.100"}], into: "" do
      """
      em#{i}: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
      \tether 02:00:00:00:00:0#{i + 1}
      \tinet #{net}.1/24 broadcast #{net}.255
      \tstatus: active
      """
    end
  end

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    uid = File.stat!(dir).uid
    file = Path.join(dir, "enable-uplink.json")
    :ok = PrivateFiles.replace(file, JSON.encode!(@policy))

    host =
      start_supervised!(
        {Agent,
         fn ->
           %{
             rules: "",
             nat: "",
             writes: 0,
             ifs: listing(),
             parent: @hook,
             lost: false,
             fail: false,
             clock: 0,
             monitors: %{"GW_A" => 0, "GW_B" => 0}
           }
         end}
      )

    ctx = %{
      Uplink.store()
      | dir: dir,
        uid: uid,
        clock: fn -> get(host).clock end,
        audit: %{dir: Path.join(dir, "audit"), uid: uid},
        run: &run(host, &1, &2),
        read: fn name ->
          loss = get(host).monitors[name]
          "#{name} 500 20 #{loss}\n"
        end
    }

    %{s: Uplink.new(ctx), h: host, grant: file, dir: dir}
  end

  defp get(h), do: Agent.get(h, & &1)
  defp put(h, k, v), do: Agent.update(h, &Map.put(&1, k, v))
  defp run(h, "/sbin/ifconfig", ~w(-f inet:cidr -a)), do: {:ok, get(h).ifs}
  defp run(_, "/sbin/pfctl", ["-si"]), do: {:ok, "Status: Enabled for 0 days"}
  defp run(h, "/sbin/pfctl", ["-P", "-sr"]), do: {:ok, get(h).parent}
  defp run(h, "/sbin/pfctl", ["-P", "-a", "gaosense_uplink", "-sr"]), do: {:ok, get(h).rules}
  defp run(h, "/sbin/pfctl", ["-P", "-a", "gaosense_uplink", "-sn"]), do: {:ok, get(h).nat}

  defp run(h, "/sbin/pfctl", ["-P", "-a", "gaosense_uplink", "-o", "none", mode, path]) do
    text = File.read!(path)
    value = if String.starts_with?(text, "#"), do: "", else: text

    cond do
      mode == "-nvf" ->
        {:ok, value}

      get(h).fail ->
        {:error, :timeout}

      mode == "-f" ->
        put(h, :rules, value)
        put(h, :writes, get(h).writes + 1)
        if get(h).lost, do: {:error, :timeout}, else: {:ok, ""}
    end
  end

  defp tick(s, h, n \\ 1),
    do:
      Enum.reduce(1..n, s, fn _, s ->
        put(h, :clock, get(h).clock + 5)
        Uplink.tick(s, fn -> :ok end)
      end)

  test "validates exact numeric endpoints, independent names and directly connected networks" do
    for patch <- [
          %{"protocol" => "any"},
          %{"lan" => "em2"},
          %{"port" => 0},
          %{"port" => 65_536},
          %{"source" => "any"},
          %{"extra" => true},
          %{"destination" => "224.0.0.1"},
          %{"destination" => "127.0.0.1"},
          %{"source" => "192.168.1.2/24"},
          %{"backup" => Map.put(@policy["backup"], "monitor", "GW_A")},
          %{"backup" => Map.put(@policy["backup"], "monitor", "../dev")},
          %{"backup" => Map.put(@policy["backup"], "device", "em2\npass")}
        ] do
      assert {:error, :invalid_policy} =
               UplinkPolicy.parse(JSON.encode!(Map.merge(@policy, patch)))
    end

    assert {:error, :invalid_policy} =
             UplinkPolicy.parse(
               "{\"lan\":\"em0\"," <> String.slice(JSON.encode!(@policy), 1..-1//1)
             )

    for {key, value} <- [
          {"source", "192.168.1.0"},
          {"destination", "192.168.1.8"},
          {"source", "192.168.1.1"},
          {"source", "192.168.2.2"}
        ] do
      {:ok, cfg} = UplinkPolicy.parse(JSON.encode!(Map.put(@policy, key, value)))
      assert {:error, :link_conflict} = UplinkPolicy.context(cfg, fn _, _ -> {:ok, listing()} end)
    end
  end

  test "a monitor must match its pin and contain a complete measurement" do
    {:ok, cfg} = UplinkPolicy.parse(JSON.encode!(@policy))

    for {data, want} <- [
          {:unavailable, :unknown},
          {"GW_A 0 0 0", :unknown},
          {"GW_A 5 6 101", :unknown},
          {"other 3 7 0", :unknown},
          {"GW_A 10 1 50", :down},
          {"GW_A 11 1 11", :degraded},
          {"GW_A 1000001 1 0", :degraded},
          {"GW_A 75 5 10", :up},
          {"GW_A 5 1 0 extra", :unknown}
        ] do
      assert %{primary: ^want, backup: :down} =
               UplinkPolicy.sample(cfg, %{primary: false, backup: true}, fn "GW_A" -> data end)
    end
  end

  test "failover, hold-down, recovery, double outage and removal of the private grant", %{
    s: s,
    h: h,
    grant: file
  } do
    first = tick(s, h)
    assert first.report.status == :blocked
    assert get(h).rules =~ "block drop in quick on em0"
    primary = tick(first, h)
    assert primary.report.status == :primary

    assert get(h).rules ==
             "pass in quick on em0 route-to (em1 192.0.2.9) inet proto tcp from 192.168.1.2 to 203.0.113.8 port 8080 keep state\n"

    assert get(h).writes == 2
    put(h, :monitors, %{"GW_A" => 100, "GW_B" => 0})
    hold = tick(primary, h, 2)
    assert hold.report.status == :primary
    alt = tick(hold, h)
    assert alt.report.status == :backup
    assert get(h).rules =~ "route-to (em2 198.51.100.9)"
    put(h, :monitors, %{"GW_A" => 0, "GW_B" => 0})
    hold = tick(alt, h, 5)
    assert hold.report.status == :backup
    restored = tick(hold, h)
    assert restored.report.status == :primary
    assert get(h).writes == 4
    put(h, :monitors, %{})
    blocked = tick(restored, h, 3)
    assert %{status: :blocked, primary: :unknown, backup: :unknown} = blocked.report
    assert get(h).rules =~ "block drop"
    File.rm!(file)
    assert tick(blocked, h).report.status == :disabled
    assert get(h).rules == ""
    assert {:ok, events} = ChangeAudit.list(s.ctx.audit)
    assert length(events) == 12
    refute JSON.encode!(events) =~ "192.0"
  end

  test "restart after a lost reply rechecks ownership, then demands fresh samples", %{s: s, h: h} do
    put(h, :lost, true)
    assert tick(s, h, 2).report.status == :primary
    restarted = tick(Uplink.new(s.ctx), h)
    assert restarted.report.status == :blocked
    first = tick(restarted, h)
    assert first.report.status == :primary
    put(h, :clock, 1000)
    assert tick(first, h).report.status == :blocked
    assert {:ok, _} = Uplink.drain(Uplink.new(s.ctx))
    assert get(h).rules == ""
  end

  test "withdraws an owned pass if the filter hooks disappear or change order", %{s: s, h: h} do
    for parent <- [
          @uplink,
          @uplink <> @normal,
          @normal <> @hook,
          @hook <> @uplink,
          String.replace(@hook, " all", " in")
        ] do
      put(h, :parent, @hook)
      active = tick(s, h, 2)
      assert active.report.status == :primary
      put(h, :parent, parent)
      assert tick(active, h).report.status == :error
      assert get(h).rules == ""
    end
  end

  test "refuses unrelated rules, extra call sites, translations or a damaged journal", %{
    s: s,
    h: h,
    dir: dir
  } do
    put(h, :parent, @hook <> @hook)
    assert tick(s, h).report.status == :error
    put(h, :parent, @hook)
    put(h, :nat, "nat on em1 all")
    assert tick(s, h).report.status == :error
    put(h, :nat, "")
    put(h, :rules, "pass in all")
    assert tick(s, h).report.status == :error
    assert get(h).writes == 0
    put(h, :rules, "")
    first = tick(s, h, 2)
    put(h, :rules, "block in all")
    assert {:error, _} = Uplink.drain(first)
    assert get(h).rules == "block in all"
    put(h, :rules, "")
    File.write!(Path.join(dir, "uplink-owned.json"), "[]")
    assert tick(first, h).report.status == :error
    assert get(h).writes == 2
  end

  test "rechecks the grant after collection and rejects silent failed loads", %{
    s: s,
    h: h,
    grant: file
  } do
    changed =
      put_in(s.ctx.read, fn name ->
        File.rm(file)
        "#{name} 1 0 0"
      end)

    assert tick(changed, h).report.status == :error
    assert get(h).writes == 0
    :ok = PrivateFiles.replace(file, JSON.encode!(@policy))
    put(h, :fail, true)
    assert tick(s, h).report.status == :error
    assert get(h).rules == ""
    put(h, :fail, false)
    first = tick(s, h, 2)
    assert first.report.status == :primary
    File.chmod!(file, 0o640)
    assert tick(first, h).report.status == :error
    assert get(h).rules == ""
  end

  test "gateway projects anonymous selection, never accepts a remote route command and drains", %{
    s: s,
    h: h,
    dir: dir
  } do
    File.write!(
      Path.join(dir, "actions_filter.conf"),
      "[reload]\ncommand:/usr/local/etc/rc.filter_configure\nparameters: %s\ntype:script\n"
    )

    pid =
      start_supervised!({Gateway, [uplink: s.ctx, directory: dir, path: Path.join(dir, "guard")]})

    send(pid, :uplink_tick)
    assert {:ok, %{status: :blocked}} = Gateway.request(pid, ["uplink_status"])
    put(h, :clock, 5)
    send(pid, :uplink_tick)

    assert {:ok, %{routing: %{status: :primary}} = report} =
             Gateway.request(pid, ["wan_overview"], :web)

    refute JSON.encode!(report) =~ ~r/GW_A|GW_B|192\.0|em1/
    assert {:error, _} = Gateway.request(pid, ["uplink_status"], :web)
    assert {:ok, :draining} = Gateway.request(pid, ["drain"])
    assert get(h).rules == ""
  end

  test "ten thousand alternating monitor sequences retain bounded counters" do
    {:ok, cfg} = UplinkPolicy.parse(JSON.encode!(@policy))

    for _ <- 1..10_000, reduce: %{} do
      s ->
        a = Enum.reduce(1..3, s, fn _, ss -> UplinkPolicy.advance(ss, @down, cfg) end)
        assert UplinkPolicy.report(cfg, a).status == :backup
        b = Enum.reduce(1..6, a, fn _, ss -> UplinkPolicy.advance(ss, @up, cfg) end)
        assert UplinkPolicy.report(cfg, b).status == :primary
        assert b.good == %{primary: 6, backup: 6}
        assert map_size(b) == 4
        b
    end
  end

  test "a completed write interrupted before journal confirmation retires the previous digest", %{
    s: s,
    h: h,
    dir: dir
  } do
    path = Path.join(dir, "uplink-owned.json")
    first = tick(s, h)
    block = get(h).rules
    [1, blocked, _] = JSON.decode!(File.read!(path))
    tick(first, h)
    pass = get(h).rules
    [1, allowed, _] = JSON.decode!(File.read!(path))
    put(h, :rules, block)
    :ok = PrivateFiles.replace(path, JSON.encode!([1, allowed, blocked]))
    recovered = tick(Uplink.new(s.ctx), h)
    assert recovered.report.status == :blocked
    assert [1, ^blocked, ^blocked] = JSON.decode!(File.read!(path))
    put(h, :rules, pass)
    assert {:error, _} = Uplink.drain(recovered)
    assert get(h).rules == pass
  end

  test "revocation with a lost ownership file reports an error until the anchor is empty", %{
    s: s,
    h: h,
    grant: file,
    dir: dir
  } do
    active = tick(s, h, 2)
    File.rm!(file)
    File.rm!(Path.join(dir, "uplink-owned.json"))
    unknown = tick(active, h, 3)
    assert unknown.report.status == :error
    assert get(h).rules =~ "pass in quick"
    put(h, :rules, "")
    assert tick(unknown, h).report.status == :disabled
  end

  @member_a %{"link" => 1, "tier" => 1, "weight" => 2}
  @member_b %{"link" => 2, "tier" => 1, "weight" => 1}
  @rule Map.take(@policy, ~w(source destination protocol port)) |> Map.put("group", 1)
  @multi %{
    "version" => 2,
    "lan" => "em0",
    "links" => [@policy["primary"], @policy["backup"]],
    "groups" => [[@member_a, @member_b], [@member_b, %{@member_a | "tier" => 2}], [@member_a]],
    "rules" => [
      @rule,
      %{@rule | "protocol" => "udp", "group" => 2},
      %{@rule | "source" => "192.168.1.3", "group" => 3},
      %{@rule | "port" => 8081}
    ]
  }

  test "the legacy path tracks only verified transitions and resets after a gap", %{s: s, h: h} do
    first = tick(s, h)

    assert [%{reason: "qualifying", changes: 0, changed_at: nil, previous: nil, tiers: [1, 2]}] =
             first.report.decisions

    up = tick(first, h)
    assert [%{reason: "preferred", changes: 1, previous: []}] = up.report.decisions
    assert hd(up.report.decisions).changed_at == up.report.checked_at
    put(h, :monitors, %{"GW_A" => 100, "GW_B" => 0})
    held = tick(up, h, 2)
    assert [%{reason: "holding", changes: 1}] = held.report.decisions
    assert hd(held.report.decisions).changed_at == up.report.checked_at
    assert get(h).writes == 2
    backup = tick(held, h)
    assert [%{reason: "fallback", changes: 2, previous: [1]}] = backup.report.decisions
    put(h, :clock, 1_000)
    reset = tick(backup, h)
    assert [%{reason: "qualifying", changes: 0, previous: nil}] = reset.report.decisions
    put(h, :fail, true)
    failed = tick(reset, h)
    assert failed.report.status == :error
    refute Map.has_key?(failed.report, :decisions)
    assert failed.history == %{}
    assert get(h).rules =~ "block drop"
  end

  test "a wall-clock correction clears future change times without affecting policy selection" do
    {:ok, cfg} = UplinkPolicy.parse(JSON.encode!(@policy))
    blocked = UplinkPolicy.advance(%{}, @up, cfg)
    initial = UplinkPolicy.decisions(cfg, blocked, %{}, 100)
    ready = UplinkPolicy.advance(blocked, @up, cfg)
    first = UplinkPolicy.decisions(cfg, ready, Map.put(blocked, :decisions, initial), 105)
    assert [%{changes: 1, previous: [], changed_at: 105}] = first

    assert [%{reason: "preferred", changes: 0, changed_at: nil, previous: nil}] =
             UplinkPolicy.decisions(cfg, ready, Map.put(ready, :decisions, first), 99)

    saturated = [%{hd(first) | changes: 2_147_483_647}]

    assert [%{changes: 2_147_483_647, previous: [1], changed_at: 110}] =
             UplinkPolicy.decisions(cfg, blocked, Map.put(ready, :decisions, saturated), 110)
  end

  test "group decisions separate partial failure, hold-down and shared health without extra writes",
       %{s: s, h: h, grant: file} do
    :ok = PrivateFiles.replace(file, JSON.encode!(@multi))
    up = tick(s, h, 2)
    assert Enum.all?(up.report.decisions, &(&1.reason == "preferred" and &1.changes == 1))
    put(h, :monitors, %{"GW_A" => 40, "GW_B" => 0})
    degraded = tick(up, h, 4)
    assert Enum.map(degraded.report.decisions, & &1.reason) == ~w(degraded preferred degraded)
    assert get(h).writes == 2
    put(h, :monitors, %{"GW_A" => 0, "GW_B" => 100})
    switched = tick(degraded, h, 3)

    assert [
             %{tiers: [1, 1], reason: "reduced", previous: [1, 2], changes: 2},
             %{tiers: [2, 1], reason: "fallback", previous: [2], changes: 2},
             %{tiers: [1, nil], reason: "preferred", previous: [], changes: 1}
           ] = switched.report.decisions

    put(h, :monitors, %{"GW_A" => 0, "GW_B" => 0})
    held = tick(switched, h, 5)
    assert held.report.decisions == switched.report.decisions
    back = tick(held, h)
    assert Enum.map(back.report.decisions, & &1.changes) == [3, 3, 1]
    put(h, :monitors, %{"GW_A" => 100, "GW_B" => 0})
    partial = tick(back, h, 3)
    assert List.last(partial.report.decisions).reason == "outage"
    assert partial.report.status == :partial
    put(h, :monitors, %{"GW_A" => 25, "GW_B" => 0})
    slow = tick(partial, h)
    assert List.last(slow.report.decisions).reason == "ineligible"
    put(h, :monitors, %{})
    blocked = tick(slow, h, 3)
    assert Enum.all?(blocked.report.decisions, &(&1.reason == "unverified"))
    assert get(h).writes == 6
    :ok = PrivateFiles.replace(file, JSON.encode!(@policy))
    assert [%{changes: 0, previous: nil}] = tick(blocked, h).report.decisions
  end

  test "rejects invalid, duplicate, ambiguous and unused group entries" do
    [a, b] = @multi["links"]

    for patch <- [
          %{"links" => [a, a]},
          %{"links" => [a, b, Map.put(b, "monitor", "other")]},
          %{"groups" => []},
          %{"groups" => [[@member_a, @member_a] | tl(@multi["groups"])]},
          %{"groups" => @multi["groups"] ++ [[@member_b]]},
          %{"rules" => [@rule | @multi["rules"]]},
          %{"rules" => [%{@rule | "group" => 2} | @multi["rules"]]},
          %{"rules" => [%{@rule | "group" => 4, "port" => 4000} | @multi["rules"]]},
          %{"rules" => List.duplicate(@rule, 17)},
          %{"rules" => [Map.put(@rule, "pf", "pass all") | tl(@multi["rules"])]},
          %{"links" => [Map.put(a, "device", "em0"), b]},
          %{"links" => [Map.put(a, "monitor", b["monitor"]), b]},
          %{"version" => 3}
        ] do
      assert {:error, :invalid_policy} =
               UplinkPolicy.parse(JSON.encode!(Map.merge(@multi, patch)))
    end

    for {field, value} <- [
          {"link", 0},
          {"link", 3},
          {"tier", 0},
          {"tier", 1.0},
          {"weight", 0},
          {"weight", 9},
          {"weight", "1"},
          {"label", "x"}
        ] do
      group = [Map.put(@member_a, field, value), @member_b]
      bad = %{@multi | "groups" => [group | tl(@multi["groups"])]}
      assert {:error, :invalid_policy} = UplinkPolicy.parse(JSON.encode!(bad))
    end
  end

  test "a failure in a later rule invalidates the entire grant", %{h: h, grant: file, s: s} do
    for patch <- [
          %{"source" => "192.168.1.1"},
          %{"source" => "198.51.100.3"},
          %{"destination" => "192.0.2.55"}
        ] do
      bad =
        Map.update!(@multi, "rules", &List.update_at(&1, 3, fn row -> Map.merge(row, patch) end))

      :ok = PrivateFiles.replace(file, JSON.encode!(bad))
      assert tick(s, h, 2).report.status == :error
    end

    assert get(h).writes == 0
  end

  test "group membership changes are atomic even if aggregate status stays ready", %{
    h: h,
    grant: file,
    s: s
  } do
    :ok = PrivateFiles.replace(file, JSON.encode!(@multi))
    first = tick(s, h)
    assert first.report.status == :blocked
    assert length(Regex.scan(~r/^block drop /m, get(h).rules)) == 4
    p = tick(first, h)
    assert get(h).writes == 2
    assert p.report.status == :ready
    refute JSON.encode!(p.report) =~ ~r/192\.0|GW_A|em0/

    assert [
             %{rules: [1, 4], active: [%{link: 1, weight: 2}, %{link: 2}]},
             %{rules: [2], active: [%{link: 2}]},
             %{rules: [3]}
           ] = p.report.groups

    pool = "route-to { (em1 192.0.2.9), (em1 192.0.2.9), (em2 198.51.100.9) } round-robin"
    [one, two, three, four] = String.split(get(h).rules, "\n", trim: true)
    assert one =~ pool and four =~ pool
    assert two =~ "route-to (em2 198.51.100.9) inet proto udp"
    assert three =~ "route-to (em1 192.0.2.9)"
    put(h, :monitors, %{"GW_A" => 0, "GW_B" => 100})
    sw = tick(p, h, 3)
    assert sw.report.status == :ready
    assert get(h).writes == 3
    refute get(h).rules =~ "em2"
    put(h, :monitors, %{"GW_A" => 0, "GW_B" => 0})
    held = tick(sw, h, 5)
    assert get(h).writes == 3
    restored = tick(held, h)
    assert get(h).writes == 4
    assert get(h).rules =~ pool
    put(h, :monitors, %{"GW_A" => 100, "GW_B" => 0})
    partial = tick(restored, h, 3)
    assert partial.report.status == :partial
    assert List.last(partial.report.groups).active == []
    assert length(Regex.scan(~r/^block drop /m, get(h).rules)) == 1
    assert get(h).writes == 5
    # Deleting even one rule externally must not be mistaken for ownership.
    foreign = get(h).rules |> String.split("\n") |> tl() |> Enum.join("\n")
    put(h, :rules, foreign)
    assert tick(partial, h).report.status == :error
    assert {:error, _} = Uplink.drain(partial)
    assert get(h).rules == foreign
    assert get(h).writes == 5
  end

  defp four_links(h, groups) do
    extras =
      for i <- 3..4 do
        %{"device" => "em#{i}", "gateway" => "10.0.#{i}.2", "monitor" => "GW_#{i}"}
      end

    ports =
      for i <- 3..4, into: "" do
        """
        em#{i}: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
        \tether 02:00:00:00:00:0#{i + 1}
        \tinet 10.0.#{i}.1/24 broadcast 10.0.#{i}.255
        \tstatus: active
        """
      end

    put(h, :ifs, listing() <> ports)
    put(h, :monitors, Map.merge(get(h).monitors, %{"GW_3" => 0, "GW_4" => 0}))
    rules = for i <- 1..16, do: %{@rule | "port" => i + 8080, "group" => div(i + 1, 2)}

    %{@multi | "links" => @multi["links"] ++ extras, "groups" => groups, "rules" => rules}
  end

  test "four links share health samples and the largest rule set survives restart and removal", %{
    h: h,
    grant: file,
    s: s
  } do
    group = for i <- 1..4, do: %{"link" => i, "tier" => 1, "weight" => 4}
    cfg = four_links(h, List.duplicate(group, 8))

    bad = %{
      "groups" => [List.replace_at(group, 0, %{@member_a | "weight" => 5}) | tl(cfg["groups"])]
    }

    assert {:error, :invalid_policy} = UplinkPolicy.parse(JSON.encode!(Map.merge(cfg, bad)))
    :ok = PrivateFiles.replace(file, JSON.encode!(cfg))
    parent = self()

    ctx = %{
      s.ctx
      | read: fn name ->
          send(parent, {:sample, name})
          s.ctx.read.(name)
        end
    }

    p = tick(Uplink.new(ctx), h, 2)
    assert p.report.status == :ready
    assert length(p.report.decisions) == 8
    assert byte_size(JSON.encode!(p.report)) < 4_096
    for _ <- 1..8, do: assert_received({:sample, _})
    refute_received {:sample, _}
    assert length(Regex.scan(~r/ round-robin /, get(h).rules)) == 16
    assert length(Regex.scan(~r/\(em4 /, get(h).rules)) == 64
    put(h, :lost, true)
    assert tick(Uplink.new(ctx), h).report.status == :blocked
    File.rm!(file)
    assert tick(Uplink.new(ctx), h).report.status == :disabled
    assert get(h).rules == ""
  end

  @cycles String.to_integer(System.get_env("GAOSENSE_UPLINK_CYCLES", "2"))
  @tag timeout: max(60_000, @cycles * 5_000)
  test "repeated group failover, lost replies, double outage and restart bound audit files", %{
    s: s,
    h: h,
    dir: dir,
    grant: file
  } do
    assert @cycles in 1..10_000

    for i <- 1..@cycles, reduce: s do
      cur ->
        :ok = PrivateFiles.replace(file, JSON.encode!(@multi))
        put(h, :monitors, %{"GW_A" => 0, "GW_B" => 0})
        put(h, :lost, rem(i, 2) == 0)
        p = tick(cur, h, 2)
        assert p.report.status == :ready
        put(h, :monitors, %{"GW_A" => 0, "GW_B" => 100})
        b = tick(p, h, 3)
        assert Enum.map(b.report.decisions, & &1.changes) == [2, 2, 1]
        refute get(h).rules =~ "em2"
        put(h, :monitors, %{"GW_A" => 0, "GW_B" => 0})
        p = tick(b, h, 6)
        assert get(h).rules =~ "round-robin"
        put(h, :monitors, %{})
        lost = tick(p, h, 3)
        assert lost.report.status == :blocked
        put(h, :monitors, %{"GW_A" => 0, "GW_B" => 0})
        recovered = tick(Uplink.new(lost.ctx), h, 2)
        assert recovered.report.status == :ready
        assert Enum.all?(recovered.report.decisions, &(&1.changes == 1 and &1.previous == []))
        File.rm!(file)
        off = tick(recovered, h, 2)
        assert off.report.status == :disabled
        assert get(h).rules == ""
        assert get(h).clock == i * 90
        assert get(h).writes == i * 7
        assert File.ls!(dir) == ["audit"]
        assert length(File.ls!(s.ctx.audit.dir)) <= 256
        off
    end
  end

  # Four single-path priorities, then four weighted pools, each beginning
  # at a different link. Two rules reference each group.
  defp tiered(h) do
    groups =
      for width <- [1, 2], offset <- 0..3 do
        for i <- 0..3 do
          %{
            "link" => 1 + rem(i + offset, 4),
            "tier" => 1 + div(i, width),
            "weight" => 2 - rem(i, width)
          }
        end
      end

    four_links(h, groups)
  end

  @all_up %{"GW_A" => 0, "GW_B" => 0, "GW_3" => 0, "GW_4" => 0}
  @loss %{"GW_A" => 50, "GW_3" => 0, "GW_4" => 0}
  @slow %{@all_up | "GW_A" => 11, "GW_B" => 49}
  @preferred [[1], [2], [3], [4], [1, 2], [2, 3], [3, 4], [4, 1]]
  @fallback [[3], [3], [3], [4], [3, 4], [3], [3, 4], [4]]

  defp sample(s, h, loss, ticks, expected) do
    put(h, :monitors, loss)

    for _ <- 1..ticks, reduce: s do
      current ->
        next = tick(current, h)
        assert next.report.status == :ready

        assert Enum.map(next.report.groups, fn group -> Enum.map(group.active, & &1.link) end) ==
                 expected

        next
    end
  end

  @tag timeout: max(60_000, @cycles * 10_000)
  test "sustained four-link flapping, failed swaps and cold restarts keep bounded state", %{
    s: s,
    h: h,
    dir: dir,
    grant: file
  } do
    assert @cycles in 1..10_000
    :ok = PrivateFiles.replace(file, JSON.encode!(tiered(h)))
    journal = Path.join(dir, "uplink-owned.json")
    started = System.monotonic_time(:millisecond)

    last =
      for i <- 1..@cycles, reduce: s do
        current ->
          put(h, :lost, rem(i, 2) == 0)
          put(h, :monitors, @all_up)
          baseline = tick(current, h, 2)
          first = get(h).rules
          assert get(h).writes == 2 + (i - 1) * 7

          # Two bad samples and one degraded sample reset both loss counters.
          held = sample(baseline, h, @loss, 2, @preferred)
          assert hd(held.report.decisions).reason == "holding"
          slowed = sample(held, h, @slow, 1, @preferred)
          assert hd(slowed.report.decisions).reason == "degraded"
          held = sample(slowed, h, @loss, 2, @preferred)
          assert get(h).rules == first
          switched = sample(held, h, @loss, 1, @fallback)

          assert Enum.map(switched.report.decisions, & &1.reason) ==
                   ~w(fallback fallback preferred preferred fallback reduced preferred reduced)

          refute get(h).rules =~ ~r/\(em[12] /
          second = get(h).rules

          # A degraded sample interrupts the first attempt to rejoin.
          waiting =
            switched
            |> sample(h, @all_up, 5, @fallback)
            |> sample(h, @slow, 1, @fallback)
            |> sample(h, @all_up, 5, @fallback)

          assert get(h).rules == second
          restored = sample(waiting, h, @all_up, 1, @preferred)
          assert get(h).rules == first

          # The attempted block fails before PF changes. The journal must
          # retain both digests, with no public claim that a switch succeeded.
          put(h, :fail, true)
          put(h, :monitors, %{})
          failed = tick(restored, h, 3)
          assert failed.report.status == :error and failed.history == %{}
          assert [1, before, after_sha] = JSON.decode!(File.read!(journal))
          assert before != after_sha and get(h).rules == first
          put(h, :fail, false)
          blocked = tick(Uplink.new(failed.ctx), h)
          assert blocked.report.status == :blocked
          assert [1, ^after_sha, ^after_sha] = JSON.decode!(File.read!(journal))
          assert length(Regex.scan(~r/^block drop /m, get(h).rules)) == 16

          put(h, :monitors, @loss)
          partial = tick(blocked, h, 2)
          assert partial.report.status == :ready and get(h).rules == second
          restart = tick(Uplink.new(partial.ctx), h)
          assert restart.report.status == :blocked
          back = sample(restart, h, @loss, 1, @fallback)
          assert Enum.all?(back.report.decisions, &(&1.changes == 1 and &1.previous == []))
          waiting = back |> sample(h, %{}, 2, @fallback) |> sample(h, @all_up, 5, @fallback)
          final = sample(waiting, h, @all_up, 1, @preferred)
          assert Enum.map(final.report.decisions, & &1.changes) == [2, 2, 1, 1, 2, 2, 1, 2]
          assert get(h).rules == first
          assert get(h).writes == 2 + i * 7
          assert get(h).clock == i * 180
          assert Enum.all?(Map.values(final.history.good), &(&1 == 6))
          assert byte_size(JSON.encode!(final.report)) <= 4096
          assert :erlang.external_size(final.history) <= 16_384
          assert Enum.sort(File.ls!(dir)) == ~w(audit enable-uplink.json uplink-owned.json)
          assert File.stat!(journal).size <= 192
          count = length(File.ls!(s.ctx.audit.dir))
          assert count == min(256, 4 + i * 16)

          if @cycles > 2 and (i in [1, @cycles] or rem(i, 64) == 0) do
            elapsed = System.monotonic_time(:millisecond) - started

            IO.inspect(
              {i, elapsed, get(h).writes, :erlang.external_size(final.history),
               byte_size(JSON.encode!(final.report)), count},
              label: "Four-link cycles, ms, PF writes, history bytes, report bytes, audit files"
            )
          end

          final
      end

    assert {:ok, events} = ChangeAudit.list(s.ctx.audit, 12)
    assert [%{"outcome" => "unknown"}, %{"outcome" => "started"}] = Enum.take(events, -2)
    File.rm!(file)
    assert tick(last, h).report.status == :disabled
    assert get(h).rules == "" and File.ls!(dir) == ["audit"]
  end
end
