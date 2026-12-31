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
    for _ <- 1..10_000, reduce: %{} do
      s ->
        a = Enum.reduce(1..3, s, fn _, ss -> UplinkPolicy.advance(ss, @down) end)
        assert a.selected == :backup
        b = Enum.reduce(1..6, a, fn _, ss -> UplinkPolicy.advance(ss, @up) end)
        assert b.selected == :primary
        assert b.good == %{primary: 6, backup: 6}
        assert map_size(b) == 4
        b
    end
  end
end
