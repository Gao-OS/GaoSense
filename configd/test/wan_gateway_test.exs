defmodule GaoSense.Configd.WanGatewayTest do
  use ExUnit.Case, async: true

  # Keep the simulated kernel, service processes and upstream alive across
  # writer death. Only the OS calls and DHCP transport are substituted.
  alias GaoSense.Configd.{ChangeAudit, EditControl, Gateway, PrivateFiles, WanDHCP6, WanPrefix}
  @moduletag :tmp_dir

  @xml """
  <opnsense><interfaces>
  <wan><if>em0</if><enable/></wan><lan><if>em1</if><enable/></lan>
  <opt1><if>em2</if><enable/></opt1></interfaces>
  </opnsense>
  """
  @config %{
    version: 2,
    wan: "em0",
    iaid: 7,
    length: 56,
    aggregate: "2001:db8::/32",
    client: "00:03:00:01:02:00:00:00:00:01",
    server: "00:03:00:01:02:00:00:00:00:02",
    services: true,
    grace: 60,
    lans: [%{lan: "em1", subnet: 1}, %{lan: "em2", subnet: 2}]
  }
  @initial %{
    addresses: %{},
    records: %{},
    processes: %{},
    now: 1_800_000_000,
    offer: 11,
    packets: [],
    interrupt: nil
  }
  @grant "wan-web-v1\n"

  setup %{tmp_dir: dir} do
    uid = File.stat!(dir).uid
    File.chmod!(dir, 0o700)
    run = Path.join(dir, "run")
    :ok = PrivateFiles.directory(%{dir: run, uid: uid})
    source = %{uid: uid, path: Path.join(dir, "config.xml")}
    :ok = PrivateFiles.replace(source.path, @xml)
    config = Path.join(dir, "client")
    :ok = PrivateFiles.replace(config, JSON.encode!(@config))

    File.write!(Path.join(dir, "actions_interface.conf"), """
    [newipv6]
    command:/usr/local/etc/rc.newwanipv6
    parameters:%s %s
    type:script
    """)

    File.write!(Path.join(dir, "actions_plugins.conf"), """
    [configure.dns]
    command:/usr/local/sbin/pluginctl -c dns
    parameters:
    type:script
    [configure.dhcp]
    command:/usr/local/sbin/pluginctl -c dhcp
    parameters:
    type:script
    """)

    host = start_supervised!({Agent, fn -> @initial end})
    clock = fn -> read(host).now end
    file = Path.join(run, "wan.json")
    audit = %{dir: Path.join(dir, "audit"), uid: uid}

    profiles = %{
      dir: Path.join(dir, "profiles"),
      uid: uid,
      live: %{},
      wan_journal: file,
      read: fn -> File.read(source.path) end,
      check: fn _, file -> if File.stat!(file).size > 0, do: :ok end,
      wan_dns: %{
        run: &service(host, &1),
        authorize: fn -> :ok end,
        query: fn name, ip -> read(host).records[name] == ip end
      },
      ipv6: %{
        run: &service(host, &1),
        authorize: fn _, _ -> {:ok, "ok"} end,
        idle: fn _ -> true end,
        owner: fn _ -> {:ok, "81"} end,
        health: fn _, _ -> :ok end,
        wait: fn f, _ -> f.() end
      }
    }

    :ok = PrivateFiles.directory(profiles)

    for name <- ~w(unbound kea6 radvd) do
      path = Path.join(profiles.dir, name)
      :ok = PrivateFiles.directory(%{dir: path, uid: uid})
      :ok = PrivateFiles.replace(Path.join(path, "enable-live"), name <> "-v1\n")
    end

    wan = %{
      WanPrefix.store()
      | directory: dir,
        file: file,
        config: config,
        uid: uid,
        profiles: profiles,
        audit: audit,
        clock: clock,
        mono: clock,
        run: &kernel(host, &1, &2),
        request: fn dev, _, cfg, previous, now when dev == cfg.wan ->
          WanDHCP6.exchange(cfg, previous, now, &reply(host, cfg, &1))
        end
    }

    opts = [
      wan: wan,
      directory: dir,
      source: source,
      audit: audit,
      path: Path.join(run, "journal")
    ]

    %{host: host, opts: opts, grant: Path.join(run, "enable-wan-web"), run: run, pid: boot(opts)}
  end

  defp read(host), do: Agent.get(host, & &1)
  defp set(host, fields), do: Agent.update(host, &Map.merge(&1, Map.new(fields)))
  defp boot(opts), do: start_supervised!({Gateway, opts}, id: make_ref(), restart: :temporary)

  defp kill(pid) do
    ref = Process.monitor(pid)
    Process.exit(pid, :kill)
    assert_receive {:DOWN, ^ref, :process, ^pid, :killed}
  end

  defp view(pid) do
    {:ok, report} = Gateway.request(pid, ["wan_overview"], :web)
    report
  end

  defp web(pid, verb, report), do: Gateway.request(pid, ["wan_apply", verb, report.sha256], :web)

  defp reply(host, cfg, <<kind, xid::24, _::binary>>) do
    Agent.update(host, &%{&1 | packets: &1.packets ++ [kind]})
    s = read(host)
    if is_function(s.interrupt, 1), do: s.interrupt.(kind)

    case s.offer do
      x when x == :offline or (x == 0xAB01 and cfg.wan == "em0") ->
        {:error, :timeout}

      n ->
        code = if kind == 1, do: 2, else: 7

        {:ok,
         <<code, xid::24, 1::16, 10::16, cfg.client::binary, 2::16, 10::16, cfg.server::binary,
           25::16, 41::16, cfg.iaid::32, 30::32, 60::32, 26::16, 25::16, 150::32, 200::32, 56,
           0x20010DB8::32, n::16, 0::80>>}
    end
  end

  defp kernel(_, "/sbin/sysctl", _), do: {:ok, "1\n"}

  defp kernel(_, "/usr/bin/netstat", _) do
    row = %{
      "destination" => "default",
      "gateway" => "fe80::2%em0",
      "flags" => "UGS",
      "interface-name" => "em0",
      "mtu" => 1500,
      "weight" => 1
    }

    family = %{"address-family" => "Internet6", "rt-entry" => [row]}

    {:ok,
     JSON.encode!(%{
       "statistics" => %{"route-information" => %{"route-table" => %{"rt-family" => [family]}}}
     })}
  end

  defp kernel(host, "/sbin/ifconfig", [
         "-n",
         dev,
         "inet6",
         ip,
         "prefixlen",
         "64",
         "pltime",
         p,
         "vltime",
         v,
         "alias"
       ]) do
    Agent.update(host, fn s ->
      put_in(s.addresses[ip], {dev, s.now + String.to_integer(p), s.now + String.to_integer(v)})
    end)

    {:ok, ""}
  end

  defp kernel(host, "/sbin/ifconfig", [_, "inet6", ip, "-alias"]) do
    Agent.update(host, &%{&1 | addresses: Map.delete(&1.addresses, ip)})
    {:ok, ""}
  end

  defp kernel(host, "/sbin/ifconfig", args)
       when args in [~w(-L -f inet:cidr -a), ~w(-f inet:cidr -a)] do
    s = read(host)

    text =
      for i <- 0..3, into: "" do
        dev = "em#{i}"

        rows =
          for {ip, {^dev, p, v}} <- s.addresses, v > s.now, into: "" do
            flag = if p <= s.now, do: "deprecated ", else: ""
            "\tinet6 #{ip} prefixlen 64 #{flag}pltime #{max(p - s.now, 0)} vltime #{v - s.now}\n"
          end

        """
        #{dev}: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
        \tether 02:00:00:00:00:0#{i + 1}
        \tinet6 fe80::1%#{dev} prefixlen 64 scopeid 0x#{i + 1}
        """ <> rows
      end

    {:ok, text}
  end

  defp service(host, :wan_interfaces), do: kernel(host, "/sbin/ifconfig", ~w(-L -f inet:cidr -a))
  defp service(_, :ipv6_forwarding), do: {:ok, "1"}
  defp service(h, :kea6_process), do: {:ok, Map.get(read(h).processes, "kea6", "")}
  defp service(h, :radvd_process), do: {:ok, Map.get(read(h).processes, "radvd", "")}

  defp service(h, :dhcp6_listeners) do
    row = if read(h).processes["kea6"], do: "root kea-dhcp6 82 8 udp6 *:547 *:*", else: ""
    {:ok, "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\n" <> row}
  end

  defp service(h, {:wan_child, name, "81"}), do: {:ok, read(h).processes[name]}
  defp service(h, {:ipv6, name, "onestatus"}), do: {:ok, read(h).processes[name]}

  defp service(h, {:ipv6, name, "onestop"}) do
    Agent.update(h, &%{&1 | processes: Map.delete(&1.processes, name)})
    {:ok, "stopped"}
  end

  defp service(h, {:wan_ipv6, name, deadline}) do
    true = deadline > read(h).now
    Agent.update(h, &put_in(&1.processes[name], "82"))

    if is_pid(read(h).interrupt) do
      send(read(h).interrupt, {:started, name})
      Process.sleep(:infinity)
    end

    {:ok, "started"}
  end

  defp service(_, {:unbound, "context"}), do: {:ok, "configured"}

  defp service(h, {:unbound, "hosts"}) do
    {:ok, Enum.map_join(read(h).records, "\n", fn {name, ip} -> "#{name} 20 IN AAAA #{ip}" end)}
  end

  defp service(h, {:wan_dns, name, ip}) do
    Agent.update(h, fn s ->
      records = if ip, do: Map.put(s.records, name, ip), else: Map.delete(s.records, name)
      %{s | records: records}
    end)

    {:ok, "ok"}
  end

  test "review is opt-in, private and bound to a single unexpired state", %{
    pid: pid,
    grant: g,
    opts: opts,
    host: host
  } do
    refute view(pid).controls
    :ok = PrivateFiles.replace(g, @grant)
    File.chmod!(g, 0o640)
    refute view(pid).controls
    File.chmod!(g, 0o600)
    File.ln!(g, g <> ".link")
    refute view(pid).controls
    File.rm!(g <> ".link")
    report = view(pid)
    assert report.controls and report.services
    File.write!(opts[:source].path, @xml <> "\n")
    assert {:error, :stale_preview} = web(pid, "refresh", report)
    one = view(pid)
    two = view(pid)
    assert {:error, :stale_preview} = web(pid, "refresh", one)
    assert {:error, :stale_preview} = web(pid, "refresh", two)
    report = view(pid)

    :sys.replace_state(pid, fn s ->
      put_in(s.wan_review, put_elem(s.wan_review, 1, System.monotonic_time(:millisecond)))
    end)

    assert {:error, :stale_preview} = web(pid, "refresh", report)
    report = view(pid)
    File.rm!(g)
    assert {:error, :stale_preview} = web(pid, "refresh", report)
    assert read(host).packets == []
  end

  test "one operator review covers two LANs, DNS, DHCP and RA, then only the previous generation retires",
       %{pid: pid, host: h, grant: g, opts: opts} do
    :ok = PrivateFiles.replace(g, @grant)
    report = view(pid)

    assert {:ok, %{status: :bound, lans: [_, _], deprecated: []} = bound} =
             web(pid, "refresh", report)

    assert read(h).packets == [1, 3]
    assert map_size(read(h).processes) == 2
    assert read(h).records["gw-em2.pd.home.arpa."] == "2001:db8:b:2::1"
    refute JSON.encode!(bound) =~ ~r/(client|server|mac|02:00:|wan.json|config.xml|iaid|em0)/
    set(h, now: @initial.now + 30, offer: 12)
    assert {:ok, %{status: :bound}} = Gateway.request(pid, ["wan_refresh"])
    assert {:error, :stale_preview} = web(pid, "drain", bound)
    assert %{deprecated: [first, _]} = fresh = view(pid)
    assert first.preferred_until == @initial.now + 30
    assert first.kernel_expires == @initial.now + 90
    assert read(h).records["gw-em2.pd.home.arpa."] == "2001:db8:c:2::1"
    assert {:ok, %{status: :paused}} = web(pid, "drain", fresh)
    assert {:error, :stale_preview} = web(pid, "refresh", fresh)
    assert %{processes: p, addresses: a, records: r} = read(h)
    assert [p, a, r] == [%{}, %{}, %{}]
    assert File.read!(opts[:source].path) == @xml
    assert {:ok, rows} = ChangeAudit.list(opts[:audit])

    assert Enum.any?(
             rows,
             &match?(%{"origin" => "web", "action" => "wan.drain", "outcome" => "ok"}, &1)
           )
  end

  test "losing the grant during DHCP never installs an alias", %{pid: pid, host: h, grant: g} do
    :ok = PrivateFiles.replace(g, @grant)

    set(h,
      interrupt: fn
        3 -> File.rm!(g)
        _ -> :ok
      end
    )

    assert {:error, _} = web(pid, "refresh", view(pid))
    assert read(h).packets == [1, 3]
    assert read(h).addresses == %{}
  end

  test "writer dies after Kea starts, restart drains before any new upstream response", %{
    pid: pid,
    host: h,
    opts: opts,
    run: dir
  } do
    set(h, interrupt: self())
    send(pid, :wan_tick)
    assert_receive {:started, "kea6"}, 3000
    kill(pid)
    assert map_size(read(h).records) == 2
    assert map_size(read(h).addresses) == 2
    assert File.read!(opts[:wan].file) =~ "serving"
    set(h, offer: :offline, interrupt: nil)
    next = boot(opts)
    assert view(next).status == :pending
    assert read(h).packets == [1, 3]
    refute File.exists?(Path.join(dir, "wan-services.json"))
    assert %{records: r, processes: p, addresses: a} = read(h)
    assert [r, p, a] == [%{}, %{}, %{}]
    assert {:error, :no_binding} = Gateway.request(next, ["wan_refresh"])
    assert read(h).packets == [1, 3, 1]
  end

  test "loss of renewal, expiry and a cold boot never replay a lease or web review", %{
    pid: pid,
    host: h,
    opts: opts,
    run: dir,
    grant: g
  } do
    :ok = PrivateFiles.replace(g, @grant)
    assert {:ok, %{status: :bound}} = Gateway.request(pid, ["wan_refresh"])
    report = view(pid)
    set(h, now: @initial.now + 130, offer: :offline)
    send(pid, :wan_tick)
    assert view(pid).status == :error
    assert read(h).processes == %{} and read(h).records == %{}
    assert read(h).packets == [1, 3, 6]
    set(h, now: @initial.now + 210, offer: 13)
    assert {:ok, %{status: :bound}} = Gateway.request(pid, ["wan_refresh"])
    assert read(h).packets == [1, 3, 6, 1, 3]
    kill(pid)
    # A simulated power loss discards /var/run and all kernel/daemon state.
    File.rm_rf!(dir)
    :ok = PrivateFiles.directory(%{uid: opts[:wan].uid, dir: dir})
    set(h, %{@initial | offer: 14, now: @initial.now + 220})
    next = boot(opts)
    refute view(next).controls
    :ok = PrivateFiles.replace(g, @grant)
    assert {:error, :stale_preview} = web(next, "refresh", report)
    assert {:ok, %{address: "2001:db8:e:1::1/64"}} = Gateway.request(next, ["wan_refresh"])
    assert read(h).packets == [1, 3]
    assert File.read!(opts[:source].path) == @xml
  end

  test "a v1 review reports the retained alias lifetime after an early renewal", %{
    pid: pid,
    opts: opts,
    grant: g,
    host: h
  } do
    legacy =
      @config
      |> Map.drop([:services, :grace, :lans])
      |> Map.merge(%{version: 1, lan: "em1", subnet: 1})

    :ok = PrivateFiles.replace(opts[:wan].config, JSON.encode!(legacy))
    :ok = PrivateFiles.replace(g, @grant)
    assert {:ok, %{lans: [first], services: false}} = web(pid, "refresh", view(pid))
    set(h, now: @initial.now + 30)
    assert {:ok, %{lans: [^first], expires: expires} = report} = web(pid, "refresh", view(pid))
    assert expires == @initial.now + 230
    assert first.preferred_until == @initial.now + 150
    send(pid, :wan_tick)
    assert {:ok, %{status: :paused}} = web(pid, "drain", report)
  end

  @tag capture_log: true
  test "a failed expiry blocks changes, invalidates approval and forces a new solicitation", %{
    host: h,
    pid: pid,
    run: dir,
    grant: g
  } do
    :ok = PrivateFiles.replace(g, @grant)
    assert {:ok, %{status: :bound}} = Gateway.request(pid, ["wan_refresh"])
    review = view(pid)
    assert review.controls
    path = Path.join([dir, "wan-services", "radvd", "active.conf"])
    expected = File.read!(path)
    :ok = PrivateFiles.replace(path, "foreign")
    set(h, now: @initial.now + 130)
    send(pid, :wan_tick)
    assert %{status: :error, controls: false} = view(pid)
    assert {:ok, %{recovery_required: true}} = Gateway.request(pid, ["status"])
    assert {:error, :recovery_required} = Gateway.request(pid, ["wan_refresh"])
    assert read(h).packets == [1, 3]
    assert File.read!(path) == "foreign"
    :ok = PrivateFiles.replace(path, expected)
    send(pid, :wan_tick)
    assert {:ok, %{status: :pending}} = Gateway.request(pid, ["wan_status"])
    assert {:error, :stale_preview} = web(pid, "refresh", review)
    assert read(h).addresses == %{}
    assert {:ok, %{status: :bound}} = Gateway.request(pid, ["wan_refresh"])
    assert read(h).packets == [1, 3, 1, 3]
  end

  test "a foreign runtime file blocks restart until cleanup can prove ownership", %{
    host: h,
    pid: pid,
    opts: opts,
    run: run,
    grant: g
  } do
    :ok = PrivateFiles.replace(g, @grant)
    assert {:ok, %{status: :bound}} = Gateway.request(pid, ["wan_refresh"])
    kill(pid)
    path = Path.join([run, "wan-services", "radvd", "active.conf"])
    expected = File.read!(path)
    :ok = PrivateFiles.replace(path, "foreign")
    next = boot(opts)
    assert %{status: :error, controls: false} = view(next)
    assert {:ok, %{recovery_required: true}} = Gateway.request(next, ["status"])
    assert {:error, :recovery_required} = Gateway.request(next, ["wan_refresh"])

    for command <- [
          ["stage", "0", "alias-add", "em1", "192.0.2.10/32"],
          ["service", "kea", "start"],
          ["pd_refresh"]
        ] do
      assert {:error, :recovery_required} = Gateway.request(next, command)
    end

    assert File.read!(path) == "foreign"
    assert map_size(read(h).addresses) == 2
    :ok = PrivateFiles.replace(path, expected)
    send(next, :wan_tick)
    assert %{status: :pending} = view(next)
    assert read(h).addresses == %{}
    assert read(h).packets == [1, 3]
  end

  test "the edit listener rejects raw, unauthenticated or malformed controls", %{pid: pid} do
    call = fn password, args ->
      JSON.encode!([1, password, args])
      |> EditControl.handle(&(&1 == "step-up"), &Gateway.request(pid, &1, :web), nil, nil)
      |> JSON.decode!()
    end

    assert [1, "error", "denied"] = call.("login", ["wan_overview"])
    assert [1, "ok", %{"controls" => false}] = call.("step-up", ["wan_overview"])

    for args <- [
          ["wan_status"],
          ["wan_refresh"],
          ["wan_drain"],
          ["wan_apply", "refresh", "short"],
          ["wan_apply", "drain", String.duplicate("x", 64)],
          ["wan_apply", "other", String.duplicate("0", 64)]
        ] do
      assert [1, "error", "invalid_request"] = call.("step-up", args)
    end
  end

  # Reuse the deterministic clock and peripheral adapters, with real journals
  # and supervised gateway processes. Use GAOSENSE_WAN_CYCLES for an extended run.
  @cycles String.to_integer(System.get_env("GAOSENSE_WAN_CYCLES", "3"))
  @tag timeout: max(60_000, @cycles * 10_000)
  test "repeated renumbering and writer recovery retain bounded state", %{
    pid: first,
    host: h,
    opts: opts,
    run: dir
  } do
    assert @cycles in 1..10_000

    primary =
      @config
      |> Map.take([:wan, :client, :server, :length, :iaid, :aggregate])
      |> Map.put(:aggregate, "2001:db8::/40")

    backup = %{
      primary
      | wan: "em3",
        iaid: 8,
        aggregate: "2001:db8:ab00::/40",
        client: "00:03:00:01:02:00:00:00:00:03",
        server: "00:03:00:01:02:00:00:00:00:04"
    }

    pair =
      Map.merge(Map.take(@config, [:lans, :grace, :services]), %{
        version: 3,
        upstreams: [primary, backup]
      })

    xml = String.replace(@xml, "</interfaces>", "<opt2><if>em3</if><enable/></opt2></interfaces>")
    :ok = PrivateFiles.replace(opts[:source].path, xml)
    :ok = PrivateFiles.replace(opts[:wan].config, JSON.encode!(pair))
    started = System.monotonic_time(:millisecond)

    pid =
      Enum.reduce(1..@cycles, first, fn i, pid ->
        now = @initial.now + i * 90
        set(h, now: now, offer: 11, packets: [])
        assert {:ok, %{status: :bound, deprecated: []}} = Gateway.request(pid, ["wan_refresh"])
        set(h, now: now + 30, offer: 12)

        assert {:ok, %{status: :bound, deprecated: [_, _]}} =
                 Gateway.request(pid, ["wan_refresh"])

        assert read(h).packets == [1, 3, 5]
        assert view(pid).upstream == :primary

        # Withhold a renewal. Only a fresh SOLICIT and REQUEST on em3 work.
        set(h, now: now + 60, offer: 0xAB01)

        assert {:ok, %{status: :bound, upstream: :backup, deprecated: [_, _]}} =
                 Gateway.request(pid, ["wan_refresh"])

        assert read(h).packets == [1, 3, 5, 5, 1, 3]
        assert view(pid).upstream == :backup

        for subnet <- 1..2 do
          assert read(h).records["gw-em#{subnet}.pd.home.arpa."] == "2001:db8:ab01:#{subnet}::1"
          refute read(h).addresses["2001:db8:b:#{subnet}::1"]
          assert {_, retired, _} = read(h).addresses["2001:db8:c:#{subnet}::1"]
          assert retired == now + 60
        end

        assert map_size(read(h).processes) == 2
        assert map_size(read(h).records) == 2
        assert map_size(read(h).addresses) == 4

        if @cycles > 3 and (rem(i, 10) == 0 or i in [1, @cycles]) do
          :erlang.garbage_collect(pid)
          metrics = Process.info(pid, [:memory, :message_queue_len])
          elapsed = System.monotonic_time(:millisecond) - started

          IO.inspect({i, elapsed, metrics, :erlang.system_info(:port_count)},
            label: "WAN cycles, ms, writer, ports"
          )
        end

        pid =
          if rem(i, 10) == 0 or i == @cycles do
            set(h, offer: :offline)
            kill(pid)
            boot(opts)
          else
            assert {:ok, %{status: :paused}} = Gateway.request(pid, ["wan_drain"])
            pid
          end

        s = read(h)
        assert [s.addresses, s.records, s.processes] == [%{}, %{}, %{}]
        assert File.read!(opts[:source].path) == xml
        assert File.read!(opts[:wan].file) == "[1,[]]"
        refute File.exists?(Path.join(dir, "wan-services.json"))
        assert length(File.ls!(opts[:audit].dir)) <= 256

        pid
      end)

    assert Process.alive?(pid)
    assert {:ok, %{pending: nil, recovery_required: false}} = Gateway.request(pid, ["status"])
  end
end
