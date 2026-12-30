defmodule GaoSense.Configd.WanPrefixTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{WanPrefix, WanDHCP6, PrivateFiles, Gateway}

  @moduletag :tmp_dir
  @cfg %{
    "version" => 1,
    "wan" => "em0",
    "lan" => "em1",
    "iaid" => 7,
    "client" => "00:03:00:01:02:00:00:00:00:01",
    "server" => "00:03:00:01:02:00:00:00:00:02",
    "aggregate" => "2001:db8::/32",
    "length" => 56,
    "subnet" => 19
  }
  @xml "<opnsense><interfaces><wan><if>em0</if><enable/></wan><lan><if>em1</if><enable/></lan></interfaces></opnsense>"
  @a 0x20010DB8000200000000000000000000
  @b 0x20010DB8000300000000000000000000
  @ip "2001:db8:2:13::1"
  @new "2001:db8:3:13::1"
  @mac "02:00:00:00:00:02"

  defp opt(k, v), do: <<k::16, byte_size(v)::16, v::binary>>
  defp prefix(n, p \\ 60, v \\ 120), do: opt(26, <<p::32, v::32, 56, n::128>>)

  defp answer(<<kind, xid::binary-size(3), data::binary>>, cfg, values, extra \\ "") do
    assert :binary.match(data, opt(1, cfg.client)) != :nomatch
    assert :binary.match(data, opt(2, cfg.server)) != :nomatch == kind in [3, 5]

    assert :binary.match(data, <<25::16, 41::16, 7::32, 0::64, 26::16, 25::16, 0::64, 56>>) !=
             :nomatch

    send(self(), {:sent, kind})
    reply = if kind == 1, do: 2, else: 7

    {:ok,
     <<reply, xid::binary>> <>
       opt(1, cfg.client) <>
       opt(2, cfg.server) <>
       opt(25, <<7::32, 20::32, 40::32, values::binary>>) <> extra}
  end

  test "an IA_PD exchange pins the server, requests exactly the offer and rebinds without server-id" do
    {:ok, c} = WanDHCP6.config(JSON.encode!(@cfg))

    assert {:ok, %{address: @ip, t1: 20, t2: 40}} =
             WanDHCP6.exchange(c, nil, 10, fn request ->
               if :binary.first(request) == 3, do: assert(String.ends_with?(request, <<@a::128>>))
               answer(request, c, prefix(@a))
             end)

    assert_received {:sent, 1}
    assert_received {:sent, 3}
    prev = %{prefix: @a, renew: 30, rebind: 50, expires: 130}
    assert {:ok, :unchanged} = WanDHCP6.exchange(c, prev, 29, nil)

    assert {:ok, %{address: @new}} =
             WanDHCP6.exchange(c, prev, 30, &answer(&1, c, prefix(@a, 0, 0) <> prefix(@b)))

    assert_received {:sent, 5}
    assert {:ok, :withdraw} = WanDHCP6.exchange(c, prev, 50, &answer(&1, c, prefix(@a, 0, 0)))
    assert_received {:sent, 6}
    assert {:ok, %{address: @new}} = WanDHCP6.exchange(c, prev, 130, &answer(&1, c, prefix(@b)))
    assert_received {:sent, 1}
    assert_received {:sent, 3}
  end

  test "withdrawals or changes to an unbound offer do not establish a lease" do
    {:ok, c} = WanDHCP6.config(JSON.encode!(@cfg))

    for value <- [prefix(@a, 0, 0), prefix(@b)] do
      assert {:error, :no_binding} =
               WanDHCP6.exchange(c, nil, 10, fn
                 <<1, _::binary>> = request -> answer(request, c, prefix(@a))
                 <<3, _::binary>> = request -> answer(request, c, value)
               end)
    end
  end

  test "no reply can select a different server, aggregate, subnet length or hidden extra option" do
    {:ok, c} = WanDHCP6.config(JSON.encode!(@cfg))

    for m <- [
          %{"wan" => "em1"},
          %{"subnet" => 256},
          %{"length" => 64},
          %{"client" => @cfg["server"]},
          %{"aggregate" => "::/0"},
          %{"unexpected" => true},
          %{"iaid" => -1},
          %{"lan" => "em1%9"}
        ] do
      assert {:error, :invalid_parameters} = WanDHCP6.config(JSON.encode!(Map.merge(@cfg, m)))
    end

    for invalid <- [
          prefix(@a + 1),
          prefix(0xFC000000000000000000000000000000),
          prefix(@a, 121, 120),
          prefix(@a, 0, 0),
          prefix(@a) <> prefix(@b),
          opt(26, <<60::32, 120::32, 64, @a::128>>),
          opt(26, <<60::32, 120::32, 56, @a::128, 67::16, 1::16, 60>>)
        ] do
      assert {:error, :no_binding} = WanDHCP6.exchange(c, nil, 10, &answer(&1, c, invalid))
    end

    for extra <- [
          opt(13, <<1::16>>),
          opt(2, c.server),
          opt(1, c.client),
          <<0, 1, 3>>,
          String.duplicate("x", 4100)
        ] do
      assert {:error, :no_binding} =
               WanDHCP6.exchange(c, nil, 10, &answer(&1, c, prefix(@a), extra))
    end

    for mutation <- [
          fn <<k, x, body::binary>> -> <<k, Bitwise.bxor(x, 1), body::binary>> end,
          fn bytes -> :binary.replace(bytes, c.server, c.client) end,
          fn bytes -> :binary.replace(bytes, <<7::32, 20::32>>, <<8::32, 20::32>>) end,
          fn bytes -> :binary.replace(bytes, <<20::32, 40::32>>, <<51::32, 40::32>>) end
        ] do
      assert {:error, :no_binding} =
               WanDHCP6.exchange(c, nil, 10, fn packet ->
                 {:ok, bytes} = answer(packet, c, prefix(@a))
                 {:ok, mutation.(bytes)}
               end)
    end
  end

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    Process.put(:clock, 1_800_000_000)
    Process.put(:live, %{})
    Process.put(:reply, prefix(@a))
    config = Path.join(dir, "client")
    :ok = PrivateFiles.replace(config, JSON.encode!(@cfg))

    s = %{
      WanPrefix.store()
      | file: Path.join(dir, "wan.json"),
        config: config,
        uid: File.stat!(dir).uid,
        sleep: fn _ -> :ok end,
        run: &run/2,
        clock: &clock/0,
        mono: &clock/0,
        audit: nil,
        profiles: nil,
        services: fn env, active, retired ->
          send(self(), {:services, env.services_enabled, active, retired})
          Process.get(if(env.services_enabled, do: :service_result, else: :drain_result), :ok)
        end,
        request: fn "em0", _, cfg, lease, now ->
          WanDHCP6.exchange(cfg, lease, now, &answer(&1, cfg, Process.get(:reply)))
        end
    }

    %{s: s}
  end

  defp clock, do: Process.get(:clock)
  defp run("/sbin/sysctl", _), do: {:ok, "1\n"}

  defp run("/usr/bin/netstat", _) do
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

  defp run("/sbin/ifconfig", [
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
    send(self(), {:install, ip})
    Process.put({:dev, ip}, dev)

    Process.put(
      :live,
      Map.put(
        Process.get(:live),
        ip,
        {clock() + String.to_integer(p), clock() + String.to_integer(v)}
      )
    )

    {:ok, ""}
  end

  defp run("/sbin/ifconfig", [dev, "inet6", ip, "-alias"]) do
    assert Process.get({:dev, ip}, "em1") == dev
    send(self(), {:remove, ip})
    Process.put(:live, Map.delete(Process.get(:live), ip))
    {:ok, ""}
  end

  defp run("/sbin/ifconfig", args) do
    assert args in [~w(-L -f inet:cidr -a), ~w(-f inet:cidr -a)]

    dynamic = fn dev ->
      for {ip, {p, v}} <- Process.get(:live),
          v > clock(),
          Process.get({:dev, ip}, "em1") == dev,
          into: "" do
        flags =
          cond do
            Process.get(:duplicate) == ip -> "duplicated "
            p <= clock() -> "deprecated "
            true -> ""
          end

        "\tinet6 #{ip} prefixlen 64 #{flags}pltime #{max(0, p - clock())} vltime #{v - clock()}\n"
      end
    end

    {:ok,
     """
     em0: flags=8843<UP,BROADCAST> metric 0 mtu 1500
     \tether 02:00:00:00:00:01
     \tinet6 fe80::1%em0 prefixlen 64 scopeid 0x1
     \tstatus: #{Process.get(:carrier, "active")}
     em1: flags=8843<UP,BROADCAST> metric 0 mtu 1500
     \tether #{@mac}
     """ <>
       dynamic.("em1") <>
       Process.get(:extra, "") <>
       """
       em2: flags=8843<UP,BROADCAST> metric 0 mtu 1500
       \tether 02:00:00:00:00:03
       """ <>
       dynamic.("em2") <>
       """
       em3: flags=8843<UP,BROADCAST> metric 0 mtu 1500
       \tether 02:00:00:00:00:04
       \tinet6 fe80::3%em3 prefixlen 64 scopeid 0x4
       """ <>
       dynamic.("em3") <>
       """
       em4: flags=8843<UP,BROADCAST> metric 0 mtu 1500
       \tether 02:00:00:00:00:05
       """ <> dynamic.("em4")}
  end

  defp refresh(s, lease \\ nil),
    do: WanPrefix.run(s, :refresh, lease, fn -> {:ok, Process.get(:xml, @xml)} end)

  @ip2 "2001:db8:2:14::1"
  @new2 "2001:db8:3:14::1"
  @multi @cfg
         |> Map.drop(["lan", "subnet"])
         |> Map.merge(%{
           "version" => 2,
           "grace" => 55,
           "services" => true,
           "lans" => [%{"lan" => "em1", "subnet" => 19}, %{"lan" => "em2", "subnet" => 20}]
         })

  defp multi(s, updates \\ %{}) do
    Process.put(
      :xml,
      String.replace(@xml, "</interfaces>", "<opt1><if>em2</if><enable/></opt1></interfaces>")
    )

    :ok = PrivateFiles.replace(s.config, JSON.encode!(Map.merge(@multi, updates)))
  end

  defp renew(prefix) do
    Process.put(:clock, clock() + 20)
    Process.put(:reply, prefix)
  end

  @primary @cfg
           |> Map.take(~w(wan client server iaid aggregate length))
           |> Map.put("aggregate", "2001:db8:2::/48")
  @standby %{
    @primary
    | "wan" => "em3",
      "aggregate" => "2001:db8:3::/48",
      "client" => "00:03:00:01:02:00:00:00:00:03",
      "server" => "00:03:00:01:02:00:00:00:00:04"
  }
  @pair @multi
        |> Map.take(~w(lans grace services))
        |> Map.merge(%{"version" => 3, "upstreams" => [@primary, @standby]})

  defp dual(s) do
    multi(s)

    xml =
      String.replace(
        Process.get(:xml),
        "</interfaces>",
        "<opt2><if>em3</if><enable/></opt2></interfaces>"
      )

    Process.put(:xml, xml)
    :ok = PrivateFiles.replace(s.config, JSON.encode!(@pair))

    request = fn dev, _, cfg, lease, now ->
      send(self(), {:uplink, dev, lease && lease.prefix})

      case Process.get(dev, :ready) do
        :ready ->
          n = if dev == "em0", do: @a, else: @b
          WanDHCP6.exchange(cfg, lease, now, &answer(&1, cfg, prefix(n)))

        :bad_reply ->
          WanDHCP6.exchange(cfg, lease, now, &answer(&1, cfg, prefix(@b)))

        :timeout ->
          WanDHCP6.exchange(cfg, lease, now, fn _ -> {:error, :timeout} end)

        f when is_function(f) ->
          f.()

        reason ->
          {:error, reason}
      end
    end

    %{s | request: request}
  end

  test "v3 requires two unambiguous uplinks and disjoint authorized aggregates" do
    assert {:ok, %{upstreams: [_, _], services: true}} = WanDHCP6.config(JSON.encode!(@pair))

    for upstreams <- [
          [@primary],
          [@primary, @standby, @standby],
          [@primary, %{@standby | "wan" => "em0"}],
          [@primary, %{@standby | "wan" => "em2"}],
          [@primary, %{@standby | "client" => @primary["client"]}],
          [@primary, %{@standby | "aggregate" => "2001:db8::/32"}],
          [@primary, %{@standby | "length" => 64}],
          [@primary, Map.put(@standby, "priority", 2)]
        ] do
      assert {:error, :invalid_parameters} =
               WanDHCP6.config(JSON.encode!(%{@pair | "upstreams" => upstreams}))
    end
  end

  test "a lost renewal starts fresh on backup, stays there, then fails back without crossing leases",
       %{s: s} do
    s = dual(s)
    assert {:ok, %{upstream: :primary}, lease} = refresh(s)
    assert_received {:uplink, "em0", nil}
    Process.put("em0", :timeout)
    renew(prefix(@a))

    assert {:ok, %{upstream: :backup, address: @new <> "/64", deprecated: [_, _]}, backup} =
             refresh(s, lease)

    assert_received {:uplink, "em0", @a}
    assert_received {:uplink, "em3", nil}
    assert {_, until} = Process.get(:live)[@ip]
    assert until == clock() + 55
    Process.put("em0", :ready)
    assert {:ok, %{upstream: :backup}, ^backup} = refresh(s, backup)
    refute_received {:uplink, _, _}
    renew(prefix(@b))
    assert {:ok, %{upstream: :backup}, renewed} = refresh(s, backup)
    assert_received {:uplink, "em3", @b}
    refute_received {:uplink, "em0", _}
    Process.put("em3", :timeout)
    renew(prefix(@b))
    assert {:ok, %{upstream: :primary, address: @ip <> "/64"}, _} = refresh(s, renewed)
    assert_received {:uplink, "em3", @b}
    assert_received {:uplink, "em0", nil}
  end

  test "an invalid reply cannot force selection of a different provider", %{s: s} do
    s = dual(s)
    Process.put("em0", :bad_reply)
    assert {:error, :no_binding} = refresh(s)
    Process.put("em0", :ready)
    assert {:ok, _, lease} = refresh(s)
    live = Process.get(:live)
    Process.put("em0", :bad_reply)
    renew(prefix(@a))
    assert {:error, :no_binding} = refresh(s, lease)
    refute_received {:uplink, "em3", _}
    assert Process.get(:live) == live
  end

  test "missing carrier on an assigned primary selects only the backup", %{s: s} do
    s = dual(s)
    Process.put(:carrier, "no carrier")
    assert {:ok, %{upstream: :backup}, _} = refresh(s)
    assert_received {:uplink, "em3", nil}
    refute_received {:uplink, "em0", _}
  end

  test "misassigned backup, port conflicts and changed authority cannot select another client", %{
    s: s
  } do
    s = dual(s)
    xml = Process.get(:xml)
    Process.put(:xml, String.replace(xml, "<if>em3</if>", "<if>em1</if>"))
    assert {:error, :wan_conflict} = refresh(s)
    refute_received {:uplink, _, _}
    Process.put(:xml, xml)
    Process.put("em0", :eaddrinuse)
    assert {:error, :wan_port_in_use} = refresh(s)

    Process.put("em0", fn ->
      File.rm!(s.config)
      {:error, :timeout}
    end)

    assert {:error, :wan_conflict} = refresh(s)
    refute_received {:uplink, "em3", _}
    assert Process.get(:live) == %{}
  end

  test "dual failures preserve finite lifetimes and explicit revocation cannot trigger fallback",
       %{s: s} do
    s = dual(s)
    assert {:ok, _, lease} = refresh(s)
    live = Process.get(:live)
    Process.put("em0", :timeout)
    Process.put("em3", :timeout)
    renew(prefix(@a))
    assert {:error, :no_binding} = refresh(s, lease)
    assert_received {:uplink, "em3", nil}
    assert Process.get(:live) == live
    Process.put("em0", fn -> {:ok, :withdraw} end)
    assert {:ok, %{status: :withdrawn}, nil} = refresh(s, lease)
    assert Process.get(:live) == %{}
    refute_received {:uplink, "em3", _}
  end

  test "v2 requires one to four distinct LANs with distinct in-range subnet numbers" do
    for count <- 1..4 do
      lans = for n <- 1..count, do: %{"lan" => "em#{n}", "subnet" => n}

      assert {:ok, %{lans: targets, version: 2, grace: 55, services: true}} =
               WanDHCP6.config(JSON.encode!(%{@multi | "lans" => lans}))

      assert length(targets) == count
    end

    [one, two] = @multi["lans"]

    for invalid <- [
          %{"services" => 1},
          %{"grace" => -1},
          %{"grace" => 301},
          %{"grace" => 0.2},
          %{"version" => 3},
          %{"lan" => "em3"},
          %{"lans" => []},
          %{"lans" => [one, %{two | "lan" => "em1"}]},
          %{"lans" => [one, %{two | "subnet" => 19}]},
          %{"lans" => [%{one | "lan" => "em0"}]},
          %{"lans" => [%{one | "subnet" => 256}]},
          %{"lans" => [Map.put(one, "extra", true)]},
          %{"lans" => for(n <- 1..5, do: %{"lan" => "em#{n}", "subnet" => n})}
        ] do
      assert {:error, :invalid_parameters} =
               WanDHCP6.config(JSON.encode!(Map.merge(@multi, invalid)))
    end
  end

  test "four LANs and two generations fit the bounded journal through another rotation", %{s: s} do
    lans = for n <- 1..4, do: %{"lan" => "em#{n}", "subnet" => n}
    multi(s, %{"lans" => lans})
    more = "<opt2><if>em3</if><enable/></opt2><opt3><if>em4</if><enable/></opt3>"
    Process.put(:xml, String.replace(Process.get(:xml), "</interfaces>", more <> "</interfaces>"))
    {:ok, %{lans: [_, _, _, _]}, first} = refresh(s)
    renew(prefix(@b))
    {:ok, %{deprecated: [_, _, _, _]}, second} = refresh(s, first)
    renew(prefix(0x20010DB8000400000000000000000000))
    assert {:ok, %{deprecated: [_, _, _, _]}, _} = refresh(s, second)
    assert [2, "ready", rows, [], []] = JSON.decode!(File.read!(s.file))
    assert length(rows) == 8
    assert byte_size(File.read!(s.file)) < 4096
    assert map_size(Process.get(:live)) == 8
    assert {:ok, _, nil} = WanPrefix.run(s, :drain, nil, nil)
    assert Process.get(:live) == %{}
  end

  test "every downstream assignment and physical interface must remain distinct", %{s: s} do
    multi(s)
    xml = Process.get(:xml)

    for invalid <- [
          @xml,
          String.replace(xml, "opt1", "lan"),
          String.replace(xml, "em2", "em1"),
          String.replace(xml, "<opt1>", "<opt1><ipaddrv6>track6</ipaddrv6>")
        ] do
      Process.put(:xml, invalid)
      assert {:error, :wan_conflict} = refresh(s)
    end

    Process.put(:xml, xml)

    runner = fn path, args ->
      {:ok, output} = run(path, args)
      {:ok, String.replace(output, "02:00:00:00:00:03", @mac)}
    end

    assert {:error, :wan_conflict} = refresh(%{s | run: runner})
    refute_received {:install, _}
    refute_received {:sent, _}
  end

  test "services see all new LANs after DAD and before deprecation, with no sliding grace", %{
    s: s
  } do
    multi(s)
    {:ok, %{lans: [%{device: "em1"}, %{device: "em2"}], deprecated: []}, lease} = refresh(s)
    assert_received {:services, true, [_, _], []}
    old = Process.get(:live)
    renew(prefix(@b))

    hook = fn env, active, retired ->
      assert env.current?.()
      assert Enum.map(active, & &1["address"]) == [@new, @new2]
      assert Enum.map(retired, & &1["address"]) == [@ip, @ip2]
      assert Map.take(Process.get(:live), [@ip, @ip2]) == old
      assert map_size(Process.get(:live)) == 4
      :ok
    end

    assert {:ok, %{services: true, deprecated: [one, two]}, next} =
             refresh(%{s | services: hook}, lease)

    assert one.kernel_expires == clock() + 55
    assert two.preferred_until == clock()
    assert Process.get(:live)[@ip] == {clock(), clock() + 55}
    Process.put(:clock, clock() + 10)
    assert {:ok, %{deprecated: [^one, ^two]}, ^next} = refresh(s, next)
    Process.put(:clock, clock() + 46)
    assert {:ok, %{deprecated: []}, _} = refresh(s, next)
    assert {:ok, rows} = GaoSense.Configd.WanAddress.entries(s)
    assert Enum.map(rows, & &1["address"]) == [@new, @new2]
  end

  test "grace respects old validity and a third generation removes the oldest aliases", %{s: s} do
    multi(s, %{"grace" => 300, "services" => false})
    {:ok, _, first} = refresh(s)
    renew(prefix(@b))
    {:ok, %{deprecated: [one, two]}, second} = refresh(s, first)
    assert one.kernel_expires == first.expires and two.kernel_expires == first.expires
    renew(prefix(0x20010DB8000400000000000000000000))
    assert {:ok, %{deprecated: [_, _]}, _} = refresh(s, second)
    assert_received {:remove, @ip}
    assert_received {:remove, @ip2}
    assert map_size(Process.get(:live)) == 4
    refute_received {:services, true, _, _}
    assert {:ok, %{status: :paused}, nil} = WanPrefix.run(s, :drain, nil, nil)
    assert Process.get(:live) == %{}
  end

  test "failure on the last LAN and rejected service activation undo all new aliases", %{s: s} do
    multi(s)
    {:ok, _, lease} = refresh(s)
    assert_received {:services, true, _, _}
    old = Process.get(:live)
    renew(prefix(@b))
    Process.put(:duplicate, @new2)
    assert {:error, :unconfirmed} = refresh(s, lease)
    assert Process.get(:live) == old
    refute_received {:services, _, _, _}

    Process.delete(:duplicate)
    Process.put(:service_result, {:error, :denied})
    assert {:error, :denied} = refresh(s, lease)
    assert Process.get(:live) == old
    assert_received {:services, true, [_, _], [_, _]}
    refute_received {:remove, @ip}
    refute_received {:remove, @ip2}

    Process.delete(:service_result)
    assert {:ok, %{deprecated: [_, _]}, _} = refresh(s, lease)
  end

  test "uncertain service publication is drained before compensating interrupted LAN updates", %{
    s: s
  } do
    multi(s)
    {:ok, _, lease} = refresh(s)
    renew(prefix(@b))
    Process.put(:service_result, {:error, :recovery_required})
    Process.put(:drain_result, {:error, :recovery_required})
    assert {:error, :recovery_required} = refresh(s, lease)
    assert [2, "serving", [_, _], [_, _], []] = JSON.decode!(File.read!(s.file))
    assert map_size(Process.get(:live)) == 4
    refute_received {:remove, _}

    Process.delete(:drain_result)
    Process.delete(:service_result)
    assert {:ok, _, _} = refresh(s)
    assert_received {:remove, @new}
    assert_received {:remove, @new2}
    assert [2, "ready", [_, _, _, _], [], []] = JSON.decode!(File.read!(s.file))
  end

  test "revocation removes all old aliases despite failed service shutdown or replacement DAD", %{
    s: s
  } do
    multi(s)
    {:ok, _, first} = refresh(s)
    renew(prefix(@a, 0, 0) <> prefix(@b))
    Process.put(:drain_result, {:error, :unconfirmed})
    assert {:error, :unconfirmed} = refresh(s, first)
    assert_received {:services, false, [], []}
    assert Process.get(:live) == %{}

    Process.delete(:drain_result)
    Process.put(:duplicate, @new2)
    assert {:error, :unconfirmed} = refresh(s, first)
    assert Process.get(:live) == %{}
    Process.delete(:duplicate)
    {:ok, %{deprecated: []}, second} = refresh(s, first)
    renew(prefix(@b, 0, 0))
    assert {:ok, %{status: :withdrawn}, nil} = refresh(s, second)
    assert Process.get(:live) == %{}
  end

  test "in-flight aliases are reserved against conflicting downstream delegation", %{s: s} do
    multi(s)
    {:ok, _, _} = refresh(s)
    [2, "ready", before, [], []] = JSON.decode!(File.read!(s.file))
    extra = %{List.last(before) | "address" => @new2}
    :ok = PrivateFiles.replace(s.file, JSON.encode!([2, "staging", before, [extra], []]))
    store = %{name: "kea6", wan_journal: s.file, uid: s.uid}

    pool = fn ip ->
      JSON.encode!(%{
        "Dhcp6" => %{"subnet6" => [%{"pd-pools" => [%{"prefix" => ip, "prefix-len" => 64}]}]}
      })
    end

    refute GaoSense.Configd.ProfileDeploy.pool_clear?(store, pool.("2001:db8:3:14::"))
    refute GaoSense.Configd.ProfileDeploy.pool_clear?(store, pool.("2001:db8:2:13::"))
    assert GaoSense.Configd.ProfileDeploy.pool_clear?(store, pool.("2001:db8:4:13::"))
    assert {:ok, _, _} = refresh(s)
    assert [2, "ready", ^before, [], []] = JSON.decode!(File.read!(s.file))

    for invalid <- [
          [2, "ready", [Map.delete(extra, "preferred")], [], []],
          [2, "ready", [extra, extra], [], []],
          [2, "ready", [Map.put(extra, "expires", 0)], [], []]
        ] do
      :ok = PrivateFiles.replace(s.file, JSON.encode!(invalid))
      assert {:error, :storage} = GaoSense.Configd.WanAddress.entries(s)
      refute GaoSense.Configd.ProfileDeploy.pool_clear?(store, pool.("2001:db8:4:13::"))
    end
  end

  test "a partial renewal rollback keeps the earlier of each distinct lifetime", %{s: s} do
    multi(s)
    {:ok, _, lease} = refresh(s)
    renew(prefix(@a, 32, 180))
    Process.put(:service_result, {:error, :wan_conflict})
    assert {:error, :wan_conflict} = refresh(s, lease)
    assert_received {:services, false, [], []}

    for ip <- [@ip, @ip2] do
      assert Process.get(:live)[ip] == {clock() + 32, lease.expires}
    end

    Process.delete(:service_result)
    Process.put(:reply, prefix(@a))
    assert {:ok, %{deprecated: []}, _} = refresh(s, lease)
  end

  test "a lost deprecation acknowledgement resumes publication without extending grace", %{s: s} do
    multi(s)
    {:ok, _, lease} = refresh(s)
    renew(prefix(@b))

    uncertain = fn path, args ->
      result = run(path, args)

      if match?(["-n", "em1", "inet6", @ip, "prefixlen", "64", "pltime", "0" | _], args),
        do: {:error, :timeout},
        else: result
    end

    assert {:error, :unconfirmed} = refresh(%{s | run: uncertain}, lease)
    assert [2, "published", [_, _], [_, _], [_, _]] = JSON.decode!(File.read!(s.file))
    deadline = clock() + 55
    Process.put(:clock, clock() + 5)
    assert {:ok, %{deprecated: [a, b]}, _} = refresh(s)
    assert a.kernel_expires == deadline and b.kernel_expires == deadline
    assert map_size(Process.get(:live)) == 4
  end

  test "authority loss after DAD rolls back every newly installed alias", %{s: s} do
    multi(s)

    authorize = fn ->
      if map_size(Process.get(:live)) == 2, do: {:error, :denied}, else: {:ok, Process.get(:xml)}
    end

    assert {:error, :wan_conflict} = WanPrefix.run_gateway(s, :refresh, nil, authorize)
    assert Process.get(:live) == %{}
    refute_received {:services, _, _, _}
  end

  test "the gateway must forget a revoked binding if a replacement is no longer authorized", %{
    s: s
  } do
    multi(s)
    {:ok, _, lease} = refresh(s)
    renew(prefix(@a, 0, 0) <> prefix(@b))

    authorize = fn ->
      if Process.put(:authorized, true), do: {:error, :denied}, else: {:ok, Process.get(:xml)}
    end

    assert {:revoked, :wan_conflict} = WanPrefix.run_gateway(s, :refresh, lease, authorize)
    assert Process.get(:live) == %{}
    refute_received {:install, @new}
  end

  test "a partial withdrawal drains all other owned LANs and persists the failed one", %{s: s} do
    multi(s)
    {:ok, _, lease} = refresh(s)
    renew(prefix(@a, 0, 0))

    runner = fn
      "/sbin/ifconfig", ["em1", "inet6", @ip, "-alias"] -> {:error, :timeout}
      path, args -> run(path, args)
    end

    assert {:revoked, :wan_conflict} =
             WanPrefix.run_gateway(%{s | run: runner}, :refresh, lease, fn ->
               {:ok, Process.get(:xml)}
             end)

    assert Map.keys(Process.get(:live)) == [@ip]
    assert [2, "draining", [_, _]] = JSON.decode!(File.read!(s.file))
    offline = %{s | request: fn _, _, _, _, _ -> {:error, :no_binding} end}
    assert {:error, :no_binding} = refresh(offline)
    assert Process.get(:live) == %{}
    Process.put(:reply, prefix(@b))
    assert {:ok, %{deprecated: []}, _} = refresh(s)
    assert_received {:remove, @ip}
    assert Enum.sort(Map.keys(Process.get(:live))) == [@new, @new2]
  end

  test "returning to version 1 stops managed services on the retained single LAN", %{s: s} do
    multi(s, %{"lans" => Enum.take(@multi["lans"], 1)})
    {:ok, _, lease} = refresh(s)
    assert_received {:services, true, [_], []}
    :ok = PrivateFiles.replace(s.config, JSON.encode!(@cfg))
    assert {:ok, %{device: "em1"} = report, _} = refresh(s, lease)
    refute Map.has_key?(report, :lans)
    assert_received {:services, false, [], []}
    assert Map.keys(Process.get(:live)) == [@ip]
  end

  test "renewal, restart, renumbering and withdrawal use only verified owned addresses", %{s: s} do
    assert {:ok, %{status: :bound, kernel_expires: 1_800_000_120}, first} = refresh(s)
    assert_received {:install, @ip}
    assert {:ok, _, ^first} = refresh(s, first)
    refute_received {:install, _}
    Process.put(:clock, clock() + 20)
    assert {:ok, %{kernel_expires: 1_800_000_140}, _} = refresh(s, first)
    assert_received {:install, @ip}
    Process.put(:reply, prefix(@b))
    assert {:ok, _, second} = refresh(s)
    assert_received {:install, @new}
    assert_received {:remove, @ip}
    assert Map.keys(Process.get(:live)) == [@new]
    Process.put(:clock, clock() + 40)
    Process.put(:reply, prefix(@b, 0, 0))
    assert {:ok, %{status: :withdrawn}, nil} = refresh(s, second)
    assert Process.get(:live) == %{}
    refute File.read!(s.file) =~ @cfg["client"]
  end

  test "occupied client port is distinguishable without extending a lease", %{s: s} do
    busy = %{s | request: fn _, _, _, _, _ -> {:error, :eaddrinuse} end}
    assert {:error, :wan_port_in_use} = refresh(busy)
    assert Process.get(:live) == %{}
    refute File.exists?(s.file)

    assert {:ok, _, lease} = refresh(s)
    active = Process.get(:live)
    journal = File.read!(s.file)
    Process.put(:clock, clock() + 20)
    assert {:error, :wan_port_in_use} = refresh(busy, lease)
    assert Process.get(:live) == active
    assert File.read!(s.file) == journal
  end

  test "failed DAD rolls back only the new alias and cannot prolong the old lease", %{s: s} do
    {:ok, _, lease} = refresh(s)
    before = Process.get(:live)
    Process.put(:clock, clock() + 20)
    Process.put(:reply, prefix(@b))
    Process.put(:duplicate, @new)
    assert {:error, :unconfirmed} = refresh(s, lease)
    assert Process.get(:live) == before
    assert_received {:remove, @new}
    refute_received {:remove, @ip}

    assert {:error, :no_binding} =
             refresh(%{s | request: fn _, _, _, _, _ -> {:error, :no_binding} end}, lease)

    assert Process.get(:live) == before
  end

  test "a revoked prefix is never kept as a fallback if replacement DAD fails", %{s: s} do
    {:ok, _, lease} = refresh(s)
    Process.put(:clock, clock() + 20)
    Process.put(:reply, prefix(@a, 0, 0) <> prefix(@b))
    Process.put(:duplicate, @new)
    assert {:error, :unconfirmed} = refresh(s, lease)
    assert_received {:remove, @ip}
    assert_received {:remove, @new}
    assert Process.get(:live) == %{}
    assert JSON.decode!(File.read!(s.file)) == [1, []]

    Process.delete(:duplicate)
    assert {:ok, %{status: :bound}, %{address: @new}} = refresh(s, lease)
    assert Map.keys(Process.get(:live)) == [@new]
    refute_received {:remove, @ip}
  end

  test "a renewal cannot overwrite a different owner's alias after probing DAD", %{s: s} do
    {:ok, _, lease} = refresh(s)
    assert_received {:install, @ip}
    journal = File.read!(s.file)
    Process.put(:clock, clock() + 20)
    foreign = %{@ip => {clock() + 120, clock() + 180}}

    runner = fn path, args ->
      if path == "/sbin/sysctl", do: Process.put(:live, foreign)
      run(path, args)
    end

    assert {:error, :wan_conflict} = refresh(%{s | run: runner}, lease)
    refute_received {:install, _}
    refute_received {:remove, _}
    assert Process.get(:live) == foreign
    assert File.read!(s.file) == journal
  end

  test "a renewed preferred lifetime takes effect even if the valid deadline is unchanged", %{
    s: s
  } do
    {:ok, _, lease} = refresh(s)
    Process.put(:clock, clock() + 20)
    Process.put(:reply, prefix(@a, 75, 100))
    assert {:ok, _, renewed} = refresh(s, lease)
    assert Process.get(:live) == %{@ip => {renewed.preferred, lease.expires}}
  end

  test "expired ownership and mismatched lifetimes cannot authorize removal", %{s: s} do
    {:ok, _, _} = refresh(s)
    Process.put(:live, %{@ip => {clock() + 120, clock() + 180}})
    assert {:error, :wan_conflict} = WanPrefix.run(s, :drain, nil, nil)
    Process.put(:live, %{})
    Process.put(:extra, "\tinet6 #{@ip} prefixlen 64\n")
    assert {:error, :wan_conflict} = WanPrefix.run(s, :drain, nil, nil)
    refute_received {:remove, _}
    File.write!(s.file, "[]")
    assert {:error, :wan_conflict} = refresh(s)
  end

  test "changed XML, local authority, existing addresses and insecure file fail closed", %{s: s} do
    assert {:error, :denied} = WanPrefix.run(s, :refresh, nil, fn -> {:error, :denied} end)
    changed = String.replace(@xml, "<lan>", "<lan><ipaddrv6>track6</ipaddrv6>")
    assert {:error, :wan_conflict} = WanPrefix.run(s, :refresh, nil, fn -> {:ok, changed} end)

    assert {:error, :wan_conflict} =
             WanPrefix.run(s, :refresh, nil, fn ->
               if Process.put(:read, true), do: {:ok, changed}, else: {:ok, @xml}
             end)

    Process.put(:extra, "\tinet6 #{@ip} prefixlen 64\n")
    assert {:error, :wan_conflict} = refresh(s)
    File.chmod!(s.config, 0o644)
    assert {:error, :storage} = refresh(s)
    refute_received {:install, _}
  end

  test "short kernel lifetime bounds outages, root can drain without an upstream", %{s: s} do
    Process.put(:reply, prefix(@a, 600, 1200))
    assert {:ok, %{kernel_expires: 1_800_000_300}, _} = refresh(s)
    assert {:ok, %{status: :paused}, nil} = WanPrefix.run(s, :drain, nil, nil)
    assert Process.get(:live) == %{}
    File.rm!(s.config)
    assert {:ok, %{status: :disabled}, nil} = refresh(s)
  end

  test "local watchdog rejects web requests for WAN control and status", %{s: s, tmp_dir: dir} do
    File.rm!(s.config)
    pid = start_supervised!({Gateway, [path: Path.join(dir, "journal"), wan: s]})

    for op <- ~w(wan_refresh wan_status wan_drain),
        do: assert({:error, :invalid_request} = Gateway.request(pid, [op], :web))

    assert {:ok, %{status: :paused}} = Gateway.request(pid, ["wan_drain"])
    assert {:ok, %{status: :disabled}} = Gateway.request(pid, ["wan_refresh"])
    assert {:ok, %{status: :disabled}} = Gateway.request(pid, ["wan_status"])
  end
end
