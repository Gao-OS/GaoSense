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
         "em1",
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

  defp run("/sbin/ifconfig", ["em1", "inet6", ip, "-alias"]) do
    send(self(), {:remove, ip})
    Process.put(:live, Map.delete(Process.get(:live), ip))
    {:ok, ""}
  end

  defp run("/sbin/ifconfig", args) do
    assert args in [~w(-L -f inet:cidr -a), ~w(-f inet:cidr -a)]

    dynamic =
      for {ip, {p, v}} <- Process.get(:live), v > clock(), into: "" do
        flags = if Process.get(:duplicate) == ip, do: "duplicated ", else: ""
        "\tinet6 #{ip} prefixlen 64 #{flags}pltime #{max(0, p - clock())} vltime #{v - clock()}\n"
      end

    {:ok,
     """
     em0: flags=8843<UP,BROADCAST> metric 0 mtu 1500
     \tether 02:00:00:00:00:01
     \tinet6 fe80::1%em0 prefixlen 64 scopeid 0x1
     em1: flags=8843<UP,BROADCAST> metric 0 mtu 1500
     \tether #{@mac}
     """ <> dynamic <> Process.get(:extra, "")}
  end

  defp refresh(s, lease \\ nil), do: WanPrefix.run(s, :refresh, lease, fn -> {:ok, @xml} end)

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
