defmodule GaoSense.Configd.NetworkAdapterTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.NetworkAdapter, as: Adapter
  @ifconfig "/sbin/ifconfig"
  @route "/sbin/route"
  @netstat "/usr/bin/netstat"
  @ifread ~w(-f inet:cidr -a)
  @rtread ~w(-rWn -f inet --libxo json)
  @address ~w(address-set gsl0 192.168.50.2/24)
  @vlan_add ~w(vlan-add gsl0 37)
  @vlan_delete ~w(vlan-delete gsl0 37)
  @route_add ~w(route-add 203.0.113.0/24 192.168.50.2)
  @route_delete ~w(route-delete 203.0.113.0/24 192.168.50.2)
  @nic """
  lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384
  \tinet 127.0.0.1/8
  gsl0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
  \toptions=8<VLAN_MTU>
  \tether 02:01:02:03:04:05
  """
  @old "\tinet 192.168.50.1/24 broadcast 192.168.50.255\n"
  @new "\tinet 192.168.50.2/24 broadcast 192.168.50.255\n"
  @primary @nic <> @old
  @vlan """
  vlan0.37: flags=1008842<BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
  \tether 02:01:02:03:04:05
  \tgroups: vlan
  \tvlan: 37 vlanproto: 802.1q vlanpcp: 0 parent interface: gsl0
  \tmedia: Ethernet autoselect (10Gbase-T <full-duplex>)
  \tstatus: active
  \tnd6 options=29<PERFORMNUD,IFDISABLED,AUTO_LINKLOCAL>
  """
  @tmp String.replace(@vlan, "vlan0.37:", "gsl0.37:")
  @local %{
    "destination" => "192.168.50.0/24",
    "flags" => "U",
    "gateway" => "link#2",
    "mtu" => 1500,
    "weight" => 1,
    "interface-name" => "gsl0"
  }
  @static %{
    @local
    | "destination" => "203.0.113.0/24",
      "flags" => "UGS",
      "gateway" => "192.168.50.2"
  }

  defp routes(rows) do
    family = %{"address-family" => "Internet", "rt-entry" => rows}

    JSON.encode!(%{
      "statistics" => %{"route-information" => %{"route-table" => %{"rt-family" => [family]}}}
    })
  end

  defp probe(ifaces, rows \\ []) do
    fn
      @ifconfig, @ifread -> {:ok, ifaces}
      @netstat, @rtread -> {:ok, routes(rows)}
    end
  end

  defp device(ifaces, rows, steps) do
    key = make_ref()
    Process.put(key, {ifaces, rows, steps})

    runner = fn path, argv ->
      {data, rows, todo} = Process.get(key)

      case {path, argv} do
        {@ifconfig, @ifread} ->
          {:ok, data}

        {@netstat, @rtread} ->
          {:ok, routes(rows)}

        _ ->
          [{^path, ^argv, next, fib, result} | rest] = todo
          Process.put(key, {next, fib, rest})
          result
      end
    end

    {runner, fn -> Process.delete(key) end}
  end

  test "install and verify same-prefix alias before removing a specific address in either direction" do
    {runner, finish} =
      device(@primary, [], [
        {@ifconfig, ~w(-n gsl0 inet 192.168.50.2/24 alias), @primary <> @new, [], {:ok, ""}},
        {@ifconfig, ~w(-n gsl0 inet 192.168.50.1 -alias), @nic <> @new, [], {:ok, ""}},
        {@ifconfig, ~w(-n gsl0 inet 192.168.50.1/24 alias), @nic <> @new <> @old, [], {:ok, ""}},
        {@ifconfig, ~w(-n gsl0 inet 192.168.50.2 -alias), @primary, [], {:ok, ""}}
      ])

    assert {:ok, %{"previous" => "192.168.50.1/24"} = op} = Adapter.prepare(@address, runner)
    assert :ok = Adapter.change(op, :after, runner)
    assert :after = Adapter.state(op, runner)
    assert {:error, :unchanged} = Adapter.prepare(@address, runner)
    assert :ok = Adapter.change(op, :before, runner)
    assert {@primary, [], []} = finish.()
  end

  test "VLAN and route mutations verify before and after, support idempotent rollback and refuse replay" do
    for {add, delete, name, path, create, destroy, data, initial, final} <- [
          {@vlan_add, @vlan_delete, "vlan0.37", @ifconfig, ~w(-n gsl0.37 create name vlan0.37),
           ~w(-n vlan0.37 destroy), @primary <> @vlan, [], []},
          {@route_add, @route_delete, "gsl0", @route, ~w(-n add -net 203.0.113.0/24 192.168.50.2),
           ~w(-n delete -net 203.0.113.0/24 192.168.50.2), @primary, [@local], [@local, @static]}
        ],
        {args, before, after_data, rows, after_rows, step, undo} <- [
          {add, @primary, data, initial, final, create, destroy},
          {delete, data, @primary, final, initial, destroy, create}
        ] do
      {runner, finish} =
        device(before, rows, [
          {path, step, after_data, after_rows, {:ok, ""}},
          {path, undo, before, rows, {:ok, ""}}
        ])

      assert {:ok, %{"device" => ^name} = op} = Adapter.prepare(args, runner)
      assert :ok = Adapter.validate(op)
      assert op == JSON.decode!(JSON.encode!(op))
      assert :before = Adapter.state(op, runner)
      assert :ok = Adapter.change(op, :after, runner)
      assert :after = Adapter.state(op, runner)
      assert {:error, :unchanged} = Adapter.prepare(args, runner)
      assert {:error, :drift} = Adapter.change(op, :after, runner)
      assert :ok = Adapter.change(op, :before, runner)
      assert :ok = Adapter.change(op, :before, runner)
      assert {^before, ^rows, []} = finish.()
    end
  end

  test "lost acknowledgements during alias installation or VLAN rename only permit compensation" do
    for {args, cmd, interim, undo} <- [
          {@address, ~w(-n gsl0 inet 192.168.50.2/24 alias), @primary <> @new,
           ~w(-n gsl0 inet 192.168.50.2 -alias)},
          {@vlan_add, ~w(-n gsl0.37 create name vlan0.37), @primary <> @tmp,
           ~w(-n gsl0.37 destroy)}
        ] do
      {runner, finish} =
        device(@primary, [], [
          {@ifconfig, cmd, interim, [], {:error, :unavailable}},
          {@ifconfig, undo, @primary, [], {:ok, ""}}
        ])

      assert {:ok, op} = Adapter.prepare(args, runner)
      assert {:error, :unconfirmed} = Adapter.change(op, :after, runner)
      assert {:error, :drift} = Adapter.state(op, runner)
      assert {:error, :drift} = Adapter.change(op, :after, runner)
      assert :ok = Adapter.change(op, :before, runner)
      assert {@primary, [], []} = finish.()
    end

    assert {:ok, op} = Adapter.prepare(@vlan_delete, probe(@primary <> @vlan))

    {runner, finish} =
      device(@primary <> @tmp, [], [
        {@ifconfig, ~w(-n gsl0.37 name vlan0.37), @primary <> @vlan, [], {:ok, ""}}
      ])

    assert :ok = Adapter.change(op, :before, runner)
    assert {@primary <> @vlan, [], []} = finish.()
  end

  test "reject aliases, invalid masks, address collisions, nonstandard broadcast or CARP, and drift" do
    for data <- [
          "",
          @nic,
          @primary <> @new,
          @primary <> @old,
          String.replace(@primary, "/24", "/25"),
          String.replace(@primary, "50.255", "50.254"),
          String.replace(@primary, "50.255", "50.255 vhid 11"),
          String.replace(@primary, "8843", "8842"),
          @primary <> String.replace(@nic <> @new, ["lo0", "gsl0"], "em1"),
          @primary <> "em1: flags=8843<UP,BROADCAST> metric 0 mtu 1500\n" <> @new
        ] do
      assert {:error, :drift} = Adapter.prepare(@address, probe(data))
    end

    assert {:ok, op} = Adapter.prepare(@address, probe(@primary))

    for data <- [
          @primary <> @old,
          @nic,
          String.replace(@primary, "04:05", "04:06"),
          String.replace(@primary, "50.1/", "50.5/")
        ] do
      assert {:error, :drift} = Adapter.change(op, :before, probe(data))
    end
  end

  test "destroy only a dedicated, matching, unassigned and unreferenced VLAN" do
    assert {:ok, op} = Adapter.prepare(@vlan_add, probe(@primary))

    for data <- [
          String.replace(@vlan, "8842", "8843"),
          String.replace(@vlan, "gsl0", "em0"),
          String.replace(@vlan, "pcp: 0", "pcp: 1"),
          String.replace(@vlan, "802.1q", "802.1ad"),
          String.replace(@vlan, "vlan: 37", "vlan: 38"),
          String.replace(@vlan, "vlan0.37:", "other37:"),
          String.replace(@vlan, "1500", "1499"),
          String.replace(@vlan, "04:05", "04:06"),
          @vlan <> @tmp,
          @vlan <> @new,
          @vlan <> "\tinet6 fe80::1 prefixlen 64\n",
          @vlan <> "\tdescription: custom\n",
          @vlan <>
            "bridge0: flags=8843<UP,BROADCAST> metric 0 mtu 1500\n\tmember: vlan0.37 flags=0<>\n",
          @vlan <> String.replace(@tmp, "gsl0", "vlan0.37")
        ] do
      assert {:error, :drift} = Adapter.prepare(@vlan_delete, probe(@primary <> data))
      assert {:error, :drift} = Adapter.change(op, :before, probe(@primary <> data))
    end

    assert {:error, :drift} = Adapter.prepare(@vlan_add, probe(@primary <> @tmp))
  end

  test "route must use an unambiguous direct path, default metrics and exact static entry" do
    assert {:ok, op} = Adapter.prepare(@route_add, probe(@primary, [@local]))

    for rows <- [
          [],
          [@local, @local],
          [@local, @static, @static],
          [@local, %{@static | "flags" => "UG"}],
          [@local, %{@static | "weight" => 2}],
          [@local, %{@static | "mtu" => 1400}],
          [@local, %{@static | "gateway" => "192.168.50.5"}],
          [@local, %{@static | "interface-name" => "igb1"}],
          [@local, Map.put(@static, "expire-time", 30)],
          [@local, Map.put(@static, "nhg-kidx", 4)],
          [@local, %{@static | "destination" => "192.168.50.2"}],
          [@local, %{@static | "destination" => "invalid"}]
        ] do
      assert {:error, :drift} = Adapter.prepare(@route_add, probe(@primary, rows))
      assert {:error, :drift} = Adapter.change(op, :before, probe(@primary, rows))
    end

    for gw <- ~w(192.168.50.0 192.168.50.1 192.168.50.255 192.168.51.1) do
      assert {:error, :drift} =
               Adapter.prepare(["route-add", "203.0.113.0/24", gw], probe(@primary, [@local]))
    end

    assert {:error, :drift} =
             Adapter.change(%{op | "device" => "igb1"}, :after, probe(@primary, [@local]))

    assert {:error, :drift} =
             Adapter.change(
               op,
               :before,
               probe(@primary, [@local, %{@static | "destination" => "default"}])
             )
  end

  test "malformed arguments and tampered journals never reach command execution" do
    deny = fn _, _ -> flunk("unexpected command") end

    for args <- [
          [],
          ~w(address-set -a 192.168.50.2/24),
          ~w(address-set lo0 192.168.50.2/24),
          ~w(address-set vlan0.37 192.168.50.2/24),
          ~w(address-set gsl0 192.168.50.2/32),
          ~w(address-set gsl0 192.168.50.0/24),
          ~w(address-set gsl0 192.168.50.255/24),
          ~w(address-set gsl0 192.168.050.2/24),
          ~w(vlan-add gsl0 0),
          ~w(vlan-add gsl0 4095),
          ~w(vlan-delete gsl0 037),
          ~w(vlan-delete gsl0 37;ls),
          ~w(route-add 0.0.0.0/0 192.168.50.2),
          ~w(route-add 203.0.113.1/24 192.168.50.2),
          ~w(route-add 203.0.113.0/24 127.0.0.1),
          ~w(route-add 203.0.113.0/24 203.0.113.1),
          ~w(route-delete 203.0.113.0/24 -flush)
        ] do
      assert {:error, :invalid_parameters} = Adapter.prepare(args, deny)
    end

    for args <- [@address, @vlan_add, @route_add] do
      assert {:ok, op} = Adapter.prepare(args, probe(@primary, [@local]))
      key = if args == @address, do: "previous", else: "device"

      for bad <- [
            nil,
            [],
            Map.put(op, "exec", "oops"),
            Map.delete(op, key),
            Map.put(op, key, "-a"),
            Map.put(op, key, nil),
            Map.put(op, "extra", "arg") |> Map.delete(key),
            %{op | "baseline" => "0"}
          ] do
        assert {:error, :invalid_parameters} = Adapter.validate(bad)
        assert {:error, :invalid_parameters} = Adapter.change(bad, :after, deny)
        assert {:error, :invalid_parameters} = Adapter.change(bad, :before, deny)
      end
    end
  end
end
