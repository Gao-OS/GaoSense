defmodule GaoSense.Configd.GatewayRepairTest do
  use ExUnit.Case, async: false

  alias GaoSense.Configd.{
    EditControl,
    Gateway,
    GatewayJournal,
    NetworkAdapter,
    NetworkXML,
    PrivateFiles
  }

  @moduletag :tmp_dir

  @xml """
  <opnsense><interfaces><lan><if>em0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
  <opt1><if>em1</if><enable/></opt1><opt2><if>em2</if><enable/></opt2></interfaces>
  <system><secret>PRIVATE_XML</secret></system>
  <OPNsense><Gateways version="1.0.0"><gateway_item><name>LAB</name><interface>lan</interface>
  <gateway>192.0.2.254</gateway><ipprotocol>inet</ipprotocol></gateway_item></Gateways></OPNsense></opnsense>
  """
  @actions """
  [bridge.configure]
  command:/usr/local/opnsense/scripts/interfaces/reconfigure_bridges.php
  type:script
  [lagg.configure]
  command:/usr/local/opnsense/scripts/interfaces/reconfigure_laggs.php
  type:script
  [vlan.configure]
  command:/usr/local/opnsense/scripts/interfaces/reconfigure_vlans.php
  type:script
  [routes.configure]
  command:/usr/local/etc/rc.routing_configure
  type:script
  [vip.configure]
  command:/usr/local/opnsense/scripts/interfaces/reconfigure_vips.php
  type:script
  """

  defmodule Host do
    def set(map), do: Agent.update(__MODULE__, &Map.merge(&1, map))
    def get(key), do: Agent.get(__MODULE__, &Map.get(&1, key))
    def prepare(args), do: NetworkAdapter.prepare(args, &probe/2)

    defp probe("/sbin/ifconfig", ~w(-f inet:cidr -a)) do
      {:ok,
       """
       em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu #{get(:mtu)}
       \tether 02:01:02:03:04:05
       \tinet 192.0.2.1/24 broadcast 192.0.2.255
       """ <>
         Enum.map_join(1..4, fn n ->
           "em#{n}: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tether 02:02:02:02:02:0#{n}\n"
         end) <> get(:extra)}
    end

    defp probe("/usr/bin/netstat", ~w(-rWn -f inet --libxo json)) do
      row = %{
        "destination" => "192.0.2.0/24",
        "flags" => "U",
        "gateway" => "link#2",
        "mtu" => 1500,
        "weight" => 1,
        "interface-name" => "em0"
      }

      family = %{"address-family" => "Internet", "rt-entry" => [row]}

      {:ok,
       JSON.encode!(%{
         "statistics" => %{"route-information" => %{"route-table" => %{"rt-family" => [family]}}}
       })}
    end

    def state(op), do: if(get(:active) == op, do: :after, else: :before)

    def apply(op) do
      set(%{active: op})
      send(get(:owner), {:apply, op})
      if get(:lost_ack), do: {:error, :unconfirmed}, else: :ok
    end

    def rollback(op) do
      if get(:active) == op, do: set(%{active: nil})
      send(get(:owner), {:undo, op})
      :ok
    end
  end

  @resources [
    {"bridge", "bridge13", ~w(bridge-add bridge13 em1,em2), "em1,em2 unassigned, down"},
    {"lagg", "lagg13", ~w(lagg-add lagg13 em3,em4), "em3,em4 primary em3 unassigned, down"},
    {"vlan", "vlan0.43", ~w(vlan-add em0 43), "em0 tag 43 802.1q pcp 0"},
    {"vip", "em0", ~w(vip-add em0 192.0.2.77/32), "192.0.2.77/32"},
    {"route", "203.0.113.0/24", ~w(route-add 203.0.113.0/24 192.0.2.254), "192.0.2.254 via em0"}
  ]

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    uid = File.stat!(dir).uid
    owner = self()

    start_supervised!(%{
      id: Host,
      start: {Agent, :start_link, [fn -> %{owner: owner, extra: "", mtu: 1500} end, [name: Host]]}
    })

    defs = Path.join(dir, "actions_interface.conf")
    File.write!(defs, @actions)
    path = Path.join(dir, "journal")
    file = Path.join(dir, "config.xml")

    xml =
      Enum.reduce(@resources, @xml, fn {_, _, args, _}, xml ->
        {:ok, op} = Host.prepare(args)
        {:ok, next} = NetworkXML.edit(xml, op)
        next
      end)

    :ok = PrivateFiles.replace(file, xml)

    source = %{
      path: file,
      uid: uid,
      lock: fn _, f -> f.(fn -> Host.get(:lock_lost) != true end) end
    }

    profiles = %{dir: Path.join(dir, "profiles"), uid: uid, read: fn -> File.read(file) end}
    audit = %{dir: Path.join(dir, "audit"), uid: uid}

    opts = [
      path: path,
      profiles: profiles,
      audit: audit,
      directory: dir,
      source: source,
      network: Host,
      settle: fn -> :ok end
    ]

    %{opts: opts, path: path, config_path: file, xml: xml, defs: defs}
  end

  defp start(ctx, extra \\ []) do
    pid = start_supervised!({Gateway, Keyword.merge(ctx.opts, extra)})
    assert {:ok, %{policy_ready: true}} = Gateway.request(pid, ["status"])
    pid
  end

  defp review(pid) do
    assert {:ok, %{sha256: sha}} = Gateway.request(pid, ~w(repair_plan 0 vlan vlan0.43))
    ~w(repair_trial 0 vlan vlan0.43) ++ [sha]
  end

  test "rebuilds missing resources from XML and returns no private data", ctx do
    pid = start(ctx)
    ino = File.stat!(ctx.config_path).inode

    for {kind, target, args, expected} <- @resources do
      assert {:ok,
              %{
                revision: 0,
                kind: ^kind,
                target: ^target,
                expected: ^expected,
                actual: "Absent",
                sha256: sha
              } = plan} =
               Gateway.request(pid, ["repair_plan", "0", kind, target])

      refute inspect(plan) =~ "PRIVATE_XML"
      refute_received {:apply, _}
      assert {:ok, %{id: token}} = Gateway.request(pid, ["repair_trial", "0", kind, target, sha])
      assert {:ok, op} = Host.prepare(args)
      assert_received {:apply, ^op}

      assert {:ok, %{pending: %{"action" => "repair", "target" => ^target, "sha256" => ^sha}}} =
               Gateway.request(pid, ["status"])

      assert {:error, :busy} = Gateway.request(pid, ["repair_plan", "0", kind, target])
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["confirm", "bad"])
      assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", token])
      assert_received {:undo, ^op}
    end

    assert File.stat!(ctx.config_path).inode == ino
    assert File.read!(ctx.config_path) == ctx.xml
    refute File.exists?(Path.join(ctx.tmp_dir, ".gaosense"))
  end

  test "authenticated trial commits once without republishing XML and survives restart", ctx do
    pid = start(ctx)

    call = fn password, args ->
      data = JSON.encode!([1, password, args])

      EditControl.handle(
        data,
        &(&1 == "operator"),
        &Gateway.request(pid, &1, :web),
        fn _ -> flunk() end,
        nil
      )
      |> JSON.decode!()
    end

    args = ~w(repair_plan 0 vlan vlan0.43)
    assert [1, "error", "denied"] = call.("", args)

    assert [1, "error", "invalid_request"] =
             call.("operator", ~w(repair_plan 0 firewall gaosense))

    assert [1, "ok", %{"sha256" => sha}] = call.("operator", args)
    assert [1, "ok", %{"id" => id}] = call.("operator", ~w(repair_trial 0 vlan vlan0.43) ++ [sha])
    assert [1, "ok", %{"revision" => 1}] = call.("operator", ["confirm", id])
    assert {:error, :stale_revision} = Gateway.request(pid, args)

    assert {:ok, [%{"action" => "repair.confirm", "outcome" => "ok"} | _]} =
             Gateway.request(pid, ["audit"])

    assert {:ok, %{history: [entry], pending: nil}} = GatewayJournal.load(ctx.path)
    assert :ok = GatewayJournal.validate(entry)

    assert {:error, _} =
             GatewayJournal.validate(put_in(entry, ["repair", "action"], "vlan-delete"))

    assert :ok = stop_supervised(Gateway)
    pid = start(ctx)

    assert {:ok, [%{"revision" => 1, "action" => "repair", "sha256" => ^sha}]} =
             Gateway.request(pid, ["history"])

    assert_received {:apply, _}
    refute_received {:apply, _}
    refute_received {:undo, _}
    assert File.read!(ctx.config_path) == ctx.xml
  end

  test "rejects reassigned, altered or busy members on a missing clone", ctx do
    pid = start(ctx)

    for {kind, old, new} <- [
          {"lagg", "<primary_member>em3", "<primary_member>em4"},
          {"lagg", "</interfaces>", "<opt9><if>em4</if></opt9></interfaces>"},
          {"bridge", "<if>em2</if>", "<if>em2</if><ipaddr>dhcp</ipaddr>"},
          {"bridge", "<members>opt1,opt2", "<members>opt2,opt1"}
        ] do
      :ok = PrivateFiles.replace(ctx.config_path, String.replace(ctx.xml, old, new))

      assert {:error, :network_config_conflict} =
               Gateway.request(pid, ["repair_plan", "0", kind, kind <> "13"])
    end

    :ok = PrivateFiles.replace(ctx.config_path, ctx.xml)

    Host.set(%{
      extra:
        "bridge27: flags=8843<UP,BROADCAST> metric 0 mtu 1500\n\tmember: em1 flags=3<LEARNING,DISCOVER>\n"
    })

    assert {:error, :drift} = Gateway.request(pid, ~w(repair_plan 0 bridge bridge13))
    refute_received {:apply, _}
  end

  test "stale review, unknown ownership and live conflicts cannot trigger writes", ctx do
    pid = start(ctx)
    trial = review(pid)

    assert {:error, :stale_preview} =
             Gateway.request(pid, List.replace_at(trial, -1, String.duplicate("0", 64)))

    :ok = PrivateFiles.replace(ctx.config_path, ctx.xml <> "\n")
    assert {:error, :stale_preview} = Gateway.request(pid, trial)
    :ok = PrivateFiles.replace(ctx.config_path, ctx.xml)
    Host.set(%{mtu: 1400})
    assert {:error, :stale_preview} = Gateway.request(pid, trial)

    Host.set(%{
      mtu: 1500,
      extra: "vlan0.43: flags=8043<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n"
    })

    assert {:error, _} = Gateway.request(pid, trial)
    Host.set(%{extra: ""})

    for altered <- [
          String.replace(ctx.xml, "GaoSense", "other"),
          String.replace(ctx.xml, "uuid=", "old="),
          String.replace(ctx.xml, "</vlans>", "</vlans><ref>vlan0.43</ref>")
        ] do
      :ok = PrivateFiles.replace(ctx.config_path, altered)

      assert {:error, :network_config_conflict} =
               Gateway.request(pid, ~w(repair_plan 0 vlan vlan0.43))
    end

    :ok = PrivateFiles.replace(ctx.config_path, ctx.xml)
    assert {:error, _} = Gateway.request(pid, ~w(repair_plan 0 vlan vlan0.44))
    File.write!(ctx.defs, String.replace(@actions, "reconfigure_vlans.php", "other.php"))
    assert {:error, :denied} = Gateway.request(pid, trial)
    refute_received {:apply, _}
  end

  test "confirmation rechecks the XML, inventory and lock and preserves external edits", ctx do
    pid = start(ctx)

    for mutate <- [
          fn -> PrivateFiles.replace(ctx.config_path, ctx.xml <> "\n") end,
          fn -> File.write!(ctx.defs, "") end,
          fn -> Host.set(%{lock_lost: true}) end
        ] do
      assert {:ok, %{id: id}} = Gateway.request(pid, review(pid))
      mutate.()
      current = File.read!(ctx.config_path)
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id])
      assert_received {:undo, _}
      assert File.read!(ctx.config_path) == current
      Host.set(%{lock_lost: false})
      File.write!(ctx.defs, @actions)
      :ok = PrivateFiles.replace(ctx.config_path, ctx.xml)
    end
  end

  test "deadline, lost acknowledgement and restart restore absence", ctx do
    pid = start(ctx)
    assert {:ok, _} = Gateway.request(pid, review(pid))
    # Expire the active ticket deterministically, independent of disk sync latency.
    :sys.replace_state(pid, &%{&1 | deadline: System.monotonic_time(:millisecond) - 1})
    assert {:ok, %{pending: nil}} = Gateway.request(pid, ["status"])
    assert_received {:undo, _}
    Host.set(%{lost_ack: true})
    assert {:error, :unconfirmed} = Gateway.request(pid, review(pid))
    assert_received {:undo, _}
    Host.set(%{lost_ack: false})
    assert :ok = stop_supervised(Gateway)
    pid = start(ctx)
    assert {:ok, _} = Gateway.request(pid, review(pid))
    assert :ok = stop_supervised(Gateway)
    start(ctx)
    assert_receive {:undo, _}, 1_000
    assert File.read!(ctx.config_path) == ctx.xml
  end
end
