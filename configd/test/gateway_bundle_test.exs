defmodule GaoSense.Configd.GatewayBundleTest do
  use ExUnit.Case, async: false

  alias GaoSense.Configd.{
    BundleJournal,
    EditControl,
    Gateway,
    GatewayBundle,
    GatewayJournal,
    PFCheckpoint,
    PrivateFiles,
    ProfileDeploy,
    ProfileStore
  }

  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  @moduletag :tmp_dir

  @xml """
  <opnsense><interfaces><lan><if>em0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>
  <system><secret>PRIVATE_XML</secret></system><OPNsense><Gateways version="1.0.0"/></OPNsense></opnsense>
  """
  @network [
    %{"action" => "vlan-add", "target" => "em0", "address" => "120"},
    %{"action" => "gateway-add", "target" => "GS_LAN", "address" => "192.0.2.254"},
    %{"action" => "route-add", "target" => "203.0.113.0/24", "address" => "192.0.2.254"}
  ]
  @rule %{
    "action" => "block",
    "interface" => "lan",
    "family" => "inet",
    "protocol" => "tcp",
    "source" => "192.0.2.20",
    "destination" => "lanip",
    "port" => "12345"
  }
  @pf %{"version" => 1, "rules" => [@rule], "aliases" => [], "nat" => [], "forwards" => []}
  @record ~s({"domain":"edge.example.test","address":"192.0.2.10","ttl":"300"})

  defmodule Host do
    def change(keys), do: Agent.update(__MODULE__, &Map.merge(&1, keys))
    def get(key), do: Agent.get(__MODULE__, &Map.get(&1, key))
    def event(key), do: send(get(:owner), key)

    def prepare([action, target, addr]) do
      dev = if action == "vlan-add", do: "vlan0." <> addr, else: "em0"

      {:ok,
       %{
         "action" => action,
         "target" => target,
         "address" => addr,
         "device" => dev,
         "baseline" => String.duplicate("a", 64)
       }}
    end

    def prepare({:bundle, bytes}, nil) do
      change(%{bytes: bytes})

      {:ok,
       %{
         "action" => "firewall",
         "target" => "gaosense",
         "address" => digest(bytes),
         "previous" => digest("empty"),
         "baseline" => digest("before"),
         "expected" => digest("after"),
         "parent" => digest("anchor")
       }}
    end

    def state(op), do: get(op["action"]) || :before

    def apply(op) do
      event({:apply, op["action"]})
      change(%{op["action"] => :after})
      if get(:fail) == op["action"], do: {:error, :unconfirmed}, else: :ok
    end

    def rollback(op) do
      event({:undo, op["action"]})
      change(%{op["action"] => :before})
    end

    def programs(op), do: {:ok, {op, get(:bytes), "empty"}}

    def resume({_op, bytes, _prior}) do
      change(%{"firewall" => :after, :bytes => bytes})
    end

    def preflight(sub, old, _new, _xml) do
      if live(sub) == old, do: {:ok, "context"}, else: {:error, :stale_preview}
    end

    def live(sub) do
      case File.read(Path.join(sub.dir, "live")) do
        {:ok, bytes} -> bytes
        {:error, :enoent} -> ""
      end
    end

    def activate(sub, _, new, _) do
      event({:apply, sub.name})
      :ok = PrivateFiles.replace(Path.join(sub.dir, "live"), new)
      if get(:fail) == sub.name, do: {:error, :unavailable}, else: :ok
    end

    def rollback(sub, old, new) do
      event({:undo, sub.name})

      cond do
        live(sub) == old -> :ok
        live(sub) != new -> {:error, :drift}
        old == "" -> File.rm(Path.join(sub.dir, "live"))
        true -> PrivateFiles.replace(Path.join(sub.dir, "live"), old)
      end
    end
  end

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    uid = File.stat!(dir).uid
    owner = self()

    start_supervised!(%{
      id: Host,
      start: {Agent, :start_link, [fn -> %{owner: owner} end, [name: Host]]}
    })

    File.write!(Path.join(dir, "actions_interface.conf"), """
    [vlan.configure]
    command:/usr/local/opnsense/scripts/interfaces/reconfigure_vlans.php
    type:script
    [routes.configure]
    command:/usr/local/etc/rc.routing_configure
    type:script
    """)

    File.write!(Path.join(dir, "actions_filter.conf"), """
    [reload]
    command:/usr/local/etc/rc.filter_configure
    parameters:%s
    type:script
    """)

    path = Path.join(dir, "journal")
    xml = Path.join(dir, "config.xml")
    PrivateFiles.replace(xml, @xml)
    source = %{path: xml, uid: uid, lock: fn _, f -> f.(fn -> true end) end}

    profiles = %{
      dir: Path.join(dir, "profiles"),
      uid: uid,
      read: fn -> File.read(xml) end,
      live: %{},
      drivers: %{"unbound" => Host},
      check: fn _, _ -> :ok end
    }

    cp = %{dir: Path.join(dir, "checkpoint"), uid: uid}
    audit = %{dir: Path.join(dir, "audit"), uid: uid}

    opts = [
      path: path,
      profiles: profiles,
      audit: audit,
      directory: dir,
      source: source,
      network: Host,
      firewall: Host,
      checkpoint: cp,
      settle: fn -> :ok end
    ]

    {:ok, %{sha256: sha}} =
      ProfileStore.request(profiles, ["profile_plan", "unbound", @record], audit, :local)

    {:ok, _} =
      ProfileStore.request(profiles, ["profile_publish", "unbound", sha, @record], audit, :local)

    sub = %{dir: Path.join(profiles.dir, "unbound")}
    marker = Path.join(sub.dir, "enable-live")
    :ok = PrivateFiles.replace(marker, "unbound-v1\n")
    %{opts: opts, xml: xml, profiles: profiles, marker: marker, sub: sub, path: path, cp: cp}
  end

  defp start(ctx, opts \\ []) do
    pid = start_supervised!({Gateway, Keyword.merge(ctx.opts, opts)})
    assert {:ok, %{policy_ready: true}} = Gateway.request(pid, ["status"])
    pid
  end

  defp input(changes \\ %{}),
    do: JSON.encode!(Map.merge(%{network: @network, policy: @pf, services: ["unbound"]}, changes))

  defp plan(pid, json) do
    assert {:ok, %{sha256: sha, revision: 0, network: @network}} =
             Gateway.request(pid, ["bundle_plan", "0", json])

    sha
  end

  defp trial(pid, json \\ input()) do
    assert {:ok, %{id: ticket}} =
             Gateway.request(pid, ["bundle_trial", "0", plan(pid, json), json])

    ticket
  end

  test "one digest and ticket commit network, managed PF and DNS with one XML backup", ctx do
    pid = start(ctx)
    id = trial(pid)
    assert File.read!(ctx.xml) == @xml
    assert {:ok, nil} = PFCheckpoint.load(ctx.cp)
    assert Host.live(ctx.sub) =~ "edge.example.test"

    assert {:ok, %{pending: %{"action" => "bundle"}, recovery_required: false}} =
             Gateway.request(pid, ["status"])

    assert {:error, :busy} = Gateway.request(pid, ["profile_history", "unbound"])
    assert {:error, :invalid_ticket} = Gateway.request(pid, ["confirm", "bad"])
    assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id])
    assert File.read!(ctx.xml) =~ "<gateway>GS_LAN</gateway>"
    assert File.read!(ctx.xml) =~ "vlan0.120"
    [backup] = Path.wildcard(Path.join(ctx.tmp_dir, ".gaosense/config-*.xml"))
    assert File.read!(backup) == @xml
    assert {:ok, {pf, bytes, "empty"}} = PFCheckpoint.load(ctx.cp)
    assert bytes =~ "12345"
    assert {:ok, %{policy: ^pf, pending: nil}} = GatewayJournal.load(ctx.path)
    refute BundleJournal.pending?(ctx.profiles)
    refute ProfileDeploy.pending?(ctx.profiles)

    for secret <- ["PRIVATE_XML", "edge.example.test", id],
        do: refute(File.read!(ctx.path) =~ secret)

    assert {:ok, [row]} = Gateway.request(pid, ["history"])
    assert Map.keys(row) |> Enum.sort() == ~w(action revision sha256 target)
    assert {:error, :stale_revision} = Gateway.request(pid, ["bundle_plan", "0", input()])
  end

  test "the editable checkpoint is the confirmed portable plan and requires revalidation", ctx do
    pid = start(ctx)
    assert {:error, :no_snapshot} = Gateway.request(pid, ["policy_current"])
    ticket = trial(pid)
    assert {:error, :busy} = Gateway.request(pid, ["policy_current"])
    assert {:ok, _} = Gateway.request(pid, ["confirm", ticket])
    assert {:ok, %{policy: @pf, sha256: sha}} = Gateway.request(pid, ["policy_current"])
    assert sha == digest(Host.get(:bytes))
    File.write!(ctx.xml, String.replace(File.read!(ctx.xml), "em0", "igb2"))
    assert {:error, :stale_preview} = Gateway.request(pid, ["policy_current"])
  end

  test "no side effects on edits to the reviewed plan or policy permissions", ctx do
    pid = start(ctx)
    sha = plan(pid, input())

    for json <- [input(%{services: []}), input(%{policy: nil})] do
      assert {:error, :stale_preview} = Gateway.request(pid, ["bundle_trial", "0", sha, json])
    end

    for json <- [
          input(%{network: []}),
          input(%{services: ["kea", "dnsmasq"]}),
          input(%{other: true}),
          String.replace(
            input(),
            "{\"action\":\"block\"",
            "{\"action\":\"pass\",\"action\":\"block\""
          ),
          input(%{
            network: [
              %{"action" => "address-set", "target" => "em0", "address" => "192.0.2.9/24"}
            ]
          })
        ] do
      assert {:error, _} = Gateway.request(pid, ["bundle_plan", "0", json])
    end

    File.rm!(ctx.marker)
    assert {:error, _} = Gateway.request(pid, ["bundle_trial", "0", sha, input()])
    refute_received {:apply, _}
    refute BundleJournal.pending?(ctx.profiles)
  end

  test "a lost service acknowledgement compensates all members in reverse order", ctx do
    pid = start(ctx)
    Host.change(%{fail: "unbound"})
    sha = plan(pid, input())
    assert {:error, :unconfirmed} = Gateway.request(pid, ["bundle_trial", "0", sha, input()])

    assert Enum.map(1..4, fn _ ->
             assert_received {:undo, name}
             name
           end) == ~w(unbound firewall route-add vlan-add)

    assert File.read!(ctx.xml) == @xml
    refute BundleJournal.pending?(ctx.profiles)
  end

  test "cancel and XML compare-and-swap conflict both preserve the original state", ctx do
    pid = start(ctx)
    id = trial(pid)
    assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", id])
    id = trial(pid)
    File.write!(ctx.xml, @xml <> "\n")
    assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id])
    assert File.read!(ctx.xml) == @xml <> "\n"
    assert Host.live(ctx.sub) == ""
    refute BundleJournal.pending?(ctx.profiles)
    assert {:ok, nil} = PFCheckpoint.load(ctx.cp)
  end

  test "a lost writer before confirmation restores all three domains", ctx do
    pid = start(ctx)
    trial(pid)
    stop_supervised!(Gateway)
    pid = start(ctx)
    assert {:ok, %{revision: 0, pending: nil}} = Gateway.request(pid, ["status"])
    assert Host.live(ctx.sub) == ""
    assert Host.get("route-add") == :before
    assert Host.get("firewall") == :before
  end

  test "an expired trial starts no further network, firewall or service changes", ctx do
    pid = start(ctx)
    s = :sys.get_state(pid)
    {:ok, op, plans, _} = GatewayBundle.prepare(s, input())
    s = put_in(s.record.pending, op)
    valid = fn -> Host.get("vlan-add") != :after end
    assert {:error, :unconfirmed} = GatewayBundle.stage(s, plans, valid)
    assert_received {:apply, "vlan-add"}
    refute_received {:apply, _}
    assert {:ok, 1, false} = BundleJournal.progress(s.profiles, op)
    assert :ok = GatewayBundle.rollback(s, &Host.rollback/1)
    assert :before = Host.get("vlan-add")
    assert BundleJournal.pending?(ctx.profiles)
  end

  test "rollback does not rewrite an unchanged progress file", ctx do
    pid = start(ctx)
    trial(pid)
    op = :sys.get_state(pid).record.pending
    path = Path.join(ctx.profiles.dir, "bundle.json")
    inode = File.stat!(path).inode
    assert {:ok, 3, true} = BundleJournal.progress(ctx.profiles, op)
    assert File.stat!(path).inode == inode
  end

  test "an interrupted abort retains progress and ignores a later external XML write", ctx do
    pid = start(ctx)
    trial(pid)
    s = :sys.get_state(pid)
    stop_supervised!(Gateway)
    intent = put_in(s.record.pending["publishing"], true)
    assert :ok = BundleJournal.intent(s.profiles, s.record.pending, [nil, "eA==", "eQ=="])
    assert :ok = GatewayJournal.write(ctx.path, s.record, intent.record)
    assert :ok = GatewayBundle.rollback(intent, &Host.rollback/1)
    assert BundleJournal.pending?(ctx.profiles)
    File.write!(ctx.xml, @xml <> "\n")
    fresh = start(ctx)

    assert {:ok, %{revision: 0, pending: nil, recovery_required: false}} =
             Gateway.request(fresh, ["status"])

    assert File.read!(ctx.xml) == @xml <> "\n"
    refute BundleJournal.pending?(ctx.profiles)
    assert Host.live(ctx.sub) == ""
    assert {:ok, nil} = PFCheckpoint.load(ctx.cp)
  end

  for boot <- [:warm, :cold] do
    test "#{boot} restart after XML rename finishes the checkpoint without undo", ctx do
      pid = start(ctx)
      trial(pid)
      s = :sys.get_state(pid)
      stop_supervised!(Gateway)
      intent = put_in(s.record.pending["publishing"], true)

      assert :published =
               GatewayBundle.publish(
                 s,
                 fn -> GatewayJournal.write(ctx.path, s.record, intent.record) end,
                 fn -> true end
               )

      assert ProfileDeploy.pending?(ctx.profiles)
      assert {:ok, nil} = PFCheckpoint.load(ctx.cp)
      if unquote(boot) == :cold, do: File.rm!(ctx.path)
      fresh = start(ctx)
      assert {:ok, %{pending: nil, recovery_required: false}} = Gateway.request(fresh, ["status"])
      assert {:ok, {_, bytes, "empty"}} = PFCheckpoint.load(ctx.cp)
      assert bytes =~ "12345"
      assert Host.live(ctx.sub) =~ "edge.example.test"
      refute_received {:undo, _}
      refute BundleJournal.pending?(ctx.profiles)
      refute ProfileDeploy.pending?(ctx.profiles)
    end
  end

  @tag capture_log: true
  test "a foreign service change blocks writes while network and PF still roll back", ctx do
    pid = start(ctx, retry_ms: 60_000)
    id = trial(pid)
    path = Path.join(ctx.sub.dir, "live")
    :ok = PrivateFiles.replace(path, "external")
    assert {:error, :recovery_required} = Gateway.request(pid, ["cancel", id])
    assert {:ok, %{recovery_required: true}} = Gateway.request(pid, ["status"])
    assert {:error, _} = Gateway.request(pid, ["bundle_plan", "0", input()])
    assert File.read!(path) == "external"
    assert Host.get("route-add") == :before
    assert Host.get("firewall") == :before
    assert BundleJournal.pending?(ctx.profiles)
    File.rm!(path)
    stop_supervised!(Gateway)

    assert {:ok, %{pending: nil, recovery_required: false}} =
             Gateway.request(start(ctx), ["status"])
  end

  test "timeout automatically undoes a network-only trial", ctx do
    pid = start(ctx, timeout_ms: 500)
    trial(pid, input(%{policy: nil, services: []}))
    assert_receive {:undo, "route-add"}, 2500
    assert_receive {:undo, "vlan-add"}, 2500
    assert {:ok, %{revision: 0, pending: nil}} = Gateway.request(pid, ["status"])
  end

  test "edit socket rejects unauthenticated plans and routes valid bounded frames", ctx do
    pid = start(ctx)

    call = fn token, args ->
      EditControl.handle(
        JSON.encode!([1, token, args]),
        &(&1 == "operator"),
        &Gateway.request(pid, &1, :web),
        nil,
        ctx.opts[:audit]
      )
      |> JSON.decode!()
    end

    args = ["bundle_plan", "0", input()]
    assert [1, "error", "denied"] = call.("other", args)
    assert [1, "ok", %{"sha256" => sha}] = call.("operator", args)
    assert [1, "ok", %{"id" => id}] = call.("operator", ["bundle_trial", "0", sha, input()])
    assert [1, "ok", "cancelled"] = call.("operator", ["cancel", id])
    assert [1, "error", _] = call.("operator", ["bundle_plan", "0", String.duplicate("x", 65537)])
  end
end
