defmodule GaoSense.Configd.ProfileDeployTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ChangeAudit,
    Gateway,
    PrivateFiles,
    ProfileDeploy,
    ProfileStore,
    Services
  }

  @moduletag :tmp_dir
  @xml """
  <opnsense><interfaces><lan><if>vtnet0</if><enable/>
  <ipaddr>192.168.1.9</ipaddr><subnet>24</subnet></lan></interfaces>
  <dnsmasq><enable>1</enable><interface>lan</interface></dnsmasq></opnsense>
  """
  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    uid = File.stat!(dir).uid
    root = Path.join(dir, "profiles")
    sub = Path.join(root, "dnsmasq")
    audit = %{dir: Path.join(dir, "audit"), uid: uid}
    include = Path.join(dir, "dnsmasq.conf.d")
    target = Path.join(include, "gaosense.conf")
    parent = Path.join(dir, "dnsmasq.conf")
    marker = Path.join(sub, "enable-live")
    File.mkdir!(include)
    File.write!(parent, "interface=vtnet0\nconf-dir=#{include},*.conf\n")
    owner = self()
    counter = :atomics.new(1, [])
    health = fn -> {:ok, Integer.to_string(:atomics.get(counter, 1) + 100)} end

    restart = fn ->
      send(owner, {:restart, File.read(target)})
      :atomics.add(counter, 1, 1)
    end

    live = %{dir: include, parent: parent, health: health, restart: restart}

    store = %{
      dir: root,
      uid: uid,
      live: live,
      read: fn -> {:ok, @xml} end,
      check: fn "dnsmasq", path ->
        send(owner, {:check, File.read!(path)})
        :ok
      end
    }

    ctx = %{
      store: store,
      audit: audit,
      target: target,
      marker: marker,
      parent: parent,
      journal: Path.join(sub, "deployment.json")
    }

    publish(ctx, 210)
    :ok = PrivateFiles.replace(marker, "dnsmasq-v1\n")
    ctx
  end

  defp request(ctx, [op | args]),
    do: ProfileStore.request(ctx.store, [op, "dnsmasq" | args], ctx.audit, :web)

  defp publish(ctx, start) do
    data =
      JSON.encode!(%{
        interface: "lan",
        start: "192.168.1.#{start}",
        end: "192.168.1.239",
        lease: "3600",
        dns: "192.168.1.9"
      })

    assert {:ok, %{sha256: sha}} = request(ctx, ["profile_plan", data])
    assert {:ok, _} = request(ctx, ["profile_publish", sha, data])
  end

  defp preview(ctx) do
    assert {:ok, %{sha256: sha}} = request(ctx, ["profile_preview"])
    sha
  end

  defp dual(ctx) do
    xml =
      String.replace(
        @xml,
        "</lan>",
        "<ipaddrv6>2001:db8::1</ipaddrv6><subnetv6>64</subnetv6></lan>"
      )

    run = fn
      :kea6_process ->
        {:ok, ""}

      :dhcp6_listeners ->
        header = "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS"
        {:ok, pid} = ctx.store.live.health.()

        listener =
          if File.exists?(ctx.target) and File.read!(ctx.target) =~ ",set:gaosense6,",
            do: "\nuser dnsmasq #{pid} 7 udp6 *:547 *:*",
            else: ""

        {:ok, header <> listener}

      :dhcp6_interfaces ->
        {:ok,
         "vtnet0: flags=8843<UP,BROADCAST> metric 0 mtu 1500\n\tinet6 2001:db8::1 prefixlen 64"}
    end

    data =
      JSON.encode!(%{
        interface: "lan",
        lease: "3600",
        dns: "192.168.1.9",
        pools: [%{start: "192.168.1.210", end: "192.168.1.219"}],
        reservations: [],
        dhcp6: [%{start: "2001:db8::11", end: "2001:db8::12", dns: "2001:db8::1"}]
      })

    ctx =
      ctx |> put_in([:store, :read], fn -> {:ok, xml} end) |> put_in([:store, :live, :run], run)

    assert {:ok, %{sha256: sha}} = request(ctx, ["profile_plan", data])
    assert {:ok, _} = request(ctx, ["profile_publish", sha, data])
    ctx
  end

  test "DHCPv6 requires the assigned /64 and sole ownership of UDP/547 across restart", ctx do
    ctx = dual(ctx)
    run = ctx.store.live.run

    for {block, value} <- [
          {:kea6_process, "32"},
          {:dhcp6_listeners,
           "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS\nroot other 2 1 udp6 *:547 *:*"},
          {:dhcp6_interfaces,
           "vtnet0: flags=8843<UP,BROADCAST> metric 0 mtu 1500\n\tinet6 2001:db8::1 prefixlen 64 tentative"}
        ] do
      conflict =
        put_in(ctx.store.live.run, fn op -> if op == block, do: {:ok, value}, else: run.(op) end)

      assert {:error, :unavailable} = request(conflict, ["profile_preview"])
    end

    refute_received {:restart, _}
    assert {:ok, _} = request(ctx, ["profile_deploy", preview(ctx)])
    assert {:ok, xml} = ctx.store.read.()
    assert ProfileDeploy.compatible_dhcp?(ctx.store, xml)

    refute ProfileDeploy.compatible_dhcp?(
             ctx.store,
             String.replace(xml, "2001:db8::1", "2001:db8::8")
           )

    gateway =
      "<OPNsense><Gateways><gateway_item><ipprotocol>inet6</ipprotocol><gateway>2001:db8::11</gateway></gateway_item></Gateways></OPNsense>"

    refute ProfileDeploy.compatible_dhcp?(
             ctx.store,
             String.replace(xml, "</opnsense>", gateway <> "</opnsense>")
           )

    publish(ctx, 220)
    assert {:ok, _} = request(ctx, ["profile_deploy", preview(ctx)])
    refute File.read!(ctx.target) =~ "gaosense6"
    assert ProfileDeploy.compatible_dhcp?(ctx.store, @xml)
  end

  test "a healthy IPv4 restart without DHCPv6 triggers removal and rollback", ctx do
    ctx = dual(ctx)
    run = ctx.store.live.run

    broken =
      put_in(ctx.store.live.run, fn
        :dhcp6_listeners -> {:ok, "USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS"}
        op -> run.(op)
      end)

    assert {:error, :rolled_back} = request(broken, ["profile_deploy", preview(ctx)])
    assert_received {:restart, {:ok, _}}
    assert_received {:restart, {:error, :enoent}}
    refute File.exists?(ctx.target)
    refute ProfileDeploy.pending?(ctx.store)
  end

  test "VIP admission checks the deployed pool even after a different draft is saved", ctx do
    assert [] = ProfileDeploy.observed(ctx.store)
    assert {:ok, _} = request(ctx, ["profile_deploy", preview(ctx)])
    assert [{"dnsmasq", :ok}] = ProfileDeploy.observed(ctx.store)
    publish(ctx, 220)

    with_vip = fn endpoint ->
      String.replace(
        @xml,
        "</opnsense>",
        "<virtualip><vip><subnet>192.168.1.#{endpoint}</subnet></vip></virtualip></opnsense>"
      )
    end

    refute ProfileDeploy.compatible_dhcp?(ctx.store, with_vip.(215))
    assert ProfileDeploy.compatible_dhcp?(ctx.store, with_vip.(209))
    File.write!(ctx.target, "edited by another manager")
    assert [{"dnsmasq", :drift}] = ProfileDeploy.observed(ctx.store)
    File.chmod!(ctx.target, 0o666)
    assert [{"dnsmasq", :unknown}] = ProfileDeploy.observed(ctx.store)
  end

  test "a separate digest protects the full parent, live predecessor, saved bytes and XML", ctx do
    assert {:ok, %{deployable: true}} = request(ctx, ["profile_history"])
    assert {:ok, %{previous: "", content: body, sha256: sha}} = request(ctx, ["profile_preview"])
    assert_received {:check, "interface=vtnet0\n" <> checked}
    assert checked =~ body
    refute File.exists?(ctx.target)
    refute_received {:restart, _}
    changed = put_in(ctx.store.read, fn -> {:ok, @xml <> "\n"} end)
    assert {:error, :stale_preview} = request(changed, ["profile_deploy", sha])
    File.write!(ctx.parent, "# generation 2\n", [:append])
    assert {:error, :stale_preview} = request(ctx, ["profile_deploy", sha])
    sha = preview(ctx)
    assert {:ok, %{status: "running", sha256: ^sha}} = request(ctx, ["profile_deploy", sha])
    assert_received {:restart, {:ok, ^body}}
    assert {:ok, ^body} = PrivateFiles.read(ctx.target, ctx.store.uid, 16384)
    assert {:error, _} = request(ctx, ["profile_deploy", sha])
    publish(ctx, 218)
    assert {:ok, %{previous: ^body, sha256: next}} = request(ctx, ["profile_preview"])
    publish(ctx, 219)
    assert {:error, :stale_preview} = request(ctx, ["profile_deploy", next])
    refute_received {:restart, _}
    assert :ok = ProfileDeploy.recover(ctx.store, ctx.audit)
    refute_received {:restart, _}
  end

  test "a private activation marker, stock include and exclusive ownership are mandatory", ctx do
    File.chmod!(ctx.marker, 0o644)
    assert {:error, :denied} = request(ctx, ["profile_preview"])
    File.chmod!(ctx.marker, 0o600)
    File.write!(ctx.target, "foreign\n")
    File.chmod!(ctx.target, 0o600)
    assert {:error, :stale_preview} = request(ctx, ["profile_preview"])
    File.rm!(ctx.target)
    File.ln_s!(ctx.parent, ctx.target)
    assert {:error, :storage} = request(ctx, ["profile_preview"])
    File.rm!(ctx.target)
    File.write!(ctx.parent, "no-dhcp-interface=vtnet0\n", [:append])
    assert {:error, :unavailable} = request(ctx, ["profile_preview"])
    File.write!(ctx.parent, "interface=vtnet0\n")
    assert {:error, :unavailable} = request(ctx, ["profile_preview"])
    refute_received {:restart, _}
  end

  test "failed combined validation causes no change", ctx do
    fail = put_in(ctx.store.check, fn _, _ -> {:error, :validation_failed} end)
    assert {:error, :validation_failed} = request(fail, ["profile_deploy", preview(ctx)])
    refute_received {:restart, _}
    refute File.exists?(ctx.target)
    refute File.exists?(ctx.journal)
  end

  test "unchanged listener PID triggers removal on first install and a verified rollback", ctx do
    sha = preview(ctx)
    restart = ctx.store.live.restart

    failed =
      put_in(ctx.store.live.restart, fn ->
        if File.exists?(ctx.target), do: :ok, else: restart.()
      end)

    assert {:error, :rolled_back} = request(failed, ["profile_deploy", sha])
    refute File.exists?(ctx.target)
    assert_received {:restart, {:error, :enoent}}
    refute ProfileDeploy.pending?(ctx.store)

    assert {:ok,
            [
              %{"action" => "profile.deploy", "outcome" => "failed"},
              %{"action" => "profile.rollback", "origin" => "system", "outcome" => "ok"} | _
            ]} =
             ChangeAudit.list(ctx.audit)
  end

  test "restart failure restores the exact prior file and verifies the old service", ctx do
    assert {:ok, _} = request(ctx, ["profile_deploy", preview(ctx)])
    assert_received {:restart, {:ok, old}}
    publish(ctx, 221)
    restart = ctx.store.live.restart

    failed =
      put_in(ctx.store.live.restart, fn ->
        if File.read!(ctx.target) == old, do: restart.(), else: raise("failed")
      end)

    assert {:error, :rolled_back} = request(failed, ["profile_deploy", preview(ctx)])
    assert_received {:restart, {:ok, ^old}}
    assert File.read!(ctx.target) == old
    refute ProfileDeploy.pending?(ctx.store)
  end

  @tag capture_log: true
  test "watchdog restart recovers an interrupted publication but never clobbers external drift",
       ctx do
    assert {:ok, %{content: pending}} = request(ctx, ["profile_preview"])
    :ok = PrivateFiles.replace(ctx.journal, JSON.encode!(%{active: "", pending: pending}))
    :ok = PrivateFiles.replace(ctx.target, "# changed outside")
    path = Path.join(ctx.tmp_dir, "gateway")
    args = [profiles: ctx.store, audit: ctx.audit, path: path]
    pid = start_supervised!({Gateway, args})
    assert {:ok, %{recovery_required: true}} = Gateway.request(pid, ["status"])
    assert {:error, :recovery_required} = Gateway.request(pid, ~w(service dnsmasq restart))
    assert File.read!(ctx.target) == "# changed outside"
    refute_received {:restart, _}
    stop_supervised!(Gateway)
    :ok = PrivateFiles.replace(ctx.target, pending)
    pid = start_supervised!({Gateway, args})
    assert {:ok, %{recovery_required: false}} = Gateway.request(pid, ["status"])
    assert_received {:restart, {:error, :enoent}}
    refute File.exists?(ctx.target)
    refute ProfileDeploy.pending?(ctx.store)
  end

  test "only the DNS service's own DHCPv4 socket qualifies" do
    text = """
    USER COMMAND PID FD PROTO LOCAL ADDRESS FOREIGN ADDRESS
    root dhcpd   35  9 udp4 *:67 *:*
    nobody dnsmasq 55 3 udp4 192.168.1.9:53053 *:*
    nobody dnsmasq 72 5 udp4 *:67 *:*
    nobody dnsmasq 72 7 udp4 192.168.1.9:67 *:*
    """

    assert Services.dnsmasq_listeners(text) == ["72"]
  end
end
