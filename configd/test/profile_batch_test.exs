defmodule GaoSense.Configd.ProfileBatchTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{ChangeAudit, Gateway, PrivateFiles, ProfileDeploy, ProfileStore}
  @moduletag :tmp_dir

  # Model two independently running services. Check the durable undo stack
  # from inside each adapter, including the point at which the writer dies.
  defmodule Driver do
    def preflight(sub, old, _, _) do
      send(sub.owner, {:check, sub.name})

      cond do
        sub.failure == {:reject, sub.name} -> {:error, :validation_failed}
        sub.failure == {:offline, sub.name} and old != "" -> {:error, :unavailable}
        current(sub) != old -> {:error, :stale_preview}
        true -> {:ok, sub.context <> sub.name}
      end
    end

    def activate(sub, old, new, _) do
      path = Path.join(Path.dirname(sub.dir), "transaction.json")

      [%{"new" => ^new, "old" => ^old, "name" => name} | _] =
        File.read!(path) |> JSON.decode!()

      true = name == sub.name
      :ok = PrivateFiles.replace(file(sub), new)
      send(sub.owner, {:activated, sub.name})

      case sub.failure do
        {:crash, ^name} ->
          Process.exit(self(), :kill)

        {:failed, ^name} ->
          {:error, :unconfirmed}

        {:drift, ^name} ->
          :ok = PrivateFiles.replace(file(sub), "external edit")
          {:error, :unconfirmed}

        {:withdraw, ^name} ->
          File.rm(Path.join(sub.dir, "enable-live"))

        _ ->
          :ok
      end
    end

    def rollback(sub, old, new) do
      send(sub.owner, {:rollback, sub.name})

      with bytes when bytes in [old, new] <- current(sub) do
        cond do
          old != "" -> PrivateFiles.replace(file(sub), old)
          bytes == "" -> :ok
          true -> File.rm(file(sub))
        end
      end
    end

    defp file(sub), do: Path.join(sub.dir, "live")
    defp current(sub), do: if(File.exists?(file(sub)), do: File.read!(file(sub)), else: "")
  end

  @xml """
  <opnsense><interfaces><lan><if>vtnet0</if><enable/>
  <ipaddr>192.168.1.9</ipaddr><subnet>24</subnet>
  <ipaddrv6>2001:db8:6::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces></opnsense>
  """
  @record ~s({"domain":"edge.example.test","address":"192.168.1.10","ttl":"300"})
  @pool ~s({"interface":"lan","start":"192.168.1.210","end":"192.168.1.229","lease":"3600","dns":"192.168.1.9"})

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    uid = File.stat!(dir).uid

    store = %{
      dir: Path.join(dir, "profiles"),
      uid: uid,
      read: fn -> {:ok, @xml} end,
      live: %{},
      drivers: Map.new(~w(unbound kea dnsmasq kea6 radvd), &{&1, Driver}),
      owner: self(),
      check: fn _, _ -> :ok end,
      context: "lab",
      failure: nil
    }

    ctx = %{store: store, audit: %{dir: Path.join(dir, "audit"), uid: uid}}

    for {name, params} <- [{"unbound", @record}, {"dnsmasq", @pool}, {"kea", @pool}] do
      publish(ctx, name, params)
      :ok = PrivateFiles.replace(path(ctx, name, "enable-live"), name <> "-v1\n")
    end

    ctx
  end

  defp path(ctx, name, file \\ "live"), do: Path.join([ctx.store.dir, name, file])
  defp request(ctx, args), do: ProfileStore.request(ctx.store, args, ctx.audit, :web)

  defp publish(ctx, name, params) do
    assert {:ok, %{sha256: sha}} = request(ctx, ["profile_plan", name, params])
    assert {:ok, _} = request(ctx, ["profile_publish", name, sha, params])
  end

  defp review(ctx, name) do
    assert {:ok, %{sha256: sha, profiles: [%{service: "unbound"}, %{service: ^name}]}} =
             request(ctx, ["batch_preview", "unbound", name])

    sha
  end

  defp apply_pair(ctx, name, sha), do: request(ctx, ["batch_deploy", "unbound", name, sha])

  @group ~w(unbound kea6 radvd)
  defp triple(ctx) do
    kea6 =
      ~s({"interface":"lan","lease":"3600","dhcp6":[{"start":"2001:db8:6::100","end":"2001:db8:6::1ff","dns":"2001:db8:6::1"}],"delegation":[]})

    ra = ~s({"interface":"lan","mode":"managed","dns6":"2001:db8:6::1"})

    for {name, data} <- [{"kea6", kea6}, {"radvd", ra}] do
      publish(ctx, name, data)
      :ok = PrivateFiles.replace(path(ctx, name, "enable-live"), name <> "-v1\n")
    end

    assert {:ok, %{profiles: rows, sha256: sha}} = request(ctx, ["batch_preview" | @group])
    assert Enum.map(rows, & &1.service) == @group
    ["batch_deploy" | @group] ++ [sha]
  end

  test "independent three-service deployment validates all members and records the group", ctx do
    args = triple(ctx)
    assert {:ok, %{services: @group}} = request(ctx, args)

    assert Enum.map(1..3, fn _ ->
             assert_received {:activated, name}
             name
           end) == @group

    assert {:ok,
            [
              %{"action" => "profile.batch", "target" => "unbound.kea6.radvd", "outcome" => "ok"}
              | _
            ]} = ChangeAudit.activity(ctx.audit)

    refute ProfileDeploy.pending?(ctx.store)
  end

  test "a failing provider prevents any RA attempt and restores both predecessors", ctx do
    args = triple(ctx)
    unhealthy = put_in(ctx.store.failure, {:offline, "kea6"})
    assert {:error, :rolled_back} = request(unhealthy, args)
    refute_received {:activated, "radvd"}
    assert_received {:rollback, first}
    assert first == "kea6"
    assert_received {:rollback, "unbound"}
    refute ProfileDeploy.pending?(ctx.store)
  end

  for step <- ["kea6", "radvd"] do
    test "interrupted triple after #{step} has a recoverable undo prefix", ctx do
      args = triple(ctx)
      dying = put_in(ctx.store.failure, {:crash, unquote(step)})
      {pid, ref} = spawn_monitor(fn -> request(dying, args) end)
      assert_receive {:DOWN, ^ref, :process, ^pid, :killed}, 3000
      assert ProfileDeploy.pending?(ctx.store)
      assert :ok = ProfileDeploy.recover(ctx.store, ctx.audit)
      for name <- @group, do: refute(File.exists?(path(ctx, name)))
      refute ProfileDeploy.pending?(ctx.store)
    end
  end

  test "one approval binds ordered services, both files, XML and live context", ctx do
    sha = review(ctx, "kea")
    assert {:error, :stale_preview} = apply_pair(ctx, "dnsmasq", sha)
    assert {:error, :stale_preview} = request(ctx, ["profile_deploy", "unbound", sha])
    assert {:error, :stale_preview} = apply_pair(put_in(ctx.store.context, "other"), "kea", sha)
    changed = put_in(ctx.store.read, fn -> {:ok, @xml <> "\n"} end)
    assert {:error, :stale_preview} = apply_pair(changed, "kea", sha)
    publish(ctx, "kea", String.replace(@pool, "3600", "7200"))
    assert {:error, :stale_preview} = apply_pair(ctx, "kea", sha)
    refute_received {:activated, _}
    sha = review(ctx, "kea")

    assert {:ok, %{services: ["unbound", "kea"], sha256: ^sha, status: "running"}} =
             apply_pair(ctx, "kea", sha)

    assert_received {:activated, "unbound"}
    assert_received {:activated, "kea"}
    assert File.read!(path(ctx, "kea")) =~ "7200"
    assert {:error, _} = apply_pair(ctx, "kea", sha)

    assert {:ok,
            [%{"action" => "profile.batch", "target" => "unbound.kea", "outcome" => "ok"} | _]} =
             ChangeAudit.list(ctx.audit)

    refute ProfileDeploy.pending?(ctx.store)
  end

  test "preflight checks both markers and validators before touching either daemon", ctx do
    failed = put_in(ctx.store.failure, {:reject, "dnsmasq"})
    assert {:error, :validation_failed} = apply_pair(failed, "dnsmasq", review(ctx, "dnsmasq"))
    File.chmod!(path(ctx, "unbound", "enable-live"), 0o644)
    assert {:error, :denied} = request(ctx, ~w(batch_preview unbound kea))

    for args <- [
          ~w(batch_preview kea dnsmasq),
          ~w(batch_preview unbound unbound),
          ~w(batch_preview unbound kea dnsmasq),
          ~w(batch_deploy unbound kea bad)
        ] do
      assert {:error, :invalid_parameters} = request(ctx, args)
    end

    refute_received {:activated, _}
    refute ProfileDeploy.pending?(ctx.store)
  end

  test "earlier services are restored after the second fails, in reverse order", ctx do
    assert {:ok, _} = apply_pair(ctx, "dnsmasq", review(ctx, "dnsmasq"))
    saved = for name <- ~w(unbound dnsmasq), do: {name, File.read!(path(ctx, name))}
    publish(ctx, "dnsmasq", String.replace(@pool, "3600", "7200"))
    publish(ctx, "unbound", String.replace(@record, "300", "600"))
    failed = put_in(ctx.store.failure, {:failed, "dnsmasq"})
    assert {:error, :rolled_back} = apply_pair(failed, "dnsmasq", review(ctx, "dnsmasq"))
    assert_received {:rollback, first}
    assert first == "dnsmasq"
    assert_received {:rollback, "unbound"}
    for {name, bytes} <- saved, do: assert(File.read!(path(ctx, name)) == bytes)
    assert File.read!(path(ctx, "dnsmasq", "current.conf")) =~ "7200"
    refute ProfileDeploy.pending?(ctx.store)
  end

  test "a DNS failure during DHCP activation rolls the pair back before commit", ctx do
    failed = put_in(ctx.store.failure, {:offline, "unbound"})
    assert {:error, :rolled_back} = apply_pair(failed, "kea", review(ctx, "kea"))
    assert_received {:activated, "kea"}
    assert_received {:rollback, "kea"}
    assert_received {:rollback, "unbound"}
    refute ProfileDeploy.pending?(ctx.store)
  end

  test "withdrawing permission after the first service leaves the second untouched", ctx do
    failed = put_in(ctx.store.failure, {:withdraw, "unbound"})
    assert {:error, :rolled_back} = apply_pair(failed, "kea", review(ctx, "kea"))
    assert_received {:rollback, "unbound"}
    refute_received {:activated, "kea"}
    refute_received {:rollback, "kea"}
  end

  test "loss of the writer after the second swap reverts both at startup", ctx do
    sha = review(ctx, "kea")
    dying = put_in(ctx.store.failure, {:crash, "kea"})
    {pid, ref} = spawn_monitor(fn -> apply_pair(dying, "kea", sha) end)
    assert_receive {:DOWN, ^ref, :process, ^pid, :killed}, 3000
    assert ProfileDeploy.pending?(ctx.store)
    assert File.exists?(path(ctx, "unbound")) and File.exists?(path(ctx, "kea"))

    recovered =
      start_supervised!(
        {Gateway, [profiles: ctx.store, audit: ctx.audit, path: Path.join(ctx.tmp_dir, "boot")]}
      )

    assert {:ok, %{recovery_required: false}} = Gateway.request(recovered, ["status"])
    refute File.exists?(path(ctx, "unbound")) or File.exists?(path(ctx, "kea"))
    refute ProfileDeploy.pending?(ctx.store)
    assert :ok = ProfileDeploy.recover(ctx.store, ctx.audit)
  end

  test "external drift leaves a recovery barrier without preventing the other rollback", ctx do
    failed = put_in(ctx.store.failure, {:drift, "kea"})
    assert {:error, :unconfirmed} = apply_pair(failed, "kea", review(ctx, "kea"))
    assert File.read!(path(ctx, "kea")) == "external edit"
    refute File.exists?(path(ctx, "unbound"))
    assert ProfileDeploy.pending?(ctx.store)
    assert {:error, :recovery_required} = request(ctx, ~w(profile_preview unbound))
    assert {:error, :unconfirmed} = ProfileDeploy.recover(ctx.store, ctx.audit)
    assert File.read!(path(ctx, "kea")) == "external edit"
    File.rm!(path(ctx, "kea"))
    assert :ok = ProfileDeploy.recover(ctx.store, ctx.audit)
    refute ProfileDeploy.pending?(ctx.store)
  end

  test "damaged or foreign transaction data cannot select arbitrary services", ctx do
    for value <- ["[]", "{", JSON.encode!([%{name: "../bad", old: "", new: "abc"}])] do
      :ok = PrivateFiles.replace(Path.join(ctx.store.dir, "transaction.json"), value)
      assert {:error, :storage} = ProfileDeploy.recover(ctx.store, ctx.audit)
      assert ProfileDeploy.pending?(ctx.store)
      refute_received {:rollback, _}
    end
  end
end
