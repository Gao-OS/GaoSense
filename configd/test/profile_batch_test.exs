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

    def withdrawn?(sub, _old, _xml), do: current(sub) == ""
    def observed(sub, bytes), do: if(current(sub) == bytes, do: :ok, else: :drift)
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

  describe "timed service template deployment" do
    alias GaoSense.Configd.GatewayJournal

    setup ctx do
      dir = ctx.tmp_dir
      xml = Path.join(dir, "config.xml")
      :ok = PrivateFiles.replace(xml, @xml)

      File.write!(Path.join(dir, "actions_template.conf"), """
      [reload]
      command:template.reload
      parameters:%s
      type:inline
      config:/conf/config.xml
      root_dir:/
      """)

      File.write!(Path.join(dir, "actions_unbound.conf"), """
      [restart]
      command:/usr/local/sbin/pluginctl -c unbound_start
      parameters:
      type:script
      """)

      File.write!(Path.join(dir, "actions_dnsmasq.conf"), """
      [restart]
      command:/usr/local/sbin/pluginctl -s dnsmasq restart
      type:script
      """)

      opts = [
        path: Path.join(dir, "journal"),
        directory: dir,
        source: %{path: xml, uid: ctx.store.uid, lock: fn _, f -> f.(fn -> true end) end},
        profiles: %{ctx.store | read: fn -> File.read(xml) end},
        audit: ctx.audit,
        settle: fn -> :ok end
      ]

      %{opts: opts, xml: xml}
    end

    defp writer(opts),
      do: start_supervised!({Gateway, opts}, id: make_ref(), restart: :temporary)

    defp trial(pid, group \\ "unbound,dnsmasq") do
      assert {:ok, %{sha256: sha}} = Gateway.request(pid, ["template_plan", "0", group])
      Gateway.request(pid, ["template_trial", "0", sha, group])
    end

    defp grant_web(ctx) do
      marker = Path.join(ctx.tmp_dir, "enable-template-web")
      # Keep the old inode allocated. Create the new grant in place so
      # a deferred UFS rename cannot advance its ctime during review.
      if File.exists?(marker), do: File.rename!(marker, marker <> ".retired")
      File.write!(marker, "template-web-v1\n", [:exclusive])
      File.chmod!(marker, 0o600)
      marker
    end

    defp web_apply(pid, group \\ "unbound,dnsmasq") do
      assert {:ok, %{sha256: sha, review: token, profiles: rows}} =
               Gateway.request(pid, ["template_review", group], :web)

      assert Enum.map_join(rows, ",", & &1.service) == group
      assert sha != token
      ["template_apply", group, sha, token]
    end

    @mac "02:00:00:00:00:42"
    @binding %{"mac" => @mac, "address" => "192.168.1.42", "hostname" => "printer"}

    defp save_bindings(ctx, bindings, lease \\ "3600") do
      params = %{
        interface: "lan",
        dns: "192.168.1.9",
        lease: lease,
        pools: [%{start: "192.168.1.210", end: "192.168.1.229"}],
        reservations: bindings
      }

      publish(ctx, "kea", JSON.encode!(params))
    end

    defp kea_grants(ctx) do
      File.write!(Path.join(ctx.tmp_dir, "actions_kea.conf"), """
      [start]
      command:/usr/local/etc/rc.d/kea start
      type:script
      [restart]
      command:/usr/local/etc/rc.d/kea restart
      type:script
      """)

      grant_web(ctx)
      marker = Path.join(ctx.tmp_dir, "enable-kea-reservations")
      :ok = PrivateFiles.replace(marker, "kea-reservations-v1\n")
      marker
    end

    defp reservation_trial(ctx, leases \\ fn -> {:ok, %{leases: [], truncated: false}} end) do
      marker = kea_grants(ctx)
      assert {:ok, _} = apply_pair(ctx, "kea", review(ctx, "kea"))
      save_bindings(ctx, [@binding])
      opts = put_in(ctx.opts, [:profiles, :reservation_leases], leases)
      {writer(opts), marker}
    end

    defp apply_reservations(pid) do
      assert {:ok, %{sha256: sha, review: proof, profiles: [%{service: "kea"}]}} =
               Gateway.request(pid, ~w(template_review kea-reservations), :web)

      ["template_apply", "kea-reservations", sha, proof]
    end

    test "Kea reservation edits cannot bypass the separate grant or smuggle in pool changes",
         ctx do
      {pid, marker} = reservation_trial(ctx)
      cmd = ~w(template_review kea-reservations)

      assert {:error, :invalid_parameters} =
               Gateway.request(pid, ~w(template_plan 0 kea-reservations))

      for req <- [~w(profile_preview kea), ~w(batch_preview unbound kea), ~w(template_review kea)] do
        assert {:error, :denied} = Gateway.request(pid, req, :web)
      end

      assert {:error, :denied} = ProfileDeploy.bundle_prepare(ctx.store, ["kea"], @xml, @xml)
      args = apply_reservations(pid)
      File.chmod!(marker, 0o640)
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      assert {:error, :denied} = Gateway.request(pid, cmd, :web)
      File.chmod!(marker, 0o600)
      args = apply_reservations(pid)
      save_bindings(ctx, [@binding], "7200")
      assert {:error, :denied} = Gateway.request(pid, args, :web)
      assert {:error, :denied} = Gateway.request(pid, cmd, :web)
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review kea), :web)
      save_bindings(ctx, [@binding])
      args = apply_reservations(pid)
      File.rm!(Path.join(ctx.tmp_dir, "actions_kea.conf"))
      assert {:error, :denied} = Gateway.request(pid, args, :web)
      refute File.read!(path(ctx, "kea")) =~ "printer"
    end

    test "Kea reservations support cancellation, confirmation, removal and permission loss",
         ctx do
      {pid, marker} = reservation_trial(ctx)
      original = File.read!(path(ctx, "kea"))
      args = apply_reservations(pid)
      assert {:ok, %{id: id}} = Gateway.request(pid, args, :web)

      assert {:ok, %{pending: %{"target" => "kea.reservations"}}} =
               Gateway.request(pid, ["status"])

      assert File.read!(path(ctx, "kea")) =~ "printer"
      assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", id], :web)
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      assert File.read!(path(ctx, "kea")) == original
      assert File.read!(path(ctx, "kea", "current.conf")) =~ "printer"

      assert {:ok, %{id: id}} = Gateway.request(pid, apply_reservations(pid), :web)
      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id], :web)
      save_bindings(ctx, [@binding], "7200")
      assert {:ok, _} = Gateway.request(pid, ~w(template_review kea), :web)
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review kea-reservations), :web)
      save_bindings(ctx, [])
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_reservations(pid), :web)
      File.rm!(marker)
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id], :web)
      assert File.read!(path(ctx, "kea")) =~ "printer"
      kea_grants(ctx)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_reservations(pid), :web)
      assert {:ok, %{revision: 2}} = Gateway.request(pid, ["confirm", id], :web)
      assert File.read!(path(ctx, "kea")) == original
      assert {:ok, entries} = ChangeAudit.list(ctx.audit)

      for text <- [JSON.encode!(entries), File.read!(ctx.opts[:path])],
          secret <- [@mac, "printer", id] do
        refute text =~ secret
      end

      assert File.read!(ctx.xml) == @xml
    end

    test "reservation conflicts are checked again at application and confirmation", ctx do
      clear = {:ok, %{leases: [], truncated: false}}
      {:ok, data} = Agent.start_link(fn -> clear end)
      {pid, _} = reservation_trial(ctx, fn -> Agent.get(data, & &1) end)
      args = apply_reservations(pid)
      snapshot = fn mac, ip -> {:ok, %{leases: [%{mac: mac, address: ip}], truncated: false}} end
      conflict = snapshot.("02:00:00:00:00:99", "192.168.1.42")

      for invalid <- [
            conflict,
            snapshot.(@mac, "192.168.1.43"),
            snapshot.("", "192.168.1.42"),
            {:error, :unavailable},
            {:ok, %{leases: [], truncated: true}}
          ] do
        Agent.update(data, fn _ -> invalid end)

        assert {:error, :denied} =
                 Gateway.request(pid, ~w(template_review kea-reservations), :web)
      end

      Agent.update(data, fn _ -> clear end)
      fresh = apply_reservations(pid)
      Agent.update(data, fn _ -> conflict end)
      assert {:error, :denied} = Gateway.request(pid, fresh, :web)
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      Agent.update(data, fn _ -> clear end)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_reservations(pid), :web)
      Agent.update(data, fn _ -> conflict end)
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id], :web)
      refute File.read!(path(ctx, "kea")) =~ "printer"
      Agent.update(data, fn _ -> snapshot.(@mac, "192.168.1.42") end)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_reservations(pid), :web)
      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id], :web)
      save_bindings(ctx, [])
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review kea-reservations), :web)
    end

    test "writer interruption restores Kea with no grant and keeps the reservation draft", ctx do
      {pid, marker} =
        reservation_trial(put_in(ctx, [:opts, :profiles, :failure], {:crash, "kea"}))

      args = apply_reservations(pid)
      catch_exit(Gateway.request(pid, args, :web))
      File.rm!(marker)
      assert File.read!(path(ctx, "kea")) =~ "printer"
      recovered = writer(ctx.opts)
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(recovered, ["status"])
      refute File.read!(path(ctx, "kea")) =~ "printer"
      assert File.read!(path(ctx, "kea", "current.conf")) =~ "printer"
    end

    @duid "00:03:00:01:02:00:00:00:00:42"
    @binding6 %{"duid" => @duid, "address" => "2001:db8:6::42", "hostname" => "scanner"}
    @review6 ~w(template_review kea6-reservations)
    @clear6 {:ok, %{leases: [], truncated: false}}

    defp save6(ctx, rows, lease \\ "3600") do
      fields = %{
        interface: "lan",
        lease: lease,
        delegation: [],
        reservations: rows,
        dhcp6: [%{start: "2001:db8:6::100", end: "2001:db8:6::1ff", dns: "2001:db8:6::1"}]
      }

      publish(ctx, "kea6", JSON.encode!(fields))
    end

    defp trial6(ctx) do
      # The IPv4 marker grants no permission to change IPv6.
      kea_grants(ctx)
      assert {:ok, _} = request(ctx, triple(ctx))
      save6(ctx, [@binding6])
      {:ok, leases} = Agent.start_link(fn -> @clear6 end)
      opts = put_in(ctx.opts, [:profiles, :reservation_leases], fn -> Agent.get(leases, & &1) end)
      pid = writer(opts)
      assert {:error, :denied} = Gateway.request(pid, @review6, :web)
      marker = Path.join(ctx.tmp_dir, "enable-kea6-reservations")
      :ok = PrivateFiles.replace(marker, "kea6-reservations-v1\n")
      {pid, marker, leases}
    end

    defp apply6(pid) do
      assert {:ok, %{sha256: sha, review: token, profiles: [%{service: "kea6"}]}} =
               Gateway.request(pid, @review6, :web)

      ["template_apply", "kea6-reservations", sha, token]
    end

    test "an IPv6 reservation requires a running server and cannot enter a regular deployment",
         ctx do
      save6(ctx, [@binding6])
      :ok = PrivateFiles.replace(path(ctx, "kea6", "enable-live"), "kea6-v1\n")
      assert {:error, :denied} = request(ctx, ~w(profile_preview kea6))
      {pid, marker, _} = trial6(ctx)

      assert {:error, :invalid_parameters} =
               Gateway.request(pid, ~w(template_plan 0 kea6-reservations))

      for cmd <- [
            ~w(profile_preview kea6),
            ~w(batch_preview kea6 radvd),
            ~w(template_review kea6)
          ] do
        assert {:error, :denied} = Gateway.request(pid, cmd, :web)
      end

      assert {:error, :denied} = ProfileDeploy.bundle_prepare(ctx.store, ["kea6"], @xml, @xml)
      args = apply6(pid)
      File.chmod!(marker, 0o640)
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      File.chmod!(marker, 0o600)
      save6(ctx, [@binding6], "7200")
      assert {:error, :denied} = Gateway.request(pid, @review6, :web)
      refute File.read!(path(ctx, "kea6")) =~ @duid
    end

    test "IPv6 trials preserve DHCPv6, RA and XML on rollback and bind approval to active leases",
         ctx do
      {pid, marker, data} = trial6(ctx)
      original = File.read!(path(ctx, "kea6"))
      ra = File.read!(path(ctx, "radvd"))
      args = apply6(pid)
      set = fn reply -> Agent.update(data, fn _ -> reply end) end

      snapshot = fn duid, ip ->
        {:ok, %{leases: [%{duid: duid, address: ip}], truncated: false}}
      end

      conflict = snapshot.("00:03:00:01:02:00:00:00:00:99", @binding6["address"])
      set.(conflict)
      assert {:error, :denied} = Gateway.request(pid, args, :web)

      for bad <- [
            conflict,
            snapshot.(@duid, "2001:db8:6::99"),
            {:error, :unavailable},
            {:ok, %{leases: [], truncated: true}}
          ] do
        set.(bad)
        assert {:error, :denied} = Gateway.request(pid, @review6, :web)
      end

      set.(@clear6)
      args = apply6(pid)
      assert {:ok, %{id: id}} = Gateway.request(pid, args, :web)

      assert {:ok, %{pending: %{"target" => "kea6.reservations"}}} =
               Gateway.request(pid, ["status"])

      assert File.read!(path(ctx, "kea6")) =~ @duid
      assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", id], :web)
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      assert File.read!(path(ctx, "kea6")) == original

      assert {:ok, %{id: expired}} = Gateway.request(pid, apply6(pid), :web)
      send(pid, {:timeout, :sys.get_state(pid).timer, :expired})
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(pid, ["status"])
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["confirm", expired], :web)
      assert File.read!(path(ctx, "kea6")) == original

      assert {:ok, %{id: id}} = Gateway.request(pid, apply6(pid), :web)
      set.(conflict)
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id], :web)
      assert File.read!(path(ctx, "kea6")) == original
      set.(@clear6)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply6(pid), :web)
      set.(snapshot.(@duid, @binding6["address"]))
      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id], :web)
      save6(ctx, [])
      assert {:error, :denied} = Gateway.request(pid, @review6, :web)
      set.(@clear6)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply6(pid), :web)
      File.rm!(marker)
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id], :web)
      assert File.read!(path(ctx, "kea6")) =~ @duid
      assert File.read!(path(ctx, "radvd")) == ra
      assert File.read!(ctx.xml) == @xml
      assert {:ok, entries} = ChangeAudit.list(ctx.audit)

      for text <- [JSON.encode!(entries), File.read!(ctx.opts[:path])],
          secret <- [@duid, "scanner", id] do
        refute text =~ secret
      end
    end

    test "Kea6 binding trial recovers on writer loss even if the grant is withdrawn", ctx do
      {pid, marker, _} = trial6(put_in(ctx, [:opts, :profiles, :failure], {:crash, "kea6"}))
      args = apply6(pid)
      catch_exit(Gateway.request(pid, args, :web))
      File.rm!(marker)
      assert File.read!(path(ctx, "kea6")) =~ @duid
      recovered = writer(ctx.opts)
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(recovered, ["status"])
      refute File.read!(path(ctx, "kea6")) =~ @duid
      assert File.read!(path(ctx, "kea6", "current.conf")) =~ @duid
    end

    defp prepare_dns(ctx) do
      assert {:ok, _} = apply_pair(ctx, "dnsmasq", review(ctx, "dnsmasq"))
      # The retained draft need not be the currently deployed generation.
      publish(ctx, "unbound", String.replace(@record, "192.168.1.10", "192.168.1.11"))

      File.write!(Path.join(ctx.tmp_dir, "actions_dns.conf"), """
      [reload]
      command:/usr/local/sbin/pluginctl -c dns_reload
      parameters:
      type:script_output
      """)

      grant_web(ctx)
      marker = Path.join(ctx.tmp_dir, "enable-dns-withdraw")
      :ok = PrivateFiles.replace(marker, "dns-withdraw-v1\n")
      marker
    end

    defp withdraw(pid) do
      assert {:ok,
              %{
                sha256: sha,
                review: token,
                profiles: [%{service: "unbound", previous: old, content: ""}]
              }} =
               Gateway.request(pid, ~w(template_review unbound-withdraw), :web)

      assert old =~ "192.168.1.10"
      ["template_apply", "unbound-withdraw", sha, token]
    end

    defp blocklist_setup(ctx) do
      assert {:ok, _} = apply_pair(ctx, "dnsmasq", review(ctx, "dnsmasq"))
      grant_web(ctx)

      File.write!(
        Path.join(ctx.tmp_dir, "actions_unbound.conf"),
        """
        [dnsbl]
        command:/usr/local/opnsense/scripts/unbound/blocklists.py update && [ -f /var/unbound/data/dnsbl_format_warning ] && /usr/local/sbin/pluginctl -c unbound_start || true
        parameters:
        type:script
        [dnsblquick]
        command:/usr/local/opnsense/scripts/unbound/blocklists.py modify
        parameters:--uuid %s --domain %s --action %s
        type:script
        allowed_groups:wheel,wwwonly
        """,
        [:append]
      )

      Path.join(ctx.tmp_dir, "enable-dns-blocklist")
    end

    defp save_domains(ctx, domains, record \\ @record) do
      blocked = Enum.map(domains, &%{"domain" => &1})

      publish(
        ctx,
        "unbound",
        JSON.encode!(%{"hosts" => [JSON.decode!(record)], "forwards" => [], "blocked" => blocked})
      )
    end

    defp apply_blocks(pid, group) do
      assert {:ok, %{sha256: sha, review: token, profiles: [%{service: "unbound"}]}} =
               Gateway.request(pid, ["template_review", group], :web)

      ["template_apply", group, sha, token]
    end

    test "blocklist changes need a separate grant, an exact definition and a stable DNS profile",
         ctx do
      marker = blocklist_setup(ctx)
      pid = writer(ctx.opts)
      save_domains(ctx, ["ads.example.test"])
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review unbound-quick), :web)
      :ok = PrivateFiles.replace(marker, "dns-blocklist-v1\n")

      assert {:error, :invalid_parameters} =
               Gateway.request(pid, ~w(template_plan 0 unbound-quick))

      assert {:error, :denied} = Gateway.request(pid, ~w(profile_preview unbound))
      assert {:error, :denied} = Gateway.request(pid, ~w(batch_preview unbound dnsmasq))
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review unbound), :web)
      assert {:error, :denied} = ProfileDeploy.bundle_prepare(ctx.store, ["unbound"], @xml, @xml)
      args = apply_blocks(pid, "unbound-quick")

      assert {:error, :stale_preview} =
               Gateway.request(pid, List.replace_at(args, 1, "unbound-blocklist"), :web)

      args = apply_blocks(pid, "unbound-quick")
      File.chmod!(marker, 0o640)
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      :ok = PrivateFiles.replace(marker, "dns-blocklist-v1\n")
      save_domains(ctx, ["ads.example.test"], String.replace(@record, ".10", ".11"))
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review unbound-blocklist), :web)
      save_domains(ctx, ["ads.example.test"])
      args = apply_blocks(pid, "unbound-quick")
      file = Path.join(ctx.tmp_dir, "actions_unbound.conf")
      File.write!(file, String.replace(File.read!(file), " --action %s", " --extra %s"))
      assert {:error, :denied} = Gateway.request(pid, args, :web)
      refute File.read!(path(ctx, "unbound")) =~ "local-zone:"
    end

    test "full list and single-domain changes support cancellation, confirmation and grant loss",
         ctx do
      marker = blocklist_setup(ctx)
      :ok = PrivateFiles.replace(marker, "dns-blocklist-v1\n")
      pid = writer(ctx.opts)
      domains = ["ads.example.test", "banner.example.test"]
      save_domains(ctx, domains)
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review unbound-quick), :web)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_blocks(pid, "unbound-blocklist"), :web)
      assert {:ok, %{pending: %{"target" => "unbound.dnsbl"}}} = Gateway.request(pid, ["status"])
      assert File.read!(path(ctx, "unbound")) =~ "ads.example.test."
      assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", id], :web)
      refute File.read!(path(ctx, "unbound")) =~ "local-zone:"
      assert File.read!(path(ctx, "unbound", "current.conf")) =~ "local-zone:"
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_blocks(pid, "unbound-blocklist"), :web)
      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id], :web)

      # A DNS-withdrawal grant cannot remove the blocklist.
      :ok =
        PrivateFiles.replace(Path.join(ctx.tmp_dir, "enable-dns-withdraw"), "dns-withdraw-v1\n")

      File.write!(
        Path.join(ctx.tmp_dir, "actions_dns.conf"),
        "[reload]\ncommand:/usr/local/sbin/pluginctl -c dns_reload\ntype:script_output\n"
      )

      assert {:error, :denied} = Gateway.request(pid, ~w(template_review unbound-withdraw), :web)

      save_domains(ctx, tl(domains))
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_blocks(pid, "unbound-quick"), :web)

      assert {:ok, %{pending: %{"target" => "unbound.dnsblquick"}}} =
               Gateway.request(pid, ["status"])

      File.rm!(marker)
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id], :web)
      assert File.read!(path(ctx, "unbound")) =~ "ads.example.test."
      :ok = PrivateFiles.replace(marker, "dns-blocklist-v1\n")
      assert {:ok, %{id: id}} = Gateway.request(pid, apply_blocks(pid, "unbound-quick"), :web)
      assert {:ok, %{revision: 2}} = Gateway.request(pid, ["confirm", id], :web)
      refute File.read!(path(ctx, "unbound")) =~ "ads.example.test."
      assert File.read!(path(ctx, "unbound")) =~ "banner.example.test."
      assert File.read!(ctx.xml) == @xml
    end

    test "interrupted blocklist update restores the deployed file and preserves the draft", ctx do
      marker = blocklist_setup(ctx)
      :ok = PrivateFiles.replace(marker, "dns-blocklist-v1\n")
      save_domains(ctx, ["ads.example.test"])
      pid = writer(put_in(ctx.opts, [:profiles, :failure], {:crash, "unbound"}))
      args = apply_blocks(pid, "unbound-quick")
      catch_exit(Gateway.request(pid, args, :web))
      File.rm!(marker)
      assert ProfileDeploy.pending?(ctx.store)
      assert File.read!(path(ctx, "unbound")) =~ "ads.example.test."
      recovered = writer(ctx.opts)
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(recovered, ["status"])
      refute File.read!(path(ctx, "unbound")) =~ "ads.example.test."
      assert File.read!(path(ctx, "unbound", "current.conf")) =~ "ads.example.test."
    end

    test "withdrawal requires the separate DNS grant plus Web and service grants", ctx do
      marker = prepare_dns(ctx)
      pid = writer(ctx.opts)
      command = ~w(template_review unbound-withdraw)

      assert {:error, :invalid_parameters} =
               Gateway.request(pid, ~w(template_plan 0 unbound-withdraw))

      args = withdraw(pid)

      assert {:error, :stale_preview} =
               Gateway.request(pid, List.replace_at(args, 1, "unbound"), :web)

      args = withdraw(pid)
      File.chmod!(marker, 0o640)
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      assert {:error, :denied} = Gateway.request(pid, command, :web)
      :ok = PrivateFiles.replace(marker, "template-web-v1\n")
      assert {:error, :denied} = Gateway.request(pid, command, :web)
      :ok = PrivateFiles.replace(marker, "dns-withdraw-v1\n")
      File.rm!(Path.join(ctx.tmp_dir, "enable-template-web"))
      assert {:error, :denied} = Gateway.request(pid, command, :web)
      grant_web(ctx)
      File.rm!(path(ctx, "unbound", "enable-live"))
      assert {:error, :denied} = Gateway.request(pid, command, :web)
      assert File.read!(path(ctx, "unbound")) =~ "192.168.1.10"
    end

    test "DNS withdrawal removes only the deployed overrides and the retained draft can be activated",
         ctx do
      prepare_dns(ctx)
      pid = writer(ctx.opts)
      dnsmasq = File.read!(path(ctx, "dnsmasq"))
      apply = withdraw(pid)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply, :web)
      assert File.read!(path(ctx, "unbound")) == ""

      assert {:ok, %{pending: %{"target" => "unbound.withdraw"}}} =
               Gateway.request(pid, ["status"])

      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id], :web)
      assert {:error, :stale_preview} = Gateway.request(pid, apply, :web)
      assert {:error, :denied} = Gateway.request(pid, ~w(template_review unbound-withdraw), :web)
      assert File.read!(path(ctx, "unbound", "current.conf")) =~ "192.168.1.11"
      assert File.read!(path(ctx, "dnsmasq")) == dnsmasq
      assert {:ok, %{id: next}} = Gateway.request(pid, web_apply(pid, "unbound"), :web)
      assert {:ok, %{revision: 2}} = Gateway.request(pid, ["confirm", next], :web)
      assert File.read!(path(ctx, "unbound")) =~ "192.168.1.11"
      assert File.read!(ctx.xml) == @xml
      assert {:ok, entries} = ChangeAudit.list(ctx.audit)

      assert Enum.any?(
               entries,
               &match?(
                 %{
                   "target" => "unbound.withdraw",
                   "action" => "template.confirm",
                   "outcome" => "ok"
                 },
                 &1
               )
             )
    end

    test "cancellation, timeout and revocation restore the active DNS file independently of the draft",
         ctx do
      marker = prepare_dns(ctx)
      pid = writer(ctx.opts)
      old = File.read!(path(ctx, "unbound"))

      for decision <- [:cancel, :expire, :revoke] do
        assert {:ok, %{id: id}} = Gateway.request(pid, withdraw(pid), :web)

        case decision do
          :cancel ->
            assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", id], :web)

          :expire ->
            send(pid, {:timeout, :sys.get_state(pid).timer, :expired})

          :revoke ->
            File.rm!(marker)
            assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id], :web)
        end

        assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(pid, ["status"])
        assert File.read!(path(ctx, "unbound")) == old
        assert File.read!(path(ctx, "unbound", "current.conf")) =~ "192.168.1.11"
        refute ProfileDeploy.pending?(ctx.store)
      end
    end

    test "missing DNS contract or a changed draft prevents publishing the withdrawal", ctx do
      prepare_dns(ctx)
      pid = writer(ctx.opts)
      assert {:ok, %{id: id}} = Gateway.request(pid, withdraw(pid), :web)
      publish(ctx, "unbound", String.replace(@record, "300", "600"))
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id], :web)
      args = withdraw(pid)
      File.rm!(Path.join(ctx.tmp_dir, "actions_dns.conf"))
      assert {:error, :denied} = Gateway.request(pid, args, :web)
      assert File.read!(path(ctx, "unbound")) =~ "192.168.1.10"
    end

    test "recovery requires an explicit deployment record for confirmed removal", ctx do
      prepare_dns(ctx)
      pid = writer(ctx.opts)
      assert {:ok, %{id: id}} = Gateway.request(pid, withdraw(pid), :web)
      refs = :sys.get_state(pid).record.pending["profiles"]
      assert :unpublished = ProfileDeploy.template_outcome(ctx.store, refs)
      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id], :web)
      assert :published = ProfileDeploy.template_outcome(ctx.store, refs)
      File.rm!(path(ctx, "unbound", "deployment.json"))
      assert :uncertain = ProfileDeploy.template_outcome(ctx.store, refs)
    end

    test "writer restart restores withdrawn DNS even if the temporary grants are gone", ctx do
      marker = prepare_dns(ctx)
      pid = writer(put_in(ctx.opts, [:profiles, :failure], {:crash, "unbound"}))
      apply = withdraw(pid)
      catch_exit(Gateway.request(pid, apply, :web))
      assert ProfileDeploy.pending?(ctx.store)
      assert File.read!(path(ctx, "unbound")) == ""
      File.rm!(marker)
      recovered = writer(ctx.opts)
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(recovered, ["status"])
      assert File.read!(path(ctx, "unbound")) =~ "192.168.1.10"
      refute ProfileDeploy.pending?(ctx.store)
    end

    test "web template edits require the password, separate grant and exact ordered group", ctx do
      pid = writer(ctx.opts)

      dispatch = fn args, password ->
        data = JSON.encode!([1, password, args])

        GaoSense.Configd.EditControl.handle(
          data,
          &(&1 == "approved"),
          &Gateway.request(pid, &1, :web),
          nil
        )
        |> JSON.decode!()
      end

      plan = ~w(template_review unbound)
      assert [1, "error", "denied"] = dispatch.(plan, "approved")
      marker = grant_web(ctx)
      assert [1, "error", "denied"] = dispatch.(plan, "login")
      File.chmod!(marker, 0o644)
      assert [1, "error", "denied"] = dispatch.(plan, "approved")
      File.chmod!(marker, 0o600)
      assert {:error, :invalid_request} = Gateway.request(pid, plan)

      for bad <- [
            ~w(template_plan 0 unbound),
            ~w(template_trial 0 abc unbound),
            ~w(template_apply unbound abc def),
            ~w(template_review dnsmasq,unbound),
            ~w(template_review unbound,kea6),
            ~w(template_review /etc),
            ~w(template_review unbound extra)
          ] do
        assert [1, "error", "invalid_request"] = dispatch.(bad, "approved")
      end

      assert [1, "ok", %{"sha256" => sha, "review" => token}] = dispatch.(plan, "approved")
      args = ["template_apply", "unbound", sha, token]
      assert [1, "error", "denied"] = dispatch.(args, "login")
      assert [1, "ok", %{"id" => ticket}] = dispatch.(args, "approved")
      assert [1, "error", "denied"] = dispatch.(["confirm", ticket], "login")
      assert [1, "ok", "cancelled"] = dispatch.(["cancel", ticket], "approved")
      assert [1, "error", "stale_preview"] = dispatch.(args, "approved")
      refute File.exists?(path(ctx, "unbound"))
    end

    test "web confirmation binds the initiating channel and a single review to all files", ctx do
      pid = writer(ctx.opts)
      grant_web(ctx)
      apply = web_apply(pid)
      assert {:error, :invalid_request} = Gateway.request(pid, apply)
      assert {:ok, %{id: id}} = Gateway.request(pid, apply, :web)
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["confirm", id])
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["cancel", id])
      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id], :web)
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["confirm", id], :web)
      assert {:error, :stale_preview} = Gateway.request(pid, apply, :web)
      assert File.read!(ctx.xml) == @xml
      assert {:ok, entries} = ChangeAudit.list(ctx.audit)

      assert Enum.any?(
               entries,
               &match?(
                 %{"origin" => "web", "action" => "template.confirm", "outcome" => "ok"},
                 &1
               )
             )

      for secret <- [id, List.last(apply)] do
        refute JSON.encode!(entries) =~ secret
        refute File.read!(ctx.opts[:path]) =~ secret
      end
    end

    test "rejects a replaced marker, edited draft, wrong selection, older or expired web review",
         ctx do
      pid = writer(ctx.opts)
      marker = grant_web(ctx)
      previous = web_apply(pid)
      fresh = web_apply(pid)
      assert {:error, :stale_preview} = Gateway.request(pid, previous, :web)
      assert {:error, :stale_preview} = Gateway.request(pid, fresh, :web)
      args = web_apply(pid)

      ^marker = grant_web(ctx)
      retired = marker <> ".retired"
      assert File.read!(retired) == File.read!(marker)
      refute File.stat!(retired).inode == File.stat!(marker).inode
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      args = web_apply(pid)

      assert {:error, :stale_preview} =
               Gateway.request(pid, List.replace_at(args, 1, "unbound"), :web)

      expired = web_apply(pid)

      :sys.replace_state(pid, fn s ->
        %{
          s
          | template_review:
              put_elem(s.template_review, 5, System.monotonic_time(:millisecond) - 1)
        }
      end)

      assert {:error, :stale_preview} = Gateway.request(pid, expired, :web)
      args = web_apply(pid)
      publish(ctx, "unbound", String.replace(@record, "300", "600"))
      assert {:error, :stale_preview} = Gateway.request(pid, args, :web)
      refute_received {:activated, _}
    end

    test "revoking web permission blocks commit and still permits safe rollback", ctx do
      pid = writer(ctx.opts)

      for verb <- ["cancel", "confirm"] do
        marker = grant_web(ctx)
        assert {:ok, %{id: id}} = Gateway.request(pid, web_apply(pid), :web)
        File.rm!(marker)
        expected = if verb == "confirm", do: {:error, :unconfirmed}, else: {:ok, :cancelled}
        assert ^expected = Gateway.request(pid, [verb, id], :web)
        assert_received {:rollback, "dnsmasq"}
        assert_received {:rollback, "unbound"}
        assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(pid, ["status"])
        refute ProfileDeploy.pending?(ctx.store)
      end
    end

    test "local tickets only allow local confirmation, leaving XML intact",
         ctx do
      pid = writer(ctx.opts)
      plan = ~w(template_plan 0 unbound,dnsmasq)
      assert {:error, :invalid_request} = Gateway.request(pid, plan, :web)

      assert {:ok, %{revision: 0, sha256: sha, profiles: [dns, dhcp]}} =
               Gateway.request(pid, plan)

      assert dns.previous == "" and dns.content =~ "edge.example.test"
      assert dhcp.previous == "" and dhcp.content =~ "192.168.1.210"
      args = ["template_trial", "0", sha, "unbound,dnsmasq"]
      assert {:error, :invalid_request} = Gateway.request(pid, args, :web)

      assert {:error, :stale_preview} =
               Gateway.request(pid, ["template_trial", "0", sha, "unbound"])

      refute_received {:activated, _}

      assert {:ok, %{id: id, remaining_ms: ms}} = Gateway.request(pid, args)
      assert ms in 1..60_000
      assert ProfileDeploy.pending?(ctx.store)
      assert {:error, :busy} = Gateway.request(pid, plan)
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["confirm", id], :web)
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["cancel", id], :web)
      assert {:ok, %{pending: pending}} = Gateway.request(pid, ["status"])
      assert pending == %{"action" => "template", "target" => "unbound.dnsmasq", "sha256" => sha}

      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id])
      assert {:error, :stale_revision} = Gateway.request(pid, args)

      assert {:ok, %{pending: nil, history: [%{"action" => "template"}]}} =
               GatewayJournal.load(ctx.opts[:path])

      refute File.read!(ctx.opts[:path]) =~ "edge.example.test"
      refute ProfileDeploy.pending?(ctx.store)

      for row <- [dns, dhcp] do
        assert File.read!(path(ctx, row.service)) == row.content

        assert JSON.decode!(File.read!(path(ctx, row.service, "deployment.json")))["active"] ==
                 row.content
      end

      assert File.read!(ctx.xml) == @xml
    end

    test "rejects unordered, empty and repeated groups, untrusted actions and XML drift", ctx do
      pid = writer(ctx.opts)

      for group <- ["dnsmasq,unbound", "unbound,unbound", ",unbound", "../unbound", "unbound,"] do
        assert {:error, :invalid_parameters} = Gateway.request(pid, ["template_plan", "0", group])
      end

      assert {:ok, %{sha256: sha}} = Gateway.request(pid, ~w(template_plan 0 unbound))
      args = ["template_trial", "0", sha, "unbound"]
      :ok = PrivateFiles.replace(ctx.xml, @xml <> "\n")
      assert {:error, :stale_preview} = Gateway.request(pid, args)
      :ok = PrivateFiles.replace(ctx.xml, @xml)
      File.write!(Path.join(ctx.tmp_dir, "actions_template.conf"), "[reload]\ncommand:other\n")
      assert {:error, :denied} = Gateway.request(pid, args)
      refute_received {:activated, _}
    end

    test "Kea and IPv6 templates use the same action and managed RA checks", ctx do
      File.write!(Path.join(ctx.tmp_dir, "actions_kea.conf"), """
      [start]
      command:/usr/local/etc/rc.d/kea start
      type:script
      [restart]
      command:/usr/local/etc/rc.d/kea restart
      type:script
      """)

      ra = Path.join(ctx.tmp_dir, "actions_radvd.conf")

      File.write!(ra, """
      [start]
      command:/usr/local/sbin/pluginctl -s radvd start
      type:script
      [restart]
      command:/usr/local/sbin/pluginctl -s radvd restart
      type:script
      """)

      triple(ctx)
      pid = writer(ctx.opts)
      group = "unbound,kea6,radvd"
      assert {:error, :denied} = Gateway.request(pid, ["template_plan", "0", group])

      File.write!(ra, "[configure]\ncommand:/usr/local/sbin/pluginctl -c radvd\ntype:script\n", [
        :append
      ])

      assert {:error, :invalid_parameters} = Gateway.request(pid, ~w(template_plan 0 radvd))

      assert {:ok, %{profiles: [%{service: "kea"}]}} =
               Gateway.request(pid, ~w(template_plan 0 kea))

      assert {:ok, %{id: id}} = trial(pid, group)
      assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id])
    end

    test "failed activation rolls the two services back to their previous bytes in reverse",
         ctx do
      assert {:ok, _} = apply_pair(ctx, "dnsmasq", review(ctx, "dnsmasq"))
      saved = for name <- ~w(unbound dnsmasq), do: {name, File.read!(path(ctx, name))}
      publish(ctx, "dnsmasq", String.replace(@pool, "3600", "7200"))
      publish(ctx, "unbound", String.replace(@record, "300", "600"))
      pid = writer(put_in(ctx.opts, [:profiles, :failure], {:failed, "dnsmasq"}))
      assert {:error, :unconfirmed} = trial(pid)
      assert_received {:rollback, first}
      assert first == "dnsmasq"
      assert_received {:rollback, "unbound"}
      for {name, bytes} <- saved, do: assert(File.read!(path(ctx, name)) == bytes)
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(pid, ["status"])
      refute ProfileDeploy.pending?(ctx.store)
    end

    test "cancellation and expired tickets release the group without advancing the revision",
         ctx do
      pid = writer(Keyword.put(ctx.opts, :timeout_ms, 1_500))
      assert {:ok, %{id: id}} = trial(pid, "unbound")
      assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", id])
      assert_received {:rollback, "unbound"}
      assert {:ok, %{id: expired}} = trial(pid)
      assert_receive {:rollback, "dnsmasq"}, 3_000
      assert_receive {:rollback, "unbound"}, 3_000
      assert {:error, :invalid_ticket} = Gateway.request(pid, ["confirm", expired])
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(pid, ["status"])
      refute ProfileDeploy.pending?(ctx.store)
    end

    for reason <- [:xml, :grant, :catalog, :draft, :lost_lock] do
      test "confirmation reverses both services after #{reason} drift", ctx do
        opts =
          if unquote(reason) == :lost_lock,
            do: put_in(ctx.opts, [:source, :lock], fn _, f -> f.(fn -> false end) end),
            else: ctx.opts

        pid = writer(opts)
        assert {:ok, %{id: id}} = trial(pid)

        case unquote(reason) do
          :xml -> :ok = PrivateFiles.replace(ctx.xml, @xml <> "\n")
          :grant -> File.rm!(path(ctx, "unbound", "enable-live"))
          :catalog -> File.rm!(Path.join(ctx.tmp_dir, "actions_dnsmasq.conf"))
          :draft -> :ok = PrivateFiles.replace(path(ctx, "dnsmasq", "current.conf"), "bad")
          :lost_lock -> :ok
        end

        assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id])
        assert_received {:rollback, "dnsmasq"}
        assert_received {:rollback, "unbound"}
        for name <- ~w(unbound dnsmasq), do: refute(File.exists?(path(ctx, name)))
        refute ProfileDeploy.pending?(ctx.store)
      end
    end

    test "writer loss mid-activation replays the durable undo stack on restart", ctx do
      pid = writer(put_in(ctx.opts, [:profiles, :failure], {:crash, "dnsmasq"}))
      catch_exit(trial(pid))
      assert ProfileDeploy.pending?(ctx.store)
      recovered = writer(ctx.opts)
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(recovered, ["status"])
      assert_received {:rollback, "dnsmasq"}
      assert_received {:rollback, "unbound"}
      refute ProfileDeploy.pending?(ctx.store)
    end

    test "an absent undo file with active changes retains the recovery barrier", ctx do
      pid = writer(ctx.opts)
      assert {:ok, %{id: id}} = trial(pid)
      File.rm!(Path.join(ctx.store.dir, "transaction.json"))
      assert {:error, :recovery_required} = Gateway.request(pid, ["cancel", id])
      assert {:ok, %{recovery_required: true}} = Gateway.request(pid, ["status"])
      assert {:error, :busy} = Gateway.request(pid, ~w(template_plan 0 unbound))
      assert File.read!(path(ctx, "unbound")) =~ "edge.example.test"
    end

    defp approved(ctx) do
      pid = writer(ctx.opts)
      assert {:ok, _} = trial(pid)
      :ok = GenServer.stop(pid)
      path = ctx.opts[:path]
      assert {:ok, record} = GatewayJournal.load(path)
      intent = put_in(record.pending["publishing"], true)
      assert :ok = GatewayJournal.write(path, record, intent)
      intent.pending["profiles"]
    end

    test "an interruption after writing deployment records but before commit undoes both", ctx do
      refs = approved(ctx)
      still_valid = fn -> not File.exists?(path(ctx, "dnsmasq", "deployment.json")) end

      assert {:error, :unconfirmed} =
               ProfileDeploy.template_finalize(ctx.store, refs, still_valid)

      assert ProfileDeploy.pending?(ctx.store)
      assert File.read!(path(ctx, "dnsmasq", "deployment.json")) =~ "192.168.1.210"
      recovered = writer(ctx.opts)
      assert {:ok, %{pending: nil, revision: 0}} = Gateway.request(recovered, ["status"])

      for name <- ~w(unbound dnsmasq) do
        refute File.exists?(path(ctx, name))
        assert JSON.decode!(File.read!(path(ctx, name, "deployment.json")))["active"] == ""
      end
    end

    test "recovery finishes an approval past the service commit point", ctx do
      refs = approved(ctx)
      assert :ok = ProfileDeploy.template_finalize(ctx.store, refs, fn -> true end)

      recovered = writer(ctx.opts)
      assert {:ok, %{pending: nil, revision: 1}} = Gateway.request(recovered, ["status"])
      refute_received {:rollback, _}
      assert File.read!(path(ctx, "unbound")) =~ "edge.example.test"
      assert File.read!(path(ctx, "dnsmasq")) =~ "192.168.1.210"
    end
  end
end
