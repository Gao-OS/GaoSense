defmodule GaoSense.Configd.NetworkTransactionTest do
  use ExUnit.Case, async: false

  alias GaoSense.Configd.{Gateway, GatewayJournal, NetworkConfig, NetworkXML, Protocol}
  @moduletag :tmp_dir
  @args ~w(persist 0 address-set gsl0 192.168.50.9/24)
  @xml """
  <opnsense>
    <system><secret>PRIVATE_VALUE</secret></system>
    <interfaces><lan><enable>1</enable><if>gsl0</if><ipaddr>192.168.50.1</ipaddr><subnet>24</subnet></lan></interfaces>
  </opnsense>
  """
  @expected String.replace(@xml, "192.168.50.1", "192.168.50.9")
  @definition """
  [reconfigure]
  command:/usr/local/etc/rc.configure_interface
  parameters:%s
  type:script
  """

  defmodule Device do
    def prepare([action, target, address]) do
      {:ok,
       %{
         "action" => action,
         "target" => target,
         "address" => address,
         "previous" => "192.168.50.1/24",
         "baseline" => String.duplicate("1", 64)
       }}
    end

    def state(_), do: Agent.get(__MODULE__, & &1.phase)

    def apply(op) do
      %{path: path} = Agent.get(__MODULE__, & &1)
      {:ok, %{pending: %{"network" => ^op, "publishing" => false}}} = GatewayJournal.load(path)
      Agent.update(__MODULE__, &%{&1 | phase: :after, writes: &1.writes + 1})
    end

    def rollback(_) do
      Agent.update(__MODULE__, fn state ->
        send(state.owner, :rollback)
        %{state | phase: :before}
      end)
    end
  end

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    path = Path.join(dir, "journal")
    definition = Path.join(dir, "actions_interface.conf")
    File.write!(definition, @definition)
    xml = Path.join(dir, "config.xml")
    File.write!(xml, @xml)
    File.chmod!(xml, 0o640)
    source = %{path: xml, uid: File.stat!(xml).uid, lock: fn _, fun -> fun.(fn -> true end) end}
    state = %{path: path, phase: :before, writes: 0, owner: self()}

    start_supervised!(%{
      id: Device,
      start: {Agent, :start_link, [fn -> state end, [name: Device]]}
    })

    opts = [path: path, network: Device, directory: dir, source: source, settle: fn -> :ok end]

    %{
      opts: opts,
      path: path,
      xml: xml,
      definition: definition,
      source: source,
      backup: Path.join(dir, ".gaosense")
    }
  end

  defp start(ctx, opts \\ []), do: start_supervised!({Gateway, Keyword.merge(ctx.opts, opts)})

  defp stage(pid) do
    assert {:ok, %{id: ticket}} = Gateway.request(pid, @args)
    assert :after == Device.state(nil)
    ticket
  end

  test "confirmation publishes only the intended edit with a private preimage", ctx do
    pid = start(ctx)
    old = File.stat!(ctx.xml)
    id = stage(pid)
    assert File.read!(ctx.xml) == @xml
    refute File.exists?(ctx.backup)
    assert {:ok, %{pending: %{"persistent" => true} = pending}} = Gateway.request(pid, ["status"])
    for key <- ~w(before after baseline publishing), do: refute(Map.has_key?(pending, key))
    assert {:error, :busy} = Gateway.request(pid, ~w(stage 0 alias-add gsl0 192.168.50.4/32))
    assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", id])
    assert File.read!(ctx.xml) == @expected

    assert %{mode: old.mode, uid: old.uid, gid: old.gid} ==
             Map.take(File.stat!(ctx.xml), [:mode, :uid, :gid])

    assert Bitwise.band(File.stat!(ctx.backup).mode, 0o777) == 0o700
    [name] = File.ls!(ctx.backup)
    copy = Path.join(ctx.backup, name)
    assert Bitwise.band(File.stat!(copy).mode, 0o777) == 0o600
    assert File.read!(copy) == @xml
    refute File.read!(ctx.path) =~ "PRIVATE_VALUE"
    refute File.read!(ctx.path) =~ id
    stop_supervised!(Gateway)
    restarted = start(ctx)

    assert {:ok, [%{"revision" => 1, "persistent" => true}]} =
             Gateway.request(restarted, ["history"])

    assert {:error, :stale_revision} = Gateway.request(restarted, @args)
    assert 1 == Agent.get(Device, & &1.writes)
    refute_received :rollback
  end

  test "external changes during trial survive, including an independent identical edit", ctx do
    pid = start(ctx)

    for changed <- [@xml <> "\n", @expected] do
      File.write!(ctx.xml, @xml)
      id = stage(pid)
      File.write!(ctx.xml, changed)
      assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id])
      assert_received :rollback
      assert File.read!(ctx.xml) == changed
      refute File.exists?(ctx.backup)
    end
  end

  test "a missing or overridden definition denies the trial or rolls back confirmation", ctx do
    pid = start(ctx)
    id = stage(pid)
    File.write!(ctx.definition, @definition <> "allowed_groups:wheel\n")
    assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id])
    assert_received :rollback
    assert {:error, :denied} = Gateway.request(pid, @args)
    assert {:error, :denied} = Gateway.request(pid, ~w(stage 0 address-set gsl0 192.168.50.9/24))
    assert {:error, :denied} = Gateway.request(pid, ~w(persist 0 alias-add gsl0 192.168.50.3/32))

    assert [1, "error", "invalid_request"] =
             JSON.decode!(Protocol.handle(JSON.encode!([1 | @args])))

    assert File.read!(ctx.xml) == @xml
  end

  test "cancellation, timeout and loss of the operator ticket leave no XML or backup writes",
       ctx do
    pid = start(ctx)
    assert {:ok, :cancelled} = Gateway.request(pid, ["cancel", stage(pid)])
    assert_received :rollback
    stage(pid)
    stop_supervised!(Gateway)
    next = start(ctx, timeout_ms: 100)
    assert_received :rollback
    stage(next)
    assert_receive :rollback, 3000
    assert {:ok, %{revision: 0, pending: nil}} = Gateway.request(next, ["status"])
    assert File.read!(ctx.xml) == @xml
    refute File.exists?(ctx.backup)
  end

  test "metadata, symlinks and unsafe backup directories fail closed", ctx do
    pid = start(ctx)
    File.chmod!(ctx.xml, 0o644)
    assert {:error, :unsafe_config} = Gateway.request(pid, @args)
    File.chmod!(ctx.xml, 0o600)
    File.rename!(ctx.xml, ctx.xml <> ".old")
    File.ln_s!(ctx.xml <> ".old", ctx.xml)
    assert {:error, :unsafe_config} = Gateway.request(pid, @args)
    File.rename!(ctx.xml <> ".old", ctx.xml)
    File.ln!(ctx.xml, ctx.xml <> ".link")
    assert {:error, :unsafe_config} = Gateway.request(pid, @args)
    File.rm!(ctx.xml <> ".link")
    File.ln_s!(ctx.tmp_dir, ctx.backup)
    id = stage(pid)
    assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", id])
    assert_received :rollback
    assert File.read!(ctx.xml) == @xml
  end

  test "native lock contention cannot publish or leave an applied change", ctx do
    source = %{ctx.source | lock: fn _, _ -> {:error, :config_busy} end}
    pid = start(ctx, source: source)
    assert {:error, :unconfirmed} = Gateway.request(pid, ["confirm", stage(pid)])
    assert_received :rollback
    assert File.read!(ctx.xml) == @xml
    refute File.exists?(ctx.backup)
  end

  defp interrupted(ctx) do
    pid = start(ctx)
    stage(pid)
    stop_supervised!(Gateway)
    {:ok, record} = GatewayJournal.load(ctx.path)
    intent = put_in(record.pending["publishing"], true)
    :ok = GatewayJournal.write(ctx.path, record, intent)
  end

  test "crash after logging intent but before rename reverts the kernel", ctx do
    interrupted(ctx)
    pid = start(ctx)
    assert_received :rollback
    assert {:ok, %{revision: 0, pending: nil}} = Gateway.request(pid, ["status"])
    assert File.read!(ctx.xml) == @xml
  end

  test "crash after rename finishes bookkeeping once, never rolls back a published change", ctx do
    interrupted(ctx)
    File.write!(ctx.xml, @expected)
    pid = start(ctx)
    assert {:ok, %{revision: 1, pending: nil}} = Gateway.request(pid, ["status"])
    assert :after == Device.state(nil)
    assert 1 == Agent.get(Device, & &1.writes)
    refute_received :rollback
  end

  @tag capture_log: true
  test "ambiguous publication blocks new edits until a known preimage is restored", ctx do
    interrupted(ctx)
    File.write!(ctx.xml, @xml <> "\n")
    pid = start(ctx, retry_ms: 50)
    assert {:ok, %{recovery_required: true}} = Gateway.request(pid, ["status"])
    assert {:error, :busy} = Gateway.request(pid, @args)
    refute_received :rollback
    File.write!(ctx.xml, @xml)
    assert_receive :rollback, 3000
    assert {:ok, %{recovery_required: false}} = Gateway.request(pid, ["status"])
  end

  test "recheck the source after the final kernel probe, even with the lock held", ctx do
    {:ok, op} = Device.prepare(Enum.drop(@args, 2))
    {:ok, trial} = NetworkConfig.prepare(ctx.source, op)
    change = fn -> File.write!(ctx.xml, @xml <> "\n") end
    assert :unpublished == NetworkConfig.publish(ctx.source, trial, change, fn -> true end)
    assert File.read!(ctx.xml) == @xml <> "\n"
  end

  test "a rejected backup is distinguishable from an XML write conflict", ctx do
    {:ok, op} = Device.prepare(Enum.drop(@args, 2))
    {:ok, trial} = NetworkConfig.prepare(ctx.source, op)
    File.mkdir!(ctx.backup)
    File.chmod!(ctx.backup, 0o700)
    dest = Path.join(ctx.backup, "config-00000000000000000001.xml")
    File.write!(dest, @xml)
    # Exhaust the fixed-width sequence. Never overwrite an existing copy.
    last = Path.join(ctx.backup, "config-" <> String.duplicate("9", 20) <> ".xml")
    File.write!(last, "keep")
    File.chmod!(last, 0o600)

    assert {:error, :backup} =
             NetworkConfig.publish(ctx.source, trial, fn -> flunk("unexpected intent") end, fn ->
               true
             end)

    assert File.read!(ctx.xml) == @xml
    assert File.read!(dest) == @xml
  end

  @tag timeout: 180_000
  test "retain only the latest 16 preimages and leave unrelated files alone", ctx do
    File.mkdir!(ctx.backup)
    File.chmod!(ctx.backup, 0o700)
    marker = Path.join(ctx.backup, "notes")
    File.write!(marker, "preserve")

    # Feed each durable commit into the next operation. An unrelated
    # overwrite between commits would introduce a second XML writer.
    address = fn n -> "192.168.50.#{n}" end
    version = fn n -> String.replace(@xml, address.(1), address.(n)) end
    {:ok, template} = Device.prepare(Enum.drop(@args, 2))

    # Cross more than ten complete history windows with no retries.
    rounds = 192

    for n <- 1..rounds do
      op = %{template | "previous" => address.(n) <> "/24", "address" => address.(n + 1) <> "/24"}
      prior = File.lstat!(ctx.xml)

      outcome =
        with {:ok, trial} <- NetworkConfig.prepare(ctx.source, op) do
          NetworkConfig.publish(ctx.source, trial, fn -> :ok end, fn -> true end)
        end

      if outcome != :published do
        current = File.lstat!(ctx.xml)

        fields =
          for {key, value} <- Map.from_struct(prior), Map.fetch!(current, key) != value, do: key

        flunk(
          "commit #{n} returned #{inspect(outcome)}, changed fields #{inspect(fields)}, copies #{length(File.ls!(ctx.backup)) - 1}"
        )
      end

      assert File.read!(ctx.xml) == version.(n + 1)
    end

    assert File.read!(marker) == "preserve"
    files = Path.wildcard(Path.join(ctx.backup, "config-*.xml"))
    assert length(files) == 16
    assert Enum.map(files, &File.read!/1) == Enum.map((rounds - 15)..rounds, version)
  end

  test "a lone ctime tick can settle before intent on FreeBSD, never after it", ctx do
    {:ok, op} = Device.prepare(Enum.drop(@args, 2))
    {:ok, trial} = NetworkConfig.prepare(ctx.source, op)

    tick = fn ->
      before = File.stat!(ctx.xml, time: :posix)
      # Change only ctime at the second granularity used by File.Stat.
      Process.sleep(1_100)
      :ok = File.touch(ctx.xml, before.mtime)
      after_tick = File.stat!(ctx.xml, time: :posix)
      assert after_tick.ctime > before.ctime
      assert %{before | ctime: after_tick.ctime, atime: after_tick.atime} == after_tick
      :ok
    end

    assert :unpublished = NetworkConfig.publish(ctx.source, trial, tick, fn -> true end)
    assert File.read!(ctx.xml) == @xml

    valid = fn ->
      if Process.put(:checked, true) == nil, do: tick.()
      true
    end

    intent = fn ->
      send(self(), :intent)
      :ok
    end

    result = NetworkConfig.publish(ctx.source, trial, intent, valid)

    if :os.type() == {:unix, :freebsd} do
      assert :published = result
      assert_received :intent
      refute_received :intent
      assert File.read!(ctx.xml) == @expected
    else
      assert {:error, :metadata_changed} = result
      refute_received :intent
      assert File.read!(ctx.xml) == @xml
    end
  end

  test "a failed intent cannot publish or leak a staged file", ctx do
    {:ok, op} = Device.prepare(Enum.drop(@args, 2))
    {:ok, trial} = NetworkConfig.prepare(ctx.source, op)

    for fault <- List.duplicate([:enospc, :eio, :erofs], 6) |> List.flatten() do
      assert {:error, _} =
               NetworkConfig.publish(ctx.source, trial, fn -> {:error, fault} end, fn -> true end)

      assert File.read!(ctx.xml) == @xml
      assert Path.wildcard(ctx.xml <> ".*") == []
      assert ["config-00000000000000000001.xml"] = File.ls!(ctx.backup)
    end

    [copy] = Path.wildcard(Path.join(ctx.backup, "config-*.xml"))
    assert File.read!(copy) == @xml
    inode = File.stat!(copy).inode
    assert :published = NetworkConfig.publish(ctx.source, trial, fn -> :ok end, fn -> true end)
    assert File.read!(ctx.xml) == @expected
    assert File.stat!(copy).inode == inode
    assert [^copy] = Path.wildcard(Path.join(ctx.backup, "config-*.xml"))
  end

  test "backup retries reject unsafe copies and preserve a different verified preimage", ctx do
    {:ok, op} = Device.prepare(Enum.drop(@args, 2))
    {:ok, trial} = NetworkConfig.prepare(ctx.source, op)
    File.mkdir!(ctx.backup)
    File.chmod!(ctx.backup, 0o700)
    last = Path.join(ctx.backup, "config-00000000000000000007.xml")
    File.ln_s!(ctx.xml, last)

    reject = fn ->
      assert {:error, :backup} =
               NetworkConfig.publish(ctx.source, trial, fn -> flunk("unsafe preimage") end, fn ->
                 true
               end)

      assert File.read!(ctx.xml) == @xml
    end

    reject.()
    File.rm!(last)
    File.write!(last, @xml)
    File.chmod!(last, 0o644)
    reject.()
    File.chmod!(last, 0o600)
    File.ln!(last, last <> ".another")
    reject.()
    File.rm!(last <> ".another")
    File.write!(last, @expected)
    assert :published = NetworkConfig.publish(ctx.source, trial, fn -> :ok end, fn -> true end)
    assert File.read!(last) == @expected
    assert File.read!(Path.join(ctx.backup, "config-00000000000000000008.xml")) == @xml
  end

  test "identical replacement, permission change and competing edits after intent are never overwritten",
       ctx do
    {:ok, op} = Device.prepare(Enum.drop(@args, 2))
    {:ok, trial} = NetworkConfig.prepare(ctx.source, op)

    for event <- [:rename, :chmod, :write] do
      File.write!(ctx.xml, @xml)
      File.chmod!(ctx.xml, 0o640)

      mutate = fn ->
        case event do
          :rename -> GaoSense.Configd.PrivateFiles.replace(ctx.xml, @xml)
          :chmod -> File.chmod(ctx.xml, 0o600)
          :write -> File.write(ctx.xml, @xml <> "\n")
        end
      end

      assert :unpublished = NetworkConfig.publish(ctx.source, trial, mutate, fn -> true end)
      assert File.read!(ctx.xml) == if(event == :write, do: @xml <> "\n", else: @xml)
      assert Path.wildcard(ctx.xml <> ".*") == []
    end
  end

  test "runtime approval loses its lock if identical XML replaces the locked inode", ctx do
    expected = Base.encode16(:crypto.hash(:sha256, @xml), case: :lower)

    check = fn held ->
      assert held.()
      :ok = GaoSense.Configd.PrivateFiles.replace(ctx.xml, @xml)
      refute held.()
      :rejected
    end

    assert :rejected = NetworkConfig.while_current(ctx.source, expected, check)
    refute File.exists?(ctx.backup)
  end

  test "a lost deadline after intent leaves the original file in place", ctx do
    {:ok, op} = Device.prepare(Enum.drop(@args, 2))
    {:ok, trial} = NetworkConfig.prepare(ctx.source, op)
    {:ok, @expected} = NetworkXML.edit(@xml, op)

    arm = fn ->
      Process.put(:expired, true)
      :ok
    end

    assert :unpublished ==
             NetworkConfig.publish(ctx.source, trial, arm, fn -> !Process.get(:expired) end)

    assert File.read!(ctx.xml) == @xml
  end
end
