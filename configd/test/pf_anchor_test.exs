defmodule GaoSense.Configd.PFAnchorTest do
  use ExUnit.Case, async: false
  alias GaoSense.Configd.{Gateway, GatewayJournal, PFAnchor, PFCheckpoint, Protocol}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  @moduletag :tmp_dir
  @source """
  [reload]
  command:/usr/local/etc/rc.filter_configure
  parameters:%s
  type:script
  """
  @policy "nat on gsw0 inet from 10.1.0.0/24 to any -> (gsw0:0)\nblock drop in quick on gsw0 all\n"
  @second "pass in quick on gsl0 all\n"

  defmodule Device do
    def ctx, do: Agent.get(__MODULE__, & &1.ctx)
    def prepare(req, last), do: PFAnchor.prepare(req, last, ctx())
    def apply(op), do: PFAnchor.change(op, :after, ctx())
    def rollback(op), do: PFAnchor.change(op, :before, ctx())
    def programs(op), do: PFAnchor.programs(op, ctx())
    def resume(cp), do: PFAnchor.resume(cp, ctx())
    def state(op), do: PFAnchor.state(op, ctx())
    def live, do: Agent.get(__MODULE__, & &1.live)
    def update(fields), do: Agent.update(__MODULE__, &Map.merge(&1, fields))

    def run(args) do
      Agent.get_and_update(__MODULE__, fn s ->
        case args do
          ["-si"] ->
            {{:ok, "Status: Enabled\n"}, s}

          ["-P", "-sr"] ->
            {{:ok, s.parent}, s}

          ["-P", "-sn"] ->
            {{:ok, ~s(nat-anchor "gaosense" all\nrdr-anchor "gaosense" all\n)}, s}

          ["-P", "-a", "gaosense", "-sr"] ->
            {{:ok, s.live}, s}

          ["-P", "-a", "gaosense", "-sn"] ->
            {{:ok, ""}, s}

          ["-P", "-a", "gaosense", "-o", "none", "-nvf", path] ->
            {{:ok, rules(path)}, s}

          ["-P", "-a", "gaosense", "-o", "none", "-f", path] ->
            if Map.get(s, :reloading, false) do
              {:ok, %{pending: nil}} = GatewayJournal.load(s.path)
            else
              {:ok, %{pending: %{"action" => "firewall"}}} = GatewayJournal.load(s.path)
            end

            send(s.owner, {:load, rules(path)})
            ack = if s.lost, do: {:error, :unavailable}, else: {:ok, ""}
            {ack, %{s | live: rules(path), lost: false}}
        end
      end)
    end

    defp rules(path) do
      path
      |> File.read!()
      |> String.split("\n", trim: true)
      |> Enum.reject(&String.starts_with?(&1, "#"))
      |> Enum.map_join(&(&1 <> "\n"))
    end
  end

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    path = Path.join(dir, "journal")
    source = Path.join(dir, "actions_filter.conf")
    File.write!(source, @source)

    ctx = %{
      dir: dir,
      uid: File.stat!(dir).uid,
      run: &Device.run/1,
      candidate: fn sha -> {:ok, if(sha == digest(@policy), do: @policy, else: @second)} end
    }

    initial = %{
      ctx: ctx,
      owner: self(),
      path: path,
      live: "",
      lost: false,
      parent: ~s(anchor "gaosense" all\n)
    }

    start_supervised!(%{
      id: Device,
      start: {Agent, :start_link, [fn -> initial end, [name: Device]]}
    })

    opts = [path: path, firewall: Device, directory: dir, settle: fn -> :ok end, retry_ms: 50]
    %{path: path, opts: opts, source: source}
  end

  defp start(ctx, extra \\ []), do: start_supervised!({Gateway, Keyword.merge(ctx.opts, extra)})
  defp request(pid, args), do: Gateway.request(pid, args)

  defp stage(pid, rev \\ "0", policy \\ @policy) do
    assert {:ok, %{id: ticket}} = request(pid, ["firewall", rev, digest(policy)])
    assert_received {:load, ^policy}
    ticket
  end

  test "cancel, confirm, restart and restore are bounded by one shared revision", ctx do
    pid = start(ctx)
    assert {:error, :no_snapshot} = request(pid, ["restore", "0"])
    id = stage(pid)
    assert {:error, :busy} = request(pid, ~w(stage 0 alias-add gsl0 192.168.4.2/32))
    assert {:ok, :cancelled} = request(pid, ["cancel", id])
    assert_received {:load, ""}
    assert {:ok, %{revision: 1}} = request(pid, ["confirm", stage(pid)])
    stop_supervised!(Gateway)
    next = start(ctx)
    refute_received {:load, _}
    assert {:error, :stale_revision} = request(next, ["restore", "0"])
    assert {:ok, %{revision: 2}} = request(next, ["confirm", stage(next, "1", @second)])
    assert {:ok, %{id: id}} = request(next, ["restore", "2"])
    assert Device.live() == @policy
    assert {:ok, %{revision: 3}} = request(next, ["confirm", id])
    assert {:ok, [%{"sha256" => sha} | _]} = request(next, ["history"])
    assert sha == digest(@policy)
    refute File.read!(ctx.path) =~ "gsw0"
    refute File.read!(ctx.path) =~ id
  end

  test "timeout, VM restart and a lost apply response restore the previous snapshot", ctx do
    pid = start(ctx, timeout_ms: 300)
    stage(pid)
    assert_receive {:load, ""}, 3000
    assert {:ok, %{revision: 1}} = request(pid, ["confirm", stage(pid)])
    stage(pid, "1", @second)
    stop_supervised!(Gateway)
    next = start(ctx)
    assert_received {:load, @policy}
    Device.update(%{lost: true})
    assert {:error, :unconfirmed} = request(next, ["firewall", "1", digest(@second)])
    assert_received {:load, @second}
    assert_received {:load, @policy}
    assert @policy == Device.live()
    refute_received {:load, _}
  end

  test "never adopt another policy, bypass the operator, or trust a mismatched definition", ctx do
    pid = start(ctx)
    args = ["firewall", "0", digest(@policy)]

    for input <- [args, ["restore", "0"]] do
      assert [1, "error", "invalid_request"] =
               JSON.decode!(Protocol.handle(JSON.encode!([1 | input])))
    end

    assert {:error, :stale_preview} = request(pid, ["firewall", "0", String.duplicate("0", 64)])
    Device.update(%{live: @second})
    assert {:error, :unmanaged_anchor} = request(pid, args)
    Device.update(%{live: "", parent: ""})
    assert {:error, :missing_anchor} = request(pid, args)
    Device.update(%{parent: ~s(anchor "gaosense" all\n)})
    ticket = stage(pid)
    File.write!(ctx.source, @source <> "allowed_groups:wheel\n")
    assert {:error, :unconfirmed} = request(pid, ["confirm", ticket])
    assert_received {:load, ""}
    assert {:error, :denied} = request(pid, args)
    refute_received {:load, _}
  end

  @tag capture_log: true
  test "unknown live change freezes rollback until the observed state is safe", ctx do
    pid = start(ctx)
    id = stage(pid)
    Device.update(%{live: @second})
    assert {:error, :recovery_required} = request(pid, ["cancel", id])
    assert {:error, :busy} = request(pid, ["restore", "0"])
    refute_received {:load, _}
    Device.update(%{live: @policy})
    assert_receive {:load, ""}, 3000
  end

  test "tampered snapshots and invalid hash fields fail before any load", ctx do
    pid = start(ctx)
    assert {:ok, _} = request(pid, ["confirm", stage(pid)])
    {:ok, %{policy: policy}} = GatewayJournal.load(ctx.path)
    assert {:error, _} = PFAnchor.validate(%{policy | "previous" => "../pf"})
    File.write!(Path.join(ctx.tmp_dir, "policy-" <> policy["previous"]), @second)
    assert {:error, :unsafe_snapshot} = request(pid, ["restore", "1"])
    assert Device.live() == @policy
    refute_received {:load, _}
  end

  test "the active snapshot survives 16 unrelated confirmations", ctx do
    pid = start(ctx)
    assert {:ok, _} = request(pid, ["confirm", stage(pid)])
    stop_supervised!(Gateway)
    {:ok, record} = GatewayJournal.load(ctx.path)

    op = %{
      "action" => "alias-add",
      "target" => "gsl0",
      "address" => "192.168.1.7/32",
      "baseline" => digest("other")
    }

    rolled =
      Enum.reduce(1..16, record, fn _, r ->
        GatewayJournal.commit(%{r | pending: op})
      end)

    :ok = GatewayJournal.write(ctx.path, record, rolled)
    next = start(ctx)
    assert {:ok, _} = request(next, ["restore", "17"])
    assert Device.live() == ""
  end

  defp store(ctx), do: %{dir: Path.join(ctx.tmp_dir, "durable"), uid: File.stat!(ctx.tmp_dir).uid}

  defp reboot(ctx) do
    stop_supervised!(Gateway)
    File.rm!(ctx.path)
    for path <- Path.wildcard(Path.join(ctx.tmp_dir, "policy-*")), do: File.rm!(path)
    Device.update(%{live: "", reloading: true})
    pid = start(ctx, checkpoint: store(ctx))

    assert {:ok, %{revision: 0, policy_persistent: true, policy_ready: true}} =
             request(pid, ["status"])

    Device.update(%{reloading: false})
    pid
  end

  @fixture Path.expand("../../test/freebsd/policy-alias.json", __DIR__)
  @external_resource @fixture
  @portable File.read!(@fixture)
  test "packet expectations survive restart and guard both PF admission and confirmation", ctx do
    xml =
      "<opnsense><interfaces><lan><enable/><if>igb0</if></lan><wan><enable/><if>igb1</if></wan></interfaces></opnsense>"

    file = Path.join(ctx.tmp_dir, "config.xml")
    File.write!(file, xml)
    File.chmod!(file, 0o600)

    devices = [
      {~c"igb0", [flags: [:up], addr: {192, 168, 1, 1}]},
      {~c"igb1", [flags: [:up], addr: {192, 0, 2, 1}]}
    ]

    {:ok, state} = Agent.start_link(fn -> devices end)
    on_exit(fn -> if Process.alive?(state), do: Agent.stop(state) end)
    disk = Map.put(store(ctx), :ifaddrs, fn -> {:ok, Agent.get(state, & &1)} end)

    opts = [
      source: %{path: file, uid: disk.uid},
      checkpoint: disk,
      audit: %{dir: Path.join(ctx.tmp_dir, "audit"), uid: disk.uid}
    ]

    {:ok, %{content: body}} = GaoSense.Configd.PFPreviewCLI.build(xml, @portable)
    sha = digest(body)
    Device.update(%{ctx: %{Device.ctx() | candidate: fn ^sha -> {:ok, body} end}})
    pid = start(ctx, opts)
    assert {:ok, %{"revision" => 0, "sha256" => key}} = request(pid, ["packet_read"])

    sample = %{
      "ingress" => "wan",
      "egress" => "lan",
      "protocol" => "tcp",
      "source" => "192.0.2.9",
      "source_port" => "50000",
      "destination" => "192.0.2.1",
      "port" => "9443",
      "expect" => %{"forward" => %{"target" => "192.168.1.2", "port" => 8443}, "filter" => "pass"}
    }

    bad = JSON.encode!([put_in(sample, ["expect", "forward", "port"], 8444)])
    tests = JSON.encode!([sample])

    assert {:ok, %{"revision" => 1, "sha256" => changed}} =
             Gateway.request(pid, ["packet_save", key, bad], :web)

    assert {:ok, [%{"action" => "packet.save", "outcome" => "ok", "origin" => "web"} | _] = audit} =
             request(pid, ["audit"])

    refute inspect(audit) =~ "192.0.2"
    assert {:error, :stale_revision} = request(pid, ["packet_save", key, tests])
    assert {:error, :packet_tests_failed} = request(pid, ["firewall", "0", sha])
    refute_received {:load, _}

    assert {:ok, %{"revision" => 2, "sha256" => next} = catalog} =
             request(pid, ["packet_save", changed, tests])

    stop_supervised!(Gateway)
    pid = start(ctx, opts)
    assert {:ok, ^catalog} = Gateway.request(pid, ["packet_read"], :web)
    assert {:ok, %{id: ticket}} = request(pid, ["firewall", "0", sha])
    assert {:error, :busy} = request(pid, ["packet_save", next, "[]"])
    Agent.update(state, fn _ -> [] end)
    assert {:error, :packet_tests_failed} = request(pid, ["confirm", ticket])
    assert Device.live() == ""
    Agent.update(state, fn _ -> devices end)
    assert {:ok, %{id: ticket}} = request(pid, ["firewall", "0", sha])
    # A restore of an otherwise passing library must invalidate the trial.
    assert {:ok, _} = GaoSense.Configd.PFLibrary.save(disk, :packets, next, "[]")
    assert {:error, :packet_tests_failed} = request(pid, ["confirm", ticket])
    assert Device.live() == ""
    assert {:ok, %{id: ticket}} = request(pid, ["firewall", "0", sha])
    assert {:ok, %{revision: 1}} = request(pid, ["confirm", ticket])
    File.write!(Path.join(disk.dir, "packets.json"), "damaged")
    assert {:error, :storage} = request(pid, ["packet_read"])
    assert {:ok, %{id: ticket}} = request(pid, ["restore", "1"])
    assert {:ok, %{revision: 2}} = request(pid, ["confirm", ticket])
    assert Device.live() == ""
  end

  test "alias catalog refresh follows typed dependencies and requires the current action and reviewed bytes",
       ctx do
    xml =
      "<opnsense><interfaces><lan><enable/><if>igb0</if></lan><wan><enable/><if>igb1</if></wan></interfaces></opnsense>"

    file = Path.join(ctx.tmp_dir, "config.xml")
    File.write!(file, xml)
    File.chmod!(file, 0o600)
    disk = store(ctx)

    opts =
      ctx.opts
      |> Keyword.put(:source, %{path: file, uid: disk.uid})
      |> Keyword.put(:audit, %{dir: Path.join(ctx.tmp_dir, "audit"), uid: disk.uid})

    ctx = %{ctx | opts: opts}
    {:ok, %{content: body}} = GaoSense.Configd.PFPreviewCLI.build(xml, @portable)
    sha = digest(body)
    Device.update(%{ctx: %{Device.ctx() | candidate: fn ^sha -> {:ok, body} end}})
    pid = start(ctx, checkpoint: disk)

    assert {:ok, %{"revision" => 0, "sha256" => key}} = request(pid, ["alias_read"])
    assert {:ok, %{id: ticket}} = request(pid, ["firewall", "0", sha])
    assert {:error, :busy} = request(pid, ["alias_save", key, "[]"])
    assert {:ok, _} = request(pid, ["confirm", ticket])
    old = Device.live()
    assert old =~ "8443"
    assert {:error, :denied} = request(pid, ["alias_plan"])

    File.write!(
      ctx.source,
      @source <>
        """

        [refresh_aliases]
        command:/usr/local/bin/flock -n -E 0 -o /tmp/filter_update_tables.lock /usr/local/opnsense/scripts/filter/update_tables.py
        parameters:
        type:script_output
        """
    )

    assert {:error, :no_snapshot} = request(pid, ["alias_plan"])
    rows = JSON.decode!(@portable)["aliases"]
    json = JSON.encode!(rows) |> String.replace("8443", "8444")
    assert {:ok, %{"sha256" => two}} = Gateway.request(pid, ["alias_save", key, json], :web)

    assert {:ok, [%{"action" => "alias.save", "outcome" => "ok", "origin" => "web"} | _] = events} =
             request(pid, ["audit"])

    refute inspect(events) =~ "private_tls"
    assert Device.live() == old

    assert {:ok, %{policy_sha256: ^sha, aliases_sha256: ^two, changes: [change], sha256: preview}} =
             request(pid, ["alias_plan"])

    assert change.name == "private_tls"

    assert [%{kind: "rules", fields: ["port"]}, %{kind: "forwards", fields: ["target_port"]}] =
             change.usages

    assert {:error, :invalid_request} = Gateway.request(pid, ["alias_trial", "1", preview], :web)

    assert {:ok, %{"sha256" => three}} = request(pid, ["alias_save", two, "[]"])
    assert {:error, :invalid_rule} = request(pid, ["alias_plan"])
    assert {:ok, %{"sha256" => four}} = request(pid, ["alias_save", three, json])
    assert {:error, :stale_preview} = request(pid, ["alias_trial", "1", preview])
    assert {:ok, %{sha256: review}} = request(pid, ["alias_plan"])
    assert {:ok, %{id: ticket}} = request(pid, ["alias_trial", "1", review])
    assert Device.live() =~ "8444"
    assert {:ok, :cancelled} = request(pid, ["cancel", ticket])
    assert Device.live() == old
    assert {:ok, %{id: ticket}} = request(pid, ["alias_trial", "1", review])
    valid = File.read!(ctx.source)
    File.write!(ctx.source, @source)
    assert {:error, :unconfirmed} = request(pid, ["confirm", ticket])
    assert Device.live() == old
    File.write!(ctx.source, valid)
    assert {:ok, %{id: ticket}} = request(pid, ["alias_trial", "1", review])
    assert {:ok, %{revision: 2}} = request(pid, ["confirm", ticket])
    pid = reboot(ctx)
    assert Device.live() =~ "8444"
    assert {:ok, %{"sha256" => ^four}} = request(pid, ["alias_read"])
    assert {:ok, %{id: ticket}} = request(pid, ["restore", "0"])
    assert Device.live() == old
    assert {:ok, :cancelled} = request(pid, ["cancel", ticket])
    assert Device.live() =~ "8444"
    assert xml == File.read!(file)
  end

  test "a portable policy beyond the undo slot can be reviewed, cancelled, and re-confirmed after reboot",
       ctx do
    xml = """
    <opnsense><interfaces><lan><enable/><if>igb0</if></lan>
    <wan><enable/><if>igb1</if></wan></interfaces></opnsense>
    """

    file = Path.join(ctx.tmp_dir, "config.xml")
    File.write!(file, xml)
    File.chmod!(file, 0o600)
    ctx = %{ctx | opts: Keyword.put(ctx.opts, :source, %{path: file, uid: File.stat!(file).uid})}
    disk = store(ctx)

    programs =
      for port <- 8443..8445 do
        json = String.replace(@portable, "8443", to_string(port))
        {:ok, %{content: bytes}} = GaoSense.Configd.PFPreviewCLI.build(xml, json)
        {digest(bytes), bytes}
      end

    [first, second, third] = keys = Enum.map(programs, &elem(&1, 0))
    all = Map.new(programs)
    Device.update(%{ctx: %{Device.ctx() | candidate: &Map.fetch(all, &1)}})
    pid = start(ctx, checkpoint: disk)
    assert {:ok, []} = request(pid, ["policy_history"])

    for {sha, i} <- Enum.with_index(keys) do
      assert {:ok, %{id: ticket}} = request(pid, ["firewall", to_string(i), sha])
      assert {:error, :busy} = request(pid, ["policy_history"])
      assert {:ok, _} = request(pid, ["confirm", ticket])
    end

    pid = reboot(ctx)

    assert {:ok,
            [
              %{sha256: ^third},
              %{sha256: ^second},
              %{sha256: ^first, kind: "portable", counts: [6, 4, 1, 1]},
              %{kind: "empty"}
            ] = index} = request(pid, ["policy_history"])

    refute inspect(index) =~ "192.168"
    assert {:ok, %{policy: plan, sha256: ^first}} = request(pid, ["policy_version", first])
    assert plan == JSON.decode!(@portable)
    assert {:error, :no_snapshot} = request(pid, ["policy_version", digest("absent")])
    assert {:error, :no_snapshot} = request(pid, ["policy_version", List.last(index).sha256])
    assert {:error, :stale_revision} = request(pid, ["policy_trial", "3", first])
    assert {:error, :invalid_request} = Gateway.request(pid, ["policy_trial", "0", first], :web)
    File.write!(file, String.replace(xml, "igb1", "igb2"))
    assert {:error, :stale_preview} = request(pid, ["policy_trial", "0", first])
    assert {:error, :stale_preview} = request(pid, ["policy_version", first])
    File.write!(file, xml <> "\n")
    assert {:ok, %{id: id}} = request(pid, ["policy_trial", "0", first])
    assert Device.live() =~ "port 8443"
    assert {:ok, :cancelled} = request(pid, ["cancel", id])
    assert Device.live() =~ "port 8445"
    assert {:ok, ^index} = request(pid, ["policy_history"])
    assert {:ok, %{id: id}} = request(pid, ["policy_trial", "0", first])
    assert {:ok, %{revision: 1}} = request(pid, ["confirm", id])
    pid = reboot(ctx)

    assert {:ok, [%{sha256: ^first}, %{sha256: ^third}, %{sha256: ^second}, %{kind: "empty"}]} =
             request(pid, ["policy_history"])

    assert {:ok, %{id: id}} = request(pid, ["restore", "0"])
    assert Device.live() =~ "port 8445"
    assert {:ok, :cancelled} = request(pid, ["cancel", id])
    assert File.read!(file) == xml <> "\n"
  end

  test "only a confirmed policy and its inverse survive a cold boot", ctx do
    disk = store(ctx)
    pid = start(ctx, checkpoint: disk)
    id = stage(pid)
    assert {:ok, nil} = PFCheckpoint.load(disk)
    assert {:ok, :cancelled} = request(pid, ["cancel", id])
    assert_received {:load, ""}
    assert {:ok, nil} = PFCheckpoint.load(disk)
    assert {:ok, %{revision: 1}} = request(pid, ["confirm", stage(pid)])
    assert {:ok, {op, @policy, _}} = PFCheckpoint.load(disk)
    assert PFCheckpoint.committed?(disk, op) == :yes
    assert {:ok, :cancelled} = request(pid, ["cancel", stage(pid, "1", @second)])
    assert_received {:load, @policy}

    next = reboot(ctx)
    assert_received {:load, @policy}
    assert {:ok, %{id: id}} = request(next, ["restore", "0"])
    assert_received {:load, ""}
    assert {:ok, %{revision: 1}} = request(next, ["confirm", id])
    final = reboot(ctx)
    assert Device.live() == ""
    refute_received {:load, _}
    assert {:ok, %{id: _}} = request(final, ["restore", "0"])
    assert_received {:load, @policy}
  end

  test "a parent reload that clears a trial restores the exact confirmed checkpoint", ctx do
    pid = start(ctx, checkpoint: store(ctx))
    assert {:ok, _} = request(pid, ["confirm", stage(pid)])
    id = stage(pid, "1", @second)
    Device.update(%{live: "", parent: ~s(block in all\nanchor "gaosense" all\n)})
    assert {:ok, :cancelled} = request(pid, ["cancel", id])
    assert_received {:load, @policy}

    assert {:ok, %{revision: 1, pending: nil, recovery_required: false}} =
             request(pid, ["status"])

    next = reboot(ctx)
    assert_received {:load, @policy}
    stage(next, "0", @second)
    stop_supervised!(Gateway)
    Device.update(%{live: ""})
    recovered = start(ctx, checkpoint: store(ctx))

    assert {:ok, %{revision: 0, pending: nil, policy_ready: true}} =
             request(recovered, ["status"])

    assert_received {:load, @policy}
    refute_received {:load, _}
  end

  @tag capture_log: true
  test "recovery during a trial respects foreign rules, action permissions and missing hooks",
       ctx do
    pid = start(ctx, checkpoint: store(ctx))
    assert {:ok, _} = request(pid, ["confirm", stage(pid)])
    id = stage(pid, "1", @second)
    Device.update(%{live: "block in all\n"})
    assert {:error, :recovery_required} = request(pid, ["cancel", id])
    refute_received {:load, _}

    File.write!(ctx.source, @source <> "allowed_groups:wheel\n")
    Device.update(%{live: ""})
    assert {:error, :recovery_required} = request(pid, ["drain"])
    refute_received {:load, _}
    Device.update(%{parent: ""})
    File.write!(ctx.source, @source)
    assert {:error, :recovery_required} = request(pid, ["drain"])
    refute_received {:load, _}
    Device.update(%{parent: ~s(anchor "gaosense" all\n)})
    assert_receive {:load, @policy}, 3000
    assert {:ok, %{revision: 1, pending: nil}} = request(pid, ["status"])
  end

  test "recover publication on either side of the durable rename", ctx do
    disk = store(ctx)
    pid = start(ctx, checkpoint: disk)
    stage(pid)
    stop_supervised!(Gateway)
    {:ok, record} = GatewayJournal.load(ctx.path)
    intent = %{record | pending: Map.put(record.pending, "publishing", true)}
    :ok = GatewayJournal.write(ctx.path, record, intent)
    {:ok, programs} = Device.programs(record.pending)
    assert :unpublished = PFCheckpoint.publish(disk, nil, programs, fn -> false end)
    next = start(ctx, checkpoint: disk)
    assert_received {:load, ""}
    assert {:ok, %{revision: 0}} = request(next, ["status"])

    stage(next)
    stop_supervised!(Gateway)
    :ok = GatewayJournal.write(ctx.path, record, intent)
    assert :published = PFCheckpoint.publish(disk, nil, programs, fn -> true end)
    recovered = start(ctx, checkpoint: disk)

    assert {:ok, %{revision: 1, pending: nil, policy_ready: true}} =
             request(recovered, ["status"])

    refute_received {:load, _}
  end

  test "a stale assignment, unmanaged change or damaged checkpoint blocks replay", ctx do
    disk = store(ctx)
    pid = start(ctx, checkpoint: disk)
    assert {:ok, _} = request(pid, ["confirm", stage(pid)])
    {:ok, cp} = PFCheckpoint.load(disk)
    Device.update(%{live: @second})
    send(pid, :reconcile)
    assert {:ok, %{recovery_required: true}} = request(pid, ["status"])
    assert {:error, :recovery_required} = request(pid, ["restore", "1"])
    Device.update(%{live: ""})

    assert {:error, :stale_preview} =
             PFAnchor.resume(
               cp,
               Map.put(Device.ctx(), :verify, fn _ -> {:error, :stale_preview} end)
             )

    refute_received {:load, _}
    Device.update(%{reloading: true})
    send(pid, :reconcile)
    assert {:ok, %{recovery_required: false}} = request(pid, ["status"])
    assert_received {:load, @policy}
    path = Path.join(disk.dir, "confirmed")
    File.chmod!(path, 0o640)
    assert {:error, :storage} = PFCheckpoint.load(disk)
    File.chmod!(path, 0o600)
    File.write!(path, "GPF1corrupt")
    assert {:error, :storage} = PFCheckpoint.load(disk)
    assert :unknown = PFCheckpoint.committed?(disk, elem(cp, 0))
    send(pid, :reconcile)
    assert {:ok, %{policy_ready: false}} = request(pid, ["status"])
    refute_received {:load, _}
  end
end
