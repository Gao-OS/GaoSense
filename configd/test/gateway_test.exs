defmodule GaoSense.Configd.GatewayTest do
  use ExUnit.Case, async: false
  alias GaoSense.Configd.{Gateway, GatewayCLI, GatewayJournal, Protocol}
  @moduletag :tmp_dir
  @stage ~w(stage 0 alias-add gsl0 192.168.50.3/32)
  @table ~w(stage 0 filter.add.table gaosense_lab 192.168.50.2)
  @definition """
  [add.table]
  command:/sbin/pfctl
  parameters:-t %s -T add %s
  type:script
  allowed_groups:wheel,wwwonly
  """

  defmodule Device do
    # The emulated network state lives outside the writer, as it would
    # across a BEAM restart. Check write-ahead ordering at the mutation.
    def prepare([action, target, address]) do
      {:ok,
       %{
         "action" => action,
         "target" => target,
         "address" => address,
         "baseline" => String.duplicate("1", 64)
       }}
    end

    def state(_), do: Agent.get(__MODULE__, & &1.live)

    def apply(op) do
      %{path: path, owner: owner, failure: failure} = Agent.get(__MODULE__, & &1)
      {:ok, %{pending: ^op}} = GatewayJournal.load(path)
      Agent.update(__MODULE__, &%{&1 | live: :after})
      send(owner, {:applied, op["action"]})
      if failure, do: {:error, :unconfirmed}, else: :ok
    end

    def rollback(_) do
      Agent.get_and_update(__MODULE__, fn
        %{live: :after, owner: owner} = s ->
          send(owner, :rolled_back)
          {:ok, %{s | live: :before}}

        %{live: :before} = s ->
          {:ok, s}

        s ->
          {{:error, :drift}, s}
      end)
    end
  end

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    path = Path.join(dir, "journal")
    initial = %{live: :before, path: path, owner: self(), failure: false}

    start_supervised!(%{
      id: Device,
      start: {Agent, :start_link, [fn -> initial end, [name: Device]]}
    })

    %{
      path: path,
      opts: [path: path, adapter: Device, directory: dir, retry_ms: 40, settle: fn -> :ok end]
    }
  end

  defp guard(ctx, opts \\ []), do: start_supervised!({Gateway, Keyword.merge(ctx.opts, opts)})
  defp request(pid, args), do: Gateway.request(pid, args)

  test "slow automatic checks coalesce, never block rollback and cannot publish stale data",
       ctx do
    owner = self()

    sampler = fn input ->
      send(owner, {:probe, self(), input.revision})

      receive do
        :release -> %{status: :ok, revision: input.revision}
      end
    end

    pid = guard(ctx, drift_ms: 30_000, sample: sampler, timeout_ms: 400)
    assert_receive {:probe, worker, 0}, 1000
    ref = Process.monitor(worker)
    assert {:ok, %{status: :checking}} = request(pid, ["drift_refresh"])
    refute_received {:probe, _, _}
    assert {:ok, %{id: _}} = request(pid, @stage)
    assert_receive {:DOWN, ^ref, :process, ^worker, :killed}
    assert {:ok, %{status: :pending, items: []}} = request(pid, ["drift"])
    assert_receive :rolled_back, 2_000
    assert {:ok, %{status: :checking}} = request(pid, ["drift"])
    assert_receive {:probe, next, 0}
    send(pid, {:drift, {:done, worker, %{status: :drift}}})
    assert {:ok, %{status: :checking}} = request(pid, ["drift"])
    send(next, :release)
    wait_report(pid, :ok, 50)
  end

  test "worker deadline returns unknown and a fresh request can recover", ctx do
    pid = guard(ctx, sample_timeout: 30, sample: fn _ -> Process.sleep(:infinity) end)
    assert {:ok, %{status: :checking}} = request(pid, ["drift_refresh"])
    wait_report(pid, :unknown, 50)
    assert {:ok, %{status: :checking}} = request(pid, ["drift_refresh"])
    wait_report(pid, :unknown, 50)
  end

  defp wait_report(pid, status, n) do
    case request(pid, ["drift"]) do
      {:ok, %{status: ^status}} ->
        :ok

      {:ok, %{status: :checking}} when n > 0 ->
        Process.sleep(10)
        wait_report(pid, status, n - 1)

      other ->
        flunk("report did not settle #{inspect(other)}")
    end
  end

  @tag capture_log: true
  test "service writes wait for trials, audited changes survive loss of the boot journal", ctx do
    audit = %{dir: Path.join(ctx.tmp_dir, "audit"), uid: File.stat!(ctx.tmp_dir).uid}
    service = fn name, verb, _, ^audit, :web -> {:ok, {name, verb}} end
    pid = guard(ctx, audit: audit, service: service)
    assert {:ok, {"kea", "restart"}} = Gateway.request(pid, ~w(service kea restart), :web)
    {:ok, %{id: ticket}} = Gateway.request(pid, @stage, :web)
    assert {:error, :busy} = Gateway.request(pid, ~w(service kea restart), :web)
    assert {:error, :busy} = Gateway.request(pid, ["profile_plan", "kea", "{}"], :web)
    assert {:ok, %{revision: 1}} = Gateway.request(pid, ["confirm", ticket], :web)
    stop_supervised!(Gateway)
    File.rm!(ctx.path)
    next = guard(ctx, audit: audit)

    assert {:ok,
            [%{"origin" => "web", "action" => "runtime.confirm", "outcome" => "ok"} | _] = history} =
             request(next, ["audit"])

    refute JSON.encode!(history) =~ ticket
    refute JSON.encode!(history) =~ "192.168."
    File.chmod!(audit.dir, 0o755)
    assert {:error, :storage} = request(next, @stage)
    assert {:ok, %{pending: nil}} = request(next, ["status"])
  end

  @tag capture_log: true
  test "loss of the audit directory must never block cancellation or rollback", ctx do
    audit = %{dir: Path.join(ctx.tmp_dir, "audit"), uid: File.stat!(ctx.tmp_dir).uid}
    pid = guard(ctx, audit: audit)
    {:ok, %{id: ticket}} = request(pid, @stage)
    File.chmod!(audit.dir, 0o755)
    assert {:error, :storage} = request(pid, ["confirm", ticket])
    assert {:ok, :cancelled} = request(pid, ["cancel", ticket])
    assert_received :rolled_back
  end

  test "confirmation records one operation and preserves it across restart without replay", ctx do
    pid = guard(ctx)
    assert {:ok, %{id: ticket}} = request(pid, @stage)
    assert_received {:applied, "alias-add"}
    refute File.read!(ctx.path) =~ ticket
    assert {:error, :busy} = request(pid, @stage)
    assert {:error, :invalid_ticket} = request(pid, ["confirm", "wrong"])
    assert {:ok, %{revision: 1}} = request(pid, ["confirm", ticket])
    assert {:error, :invalid_ticket} = request(pid, ["cancel", ticket])
    stop_supervised!(Gateway)
    next = guard(ctx)
    assert {:ok, %{revision: 1, pending: nil}} = request(next, ["status"])
    assert {:ok, [%{"revision" => 1, "target" => "gsl0"} = op]} = request(next, ["history"])
    refute Map.has_key?(op, "baseline")
    assert {:error, :stale_revision} = request(next, @stage)
    refute_received {:applied, _}
    refute_received :rolled_back
  end

  test "expiry restores without another call or client and rejects late confirmation", ctx do
    pid = guard(ctx, timeout_ms: 120)
    {:ok, %{id: id}} = request(pid, @stage)
    assert_receive :rolled_back, 3000
    assert {:error, :invalid_ticket} = request(pid, ["confirm", id])
    assert {:ok, %{revision: 0, pending: nil}} = GatewayJournal.load(ctx.path)
  end

  test "stale timer and ticket cannot cancel a later trial", ctx do
    pid = guard(ctx)
    {:ok, %{id: id}} = request(pid, @stage)
    first = :sys.get_state(pid).timer
    assert {:ok, :cancelled} = request(pid, ["cancel", id])
    {:ok, %{id: next}} = request(pid, @stage)
    send(pid, {:timeout, first, :expired})
    assert {:error, :invalid_ticket} = request(pid, ["confirm", id])
    assert {:ok, %{revision: 1}} = request(pid, ["confirm", next])
  end

  test "a crash drops the ticket and triggers recovery before accepting a new trial", ctx do
    pid = guard(ctx, name: Gateway)
    {:ok, %{id: ticket}} = request(pid, @stage)
    Process.exit(pid, :kill)
    assert_receive :rolled_back, 3000
    next = GenServer.whereis(Gateway)
    assert {:error, :invalid_ticket} = request(next, ["confirm", ticket])
    assert {:ok, %{pending: nil, revision: 0}} = request(next, ["status"])
  end

  test "recovery waits for a write still finishing outside the dead writer", ctx do
    {:ok, initial} = GatewayJournal.load(ctx.path)
    {:ok, op} = Device.prepare(Enum.drop(@stage, 2))
    :ok = GatewayJournal.write(ctx.path, initial, %{initial | pending: op})
    # A pre-crash child completes after the replacement VM has started.
    owner = self()

    settle = fn ->
      Agent.update(Device, &%{&1 | live: :after})
      send(owner, :completed)
    end

    pid = guard(ctx, settle: settle)
    assert_received :completed
    assert_received :rolled_back
    assert {:ok, %{pending: nil}} = request(pid, ["status"])
    assert :before == Device.state(op)
  end

  test "a lost mutation acknowledgement is never retried and prompts rollback", ctx do
    pid = guard(ctx)
    Agent.update(Device, &%{&1 | failure: true})
    assert {:error, :unconfirmed} = request(pid, @stage)
    assert_received {:applied, _}
    assert_received :rolled_back
    refute_received {:applied, _}
    assert {:ok, %{pending: nil}} = GatewayJournal.load(ctx.path)
  end

  @tag capture_log: true
  test "external drift freezes new writes until a verified rollback becomes possible", ctx do
    pid = guard(ctx)
    {:ok, %{id: id}} = request(pid, @stage)
    Agent.update(Device, &%{&1 | live: {:error, :drift}})
    assert {:error, :recovery_required} = request(pid, ["confirm", id])
    assert {:error, :busy} = request(pid, @stage)
    assert {:ok, %{recovery_required: true}} = request(pid, ["status"])
    assert {:error, :invalid_ticket} = request(pid, ["confirm", id])
    assert {:error, :recovery_required} = request(pid, ["drain"])
    refute_received :rolled_back
    Agent.update(Device, &%{&1 | live: :after})
    assert_receive :rolled_back, 3000
    assert {:ok, %{revision: 0, recovery_required: false}} = request(pid, ["status"])
  end

  test "draining rolls back before shutdown and closes admission", ctx do
    pid = guard(ctx)
    {:ok, _} = request(pid, @stage)
    assert {:ok, :draining} = request(pid, ["drain"])
    assert_received :rolled_back
    assert {:error, :draining} = request(pid, @stage)
  end

  test "live PF edits require the exact installed definition, aliases have no bypass via Configd",
       ctx do
    pid = guard(ctx, name: Gateway)
    path = Path.join(ctx.tmp_dir, "actions_filter.conf")
    assert {:error, :denied} = request(pid, @table)
    File.write!(path, String.replace(@definition, "wheel,wwwonly", "wheel"))
    assert {:error, :denied} = request(pid, @table)
    File.write!(path, @definition)
    assert {:error, :denied} = request(pid, ~w(stage 0 table-add gaosense_lab 192.168.50.2))

    for args <- [@stage, @table, ["drain"], ["confirm", "ticket"]] do
      assert [1, "error", "invalid_request"] =
               JSON.decode!(Protocol.handle(JSON.encode!([1 | args])))
    end

    for data <- [
          "[]",
          "[1,2]",
          "bad",
          "[1,{}]",
          JSON.encode!([1, "stage", String.duplicate("a", 81)])
        ] do
      assert [1, "error", "invalid_request"] = JSON.decode!(GatewayCLI.handle(data))
    end

    assert [1, "ok", %{"id" => ticket}] =
             JSON.decode!(GatewayCLI.handle(JSON.encode!([1 | @table])))

    assert_received {:applied, "table-add"}
    File.rm!(path)
    assert {:ok, :cancelled} = request(pid, ["cancel", ticket])
    assert_received :rolled_back
  end

  test "the prior record, file type, owner permissions and checksum are checked before every write",
       ctx do
    pid = guard(ctx)
    original = File.read!(ctx.path)
    File.chmod!(ctx.path, 0o640)
    assert {:error, :storage} = request(pid, @stage)
    File.chmod!(ctx.path, 0o600)
    File.write!(ctx.path, original <> "x")
    assert {:error, :storage} = request(pid, @stage)
    assert {:error, :storage} = GatewayJournal.load(ctx.path)
    File.rename!(ctx.path, ctx.path <> ".saved")
    File.ln_s!(ctx.path <> ".saved", ctx.path)
    assert {:error, :storage} = request(pid, @stage)
    refute_received {:applied, _}
  end
end
