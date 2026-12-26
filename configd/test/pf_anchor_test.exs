defmodule GaoSense.Configd.PFAnchorTest do
  use ExUnit.Case, async: false
  alias GaoSense.Configd.{Gateway, GatewayJournal, PFAnchor, Protocol}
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
            {:ok, %{pending: %{"action" => "firewall"}}} = GatewayJournal.load(s.path)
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
end
