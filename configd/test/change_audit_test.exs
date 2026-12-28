defmodule GaoSense.Configd.ChangeAuditTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{ChangeAudit, Services}
  @moduletag :tmp_dir
  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)

    File.write!(
      Path.join(dir, "actions_monit.conf"),
      "[restart]\ncommand:/usr/local/etc/rc.d/monit restart\ntype:script\n"
    )

    %{audit: %{dir: Path.join(dir, "events"), uid: File.stat!(dir).uid}}
  end

  defp manage(ctx, operation, runner) do
    resolver = fn "monit", verb -> {:ok, :fixed, verb} end
    Services.manage("monit", operation, ctx.tmp_dir, ctx.audit, :web, resolver, runner)
  end

  test "strict definitions and checked postconditions, no retries after uncertainty", ctx do
    runner = fn :fixed, verb ->
      send(self(), verb)
      {:ok, 0, ""}
    end

    assert {:error, :denied} = manage(ctx, "stop", runner)
    refute_received _

    assert {:ok, %{service: "monit", status: :running, operation: "restart"}} =
             manage(ctx, "restart", runner)

    assert_received "restart"
    assert_received "status"

    assert {:error, :unconfirmed} =
             manage(ctx, "restart", fn _, verb ->
               send(self(), verb)
               :error
             end)

    assert_received "restart"
    refute_received _

    assert {:ok,
            [
              %{"outcome" => "unknown"},
              %{"outcome" => "started"},
              %{"outcome" => "ok"},
              %{"outcome" => "started"}
            ]} = ChangeAudit.list(ctx.audit)

    File.write!(Path.join(ctx.tmp_dir, "actions_monit.conf"), "allowed_groups:wheel\n", [:append])
    assert {:error, :denied} = manage(ctx, "restart", runner)
    refute_received _
  end

  @tag capture_log: true
  test "audit admission fails closed and corrupt records never reach the console", ctx do
    assert :ok = ChangeAudit.record(ctx.audit, :system, "network.confirm", "address-set", :ok)
    file = Path.join(ctx.audit.dir, "event-1")
    assert Bitwise.band(File.stat!(file).mode, 0o777) == 0o600
    File.write!(file, "invalid")
    assert {:error, :storage} = ChangeAudit.list(ctx.audit)
    File.chmod!(ctx.audit.dir, 0o750)

    assert {:error, :storage} =
             manage(ctx, "restart", fn _, _ -> flunk("ran with unsafe history") end)

    assert {:error, :storage} =
             ChangeAudit.record(ctx.audit, :system, "unknown\n", "target", :failed)
  end

  test "activity polling leaves the audit directory and incomplete events untouched", ctx do
    assert {:ok, []} = ChangeAudit.activity(ctx.audit)
    refute File.exists?(ctx.audit.dir)
    assert :ok = ChangeAudit.record(ctx.audit, :system, "profile.rollback", "kea", :ok)
    stage = Path.join(ctx.audit.dir, ".stage-example")
    File.ln!(Path.join(ctx.audit.dir, "event-1"), stage)
    assert {:error, :storage} = ChangeAudit.activity(ctx.audit)
    assert File.exists?(stage)
    File.rm!(stage)
    assert {:ok, [%{"target" => "kea"}]} = ChangeAudit.activity(ctx.audit)
  end

  test "only the interrupted writer's own staging link can be removed", ctx do
    assert :ok = ChangeAudit.record(ctx.audit, :local, "service.stop", "kea", :started)
    file = Path.join(ctx.audit.dir, "event-1")
    stage = Path.join(ctx.audit.dir, ".stage-example")
    File.ln!(file, stage)
    assert {:ok, [%{"seq" => 1}]} = ChangeAudit.list(ctx.audit)
    refute File.exists?(stage)
    File.ln!(file, Path.join(ctx.audit.dir, "foreign"))
    assert {:error, :storage} = ChangeAudit.list(ctx.audit)
  end

  test "events survive a new reader with bounded retention and newest first", ctx do
    File.mkdir!(ctx.audit.dir)
    File.chmod!(ctx.audit.dir, 0o700)
    for i <- 1..256, do: File.write!(Path.join(ctx.audit.dir, "event-#{i}"), "fixture")
    assert :ok = ChangeAudit.record(ctx.audit, :local, "service.stop", "kea", :started)
    refute File.exists?(Path.join(ctx.audit.dir, "event-1"))
    assert length(File.ls!(ctx.audit.dir)) == 256

    assert {:ok, [%{"seq" => 257, "origin" => "local", "target" => "kea"}]} =
             ChangeAudit.list(ctx.audit, 1)
  end
end
