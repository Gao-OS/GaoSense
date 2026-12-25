defmodule GaoSense.TrialTest do
  use ExUnit.Case, async: true

  alias GaoSense.{Checkpoint, Lab, Trial}

  @moduletag :tmp_dir
  @initial Lab.config()
  @next %{@initial | management_port: 8443}

  setup %{tmp_dir: dir} do
    path = Path.join(dir, "lab.checkpoint")
    :ok = Checkpoint.create(path, @initial)
    server = start_supervised!({Trial, path: path})
    %{path: path, server: server}
  end

  test "confirmation advances once, survives a restart and rejects stale edits", ctx do
    assert {:ok, ticket} = Trial.stage(ctx.server, 0, @next, 30_000)
    assert %{pending?: true, effective: @next, confirmed: @initial} = Trial.status(ctx.server)
    assert {:ok, 0, @initial} = Checkpoint.read(ctx.path)
    assert {:ok, 1} = Trial.confirm(ctx.server, ticket)
    assert {:error, :no_matching_trial} = Trial.confirm(ctx.server, ticket)
    assert {:ok, 1, @next} = Checkpoint.read(ctx.path)

    stop_supervised!(Trial)
    other = start_supervised!({Trial, path: ctx.path})
    assert %{pending?: false, revision: 1, effective: @next} = Trial.status(other)
    assert {:error, :stale_revision} = Trial.stage(other, 0, @initial, 1_000)
  end

  test "one of two concurrent edits owns the trial", ctx do
    results =
      [@next, @initial]
      |> Task.async_stream(&Trial.stage(ctx.server, 0, &1, 30_000))
      |> Enum.map(fn {:ok, result} -> result end)

    assert Enum.count(results, &match?({:ok, _}, &1)) == 1
    assert {:error, :busy} in results
  end

  test "a previous timer or ticket cannot affect a newer trial", %{server: server} do
    assert {:ok, old} = Trial.stage(server, 0, @next, 30_000)
    assert :ok = Trial.cancel(server, old)
    assert %{effective: @initial, pending?: false} = Trial.status(server)
    assert {:ok, new} = Trial.stage(server, 0, @next, 30_000)
    send(server, {:expire, old})
    assert {:error, :no_matching_trial} = Trial.confirm(server, old)
    assert {:error, :no_matching_trial} = Trial.cancel(server, old)
    assert Trial.status(server).pending?
    assert {:ok, 1} = Trial.confirm(server, new)
  end

  test "expiry without confirmation leaves the checkpoint untouched", ctx do
    assert {:ok, ticket} = Trial.stage(ctx.server, 0, @next, 10)
    Process.sleep(30)
    assert %{pending?: false, effective: @initial, revision: 0} = Trial.status(ctx.server)
    assert {:error, :no_matching_trial} = Trial.confirm(ctx.server, ticket)
    assert {:ok, 0, @initial} = Checkpoint.read(ctx.path)
  end

  test "late confirmation fails even before delivery of the timer message", ctx do
    assert {:ok, ticket} = Trial.stage(ctx.server, 0, @next, 30_000)

    :sys.replace_state(ctx.server, fn state ->
      put_in(state, [:pending, :deadline], System.monotonic_time(:millisecond) - 1)
    end)

    assert {:error, :no_matching_trial} = Trial.confirm(ctx.server, ticket)
    assert %{pending?: false, effective: @initial, revision: 0} = Trial.status(ctx.server)
  end

  @tag capture_log: true
  test "a crash while pending recovers the confirmed revision under supervision", ctx do
    assert {:ok, ticket} = Trial.stage(ctx.server, 0, @next, 30_000)
    monitor = Process.monitor(ctx.server)
    Process.exit(ctx.server, :kill)
    assert_receive {:DOWN, ^monitor, :process, _, :killed}, 1_000
    replacement = wait_for_restart(ctx.server, 100)
    assert %{pending?: false, effective: @initial, revision: 0} = Trial.status(replacement)
    assert {:error, :no_matching_trial} = Trial.confirm(replacement, ticket)
  end

  test "invalid changes never start a timer", %{server: server} do
    for duration <- [0, -1, 300_001, 1.5, nil, :infinity] do
      assert {:error, :invalid_timeout} = Trial.stage(server, 0, @next, duration)
    end

    assert {:error, :invalid_interfaces} = Trial.stage(server, 0, %{@next | wan: "em1"}, 100)
    refute Trial.status(server).pending?
  end

  test "failed checkpoint write discards the candidate", ctx do
    assert {:ok, ticket} = Trial.stage(ctx.server, 0, @next, 30_000)
    File.rename!(ctx.path, ctx.path <> ".saved")
    File.mkdir!(ctx.path)
    assert {:error, {:checkpoint_failed, _}} = Trial.confirm(ctx.server, ticket)
    assert %{effective: @initial, revision: 0, pending?: false} = Trial.status(ctx.server)
    assert {:ok, 0, @initial} = Checkpoint.read(ctx.path <> ".saved")
  end

  @tag capture_log: true
  test "a corrupt checkpoint prevents startup", ctx do
    stop_supervised!(Trial)
    File.write!(ctx.path, "invalid")

    assert {:error, {:checkpoint_unavailable, :corrupt_checkpoint}} =
             GenServer.start(Trial, ctx.path)
  end

  defp wait_for_restart(_, 0), do: flunk("trial did not restart")

  defp wait_for_restart(old, remaining) do
    case Supervisor.which_children(ExUnit.fetch_test_supervisor() |> elem(1)) do
      [{Trial, pid, _, _}] when is_pid(pid) and pid != old ->
        pid

      _ ->
        Process.sleep(10)
        wait_for_restart(old, remaining - 1)
    end
  end
end
