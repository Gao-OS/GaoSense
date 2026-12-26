defmodule GaoSense.Configd.SettingsTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.Settings

  @moduletag :tmp_dir
  @initial %{
    revision: 0,
    counters: true,
    confirmed_counters: true,
    confirmed: 30,
    interval: 30,
    pending: false,
    remaining_ms: 0
  }

  setup %{tmp_dir: dir} do
    parent = self()
    path = Path.join(dir, "confirmed")
    options = [path: path, on_change: fn -> send(parent, :changed) end]
    %{path: path, options: options}
  end

  test "only confirmation publishes a private revision, preserved on restart", ctx do
    server = start_supervised!({Settings, ctx.options})
    assert Settings.status(server) == @initial
    before = File.read!(ctx.path)
    original = File.lstat!(ctx.path)
    assert Bitwise.band(original.mode, 0o777) == 0o600
    assert {:ok, ticket} = Settings.stage(server, 0, 10)
    assert_receive :changed
    assert {:ok, bytes} = Base.url_decode64(ticket, padding: false)
    assert byte_size(bytes) >= 16
    assert :binary.match(:erlang.term_to_binary(:sys.get_state(server)), ticket) == :nomatch

    status = Settings.status(server)
    assert status.remaining_ms in 1..60_000
    assert status == %{@initial | interval: 10, pending: true, remaining_ms: status.remaining_ms}
    assert File.read!(ctx.path) == before
    assert :ok = Settings.confirm(server, ticket)
    assert_receive :changed
    assert {:error, :invalid_ticket} = Settings.confirm(server, ticket)
    assert {:error, :stale_revision} = Settings.stage(server, 0, 5)
    assert File.read!(ctx.path) != before
    replacement = File.lstat!(ctx.path)
    assert replacement.inode != original.inode
    assert Bitwise.band(replacement.mode, 0o777) == 0o600
    assert File.ls!(ctx.tmp_dir) == ["confirmed"]

    assert {:ok, pending} = Settings.stage(server, 1, 60)
    stop_supervised!(Settings)
    restarted = start_supervised!({Settings, ctx.options})
    assert Settings.status(restarted) == %{@initial | revision: 1, interval: 10, confirmed: 10}
    assert {:error, :invalid_ticket} = Settings.confirm(restarted, pending)
  end

  test "rejects invalid intervals and revisions without changing state", ctx do
    server = start_supervised!({Settings, ctx.options})

    for bad <- [nil, 0, 1, 5.0, 20, 31, 120, "15"] do
      assert {:error, :invalid_interval} = Settings.stage(server, 0, bad)
    end

    for bad <- [nil, 0.0, "0", -1, 1] do
      assert {:error, :stale_revision} = Settings.stage(server, bad, 5)
    end

    assert {:error, :unchanged} = Settings.stage(server, 0, 30)
    assert Settings.status(server) == @initial
    refute_received :changed
  end

  test "a multi-field trial and restore publish whole versions with increasing revision numbers",
       ctx do
    server = start_supervised!({Settings, ctx.options})
    original = %{revision: 0, interval: 30, counters: true}
    changed = %{revision: 1, interval: 10, counters: false}
    assert [^original] = Settings.history(server)
    assert {:ok, ticket} = Settings.stage(server, 0, %{interval: 10, counters: false})

    assert %{
             interval: 10,
             counters: false,
             confirmed: 30,
             confirmed_counters: true,
             pending: true
           } =
             Settings.status(server)

    assert [^original] = Settings.history(server)
    assert {:error, :busy} = Settings.restore(server, 0, 0)
    assert :ok = Settings.confirm(server, ticket)
    assert [^changed, ^original] = Settings.history(server)
    assert {:error, :stale_revision} = Settings.restore(server, 0, 0)
    assert {:error, :unchanged} = Settings.restore(server, 1, 1)

    for bad <- [nil, 0.0, "0", -1, 2] do
      assert {:error, :unknown_revision} = Settings.restore(server, 1, bad)
    end

    before = File.read!(ctx.path)
    assert {:ok, revert} = Settings.restore(server, 1, 0)

    assert %{
             interval: 30,
             counters: true,
             confirmed: 10,
             confirmed_counters: false,
             pending: true
           } =
             Settings.status(server)

    assert [^changed, ^original] = Settings.history(server)
    assert {:error, :busy} = Settings.stage(server, 1, 15)
    assert {:error, :invalid_ticket} = Settings.confirm(server, ticket)
    assert :ok = Settings.cancel(server, revert)
    assert File.read!(ctx.path) == before
    assert %{interval: 10, counters: false, pending: false} = Settings.status(server)
    assert {:ok, restore} = Settings.restore(server, 1, 0)
    assert :ok = Settings.confirm(server, restore)
    assert %{revision: 2, interval: 30, counters: true, pending: false} = Settings.status(server)
    assert [restored, ^changed, ^original] = Settings.history(server)
    assert restored == %{original | revision: 2}
    assert {:error, :stale_revision} = Settings.stage(server, 1, 15)
    assert {:error, :unchanged} = Settings.restore(server, 2, 0)
    stop_supervised!(Settings)
    restarted = start_supervised!({Settings, ctx.options})
    assert [^restored, ^changed, ^original] = Settings.history(restarted)
  end

  test "bad patches are atomic and interval-only clients preserve the counter choice", ctx do
    server = start_supervised!({Settings, ctx.options})

    for bad <- [
          %{},
          %{counters: "true"},
          %{counters: 0},
          %{interval: 10, counters: nil},
          %{interval: 5, revision: 1},
          %{"interval" => 5}
        ] do
      assert {:error, :invalid_settings} = Settings.stage(server, 0, bad)
    end

    assert {:error, :invalid_interval} =
             Settings.stage(server, 0, %{interval: 12, counters: false})

    assert {:error, :unchanged} = Settings.stage(server, 0, %{counters: true})
    assert Settings.status(server) == @initial
    refute_received :changed
    assert {:ok, disable} = Settings.stage(server, 0, %{counters: false})
    assert :ok = Settings.confirm(server, disable)
    assert {:ok, interval} = Settings.stage(server, 1, 60)
    assert :ok = Settings.confirm(server, interval)

    assert [
             %{revision: 2, interval: 60, counters: false},
             %{revision: 1, interval: 30, counters: false},
             %{revision: 0, interval: 30, counters: true}
           ] = Settings.history(server)
  end

  test "restore rolls back on expiry and restart without advancing the revision", ctx do
    server = start_supervised!({Settings, ctx.options})
    assert {:ok, change} = Settings.stage(server, 0, %{counters: false})
    assert :ok = Settings.confirm(server, change)
    assert_receive :changed
    assert_receive :changed
    before = File.read!(ctx.path)
    stop_supervised!(Settings)

    timed = start_supervised!({Settings, [timeout_ms: 50] ++ ctx.options})
    assert {:ok, late} = Settings.restore(timed, 1, 0)
    assert_receive :changed
    assert_receive :changed, 1_000
    assert {:error, :invalid_ticket} = Settings.confirm(timed, late)
    assert %{pending: false, revision: 1, counters: false} = Settings.status(timed)
    assert {:ok, orphan} = Settings.restore(timed, 1, 0)
    stop_supervised!(Settings)
    restarted = start_supervised!({Settings, ctx.options})
    assert {:error, :invalid_ticket} = Settings.confirm(restarted, orphan)
    assert %{pending: false, revision: 1, counters: false} = Settings.status(restarted)
    assert before == File.read!(ctx.path)
  end

  test "only the latest sixteen versions are retained and restorable across restarts", ctx do
    server = start_supervised!({Settings, ctx.options})

    for revision <- 0..17 do
      assert {:ok, ticket} = Settings.stage(server, revision, %{counters: rem(revision, 2) == 1})
      assert :ok = Settings.confirm(server, ticket)
    end

    assert byte_size(File.read!(ctx.path)) == 197
    stop_supervised!(Settings)
    restarted = start_supervised!({Settings, ctx.options})
    assert Enum.map(Settings.history(restarted), & &1.revision) == Enum.to_list(18..3//-1)
    assert {:error, :unknown_revision} = Settings.restore(restarted, 18, 2)
    assert {:ok, oldest} = Settings.restore(restarted, 18, 3)
    assert :ok = Settings.confirm(restarted, oldest)
    assert {:error, :unknown_revision} = Settings.restore(restarted, 19, 3)
    assert %{revision: 19, counters: false} = Settings.status(restarted)
  end

  test "0.3 settings upgrade only on confirmation, without fabricating historical revisions",
       ctx do
    legacy = write_record(ctx.path, <<"GSC1", 42::64, 15>>)
    server = start_supervised!({Settings, ctx.options})
    assert [%{revision: 42, counters: true, interval: 15}] = Settings.history(server)
    assert {:error, :unknown_revision} = Settings.restore(server, 42, 41)
    assert {:ok, ticket} = Settings.stage(server, 42, %{counters: false})
    assert :ok = Settings.cancel(server, ticket)
    assert File.read!(ctx.path) == legacy
    assert {:ok, ticket} = Settings.stage(server, 42, %{counters: false})
    assert :ok = Settings.confirm(server, ticket)
    assert <<"GSC2", 2, _::binary>> = File.read!(ctx.path)
    stop_supervised!(Settings)
    restarted = start_supervised!({Settings, ctx.options})

    assert [
             %{revision: 43, counters: false, interval: 15},
             %{revision: 42, counters: true, interval: 15}
           ] = Settings.history(restarted)
  end

  @tag capture_log: true
  test "a valid checksum cannot confer validity on a malformed history", ctx do
    for invalid <- [
          <<"GSC1", 0::64, 20>>,
          <<"GSC2", 0, 1::64, 30, 1>>,
          <<"GSC2", 2, 1::64, 30, 1>>,
          <<"GSC2", 1, 1::64, 30, 2>>,
          <<"GSC2", 1, 1::64, 31, 0>>,
          <<"GSC2", 2, 2::64, 30, 1, 0::64, 60, 0>>,
          <<"GSC2", 2, 2::64, 30, 1, 2::64, 60, 0>>,
          <<"GSC2", 2, 1::64, 30, 1, 2::64, 60, 0>>,
          <<"GSC2", 17, 0::1360>>
        ] do
      malformed = write_record(ctx.path, invalid)
      assert {:error, :storage} = GenServer.start(Settings, ctx.options)
      assert File.read!(ctx.path) == malformed
    end
  end

  @tag capture_log: true
  test "an external history replacement with the same head aborts confirmation", ctx do
    server = start_supervised!({Settings, ctx.options})
    assert {:ok, ticket} = Settings.stage(server, 0, 15)
    assert :ok = Settings.confirm(server, ticket)
    assert {:ok, next} = Settings.restore(server, 1, 0)
    external = write_record(ctx.path, <<"GSC2", 2, 1::64, 15, 1, 0::64, 60, 1>>)
    assert {:error, :storage} = Settings.confirm(server, next)
    assert {:error, :invalid_ticket} = Settings.confirm(server, next)
    assert %{revision: 1, pending: false, interval: 15} = Settings.status(server)
    assert File.read!(ctx.path) == external
  end

  @tag capture_log: true
  test "revision exhaustion cannot roll the confirmed number back to zero", ctx do
    max = 0xFFFF_FFFF_FFFF_FFFF
    before = write_record(ctx.path, <<"GSC1", max::64, 15>>)
    server = start_supervised!({Settings, ctx.options})
    assert {:ok, ticket} = Settings.stage(server, max, 30)
    assert {:error, :storage} = Settings.confirm(server, ticket)
    assert %{revision: ^max, pending: false, interval: 15} = Settings.status(server)
    assert File.read!(ctx.path) == before
  end

  defp write_record(path, body) do
    data = body <> :crypto.hash(:sha256, body)
    File.write!(path, data)
    File.chmod!(path, 0o600)
    data
  end

  test "one snapshot pairs effective settings with exactly their confirmed history", ctx do
    server = start_supervised!({Settings, ctx.options})
    assert %{settings: @initial, history: [initial]} = Settings.snapshot(server)
    assert {:ok, ticket} = Settings.stage(server, 0, %{interval: 15, counters: false})

    assert %{
             settings: %{
               revision: 0,
               interval: 15,
               counters: false,
               pending: true,
               confirmed: 30,
               confirmed_counters: true
             },
             history: [^initial]
           } = Settings.snapshot(server)

    assert :ok = Settings.confirm(server, ticket)

    assert %{
             settings: %{
               revision: 1,
               interval: 15,
               counters: false,
               pending: false,
               confirmed: 15,
               confirmed_counters: false
             },
             history: [%{revision: 1, interval: 15, counters: false}, ^initial]
           } = Settings.snapshot(server)
  end

  test "concurrent operators can only stage one candidate", ctx do
    server = start_supervised!({Settings, ctx.options})

    results =
      1..8 |> Task.async_stream(fn _ -> Settings.stage(server, 0, 15) end) |> Enum.to_list()

    assert Enum.count(results, &match?({:ok, {:ok, _}}, &1)) == 1
    assert Enum.count(results, &(&1 == {:ok, {:error, :busy}})) == 7
    assert Settings.status(server).pending
    assert_receive :changed
    refute_received :changed
  end

  test "cancellation restores the previous interval and stale timers and tickets are harmless",
       ctx do
    server = start_supervised!({Settings, ctx.options})
    assert {:ok, old} = Settings.stage(server, 0, 5)
    assert_receive :changed
    timer = :sys.get_state(server).pending.timer
    assert :ok = Settings.cancel(server, old)
    assert_receive :changed
    assert Settings.status(server) == @initial
    assert {:ok, ticket} = Settings.stage(server, 0, 15)
    refute ticket == old
    send(server, {:timeout, timer, :rollback})

    for invalid <- [old, "", nil, String.duplicate("a", 43)] do
      assert {:error, :invalid_ticket} = Settings.cancel(server, invalid)
      assert {:error, :invalid_ticket} = Settings.confirm(server, invalid)
    end

    assert :ok = Settings.confirm(server, ticket)
    assert Settings.status(server).interval == 15
  end

  test "expiry signals the monitor without another call and leaves the file untouched", ctx do
    server = start_supervised!({Settings, [timeout_ms: 20] ++ ctx.options})
    before = File.read!(ctx.path)
    assert {:ok, ticket} = Settings.stage(server, 0, 60)
    assert_receive :changed
    assert_receive :changed, 1_000
    assert Settings.status(server) == @initial
    assert {:error, :invalid_ticket} = Settings.confirm(server, ticket)
    assert File.read!(ctx.path) == before
  end

  test "an overdue confirmation fails even if the expiration message is delayed", ctx do
    server = start_supervised!({Settings, ctx.options})
    assert {:ok, ticket} = Settings.stage(server, 0, 10)

    :sys.replace_state(server, fn state ->
      put_in(state, [:pending, :deadline], System.monotonic_time(:millisecond) - 1)
    end)

    assert {:error, :invalid_ticket} = Settings.confirm(server, ticket)
    assert Settings.status(server) == @initial
  end

  @tag capture_log: true
  test "a failed publication rolls the monitor back and removes the temporary file", ctx do
    server = start_supervised!({Settings, ctx.options})
    assert {:ok, ticket} = Settings.stage(server, 0, 5)
    assert_receive :changed
    File.rename!(ctx.path, ctx.path <> ".old")
    File.mkdir!(ctx.path)
    assert {:error, :storage} = Settings.confirm(server, ticket)
    assert_receive :changed
    assert Settings.status(server) == @initial
    assert Enum.sort(File.ls!(ctx.tmp_dir)) == ["confirmed", "confirmed.old"]
  end

  @tag capture_log: true
  test "a live writer does not overwrite a damaged confirmed revision", ctx do
    server = start_supervised!({Settings, ctx.options})
    assert {:ok, ticket} = Settings.stage(server, 0, 5)
    File.write!(ctx.path, "damage")
    assert {:error, :storage} = Settings.confirm(server, ticket)
    assert Settings.status(server) == @initial
    assert File.read!(ctx.path) == "damage"
  end

  @tag capture_log: true
  test "refuses unsafe or damaged state on startup without overwriting it", ctx do
    start_supervised!({Settings, ctx.options})
    stop_supervised!(Settings)
    valid = File.read!(ctx.path)
    File.chmod!(ctx.path, 0o644)
    assert {:error, :storage} = GenServer.start(Settings, ctx.options)
    File.chmod!(ctx.path, 0o600)

    for data <- ["", "truncated", valid <> "junk", binary_part(valid, 0, 13) <> <<0::256>>] do
      File.write!(ctx.path, data)
      assert {:error, :storage} = GenServer.start(Settings, ctx.options)
      assert File.read!(ctx.path) == data
    end

    File.rename!(ctx.path, ctx.path <> ".old")
    File.ln_s!(ctx.path <> ".old", ctx.path)
    assert {:error, :storage} = GenServer.start(Settings, ctx.options)
  end
end
