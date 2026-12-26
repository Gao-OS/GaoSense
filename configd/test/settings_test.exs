defmodule GaoSense.Configd.SettingsTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.Settings

  @moduletag :tmp_dir
  @initial %{revision: 0, confirmed: 30, interval: 30, pending: false, remaining_ms: 0}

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
