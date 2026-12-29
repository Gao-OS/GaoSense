defmodule GaoSense.Configd.PFHistoryTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{EditControl, PFCheckpoint}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  @moduletag :tmp_dir

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    %{disk: %{dir: dir, uid: File.stat!(dir).uid}, path: Path.join(dir, "confirmed")}
  end

  defp program(n), do: "block in proto tcp to any port #{n}\n"

  defp checkpoint(current, undo) do
    bytes = program(current)
    previous = program(undo)

    op = %{
      "action" => "firewall",
      "target" => "gaosense",
      "address" => digest(bytes),
      "previous" => digest(previous),
      "expected" => digest(bytes),
      "baseline" => digest(previous),
      "parent" => digest("pf")
    }

    {op, bytes, previous}
  end

  defp write(path, version, payload) do
    data = JSON.encode!(payload)
    bytes = <<version::binary, :crypto.hash(:sha256, data)::binary, data::binary>>
    File.write!(path, bytes)
    File.chmod!(path, 0o600)
    bytes
  end

  test "archive upgrades a private GPF1 only after confirmation and retains exactly eight distinct versions",
       %{disk: disk, path: path} do
    {old, body, undo} = cp = checkpoint(2, 1)
    old_bytes = write(path, "GPF1", [old, Base.encode64(body), Base.encode64(undo)])
    assert {:ok, ^cp} = PFCheckpoint.load(disk)
    assert {:ok, [_, _]} = PFCheckpoint.history(disk, old)
    assert :unpublished = PFCheckpoint.publish(disk, old, checkpoint(3, 2), fn -> false end)
    assert :unpublished = PFCheckpoint.publish(disk, old, checkpoint(3, 1), fn -> true end)
    assert File.read!(path) == old_bytes

    last =
      Enum.reduce(3..12, old, fn n, prior ->
        {op, _, _} = next = checkpoint(n, n - 1)
        assert :published = PFCheckpoint.publish(disk, prior, next, fn -> true end)
        op
      end)

    assert "GPF2" <> _ = File.read!(path)
    assert {:error, :storage} = PFCheckpoint.history(disk, old)
    assert {:ok, rows} = PFCheckpoint.history(disk, last)
    assert Enum.map(rows, & &1.sha256) == Enum.map(12..5//-1, &digest(program(&1)))
    assert {:error, :no_snapshot} = PFCheckpoint.version(disk, last, digest(program(4)))
    assert {:ok, _} = PFCheckpoint.version(disk, last, digest(program(5)))
    assert ["confirmed"] = File.ls!(disk.dir)
  end

  test "a concurrent history update during live PF verification blocks publication",
       %{disk: disk, path: path} do
    {old, body, undo} = prior = checkpoint(2, 1)
    assert :published = PFCheckpoint.publish(disk, nil, prior, fn -> true end)

    # Another writer retains the same current and undo programs, but
    # replaces the rest of the archive while the kernel is being probed.
    check = fn ->
      write(path, "GPF2", [old, Enum.map([body, undo, program(4)], &Base.encode64/1)])
      true
    end

    assert :unpublished = PFCheckpoint.publish(disk, old, checkpoint(3, 2), check)
    assert {:ok, [_, _, %{sha256: key}]} = PFCheckpoint.history(disk, old)
    assert key == digest(program(4))
    assert ["confirmed"] = File.ls!(disk.dir)
  end

  test "an expired trial cannot publish even after a successful PF probe", %{disk: disk} do
    assert :unpublished =
             PFCheckpoint.publish(disk, nil, checkpoint(2, 1), fn -> true end, fn -> false end)

    assert {:ok, nil} = PFCheckpoint.load(disk)
    assert [] = File.ls!(disk.dir)
  end

  test "reject duplicated, oversized, invalid and unbound archive entries even with a valid outer checksum",
       %{disk: disk, path: path} do
    {op, bytes, undo} = checkpoint(2, 1)
    a = Base.encode64(bytes)
    b = Base.encode64(undo)

    for invalid <- [
          [a, b, b],
          [a],
          [b, a],
          [a, b, ""],
          [a, b, "bad"],
          [a, b, Base.encode64(String.duplicate("X", 393_217))],
          [a, b | Enum.map(3..9, &Base.encode64(program(&1)))]
        ] do
      write(path, "GPF2", [op, invalid])
      assert {:error, :storage} = PFCheckpoint.load(disk)
      assert :unknown = PFCheckpoint.committed?(disk, op)
    end
  end

  test "web requests can read only the authenticated version index and individual digests" do
    key = digest("version")

    call = fn secret, args ->
      EditControl.handle(
        JSON.encode!([1, secret, args]),
        &(&1 == "operator"),
        &{:ok, &1},
        fn _ -> flunk() end,
        nil
      )
      |> JSON.decode!()
    end

    for args <- [["policy_history"], ["policy_version", key]] do
      assert [1, "error", "denied"] = call.("bad", args)
      assert [1, "ok", ^args] = call.("operator", args)
    end

    for args <- [["policy_trial", "1", key], ["policy_history", key], ["policy_version", "bad"]] do
      assert [1, "error", "invalid_request"] = call.("operator", args)
    end
  end
end
