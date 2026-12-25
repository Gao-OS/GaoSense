defmodule GaoSense.CheckpointTest do
  use ExUnit.Case, async: true

  alias GaoSense.Checkpoint

  @moduletag :tmp_dir
  @lab %{
    wan: "em0",
    lan: "em1",
    lan_cidr: "192.168.50.0/24",
    management_ip: "192.168.50.2",
    management_port: 443
  }

  setup %{tmp_dir: dir}, do: %{path: Path.join(dir, "confirmed")}

  test "creates revision zero and publishes a replacement as a new inode", %{path: path} do
    assert {:error, :enoent} = Checkpoint.read(path)
    assert :ok = Checkpoint.create(path, @lab)
    assert {:ok, 0, @lab} = Checkpoint.read(path)
    assert Bitwise.band(File.stat!(path).mode, 0o777) == 0o600

    original = path <> ".old"
    File.ln!(path, original)
    updated = %{@lab | management_port: 8443}
    assert :ok = Checkpoint.replace(path, 7, updated)
    assert {:ok, 7, ^updated} = Checkpoint.read(path)
    assert {:ok, 0, @lab} = Checkpoint.read(original)
  end

  test "creation preserves even an unreadable existing checkpoint", %{path: path, tmp_dir: dir} do
    File.write!(path, "damaged")
    assert {:error, :eexist} = Checkpoint.create(path, @lab)
    assert File.read!(path) == "damaged"
    assert File.ls!(dir) == ["confirmed"]
  end

  test "invalid policies and revisions cannot change a checkpoint", %{path: path} do
    invalid = %{@lab | lan: @lab.wan}
    assert {:error, :invalid_interfaces} = Checkpoint.create(path, invalid)
    refute File.exists?(path)
    assert :ok = Checkpoint.create(path, @lab)
    assert {:error, :invalid_interfaces} = Checkpoint.replace(path, 1, invalid)

    for revision <- [-1, 1.0, "1", nil] do
      assert {:error, :invalid_revision} = Checkpoint.replace(path, revision, @lab)
    end

    assert {:ok, 0, @lab} = Checkpoint.read(path)
  end

  test "rejects short, truncated and changed records", %{path: path} do
    assert :ok = Checkpoint.create(path, @lab)
    record = File.read!(path)
    changed = :binary.replace(record, "em0", "em2")
    refute changed == record

    for data <- ["", "bad", binary_part(record, 0, byte_size(record) - 1), changed] do
      File.write!(path, data)
      assert {:error, :corrupt_checkpoint} = Checkpoint.read(path)
    end
  end

  test "valid checksums cannot mask invalid JSON, version, revision, shape or policy", %{
    path: path
  } do
    fields = ["em0", "em1", "192.168.50.0/24", "192.168.50.2", 443]

    for body <- [
          "[",
          <<255>>,
          "{}",
          :json.encode([2, 0 | fields]),
          :json.encode([1, -1 | fields]),
          :json.encode([1, 0.0 | fields]),
          :json.encode([1, 0 | fields] ++ [true]),
          :json.encode([1, 0 | List.replace_at(fields, 1, "em0")])
        ] do
      File.write!(path, [:crypto.hash(:sha256, body), body])
      assert {:error, :corrupt_checkpoint} = Checkpoint.read(path)
    end
  end

  test "file errors propagate and failed publication cleans up the temporary file", %{
    path: path,
    tmp_dir: dir
  } do
    assert {:error, :enoent} = Checkpoint.create(Path.join(path, "missing"), @lab)
    File.mkdir!(path)
    assert {:error, _} = Checkpoint.replace(path, 1, @lab)
    assert File.dir?(path)
    assert File.ls!(dir) == ["confirmed"]
  end
end
