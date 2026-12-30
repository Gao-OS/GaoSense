defmodule GaoSense.Configd.PFCheckpoint do
  @moduledoc """
  One private, atomic checkpoint for the eight most recent distinct programs.
  Current and undo always occupy the first two positions.
  Publishing this file confirms a PF transaction. A lost watchdog reply
  can be resolved by comparing the pending operation with this file.
  """
  alias GaoSense.Configd.{PFAnchor, PFPreviewCLI, PrivateFiles}
  @keep 8
  @max_bytes 4_200_000
  import Bitwise, only: [band: 2]
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  @marker "/usr/local/etc/gaosense-persist"
  @dir "/usr/local/etc/gaosense-policy"

  def config do
    case File.lstat(@marker) do
      {:error, :enoent} -> nil
      _ -> %{dir: @dir, uid: 0, marker: @marker}
    end
  end

  defp check_marker(%{marker: path}) do
    case File.lstat(path) do
      {:ok, %{type: :regular, links: 1, uid: 0, gid: 0, mode: mode}}
      when band(mode, 0o7777) == 0o600 ->
        :ok

      _ ->
        :error
    end
  end

  defp check_marker(_), do: :ok

  @doc false
  def directory(%{dir: dir, uid: owner} = store) do
    with :ok <- check_marker(store),
         :ok <- mkdir(dir),
         {:ok, %{type: :directory, uid: ^owner, mode: mode}} <- File.lstat(dir),
         true <- band(mode, 0o7777) == 0o700 do
      :ok
    else
      _ -> {:error, :storage}
    end
  end

  defp mkdir(dir) do
    case File.mkdir(dir) do
      :ok -> with :ok <- File.chmod(dir, 0o700), do: sync(Path.dirname(dir))
      {:error, :eexist} -> :ok
      error -> error
    end
  end

  defp path(store), do: Path.join(store.dir, "confirmed")
  defp sync(dir), do: File.open(dir, [:read, :raw, :directory], &:file.sync/1) |> sync_result()
  defp sync_result({:ok, :ok}), do: :ok
  defp sync_result(_), do: {:error, :storage}

  # Keep the boot and undo interfaces unchanged. GPF1 is upgraded only by
  # the next successful confirmation, never by a read, preview or trial.
  def load(store) do
    case archive(store) do
      {:ok, {op, [body, previous | _]}} -> {:ok, {op, body, previous}}
      {:ok, nil} -> {:ok, nil}
      error -> error
    end
  end

  defp archive(%{uid: uid} = store) do
    with :ok <- directory(store) do
      case PrivateFiles.read(path(store), uid, @max_bytes) do
        :missing ->
          {:ok, nil}

        {:ok, <<version::binary-size(4), check::binary-size(32), bytes::binary>>} ->
          ^check = :crypto.hash(:sha256, bytes)
          {op, entries} = decode(version, JSON.decode!(bytes))
          :ok = PFAnchor.validate(op)
          true = length(entries) in 2..@keep
          [body, previous | _] = programs = Enum.map(entries, &Base.decode64!/1)
          true = valid?(op, body, previous)
          true = Enum.all?(programs, &(byte_size(&1) in 1..393_216))
          true = programs == Enum.uniq(programs)
          {:ok, {op, programs}}

        _ ->
          {:error, :storage}
      end
    end
  rescue
    _ -> {:error, :storage}
  end

  defp decode("GPF1", [op, body, prior]), do: {op, [body, prior]}
  defp decode("GPF2", [op, entries]), do: {op, entries}

  defp checked(store, last) do
    case archive(store) do
      {:ok, nil} when is_nil(last) -> {:ok, []}
      {:ok, {^last, entries}} -> {:ok, entries}
      _ -> {:error, :storage}
    end
  end

  def history(store, last) do
    with {:ok, entries} <- checked(store, last) do
      {:ok, Enum.map(entries, &PFPreviewCLI.describe/1)}
    end
  end

  def version(store, last, key) do
    with {:ok, entries} <- checked(store, last) do
      case Enum.find(entries, &(digest(&1) == key)) do
        nil -> {:error, :no_snapshot}
        bytes -> {:ok, bytes}
      end
    end
  end

  defp valid?(op, active, previous) do
    byte_size(active) in 1..393_216 and byte_size(previous) in 1..393_216 and
      digest(active) == op["address"] and digest(previous) == op["previous"]
  end

  def matches?(store, last) do
    case load(store) do
      {:ok, nil} -> is_nil(last)
      {:ok, {^last, _, _}} -> true
      _ -> false
    end
  end

  def committed?(store, op) do
    case load(store) do
      {:ok, {^op, _, _}} -> if sync(store.dir) == :ok, do: :yes, else: :unknown
      {:ok, nil} -> :no
      {:ok, {old, _, _}} -> if old["address"] == op["previous"], do: :no, else: :unknown
      _ -> :unknown
    end
  end

  # The live PF probe can block. Compare all history again after that probe,
  # then check the trial deadline immediately before the atomic rename.
  def publish(store, last, {op, active, previous}, check, valid \\ fn -> true end) do
    file = path(store)
    tmp = file <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12))

    try do
      with :ok <- PFAnchor.validate(op),
           true <- valid?(op, active, previous),
           {:ok, entries} <- checked(store, last),
           true <- entries == [] or hd(entries) == previous,
           programs = [active, previous | entries] |> Enum.uniq() |> Enum.take(@keep),
           data = JSON.encode!([op, Enum.map(programs, &Base.encode64/1)]),
           true <- byte_size(data) + 36 <= @max_bytes,
           :ok <- write(tmp, <<"GPF2", :crypto.hash(:sha256, data)::binary, data::binary>>),
           true <- check.(),
           {:ok, ^entries} <- checked(store, last),
           true <- valid.(),
           :ok <- File.rename(tmp, file) do
        if sync(store.dir) == :ok, do: :published, else: :uncertain
      else
        _ -> :unpublished
      end
    after
      File.rm(tmp)
    end
  end

  defp write(path, data) do
    case File.open(path, [:raw, :binary, :write, :exclusive], fn fd ->
           with :ok <- File.chmod(path, 0o600), :ok <- :file.write(fd, data), do: :file.sync(fd)
         end) do
      {:ok, :ok} -> :ok
      _ -> {:error, :storage}
    end
  end
end
