defmodule GaoSense.Configd.PFCheckpoint do
  @moduledoc """
  One private, atomic checkpoint for the current and previous programs.
  Publishing this file confirms a PF transaction. A lost watchdog reply
  can be resolved by comparing the pending operation with this file.
  """
  alias GaoSense.Configd.PFAnchor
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

  defp directory(%{dir: dir, uid: owner} = store) do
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

  def load(%{uid: uid} = store) do
    with :ok <- directory(store) do
      case File.lstat(path(store)) do
        {:error, :enoent} ->
          {:ok, nil}

        {:ok, %{type: :regular, uid: ^uid, links: 1, mode: m, size: n}}
        when band(m, 0o7777) == 0o600 and n in 37..1_100_000 ->
          {:ok, <<"GPF1", check::binary-size(32), bytes::binary>>} = File.read(path(store))
          ^check = :crypto.hash(:sha256, bytes)
          [op, active, previous] = JSON.decode!(bytes)
          :ok = PFAnchor.validate(op)
          body = Base.decode64!(active)
          prior = Base.decode64!(previous)
          true = valid?(op, body, prior)
          {:ok, {op, body, prior}}

        _ ->
          {:error, :storage}
      end
    end
  rescue
    _ -> {:error, :storage}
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

  def publish(store, last, {op, active, previous}, valid) do
    file = path(store)
    tmp = file <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12))

    try do
      with :ok <- PFAnchor.validate(op),
           true <- valid?(op, active, previous) and matches?(store, last),
           data = JSON.encode!([op, Base.encode64(active), Base.encode64(previous)]),
           :ok <- write(tmp, <<"GPF1", :crypto.hash(:sha256, data)::binary, data::binary>>),
           true <- matches?(store, last) and valid.(),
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
