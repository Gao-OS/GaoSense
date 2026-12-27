defmodule GaoSense.Configd.PrivateFiles do
  @moduledoc false
  # All callers choose fixed names beneath a root-owned parent.
  import Bitwise, only: [band: 2]

  def directory(%{dir: dir, uid: uid}) do
    with :ok <- ensure_dir(dir),
         {:ok, %{type: :directory, uid: ^uid, mode: m}} <- File.lstat(dir),
         0o700 <- band(m, 0o7777) do
      :ok
    else
      _ -> {:error, :storage}
    end
  end

  defp ensure_dir(dir) do
    case File.mkdir(dir) do
      :ok -> with :ok <- File.chmod(dir, 0o700), do: sync(Path.dirname(dir))
      {:error, :eexist} -> :ok
      error -> error
    end
  end

  def sync(dir) do
    case File.open(dir, [:read, :raw, :directory], &:file.sync/1) do
      {:ok, :ok} -> :ok
      _ -> {:error, :storage}
    end
  end

  def read(path, uid, limit) do
    with {:ok, %{type: :regular, uid: ^uid, mode: m, links: 1, size: n}} <- File.lstat(path),
         true <- band(m, 0o7777) == 0o600 and n in 1..limit,
         {:ok, body} when byte_size(body) == n <- File.read(path) do
      {:ok, body}
    else
      {:error, :enoent} -> :missing
      _ -> {:error, :storage}
    end
  end

  # A rename may be visible even if the directory sync subsequently fails.
  def replace(path, body) do
    dir = Path.dirname(path)

    with :ok <- temporary(dir, body, &File.rename(&1, path)) do
      if sync(dir) == :ok, do: :ok, else: {:error, :unconfirmed}
    else
      _ -> {:error, :storage}
    end
  end

  def temporary(dir, body, use_file) do
    path = Path.join(dir, ".stage-" <> Base.url_encode64(:crypto.strong_rand_bytes(18)))

    case File.open(path, [:raw, :binary, :write, :exclusive]) do
      {:ok, fd} ->
        try do
          result =
            with :ok <- File.chmod(path, 0o600), :ok <- :file.write(fd, body), do: :file.sync(fd)

          closed = File.close(fd)
          if result == :ok and closed == :ok, do: use_file.(path), else: {:error, :storage}
        after
          File.rm(path)
        end

      _ ->
        {:error, :storage}
    end
  end
end
