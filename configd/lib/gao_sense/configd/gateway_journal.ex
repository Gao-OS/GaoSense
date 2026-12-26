defmodule GaoSense.Configd.GatewayJournal do
  @moduledoc """
  Boot-local write-ahead record for runtime changes. Retains the last
  16 committed operations and at most one unconfirmed operation. The
  filesystem directory is private to the independent watchdog.
  """
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.GatewayAdapter

  @max 9_223_372_036_854_775_807
  @limit 16

  def load(path) do
    case read(path) do
      :empty ->
        initial = %{revision: 0, history: [], pending: nil}
        with :ok <- write(path, :empty, initial), do: {:ok, initial}

      record when is_map(record) ->
        {:ok, record}

      _ ->
        {:error, :storage}
    end
  end

  def commit(%{revision: revision, pending: op, history: history})
      when revision < @max and is_map(op) do
    %{revision: revision + 1, history: [op | Enum.take(history, @limit - 1)], pending: nil}
  end

  defp owner(path) do
    {:ok, %{type: :directory, uid: uid, mode: mode}} = File.lstat(Path.dirname(path))
    0o700 = band(mode, 0o7777)
    uid
  end

  defp read(path) do
    uid = owner(path)

    case File.lstat(path) do
      {:error, :enoent} ->
        :empty

      {:ok, %{type: :regular, uid: ^uid, links: 1, mode: mode, size: size}}
      when band(mode, 0o7777) == 0o600 and size in 37..16384 ->
        {:ok, <<"GGW1", digest::binary-size(32), body::binary>>} = File.read(path)
        ^digest = :crypto.hash(:sha256, body)
        [revision, history, pending] = JSON.decode!(body)
        true = is_integer(revision) and revision in 0..@max
        true = length(history) == min(revision, @limit)
        Enum.each(history, fn op -> :ok = GatewayAdapter.validate(op) end)
        if pending != nil, do: :ok = GatewayAdapter.validate(pending)
        %{revision: revision, history: history, pending: pending}

      _ ->
        :invalid
    end
  rescue
    _ -> :invalid
  end

  def write(path, old, next, valid \\ fn -> true end) do
    body = JSON.encode!([next.revision, next.history, next.pending])
    bytes = "GGW1" <> :crypto.hash(:sha256, body) <> body
    tmp = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(16))

    with ^old <- read(path),
         {:ok, fd} <- File.open(tmp, [:raw, :binary, :write, :exclusive]) do
      try do
        written =
          with :ok <- File.chmod(tmp, 0o600), :ok <- :file.write(fd, bytes), do: :file.sync(fd)

        closed = File.close(fd)

        with :ok <- written,
             :ok <- closed,
             ^old <- read(path),
             true <- valid.(),
             :ok <- File.rename(tmp, path) do
          :ok
        else
          false -> {:error, :expired}
          _ -> {:error, :storage}
        end
      after
        File.rm(tmp)
      end
    else
      _ -> {:error, :storage}
    end
  end
end
