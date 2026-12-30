defmodule GaoSense.Configd.ChangeAudit do
  @moduledoc """
  Private, bounded history across boots. Each writer publishes a complete
  event with link(2) to reserve its sequence, including one-shot CLI writers.
  An interrupted operation leaves its started record without a success claim.
  """
  alias GaoSense.Configd.PrivateFiles
  import Bitwise, only: [band: 2]
  require Logger

  @keep 256
  @label ~r/\A[a-z0-9._-]{1,48}\z/
  def store, do: %{dir: "/usr/local/etc/gaosense-audit", uid: 0}

  def list(store, limit \\ 50)
  def list(nil, _), do: {:ok, []}

  def list(store, limit) when limit in 1..@keep, do: recent(store, limit, :recover)

  defp recent(store, limit, mode) do
    with {:ok, seqs} <- inventory(store, mode) do
      seqs
      |> Enum.take(limit)
      |> Enum.reduce_while({:ok, []}, fn seq, {:ok, rows} ->
        case read(store, seq, mode) do
          {:ok, row} -> {:cont, {:ok, [row | rows]}}
          _ -> {:halt, {:error, :storage}}
        end
      end)
      |> case do
        {:ok, rows} -> {:ok, Enum.reverse(rows)}
        error -> error
      end
    end
  end

  # This view is deliberately independent of the serialized writer. Never
  # expose the full audit, caller, addresses or a caller-supplied target.
  def activity(nil), do: {:ok, []}

  def activity(store) do
    with {:ok, rows} <- recent(store, 50, :observe) do
      events =
        for %{"action" => action, "target" => target} = row <- rows,
            action in ~w(profile.publish profile.restore profile.deploy profile.rollback profile.batch),
            target in ~w(unbound dnsmasq kea kea6 radvd unbound.dnsmasq unbound.kea kea6.radvd unbound.kea6.radvd),
            do: Map.take(row, ~w(seq time action target outcome))

      {:ok, Enum.take(events, 16)}
    end
  end

  # A passive poll must never create the audit directory or repair a
  # writer's temporary hard link. A concurrent write can defer one refresh.
  defp inventory(%{dir: dir, uid: uid} = store, :observe) do
    case File.lstat(dir) do
      {:error, :enoent} ->
        {:ok, []}

      {:ok, %{type: :directory, uid: ^uid, mode: m}} when band(m, 0o7777) == 0o700 ->
        sequences(store)

      _ ->
        {:error, :storage}
    end
  end

  defp inventory(store, :recover) do
    with :ok <- PrivateFiles.directory(store), do: sequences(store)
  end

  defp sequences(store) do
    with {:ok, files} <- File.ls(store.dir) do
      seqs =
        for "event-" <> digits <- files,
            Regex.match?(~r/\A[1-9][0-9]{0,17}\z/, digits),
            do: String.to_integer(digits)

      {:ok, Enum.sort(seqs, :desc)}
    else
      _ -> {:error, :storage}
    end
  end

  defp path(store, seq), do: Path.join(store.dir, "event-#{seq}")

  defp read(store, seq, mode) do
    file = path(store, seq)

    if mode == :recover, do: finish_link(store, file)

    with {:ok, bytes} <- PrivateFiles.read(file, store.uid, 512),
         %{"seq" => ^seq, "time" => t} = row when map_size(row) == 6 and is_integer(t) and t > 0 <-
           JSON.decode!(bytes),
         true <- valid?(row) do
      {:ok, row}
    else
      _ -> {:error, :storage}
    end
  rescue
    _ -> {:error, :storage}
  end

  # A writer may terminate between publishing the link and unlinking its
  # private stage. Never remove an unrelated link or accept a linked event.
  defp finish_link(%{uid: uid, dir: dir}, file) do
    case File.lstat(file) do
      {:ok, %{type: :regular, uid: ^uid, links: 2, inode: inode, major_device: dev}} ->
        for tmp <- Path.wildcard(Path.join(dir, ".stage-*"), match_dot: true),
            {:ok, %{type: :regular, uid: ^uid, inode: ^inode, major_device: ^dev}} <- [
              File.lstat(tmp)
            ],
            do: File.rm(tmp)

        :ok

      _ ->
        :ok
    end
  end

  defp valid?(%{"origin" => origin, "outcome" => result, "action" => action, "target" => target}) do
    origin in ~w(local web system) and result in ~w(started ok failed unknown) and
      is_binary(action) and is_binary(target) and Regex.match?(@label, action) and
      Regex.match?(@label, target)
  end

  defp valid?(_), do: false

  def record(nil, _, _, _, _), do: :ok

  def record(store, origin, action, target, outcome) do
    row = %{
      "time" => System.system_time(:second),
      "origin" => to_string(origin),
      "action" => action,
      "target" => target,
      "outcome" => to_string(outcome)
    }

    if valid?(row) and insert(store, row, 4) == :ok do
      :ok
    else
      Logger.error("Gateway change history unavailable")
      {:error, :storage}
    end
  end

  defp insert(_, _, 0), do: :error

  defp insert(store, row, attempts) do
    with {:ok, seqs} <- inventory(store, :recover),
         seq when seq < 1_000_000_000_000_000_000 <- List.first(seqs, 0) + 1 do
      body = JSON.encode!(Map.put(row, "seq", seq))

      case PrivateFiles.temporary(store.dir, body, &File.ln(&1, path(store, seq))) do
        :ok ->
          for old <- Enum.drop(seqs, @keep - 1), do: File.rm(path(store, old))
          PrivateFiles.sync(store.dir)

        {:error, :eexist} ->
          insert(store, row, attempts - 1)

        _ ->
          :error
      end
    end
  end

  def run(store, origin, action, target, fun) do
    with :ok <- record(store, origin, action, target, :started) do
      result = fun.()

      outcome =
        case result do
          {:ok, _} -> :ok
          {:error, :unconfirmed} -> :unknown
          _ -> :failed
        end

      case record(store, origin, action, target, outcome) do
        :ok -> result
        _ -> {:error, :unconfirmed}
      end
    end
  end
end
