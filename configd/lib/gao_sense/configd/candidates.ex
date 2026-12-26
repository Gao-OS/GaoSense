defmodule GaoSense.Configd.Candidates do
  @moduledoc """
  Offline hostname/domain patches for the operator CLI. The launcher owns
  the private directory and holds the workspace lock for each invocation.
  Only an explicit export writes any XML. No operation installs a revision.
  """

  alias GaoSense.Configd.{Config, ConfigCandidate}
  import Bitwise, only: [band: 2]

  @retained 16
  @lifetime 60_000
  @max_bytes 16_384
  @max_revision 0x7FFF_FFFF_FFFF_FFFF

  def run(xml, directory, argv),
    do: run(xml, directory, argv, fn -> System.system_time(:millisecond) end)

  @doc false
  def run(xml, directory, argv, clock) do
    path = Path.join(directory, "candidates.state")

    with {:ok, %{type: :directory, mode: mode, uid: owner}} when band(mode, 0o7777) == 0o700 <-
           File.lstat(directory),
         {:ok, state} <- load(xml, path, owner),
         {:ok, active} <- expire(state, path, clock.()) do
      dispatch(argv, active, xml, path, clock)
    else
      {:error, :enoent} -> {:error, :storage}
      {:error, _} = error -> error
      _ -> {:error, :storage}
    end
  end

  defp dispatch(["history"], state, _, _, _) do
    {:ok, %{revision: hd(state.history).revision, history: state.history, pending: state.pending}}
  end

  defp dispatch(["stage", revision, host, domain], state, xml, path, clock),
    do: stage(revision, %{hostname: host, domain: domain}, state, xml, path, clock)

  defp dispatch(["restore", revision, target], state, xml, path, clock) do
    with {:ok, row} <- lookup(state, target) do
      stage(revision, Map.drop(row, [:revision]), state, xml, path, clock)
    end
  end

  defp dispatch([op, id], state, _, path, clock) when op in ["confirm", "cancel"] do
    case state.pending do
      %{id: ^id} = pending ->
        if op == "cancel" do
          with :ok <- save(path, %{state | pending: nil}), do: {:ok, hd(state.history)}
        else
          next = %{
            revision: hd(state.history).revision + 1,
            hostname: pending.hostname,
            domain: pending.domain
          }

          history = [next | Enum.take(state.history, @retained - 1)]
          valid = fn -> live?(pending, clock.()) end

          case save(path, %{state | history: history, pending: nil}, valid) do
            :ok ->
              {:ok, next}

            {:error, :invalid_id} = expired ->
              # The deadline crossed during fsync. Drop the trial permanently
              # so a subsequent wall-clock correction cannot revive its ID.
              with :ok <- save(path, %{state | pending: nil}), do: expired

            error ->
              error
          end
        end

      _ ->
        {:error, :invalid_id}
    end
  end

  defp dispatch(["export", revision], state, xml, path, _) do
    with {:ok, row} <- lookup(state, revision),
         true <- row.revision > 0,
         {:ok, data} <- ConfigCandidate.edit(xml, Map.drop(row, [:revision])),
         file = "candidate-#{row.revision}.xml",
         :ok <- exclusive(Path.join(Path.dirname(path), file), data) do
      {:ok, %{revision: row.revision, file: file}}
    else
      false -> {:error, :unknown_revision}
      error -> error
    end
  end

  defp dispatch(_, _, _, _, _), do: {:error, :invalid_parameters}

  defp lookup(state, target) do
    case Enum.find(state.history, &(Integer.to_string(&1.revision) == target)) do
      nil -> {:error, :unknown_revision}
      row -> {:ok, row}
    end
  end

  defp stage(revision, patch, state, xml, path, clock) do
    current = hd(state.history)

    cond do
      Integer.to_string(current.revision) != revision ->
        {:error, :stale_revision}

      state.pending != nil ->
        {:error, :busy}

      current.revision >= @max_revision ->
        {:error, :storage}

      patch == Map.drop(current, [:revision]) ->
        {:error, :unchanged}

      true ->
        with {:ok, _} <- ConfigCandidate.edit(xml, patch) do
          id = Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)
          pending = Map.merge(patch, %{id: id, expires_at: clock.() + @lifetime})

          with :ok <- save(path, %{state | pending: pending}),
               do: {:ok, Map.put(pending, :revision, current.revision)}
        end
    end
  end

  # The CLI is short-lived. Use an absolute deadline across VM restarts
  # and invalidate a candidate if the wall clock precedes its creation.
  defp live?(trial, now), do: trial.expires_at - @lifetime <= now and now < trial.expires_at

  defp expire(state, path, now) do
    if state.pending && not live?(state.pending, now) do
      cleared = %{state | pending: nil}
      with :ok <- save(path, cleared), do: {:ok, cleared}
    else
      {:ok, state}
    end
  end

  defp load(xml, path, owner) do
    base = :crypto.hash(:sha256, xml)

    case File.lstat(path) do
      {:error, :enoent} ->
        with {:ok, tree} <- Config.parse(xml),
             original = Map.take(Config.summary(tree), [:hostname, :domain]),
             {:ok, ^xml} <- ConfigCandidate.edit(xml, original),
             state = %{base: base, history: [Map.put(original, :revision, 0)], pending: nil},
             :ok <- save(path, state) do
          {:ok, state}
        else
          {:error, _} = error -> error
          {:ok, _} -> {:error, :invalid_config}
        end

      {:ok, %{type: :regular, uid: ^owner, mode: mode, size: size, links: 1}}
      when band(mode, 0o7777) == 0o600 and size in 68..@max_bytes ->
        with {:ok, bytes} when byte_size(bytes) == size <- File.read(path),
             <<"GXC1", checksum::binary-size(32), body::binary>> <- bytes,
             true <- checksum == :crypto.hash(:sha256, body),
             <<fingerprint::binary-size(32), json::binary>> <- body do
          if fingerprint == base, do: decode(base, json), else: {:error, :base_changed}
        else
          _ -> {:error, :storage}
        end

      _ ->
        {:error, :storage}
    end
  end

  defp decode(base, json) do
    [rows, trial] = JSON.decode!(json)
    [[newest, _, _] | _] = rows

    true =
      is_integer(newest) and newest in 0..@max_revision and
        length(rows) == min(newest + 1, @retained)

    history =
      Enum.with_index(rows, fn [revision, host, domain], index ->
        true = revision === newest - index
        Map.put(patch(host, domain), :revision, revision)
      end)

    pending =
      case trial do
        nil ->
          nil

        [id, expiry, host, domain] when is_integer(expiry) and expiry > 0 ->
          true = Regex.match?(~r/\A[0-9a-f]{32}\z/, id)
          Map.merge(patch(host, domain), %{id: id, expires_at: expiry})
      end

    {:ok, %{base: base, history: history, pending: pending}}
  rescue
    _ -> {:error, :storage}
  end

  defp patch(host, domain) do
    patch = %{hostname: host, domain: domain}
    :ok = ConfigCandidate.validate(patch)
    patch
  end

  defp save(path, state, valid \\ fn -> true end) do
    rows = for row <- state.history, do: [row.revision, row.hostname, row.domain]
    t = state.pending
    trial = t && [t.id, t.expires_at, t.hostname, t.domain]
    body = state.base <> JSON.encode!([rows, trial])
    bytes = "GXC1" <> :crypto.hash(:sha256, body) <> body
    temp = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12))

    with :ok <- exclusive(temp, bytes) do
      try do
        cond do
          not valid.() -> {:error, :invalid_id}
          File.rename(temp, path) == :ok -> :ok
          true -> {:error, :storage}
        end
      after
        File.rm(temp)
      end
    end
  end

  defp exclusive(path, data) do
    case File.open(path, [:write, :raw, :binary, :exclusive]) do
      {:ok, fd} ->
        written =
          with :ok <- File.chmod(path, 0o600), :ok <- :file.write(fd, data), do: :file.sync(fd)

        closed = File.close(fd)

        if written == :ok and closed == :ok do
          :ok
        else
          File.rm(path)
          {:error, :storage}
        end

      {:error, :eexist} ->
        {:error, :already_exported}

      _ ->
        {:error, :storage}
    end
  end
end
