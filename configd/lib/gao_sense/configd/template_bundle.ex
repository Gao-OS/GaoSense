defmodule GaoSense.Configd.TemplateBundle do
  @moduledoc """
  Root operator only. One atomically replaced manifest selects a complete,
  immutable generation and its history. The CLI holds the workspace lock
  throughout recovery, validation and publication. No live rc path is used.
  """
  alias GaoSense.Configd.{Config, NetworkConfig, PrivateFiles, Templates}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]

  @keep 8
  @sha ~r/\A[0-9a-f]{64}\z/
  @marker "current.json"

  def run do
    Process.flag(:sensitive, true)

    args =
      for i <- 1..String.to_integer(System.fetch_env!("GAOSENSE_COUNT")),
          do: System.fetch_env!("GAOSENSE_ARG#{i}")

    store = %{dir: "/var/db/gaosense-templates", uid: 0, source: NetworkConfig.source()}

    case request(store, args) do
      {:ok, result} ->
        IO.puts(JSON.encode!(result))

      {:error, reason} ->
        IO.puts(:stderr, "Template operation failed (#{reason})")
        System.halt(1)
    end
  end

  @doc false
  def request(store, args) do
    with :ok <- PrivateFiles.directory(store),
         {:ok, revision, refs} <- load(store),
         :ok <- recover(store, refs) do
      dispatch(store, args, revision, refs)
    end
  rescue
    _ -> {:error, :storage}
  end

  defp dispatch(_, ["history"], rev, refs), do: history(rev, refs)

  defp dispatch(store, ["preview"], rev, _) do
    with {:ok, candidate} <- compile(store, rev) do
      {:ok, Map.take(candidate, [:sha256, :revision, :generation, :files])}
    end
  end

  defp dispatch(store, ["apply", expected, sha], rev, refs) do
    with true <- expected == to_string(rev) and Regex.match?(@sha, sha),
         {:ok, c} <- compile(store, rev),
         true <- sha == c.sha256,
         :ok <- stage(store, c.generation, c.files, refs) do
      NetworkConfig.while_current(store.source, c.source, fn valid ->
        if valid.(), do: publish(store, rev, refs, c.generation), else: {:error, :config_changed}
      end)
    else
      false -> {:error, :stale_preview}
      error -> error
    end
  end

  defp dispatch(store, ["restore", expected, target], rev, refs) do
    index = Enum.find_index(0..(length(refs) - 1), &(to_string(rev - &1) == target))

    cond do
      expected != to_string(rev) -> {:error, :stale_preview}
      index in [nil, 0] -> {:error, :invalid_parameters}
      true -> publish(store, rev, refs, Enum.at(refs, index))
    end
  end

  defp dispatch(_, _, _, _), do: {:error, :invalid_parameters}

  defp compile(store, rev) do
    with {:ok, xml} <- NetworkConfig.snapshot(store.source), {:ok, tree} <- Config.parse(xml) do
      files = Templates.bundle(tree)
      source = digest(xml)
      generation = fingerprint(files)
      sha = digest(JSON.encode!([1, rev, source, generation]))
      {:ok, %{sha256: sha, revision: rev, source: source, files: files, generation: generation}}
    end
  end

  defp fingerprint(files), do: digest(JSON.encode!([1, files]))

  defp history(rev, refs) do
    entries = Enum.with_index(refs, fn ref, i -> %{revision: rev - i, generation: ref} end)
    {:ok, %{revision: rev, active: hd(refs), history: entries}}
  end

  defp manifest(rev, refs) do
    data = [1, rev, refs]
    JSON.encode!([data, digest(JSON.encode!(data))])
  end

  defp load(store) do
    path = Path.join(store.dir, @marker)

    case PrivateFiles.read(path, store.uid, 2048) do
      :missing ->
        # A lost marker must never make committed generations look like garbage.
        true = Enum.all?(File.ls!(store.dir), &temp?/1)
        :ok = PrivateFiles.replace(path, manifest(0, [nil]))
        {:ok, 0, [nil]}

      {:ok, bytes} ->
        [[1, rev, refs], _] = JSON.decode!(bytes)
        ^bytes = manifest(rev, refs)
        true = is_integer(rev) and rev >= 0 and length(refs) == min(rev + 1, @keep)
        true = rev >= @keep or List.last(refs) == nil

        for id <- Enum.uniq(refs), id != nil do
          true = Regex.match?(@sha, id)
          :ok = verify(store, id)
        end

        {:ok, rev, refs}

      error ->
        error
    end
  end

  defp verify(store, id) do
    dir = Path.join(store.dir, id)
    :ok = private_dir(dir, store.uid)
    names = Enum.sort(File.ls!(dir))
    true = Templates.generation?(names)

    files =
      for name <- names do
        {:ok, body} = PrivateFiles.read(Path.join(dir, name), store.uid, 2048)
        [name, body]
      end

    ^id = fingerprint(files)
    :ok
  end

  defp private_dir(path, uid) do
    %{type: :directory, uid: ^uid, mode: mode} = File.lstat!(path)
    0o700 = band(mode, 0o7777)
    :ok
  end

  defp stage(store, id, files, refs) do
    if id not in refs do
      # The generation is unreachable until the manifest is switched.
      dir = Path.join(store.dir, id)
      :ok = File.mkdir!(dir)
      :ok = File.chmod!(dir, 0o700)

      for [name, bytes] <- files do
        :ok = PrivateFiles.replace(Path.join(dir, name), bytes)
      end

      :ok = verify(store, id)
      :ok = PrivateFiles.sync(store.dir)
    end

    :ok
  end

  defp publish(store, rev, refs, id) do
    if id == hd(refs) do
      history(rev, refs)
    else
      refs = Enum.take([id | refs], @keep)

      case PrivateFiles.replace(Path.join(store.dir, @marker), manifest(rev + 1, refs)) do
        :ok -> history(rev + 1, refs)
        error -> error
      end
    end
  end

  defp temp?(name), do: Regex.match?(~r/\A\.stage-[A-Za-z0-9_-]{24}\z/, name)

  # A crash can leave temporary files, a partial generation or a retired
  # generation. Only reclaim known file shapes after verifying all live refs.
  defp recover(store, refs) do
    # A previous process may have died between manifest rename and fsync.
    # Persist that selection before discarding any retired generation.
    :ok = PrivateFiles.sync(store.dir)
    names = File.ls!(store.dir)
    true = length(names) <= @keep + 8

    for name <- names, name not in refs, name != @marker do
      path = Path.join(store.dir, name)

      if temp?(name) do
        discard(path, store.uid)
      else
        true = Regex.match?(@sha, name)
        :ok = private_dir(path, store.uid)
        entries = File.ls!(path)
        true = Enum.all?(entries, &(&1 in Templates.files() or temp?(&1)))
        for entry <- entries, do: discard(Path.join(path, entry), store.uid)
        File.rmdir!(path)
      end
    end

    PrivateFiles.sync(store.dir)
  end

  defp discard(path, uid) do
    %{type: :regular, links: 1, uid: ^uid, mode: mode} = File.lstat!(path)
    0o600 = band(mode, 0o7777)
    File.rm!(path)
  end
end
