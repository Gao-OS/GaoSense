defmodule GaoSense.Configd.BundleJournal do
  @moduledoc """
  Durable progress for one gateway bundle. Before the XML rename, retain
  the PF programs needed to finish the checkpoint after a power failure.
  The independent service journal stores its own exact undo bytes.
  """
  alias GaoSense.Configd.{GatewayBundle, PrivateFiles}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  defp path(store), do: Path.join(store.dir, "bundle.json")
  def pending?(nil), do: false
  def pending?(store), do: File.lstat(path(store)) != {:error, :enoent}

  def start(store, op) do
    with :ok <- PrivateFiles.directory(store),
         :missing <- read(store),
         do: save(store, op, 0, false, "trial", nil)
  end

  def progress(store, op, count, pf) do
    with {:ok, %{"op" => ^op, "phase" => "trial", "count" => last, "pf" => false}} <- read(store),
         true <- (pf and count == last) or (not pf and count == last + 1) do
      save(store, op, count, pf, "trial", nil)
    else
      _ -> {:error, :storage}
    end
  end

  def progress(store, trial) do
    op = Map.put(trial, "publishing", false)

    # A warm restart can interrupt a trial before start/2 writes its record.
    case abort(store, op) do
      :missing when not :erlang.map_get("publishing", trial) -> {:ok, 0, false}
      :missing -> {:error, :storage}
      result -> result
    end
  end

  def abort(store, op) do
    case read(store) do
      {:ok, %{"op" => ^op, "phase" => "trial", "count" => count, "pf" => pf}} ->
        # Undo must not need another allocation when a progress write failed.
        {:ok, count, pf}

      {:ok, %{"op" => ^op, "phase" => "publishing", "count" => count, "pf" => pf}} ->
        # Mark the decision to abort before undo. A concurrent external
        # writer could subsequently produce identical XML.
        with :ok <- save(store, op, count, pf, "trial", nil), do: {:ok, count, pf}

      :missing ->
        :missing

      _ ->
        {:error, :storage}
    end
  end

  def intent(store, op, programs) do
    with {:ok, %{"op" => ^op, "count" => n, "pf" => pf, "phase" => "trial"}} <- read(store),
         true <- n == length(op["network"]) and pf == (op["policy"] != nil) do
      save(store, op, n, pf, "publishing", programs)
    else
      _ -> {:error, :storage}
    end
  end

  defp save(store, op, count, pf, phase, programs) do
    bytes = JSON.encode!(%{op: op, count: count, pf: pf, phase: phase, programs: programs})
    PrivateFiles.replace(path(store), digest(bytes) <> bytes)
  end

  def read(store) do
    with {:ok, <<sha::binary-size(64), bytes::binary>>} <-
           PrivateFiles.read(path(store), store.uid, 1_100_000),
         :ok <- PrivateFiles.directory(store),
         ^sha <- digest(bytes),
         %{
           "op" => %{"publishing" => false} = op,
           "count" => n,
           "pf" => pf,
           "phase" => phase,
           "programs" => programs
         } = row
         when map_size(row) == 5 <- JSON.decode!(bytes),
         :ok <- GatewayBundle.validate(op),
         true <- is_integer(n) and n in 0..length(op["network"]),
         true <-
           is_boolean(pf) and (not pf or (op["policy"] != nil and n == length(op["network"]))),
         true <-
           (phase == "trial" and is_nil(programs)) or
             (phase == "publishing" and n == length(op["network"]) and pf == (op["policy"] != nil) and
                pf == (programs != nil)) do
      {:ok, row}
    else
      :missing -> :missing
      _ -> {:error, :storage}
    end
  rescue
    _ -> {:error, :storage}
  end

  def clear(store) do
    case File.rm(path(store)) do
      :ok -> PrivateFiles.sync(store.dir)
      {:error, :enoent} -> :ok
      _ -> {:error, :storage}
    end
  end
end
