defmodule GaoSense.Configd.PFLibrary do
  @moduledoc """
  Private, independently versioned PF libraries. The gateway serializes writes.
  Neither the file name nor the validation contract comes from the socket.
  """
  alias GaoSense.Configd.{PFCheckpoint, PFPlan, PrivateFiles}
  alias GaoSense.{AliasCatalog, PacketTests}

  defp spec(:aliases), do: {"aliases.json", "aliases", 65_536, AliasCatalog}
  defp spec(:packets), do: {"packets.json", "cases", 16_384, PacketTests}

  def read(store, kind) do
    {name, _, limit, catalog} = spec(kind)

    with :ok <- PFCheckpoint.directory(store) do
      case PrivateFiles.read(Path.join(store.dir, name), store.uid, limit + 464) do
        :missing -> catalog.snapshot(0, [])
        {:ok, bytes} -> decode(catalog, bytes)
        _ -> {:error, :storage}
      end
    end
  end

  defp decode(catalog, bytes) do
    with {:ok, %{"revision" => rev, "sha256" => _} = data} when is_integer(rev) and rev > 0 <-
           PFPlan.decode(bytes),
         true <- catalog.valid?(data) do
      {:ok, data}
    else
      _ -> {:error, :storage}
    end
  end

  def save(store, kind, key, json, stage \\ &PrivateFiles.temporary/3) do
    {name, field, limit, catalog} = spec(kind)

    with true <- byte_size(json) in 1..limit//1 or {:error, :invalid_parameters},
         {:ok, %{"sha256" => ^key, "revision" => revision, ^field => old} = prior} <-
           read(store, kind),
         {:ok, rows} <- PFPlan.decode(json),
         false <- rows == old,
         {:ok, data} <- catalog.snapshot(revision + 1, rows),
         bytes = JSON.encode!(data),
         :ok <-
           stage.(store.dir, bytes, fn tmp ->
             # A restore during fsync must not be overwritten.
             with {:ok, ^bytes} <- PrivateFiles.read(tmp, store.uid, byte_size(bytes)),
                  {:ok, ^prior} <- read(store, kind),
                  :ok <- File.rename(tmp, Path.join(store.dir, name)) do
               :ok
             else
               {:ok, current} when is_map(current) -> {:error, :stale_revision}
               _ -> {:error, :storage}
             end
           end) do
      if PrivateFiles.sync(store.dir) == :ok, do: {:ok, data}, else: {:error, :unconfirmed}
    else
      {:ok, _} -> {:error, :stale_revision}
      true -> {:error, :unchanged}
      error -> error
    end
  end
end
