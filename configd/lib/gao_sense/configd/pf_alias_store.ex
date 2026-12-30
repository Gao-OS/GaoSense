defmodule GaoSense.Configd.PFAliasStore do
  @moduledoc """
  A private alias library beside the durable PF checkpoint. Saving a copy
  cannot affect a running policy. A separate review can rebuild the current
  portable policy with the complete library and start a normal PF trial.
  """

  alias GaoSense.AliasCatalog
  alias GaoSense.Configd.{NetworkConfig, PFCheckpoint, PFPlan, PFPreviewCLI, PrivateFiles}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  @max_bytes 66_000

  defp path(store), do: Path.join(store.dir, "aliases.json")

  def read(store) do
    with :ok <- PFCheckpoint.directory(store) do
      case PrivateFiles.read(path(store), store.uid, @max_bytes) do
        :missing -> AliasCatalog.snapshot(0, [])
        {:ok, bytes} -> decode(bytes)
        _ -> {:error, :storage}
      end
    end
  end

  defp decode(bytes) do
    with {:ok, %{"revision" => rev} = data} when is_integer(rev) and rev > 0 <-
           PFPlan.decode(bytes),
         true <- AliasCatalog.valid?(data) do
      {:ok, data}
    else
      _ -> {:error, :storage}
    end
  end

  # The gateway serializes all saves. Bind them to both contents and revision
  # to reject stale writes even after intervening edits restore the same set.
  def save(store, key, json, stage \\ &PrivateFiles.temporary/3) do
    with {:ok, %{"sha256" => ^key, "revision" => revision, "aliases" => old} = prior} <-
           read(store),
         {:ok, rows} <- PFPlan.decode(json),
         false <- rows == old,
         {:ok, data} <- AliasCatalog.snapshot(revision + 1, rows),
         bytes = JSON.encode!(data),
         :ok <- stage.(store.dir, bytes, &publish(store, prior, bytes, &1)) do
      if PrivateFiles.sync(store.dir) == :ok, do: {:ok, data}, else: {:error, :unconfirmed}
    else
      {:ok, _} -> {:error, :stale_revision}
      true -> {:error, :unchanged}
      error -> error
    end
  end

  # Recheck the staged copy and the reviewed library after the potentially
  # blocking fsync. A restore during staging must not be overwritten.
  defp publish(store, prior, bytes, tmp) do
    with {:ok, ^bytes} <- PrivateFiles.read(tmp, store.uid, @max_bytes),
         {:ok, ^prior} <- read(store),
         :ok <- File.rename(tmp, path(store)) do
      :ok
    else
      {:ok, current} when is_map(current) -> {:error, :stale_revision}
      _ -> {:error, :storage}
    end
  end

  def plan(_, _, nil), do: {:error, :no_snapshot}

  def plan(store, source, %{"address" => current} = last) do
    with {:ok, %{"revision" => rev, "sha256" => key, "aliases" => rows}} when rev > 0 <-
           read(store),
         {:ok, bytes} <- PFCheckpoint.version(store, last, current),
         {:ok, xml} <- NetworkConfig.snapshot(source),
         {:ok, %{policy: old}} <- PFPreviewCLI.editable(xml, bytes),
         {:ok, policy} <- AliasCatalog.replace(old, rows),
         {:ok, %{content: body}} <- PFPreviewCLI.build(xml, JSON.encode!(policy)) do
      changes =
        for change <- AliasCatalog.changes(old, rows) do
          %{name: change.name, usages: change.usages}
        end

      review = %{
        policy_sha256: current,
        aliases_sha256: key,
        sha256: digest(["alias-trial-v1", current, key, body]),
        policy: policy,
        changes: changes
      }

      {:ok, review, body}
    else
      {:ok, %{"revision" => 0}} -> {:error, :no_snapshot}
      error -> error
    end
  end
end
