defmodule GaoSense.Configd.PFAliasStore do
  @moduledoc """
  A private alias library beside the durable PF checkpoint. Saving a copy
  cannot affect a running policy. A separate review can rebuild the current
  portable policy with the complete library and start a normal PF trial.
  """

  alias GaoSense.AliasCatalog
  alias GaoSense.Configd.{NetworkConfig, PFCheckpoint, PFPlan, PFPreviewCLI, PrivateFiles}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  defp path(store), do: Path.join(store.dir, "aliases.json")

  def read(store) do
    with :ok <- PFCheckpoint.directory(store) do
      case PrivateFiles.read(path(store), store.uid, 66_000) do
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
  def save(store, key, json) do
    with {:ok, %{"sha256" => ^key, "revision" => revision, "aliases" => old}} <- read(store),
         {:ok, rows} <- PFPlan.decode(json),
         false <- rows == old,
         {:ok, data} <- AliasCatalog.snapshot(revision + 1, rows),
         :ok <- PrivateFiles.replace(path(store), JSON.encode!(data)) do
      {:ok, data}
    else
      {:ok, _} -> {:error, :stale_revision}
      true -> {:error, :unchanged}
      error -> error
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
