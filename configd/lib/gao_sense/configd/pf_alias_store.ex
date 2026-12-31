defmodule GaoSense.Configd.PFAliasStore do
  @moduledoc """
  A private alias library beside the durable PF checkpoint. Saving a copy
  cannot affect a running policy. A separate review can rebuild the current
  portable policy with the complete library and start a normal PF trial.
  """

  alias GaoSense.AliasCatalog
  alias GaoSense.Configd.{NetworkConfig, PFCheckpoint, PFLibrary, PFPreviewCLI, PrivateFiles}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  def read(store), do: PFLibrary.read(store, :aliases)

  def save(store, key, json, stage \\ &PrivateFiles.temporary/3),
    do: PFLibrary.save(store, :aliases, key, json, stage)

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
