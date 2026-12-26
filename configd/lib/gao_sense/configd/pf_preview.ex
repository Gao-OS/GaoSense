defmodule GaoSense.Configd.PFPreview do
  @moduledoc """
  Compatibility preview of the original, narrow MVC user filter subset.
  The operator and watchdog use PFPolicy for the entire managed anchor.
  """

  @spec compile(binary()) ::
          {:ok, %{content: binary(), rules: pos_integer(), disabled: non_neg_integer()}}
          | {:error, atom()}
  def compile(xml) do
    with {:ok, policy} <- GaoSense.Configd.PFPolicy.compile(xml, :preview) do
      {:ok, Map.take(policy, [:content, :rules, :disabled])}
    end
  end
end
