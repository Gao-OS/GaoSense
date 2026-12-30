defmodule GaoSense.Configd.DependencyGraph do
  @moduledoc """
  Stable ordering for small, bounded deployment graphs. Each edge is a
  {prerequisite, dependent} pair. When several nodes are ready, the first
  one in the original list wins.
  """

  @spec sort([term()], [{term(), term()}]) ::
          {:ok, [term()]} | {:error, :dependency_cycle | :invalid_parameters}
  def sort(nodes, edges)
      when is_list(nodes) and length(nodes) <= 64 and is_list(edges) and length(edges) <= 4096 do
    requires = Map.new(nodes, &{&1, MapSet.new()})

    if map_size(requires) == length(nodes) and
         Enum.all?(edges, fn
           {from, to} -> is_map_key(requires, from) and is_map_key(requires, to)
           _ -> false
         end) do
      graph =
        Enum.reduce(edges, requires, fn {from, to}, acc ->
          Map.update!(acc, to, &MapSet.put(&1, from))
        end)

      visit(nodes, graph, [])
    else
      {:error, :invalid_parameters}
    end
  end

  def sort(_, _), do: {:error, :invalid_parameters}

  defp visit([], _, result), do: {:ok, Enum.reverse(result)}

  defp visit(remaining, graph, result) do
    case Enum.split_while(remaining, &(MapSet.size(Map.fetch!(graph, &1)) > 0)) do
      {_, []} ->
        {:error, :dependency_cycle}

      {waiting, [ready | rest]} ->
        next = Map.new(graph, fn {node, deps} -> {node, MapSet.delete(deps, ready)} end)
        visit(waiting ++ rest, next, [ready | result])
    end
  end
end
