defmodule GaoSense.Configd.DeploymentOrder do
  @moduledoc """
  Derive the execution order of a typed gateway bundle. Both the console
  and the watchdog build this graph. The input never specifies edges.
  Adapter, XML, firewall and profile checks still run on the watchdog.
  """

  alias GaoSense.Configd.{DependencyGraph, ProfileGroups}

  @gateways ~w(gateway-add gateway-delete gateway6-add gateway6-delete)
  @routes ~w(route-add route-delete route6-add route6-delete)
  @members @gateways ++
             @routes ++
             ~w(vlan-add vlan-delete bridge-add bridge-delete lagg-add lagg-delete vip-add vip-delete)
  @invalid {:error, :invalid_parameters}

  # Draft positions are zero-based for the live topology diagram.
  def dependencies(rows) do
    indexed = Enum.with_index(rows)

    for {%{"action" => op, "address" => ip}, route} <- indexed,
        op in @routes,
        {%{"action" => action, "address" => hop}, gateway} <- indexed,
        action in @gateways and hop == ip do
      {from, to} = if String.ends_with?(op, "-add"), do: {gateway, route}, else: {route, gateway}

      state =
        cond do
          String.replace_prefix(op, "route", "gateway") != action -> :incompatible
          from < to -> :ordered
          true -> :reversed
        end

      %{route: route, gateway: gateway, state: state, edge: {from, to}}
    end
  end

  def network(rows) do
    with {:ok, plan} <- plan(rows, false, []), do: {:ok, plan.network}
  end

  def plan(rows, policy?, names)
      when is_list(rows) and length(rows) in 1..8 and is_boolean(policy?) and
             is_list(names) and length(names) <= 3 do
    deps = dependencies(rows)

    with true <- Enum.all?(rows, &member?/1) and Enum.uniq(rows) == rows,
         false <- Enum.any?(deps, &(&1.state == :incompatible)),
         {:ok, services} <- service_order(names),
         true <- ProfileGroups.bundle?(services) do
      order(rows, deps, policy?, services)
    else
      {:error, _} = error -> error
      _ -> @invalid
    end
  end

  def plan(_, _, _), do: @invalid

  defp member?(%{"action" => action, "target" => target, "address" => address} = row),
    do: map_size(row) == 3 and action in @members and is_binary(target) and is_binary(address)

  defp member?(_), do: false

  defp service_order(names) do
    edges =
      for group <- ProfileGroups.batches(),
          [from, to] <- Enum.chunk_every(group, 2, 1, :discard),
          from in names and to in names,
          do: {from, to}

    DependencyGraph.sort(names, edges)
  end

  defp order(rows, deps, policy?, services) do
    indexes = Enum.to_list(0..(length(rows) - 1))

    edges = Enum.map(deps, & &1.edge)

    # The first non-network phase waits for every network member. Subsequent
    # phases run serially, ending in one XML publication on confirmation.
    tail =
      if(policy?, do: ["firewall"], else: []) ++
        Enum.map(services, &("service/" <> &1)) ++ ["publish"]

    barrier = for i <- indexes, do: {i, hd(tail)}
    chain = for [a, b] <- Enum.chunk_every(tail, 2, 1, :discard), do: {a, b}
    graph = edges ++ barrier ++ chain

    with {:ok, ordered} <- DependencyGraph.sort(indexes ++ tail, graph) do
      {network, _} = Enum.split(ordered, length(rows))
      ids = Map.new(Enum.with_index(network, 1), fn {i, pos} -> {i, "network/#{pos}"} end)
      id = fn key -> Map.get(ids, key, key) end

      steps =
        for node <- ordered do
          requires = for n <- ordered, {n, node} in graph, do: id.(n)
          %{"id" => id.(node), "requires" => requires}
        end

      {:ok, %{network: Enum.map(network, &Enum.at(rows, &1)), services: services, steps: steps}}
    end
  end
end
