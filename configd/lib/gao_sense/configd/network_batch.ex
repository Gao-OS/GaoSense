defmodule GaoSense.Configd.NetworkBatch do
  @moduledoc """
  Ordered network changes for one XML compare-and-swap. Gateways name
  directly connected next hops. Link pairs, IP aliases, VLANs and routes
  change kernel state. An explicit gateway addition precedes dependent route
  additions, and the last dependent route is removed before its gateway.

  The caller persists the attempted prefix before each action. On failure
  the caller can then compensate that prefix without touching later targets.
  """

  alias GaoSense.Configd.{DeploymentOrder, NetworkAdapter, NetworkXML}
  alias NetworkAdapter.IPv6
  import Kernel, except: [apply: 2, apply: 3]

  @max 8
  @vlans ~w(vlan-add vlan-delete)
  @routes ~w(route-add route-delete route6-add route6-delete)
  @gateways ~w(gateway-add gateway-delete gateway6-add gateway6-delete)
  @links ~w(bridge-add bridge-delete lagg-add lagg-delete)
  @vips ~w(vip-add vip-delete)
  @invalid {:error, :invalid_parameters}

  def prepare(adapter, inputs, xml) do
    with :ok <- check(inputs, &NetworkAdapter.valid_member?/1),
         {:ok, ordered} <- DeploymentOrder.network(inputs),
         {:ok, ops} <- capture(bind(adapter, ordered), ordered),
         {:ok, next} <- edit(xml, ops) do
      {:ok, ops, next}
    end
  end

  defp capture(device, inputs) do
    Enum.reduce_while(inputs, {:ok, []}, fn input, {:ok, members} ->
      with {:ok, op} <- prepare_member(device, input),
           true <- Map.take(op, ~w(action target address)) == input do
        {:cont, {:ok, members ++ [op]}}
      else
        {:error, _} = error -> {:halt, error}
        _ -> {:halt, @invalid}
      end
    end)
  end

  defp prepare_member(_, %{"action" => action} = input) when action in @gateways,
    do: {:ok, input}

  defp prepare_member(device, input),
    do: device.prepare.([input["action"], input["target"], input["address"]])

  def edit(xml, ops) do
    with :ok <- validate(ops), do: NetworkXML.edit_batch(xml, ops)
  end

  # Journal progress counts positions in the approved plan. Never sort a
  # persisted array on recovery, even when only the prefix was attempted.
  def validate(ops) do
    with :ok <- check(ops, &valid_op?/1),
         true <- Enum.all?(DeploymentOrder.dependencies(ops), &(&1.state == :ordered)) do
      :ok
    else
      _ -> @invalid
    end
  end

  defp valid_op?(%{"action" => action} = op)
       when action in @vlans or action in @routes or
              action in @links or action in @vips,
       do: NetworkAdapter.validate(op) == :ok

  defp valid_op?(op), do: NetworkAdapter.valid_gateway?(op)

  defp check(ops, valid?) when is_list(ops) and length(ops) in 1..@max do
    if Enum.all?(ops, valid?) and distinct?(ops), do: :ok, else: @invalid
  end

  defp check(_, _), do: @invalid

  # VLAN names are derived from the tag alone. A prefix cannot be reused
  # or overlap another member, even when the operations have opposite signs.
  defp distinct?(ops) do
    tags = for op <- ops, op["action"] in @vlans, do: op["address"]
    gateways = for op <- ops, op["action"] in @gateways, do: op

    prefixes =
      for op <- ops,
          op["action"] in ~w(route-add route-delete),
          do: NetworkAdapter.network(op["target"])

    prefixes6 =
      for op <- ops, op["action"] in ~w(route6-add route6-delete), do: IPv6.network(op["target"])

    links = for op <- ops, op["action"] in @links, do: op
    ports = Enum.flat_map(links, &String.split(&1["address"], ","))
    vips = for op <- ops, op["action"] in @vips, do: op
    aliases = Enum.map(vips, &String.trim_trailing(&1["address"], "/32"))
    hops = for op <- ops, op["action"] in @gateways or op["action"] in @routes, do: op["address"]
    parents = for op <- ops, op["action"] in @vlans or op["action"] in @vips, do: op["target"]

    unique?(ports) and Enum.all?(ports, &(&1 not in parents)) and
      unique?(Enum.map(links, & &1["target"])) and unique?(Enum.map(vips, & &1["target"])) and
      unique?(aliases) and Enum.all?(aliases, &(&1 not in hops)) and
      unique?(tags) and unique?(Enum.map(gateways, & &1["target"])) and
      unique?(Enum.map(gateways, & &1["address"])) and
      disjoint?(prefixes) and disjoint?(prefixes6)
  end

  defp disjoint?(prefixes) do
    prefixes
    |> Enum.sort()
    |> Enum.chunk_every(2, 1, :discard)
    |> Enum.all?(fn [{_, last, _, _}, {first, _, _, _}] -> last < first end)
  end

  defp unique?(values), do: Enum.uniq(values) == values

  # The real adapter uses one set of managed route prefixes for all
  # observations, including during recovery of a shorter prefix.
  defp bind(NetworkAdapter, ops), do: NetworkAdapter.for_batch(ops)

  defp bind(adapter, _) when is_atom(adapter) do
    %{
      prepare: &adapter.prepare/1,
      state: &adapter.state/1,
      apply: &adapter.apply/1,
      rollback: &adapter.rollback/1
    }
  end

  defp bind(adapter, _), do: adapter

  defp runtime(ops), do: Enum.reject(ops, &(&1["action"] in @gateways))

  def state(adapter, ops) do
    with :ok <- validate(ops) do
      device = bind(adapter, ops)

      case ops |> runtime() |> Enum.map(device.state) |> Enum.uniq() do
        [] -> :after
        [:after] -> :after
        [:before] -> :before
        _ -> :drift
      end
    else
      _ -> :drift
    end
  end

  def apply(adapter, ops, before_each \\ fn _ -> :ok end) do
    with :ok <- validate(ops),
         device = bind(adapter, ops),
         true <- Enum.all?(runtime(ops), &(device.state.(&1) == :before)),
         :ok <- activate(device, ops, before_each),
         :after <- state(device, ops) do
      :ok
    else
      {:error, _} = error -> error
      _ -> {:error, :drift}
    end
  end

  defp activate(device, ops, before_each) do
    ops
    |> Enum.with_index(1)
    |> Enum.reduce_while(:ok, fn {op, index}, :ok ->
      # An earlier operation may have taken time. Never mark a later
      # target as attempted when another writer has already changed it.
      with :ok <- unchanged(device, op),
           :ok <- before_each.(index),
           :ok <- activate_member(device, op) do
        {:cont, :ok}
      else
        error -> {:halt, error}
      end
    end)
  end

  defp unchanged(_, %{"action" => action}) when action in @gateways, do: :ok

  defp unchanged(device, op) do
    if device.state.(op) == :before, do: :ok, else: {:error, :drift}
  end

  defp activate_member(_, %{"action" => action}) when action in @gateways, do: :ok

  defp activate_member(device, op) do
    with :ok <- device.apply.(op),
         :after <- device.state.(op) do
      :ok
    else
      {:error, _} = error -> error
      _ -> {:error, :unconfirmed}
    end
  end

  def rollback(adapter, ops) when is_list(ops), do: rollback(adapter, ops, length(ops))
  def rollback(_, _), do: @invalid

  def rollback(adapter, ops, count)
      when is_list(ops) and is_integer(count) and count >= 0 and count <= length(ops) do
    with :ok <- validate(ops) do
      device = bind(adapter, ops)
      undo = ops |> Enum.take(count) |> runtime() |> Enum.reverse()

      # Continue compensating independent targets after a conflict. A
      # reported partial write (e.g. VLAN rename) is resolved by the adapter.
      restored = Enum.map(undo, &restore(device, &1))
      if Enum.all?(restored), do: :ok, else: {:error, :unconfirmed}
    end
  end

  def rollback(_, _, _), do: @invalid

  defp restore(device, op) do
    device.rollback.(op) == :ok and device.state.(op) == :before
  catch
    _, _ -> false
  end
end
