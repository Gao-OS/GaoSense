defmodule GaoSense.Configd.DependencyGraphTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{DependencyGraph, DeploymentOrder}

  @invalid {:error, :invalid_parameters}

  test "the earliest ready node wins after each edge is satisfied" do
    nodes = [:ra, :dns, :other, :link, :dhcp]
    edges = [link: :dns, dns: :dhcp, dhcp: :ra, link: :ra]
    assert {:ok, [:other, :link, :dns, :dhcp, :ra]} = DependencyGraph.sort(nodes, edges)

    assert {:ok, [false, nil, 1]} =
             DependencyGraph.sort([nil, false, 1], [{false, nil}, {false, nil}])

    assert {:ok, []} = DependencyGraph.sort([], [])
    bounded = Enum.to_list(1..64)
    assert {:ok, ^bounded} = DependencyGraph.sort(bounded, [])
  end

  test "cycles, unknown edges and invalid input never yield partial plans" do
    assert {:error, :dependency_cycle} = DependencyGraph.sort([1, 2, 3], [{1, 2}, {2, 1}])
    assert {:error, :dependency_cycle} = DependencyGraph.sort([:a], a: :a)
    assert @invalid = DependencyGraph.sort([1, 1], [])
    assert @invalid = DependencyGraph.sort([1], [{1, 2}])
    assert @invalid = DependencyGraph.sort([1], [{2, 1}])
    assert @invalid = DependencyGraph.sort([1], [[1, 1]])
    assert @invalid = DependencyGraph.sort(Enum.to_list(1..65), [])
    assert @invalid = DependencyGraph.sort([1], List.duplicate({1, 1}, 4097))
  end

  @gateway %{"action" => "gateway-add", "target" => "GS_LAN", "address" => "192.0.2.2"}
  @route %{"action" => "route-add", "target" => "203.0.113.0/24", "address" => "192.0.2.2"}
  @gateway6 %{"action" => "gateway6-delete", "target" => "GS_V6", "address" => "2001:db8::2"}
  @route6 %{
    "action" => "route6-delete",
    "target" => "2001:db8:1::/64",
    "address" => "2001:db8::2"
  }

  test "dual-stack additions and deletions have stable canonical IDs and prerequisites" do
    rows = [@route, @gateway6, @gateway, @route6]
    assert {:ok, plan} = DeploymentOrder.plan(rows, false, ~w(kea unbound))
    assert plan.network == [@gateway, @route, @route6, @gateway6]
    assert plan.services == ~w(unbound kea)

    assert plan.steps == [
             %{"id" => "network/1", "requires" => []},
             %{"id" => "network/2", "requires" => ["network/1"]},
             %{"id" => "network/3", "requires" => []},
             %{"id" => "network/4", "requires" => ["network/3"]},
             %{
               "id" => "service/unbound",
               "requires" => ~w(network/1 network/2 network/3 network/4)
             },
             %{"id" => "service/kea", "requires" => ["service/unbound"]},
             %{"id" => "publish", "requires" => ["service/kea"]}
           ]

    assert {:ok, ^plan} = DeploymentOrder.plan(plan.network, false, plan.services)
  end

  test "only supported operations, directions and service combinations can be scheduled" do
    for names <- [~w(unbound kea6), ~w(kea dnsmasq), ~w(kea kea), ~w(radvd kea), ~w(unknown), nil] do
      assert @invalid = DeploymentOrder.plan([@gateway], true, names)
    end

    assert @invalid = DeploymentOrder.network([%{@gateway | "action" => "route-reload"}])

    assert @invalid =
             DeploymentOrder.network([@route, %{@gateway | "action" => "gateway-delete"}])

    assert @invalid =
             DeploymentOrder.network([@route6, %{@gateway6 | "action" => "gateway6-add"}])

    assert @invalid = DeploymentOrder.network([])
    assert @invalid = DeploymentOrder.network([@gateway, @gateway])
    assert @invalid = DeploymentOrder.network([Map.put(@route, "requires", [])])
    assert @invalid = DeploymentOrder.network(List.duplicate(@route, 9))
  end
end
