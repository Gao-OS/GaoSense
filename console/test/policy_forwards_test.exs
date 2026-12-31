defmodule GaoSenseWeb.PolicyForwardsTest do
  use ExUnit.Case, async: true

  alias GaoSenseWeb.{PolicyForwards, PolicyTrace}

  setup do
    plan =
      Path.expand("../../test/freebsd/policy-alias.json", __DIR__)
      |> File.read!()
      |> JSON.decode!()
      |> put_in(["aliases", Access.at(4), "values"], ["9440:9444"])
      |> put_in(["aliases", Access.at(5), "values"], ["8440:8444"])
      |> put_in(["forwards", Access.at(0), "source"], "192.0.2.9")

    %{plan: plan, allow: Enum.at(plan["rules"], 2), rdr: hd(plan["forwards"])}
  end

  defp inspect_draft(plan) do
    assert :ok = GaoSense.FirewallPlan.validate_draft(plan)
    PolicyForwards.analyze(plan)
  end

  test "compare each translated port, honor quick order and merge only adjacent results", %{
    plan: plan,
    allow: allow
  } do
    deny = %{allow | "action" => "block", "port" => "8442"}
    public = %{deny | "port" => "public_tls"}
    accept = %{allow | "port" => "8440:8443"}

    assert [
             %{listen: {9440, 9441}, mapped: {8440, 8441}, status: "pass", prior: 2},
             %{listen: {9442, 9442}, mapped: {8442, 8442}, status: "block", prior: 1},
             %{listen: {9443, 9443}, mapped: {8443, 8443}, status: "pass", prior: 2},
             %{listen: {9444, 9444}, mapped: {8444, 8444}, status: :unmatched, prior: nil}
           ] = inspect_draft(%{plan | "rules" => [public, deny, accept]})

    assert [%{status: "pass", target: "192.168.1.2", prior: 0}] =
             inspect_draft(%{plan | "rules" => [allow, deny]})

    assert [%{status: :unmatched}] = inspect_draft(%{plan | "rules" => []})
  end

  test "earlier forwards take precedence only for their original listen ports and clients", %{
    plan: plan,
    rdr: rdr
  } do
    first = %{rdr | "port" => "9442:9443", "target_port" => "80:81"}

    assert [
             _,
             %{status: "pass"},
             %{index: 1, kind: "forwards", prior: 0, status: :shadowed, listen: {9442, 9443}},
             %{status: "pass"}
           ] =
             inspect_draft(%{plan | "forwards" => [first, rdr]})

    assert [_, _, %{kind: "forwards", status: :review}, _] =
             inspect_draft(%{plan | "forwards" => [first, %{rdr | "source" => "any"}]})

    for patch <- [%{"source" => "192.0.2.10"}, %{"interface" => "lan"}, %{"protocol" => "udp"}] do
      assert [_, %{status: "pass"}] =
               inspect_draft(%{plan | "forwards" => [Map.merge(first, patch), rdr]})
    end
  end

  test "never infer full coverage across partial source ports or opaque references", %{
    plan: plan,
    allow: allow,
    rdr: rdr
  } do
    clients = Map.put(rdr, "source_port", "5000:5050")
    plan = %{plan | "forwards" => [clients]}

    for patch <- [
          %{"source" => "wan"},
          %{"destination" => "lanip"},
          %{"source_port" => "5040:6000"}
        ] do
      first = Map.merge(%{allow | "action" => "block"}, patch)

      assert [%{status: :review, kind: "rules", prior: 0}] =
               inspect_draft(%{plan | "rules" => [first, allow]})
    end

    for patch <- [
          %{"source_port" => "5051:6000"},
          %{"destination" => "192.168.1.3"},
          %{"protocol" => "udp"},
          %{"interface" => "lan"},
          %{"family" => "inet6", "destination" => "any"}
        ] do
      first = Map.merge(%{allow | "action" => "block", "source" => "wan"}, patch)
      assert [%{status: "pass", prior: 1}] = inspect_draft(%{plan | "rules" => [first, allow]})
    end

    mixed = %{
      "name" => "Clients",
      "type" => "network",
      "values" => ["192.0.2.0/24", "2001:db8::/64"]
    }

    rule = Map.merge(allow, %{"source" => "Clients", "source_port" => "4999:5050"})

    assert [%{status: "pass"}] =
             inspect_draft(%{plan | "aliases" => [mixed | plan["aliases"]], "rules" => [rule]})
  end

  test "all 256 port pairs agree with the compiler expansion, including negative offsets", %{
    plan: plan,
    rdr: rdr,
    allow: allow
  } do
    forwards =
      for i <- 0..3 do
        listen = 9400 + i * 64
        %{rdr | "port" => "#{listen}:#{listen + 63}", "target_port" => "8000:8063"}
      end

    rules =
      for port <- 8000..8063 do
        action = if rem(port, 2) == 0, do: "pass", else: "block"
        %{allow | "port" => to_string(port), "action" => action}
      end

    full = %{plan | "rules" => rules, "forwards" => forwards}
    {:ok, bound} = GaoSense.FirewallPlan.bind(full)
    checks = inspect_draft(full)
    assert length(checks) == 256

    for {check, pair} <- Enum.zip(checks, bound["forwards"]) do
      port = String.to_integer(pair["port"])
      destination = String.to_integer(pair["target_port"])
      assert check.listen == {port, port}
      assert check.mapped == {destination, destination}
      assert check.prior == destination - 8000
      assert check.status == Enum.at(rules, check.prior)["action"]
    end
  end

  test "prefill leaves broad clients and multiple interface addresses to the operator", %{
    plan: plan,
    rdr: rdr
  } do
    plan = %{plan | "forwards" => [%{rdr | "source" => "any"}]}
    [row] = inspect_draft(plan)
    interfaces = [%{id: "wan", addresses: "198.51.100.1, 198.51.100.2"}]

    assert %{fields: %{"source" => "", "destination" => "", "port" => "9440"}, steps: nil} =
             PolicyTrace.from_forward(plan, interfaces, row)

    assert is_nil(PolicyTrace.from_forward(plan, [], row))
  end
end
