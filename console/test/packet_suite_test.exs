defmodule GaoSenseWeb.PacketSuiteTest do
  use ExUnit.Case, async: true

  alias GaoSenseWeb.{PacketSuite, PolicyTrace}

  @nics [
    %{id: "wan", addresses: "198.51.100.1, 2001:db8::1"},
    %{id: "lan", addresses: "192.168.1.1, 2001:db8:1::1"}
  ]
  @wan %{
    "ingress" => "wan",
    "egress" => "lan",
    "protocol" => "tcp",
    "source" => "192.0.2.9",
    "source_port" => "50500",
    "destination" => "198.51.100.1",
    "port" => "9443"
  }
  @lan %{
    "ingress" => "lan",
    "egress" => "wan",
    "protocol" => "tcp",
    "source" => "192.168.1.2",
    "source_port" => "50600",
    "destination" => "192.0.2.9",
    "port" => "8080"
  }
  @deny %{@lan | "destination" => "192.168.1.1", "port" => "443"}

  setup do
    plan =
      Path.expand("../../test/freebsd/policy-alias.json", __DIR__)
      |> File.read!()
      |> JSON.decode!()

    %{plan: plan}
  end

  defp trace(plan, fields, interfaces \\ @nics) do
    PolicyTrace.new(plan, interfaces, false)
    |> PolicyTrace.input(fields, "packet-test", plan, interfaces)
  end

  test "capture and replay the VNET redirect, NAT, block and unmatched packets", %{plan: plan} do
    suite =
      Enum.reduce([@wan, @lan, @deny, %{@wan | "protocol" => "udp"}], %PacketSuite{}, fn fields,
                                                                                         suite ->
        PacketSuite.capture(suite, trace(plan, fields), plan, @nics)
      end)

    assert suite.results == [[], [], [], []]

    assert [
             %{
               "expect" => %{
                 "forward" => %{"port" => 8443, "target" => "192.168.1.2"},
                 "filter" => "pass",
                 "nat" => "none"
               }
             },
             %{"expect" => %{"nat" => %{"port_mode" => "auto", "target" => "192.0.2.1"}}},
             %{"expect" => %{"filter" => "block"}},
             %{"expect" => %{"filter" => "none"}}
           ] = suite.cases

    refute inspect(suite) =~ "192.168"

    assert PacketSuite.load(%PacketSuite{}, Jason.encode!(suite.cases, pretty: true), plan, @nics) ==
             suite

    assert PacketSuite.capture(suite, trace(plan, @wan), plan, @nics).error =~ "already"

    reordered = Map.update!(plan, "rules", &Enum.reverse/1)
    assert PacketSuite.run(suite, reordered, @nics) == suite

    changed =
      plan
      |> put_in(["aliases", Access.at(5), "values"], ["8444"])
      |> put_in(["nat", Access.at(0), "port_mode"], "static")
      |> put_in(["rules", Access.at(0), "action"], "pass")

    assert [
             [
               %{
                 stage: "forward",
                 expected: %{"port" => 8443},
                 actual: %{"port" => 8444},
                 step: %{index: 0}
               }
             ],
             [%{stage: "nat", actual: %{"port_mode" => "static"}}],
             [%{stage: "filter", actual: "pass"}],
             []
           ] = PacketSuite.run(suite, changed, @nics).results
  end

  test "an unresolved stage fails only its case and cannot become a new expectation", %{
    plan: plan
  } do
    nics = [%{hd(@nics) | addresses: "No addresses"}, List.last(@nics)]
    unknown = trace(plan, @wan, nics)
    assert PacketSuite.capture(%PacketSuite{}, unknown, plan, nics).error =~ "uncertain"

    tests = [
      Map.put(@wan, "expect", %{"filter" => "none"}),
      Map.put(@deny, "expect", %{"filter" => "block"})
    ]

    result = PacketSuite.load(%PacketSuite{}, JSON.encode!(tests), plan, nics)

    assert [[%{stage: "forward", actual: "unknown"}, %{stage: "filter", actual: "skipped"}], []] =
             result.results

    assert PacketSuite.run(result, plan, [hd(@nics)]).error =~ "draft"
  end

  test "IPv6 ICMP omits both stale form ports when saved", %{plan: plan} do
    rule = %{
      "family" => "inet6",
      "interface" => "wan",
      "protocol" => "ipv6-icmp",
      "source" => "any",
      "destination" => "wanip",
      "port" => "any",
      "action" => "pass"
    }

    plan = Map.put(plan, "rules", [rule])

    icmp = %{
      @wan
      | "protocol" => "icmp",
        "source" => "2001:db8::7",
        "destination" => "2001:db8::1"
    }

    suite = PacketSuite.capture(%PacketSuite{}, trace(plan, icmp), plan, @nics)
    assert suite.results == [[]]
    refute Map.has_key?(hd(suite.cases), "port")
    refute Map.has_key?(hd(suite.cases), "source_port")
    assert PacketSuite.load(%PacketSuite{}, JSON.encode!(suite.cases), plan, @nics) == suite
  end

  test "strict bounded imports are atomic, retain existing cases and discard stale results", %{
    plan: plan
  } do
    sample = Map.put(@wan, "expect", %{"filter" => "pass"})
    original = PacketSuite.load(%PacketSuite{}, JSON.encode!([sample]), plan, @nics)
    assert original.results == [[]]

    for input <- [
          String.duplicate(" ", 16_385),
          nil,
          %{},
          <<255>>,
          "{}",
          "[]",
          "[null]",
          JSON.encode!(List.duplicate(sample, 17)),
          String.replace(
            JSON.encode!([sample]),
            ~s("filter":"pass"),
            ~s("filter":"pass","filter":"block")
          )
        ] do
      failed = PacketSuite.load(original, input, plan, @nics)
      assert failed.cases == original.cases
      assert is_nil(failed.results)
      assert failed.error
    end

    for bad <- [
          %{"ingress" => "igb0"},
          %{"source" => "user.example"},
          %{"port" => "0"},
          %{"egress" => false},
          %{"plan" => plan},
          %{"protocol" => "icmp"},
          %{"expect" => nil},
          %{"expect" => %{"filter" => "unknown"}},
          %{"expect" => %{"filter" => "block", "nat" => "none"}},
          %{"expect" => %{"filter" => "pass", "extra" => "unexpected"}},
          %{"expect" => %{"filter" => "pass", "forward" => %{"target" => "::1", "port" => 443}}},
          %{
            "expect" => %{
              "filter" => "pass",
              "nat" => %{"target" => "192.0.2.3", "port_mode" => "bad"}
            }
          }
        ] do
      input = JSON.encode!([sample, Map.merge(sample, bad)])
      failed = PacketSuite.load(original, input, plan, @nics)
      assert failed.error =~ "Test 2"
      assert failed.cases == original.cases
      assert is_nil(failed.results)
    end

    full = for i <- 1..16, do: %{sample | "source_port" => Integer.to_string(i)}
    suite = PacketSuite.load(original, JSON.encode!(full), plan, @nics)
    assert suite.results == List.duplicate([], 16)
    assert PacketSuite.capture(suite, trace(plan, @deny), plan, @nics).error =~ "Remove"

    for invalid <- ["-1", "16", "1a", [], nil],
        do: assert(PacketSuite.remove(suite, invalid) == suite)

    assert PacketSuite.remove(suite, "0").cases == tl(full)
  end
end
