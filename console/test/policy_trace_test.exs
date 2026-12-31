defmodule GaoSenseWeb.PolicyTraceTest do
  use ExUnit.Case, async: true

  alias GaoSenseWeb.PolicyTrace

  @nics [
    %{id: "wan", addresses: "198.51.100.1, 2001:db8::1"},
    %{id: "lan", addresses: "192.168.1.1, 2001:db8:1::1"}
  ]
  @flow %{
    "ingress" => "wan",
    "egress" => "lan",
    "protocol" => "tcp",
    "source" => "192.0.2.9",
    "source_port" => "50500",
    "destination" => "198.51.100.1",
    "port" => "9443"
  }

  setup do
    plan =
      Path.expand("../../test/freebsd/policy-alias.json", __DIR__)
      |> File.read!()
      |> String.replace(~s("9443"), ~s("9442:9444"))
      |> String.replace(~s("8443"), ~s("8442:8444"))
      |> JSON.decode!()

    %{plan: plan}
  end

  defp check(plan, fields, interfaces \\ @nics) do
    PolicyTrace.new(plan, interfaces, false)
    |> PolicyTrace.input(fields, "packet-test", plan, interfaces)
  end

  test "the VNET draft redirects only WAN addresses and uses the translated destination and port in the filter",
       %{plan: plan} do
    for n <- 9442..9444 do
      assert %{
               steps: [
                 %{status: :redirect, index: 0, text: text},
                 %{status: "pass", index: 2},
                 %{status: :none}
               ]
             } =
               check(plan, %{@flow | "port" => to_string(n)})

      assert text =~ "192.168.1.2:#{n - 1000}"
    end

    for fields <- [
          %{@flow | "port" => "9445"},
          %{@flow | "protocol" => "udp"},
          %{@flow | "destination" => "198.51.100.2"},
          %{@flow | "ingress" => "lan"}
        ] do
      assert %{steps: [%{status: :none}, %{status: :none}, %{status: :skipped}]} =
               check(plan, fields)
    end

    assert %{steps: [%{status: :redirect}, %{status: :none}, %{status: :skipped}]} =
             check(plan, %{@flow | "source" => "192.0.2.10"})
  end

  test "ordered filters block before matching pass, distinct from an unmatched draft", %{
    plan: plan
  } do
    deny = %{Enum.at(plan["rules"], 2) | "action" => "block", "source" => "192.0.2.0/24"}
    plan = Map.update!(plan, "rules", &[deny | &1])
    assert %{steps: [_, %{status: "block", index: 0}, %{status: :skipped}]} = check(plan, @flow)
  end

  test "source aliases, egress, ports, and translation modes constrain outbound NAT", %{
    plan: plan
  } do
    plan =
      Map.update!(
        plan,
        "aliases",
        &[%{"type" => "port", "name" => "Ephemeral", "values" => ["50500:50503", "51200"]} | &1]
      )

    rule = %{
      "interface" => "wan",
      "protocol" => "tcp",
      "source" => "inside",
      "destination" => "192.0.2.9",
      "port" => "8080",
      "source_port" => "Ephemeral",
      "target" => "wanip",
      "port_mode" => "static"
    }

    plan = Map.update!(plan, "nat", &[rule | &1])

    flow = %{
      @flow
      | "ingress" => "lan",
        "egress" => "wan",
        "source" => "192.168.1.5",
        "destination" => "192.0.2.9",
        "port" => "8080"
    }

    assert %{steps: [_, %{status: "pass", index: 1}, %{index: 0, status: :translate, text: text}]} =
             check(plan, flow)

    assert text =~ "198.51.100.1"
    assert text =~ "Keep source port 50500"

    assert %{steps: [_, _, %{index: 1, status: :translate, text: auto}]} =
             check(plan, %{flow | "source_port" => "50504"})

    assert auto =~ "192.0.2.1"
    assert auto =~ "PF chooses"
    assert %{steps: [_, _, %{status: :none}]} = check(plan, %{flow | "egress" => "lan"})
    assert %{steps: [_, _, %{status: :skipped}]} = check(plan, %{flow | "egress" => ""})
    ambiguous = [%{id: "wan", addresses: "198.51.100.1, 198.51.100.2"}, List.last(@nics)]
    assert %{steps: [_, _, %{index: 0, status: :unknown}]} = check(plan, flow, ambiguous)
  end

  test "an ambiguous earlier row stops evaluation unless another endpoint excludes it", %{
    plan: plan
  } do
    first = %{Enum.at(plan["rules"], 2) | "action" => "block", "source" => "wan"}
    uncertain = Map.update!(plan, "rules", &[first | &1])

    assert %{steps: [_, %{status: :unknown, index: 0}, %{status: :skipped}]} =
             check(uncertain, @flow)

    other = Map.update!(plan, "rules", &[%{first | "destination" => "192.168.1.99"} | &1])
    assert %{steps: [_, %{status: "pass", index: 3}, _]} = check(other, @flow)

    for addresses <- ["No addresses", "198.51.100.1, malformed", "2001:db8::1"] do
      unavailable = [%{id: "wan", addresses: addresses}, List.last(@nics)]

      assert %{steps: [%{status: :unknown, index: 0}, %{status: :skipped}, %{status: :skipped}]} =
               check(plan, @flow, unavailable)
    end
  end

  test "IPv6 filters project mixed aliases, include link local traffic and skip IPv4 translations",
       %{plan: plan} do
    rule = %{
      "family" => "inet6",
      "interface" => "wan",
      "protocol" => "ipv6-icmp",
      "source" => "inside",
      "destination" => "wanip",
      "port" => "any",
      "action" => "pass"
    }

    plan =
      plan
      |> update_in(["aliases", Access.at(0), "values"], &["2001:db8:1::/64" | &1])
      |> Map.put("rules", [rule])

    packet =
      @flow
      |> Map.drop(~w(port source_port))
      |> Map.merge(%{
        "protocol" => "icmp",
        "source" => "2001:db8:1::99",
        "destination" => "2001:db8::1"
      })

    assert %{steps: [%{status: :none}, %{status: "pass"}, %{status: :none}]} = check(plan, packet)

    assert %{steps: [_, %{status: :none}, _]} =
             check(plan, %{packet | "source" => "2001:db8:2::99"})

    link = Map.put(plan, "rules", [%{rule | "source" => "lan"}])
    assert %{steps: [_, %{status: "pass"}, _]} = check(link, %{packet | "source" => "fe80::1"})
    assert %{steps: [_, %{status: :unknown}, _]} = check(link, %{packet | "source" => "fec0::1"})
  end

  test "malformed input, missing fields and unknown interfaces never produce a verdict", %{
    plan: plan
  } do
    for invalid <- [
          %{"source" => "host.example"},
          %{"destination" => "198.51.100.1/24"},
          %{"source" => "::1"},
          %{"destination" => ["198.51.100.1"]},
          %{"ingress" => "igb0"},
          %{"egress" => "opt42"},
          %{"port" => "9443:9444"},
          %{"source_port" => "0"},
          %{"port" => "65536"},
          %{"protocol" => "any"},
          %{"extra" => "bogus"},
          %{"source" => String.duplicate("0", 1024)}
        ] do
      assert %{steps: nil, error: e} = check(plan, Map.merge(@flow, invalid))
      assert is_binary(e)
    end

    for key <- Map.keys(@flow) do
      assert %{steps: nil, error: e} = check(plan, Map.delete(@flow, key))
      assert is_binary(e)
    end

    assert %{steps: nil, error: error} = check(plan, @flow, [hd(@nics)])
    assert is_binary(error)
  end
end
