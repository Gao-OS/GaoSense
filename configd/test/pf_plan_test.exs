defmodule GaoSense.Configd.PFPlanTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{PFPlan, PFPreviewCLI}
  alias GaoSense.FirewallPlan
  import PFPreviewCLI, only: [digest: 1]

  @xml """
  <opnsense>
    <system><secret>not exported</secret></system>
    <interfaces>
      <lan><enable>1</enable><if>igb2</if><ipaddr>192.168.1.1</ipaddr></lan>
      <wan><enable/><if>igb3</if><ipaddr>dhcp</ipaddr></wan>
    </interfaces>
  </opnsense>
  """
  @external_resource Path.expand("../../test/freebsd/policy.json", __DIR__)
  @data File.read!(@external_resource)
  @plan JSON.decode!(@data)

  @alias_fixture Path.expand("../../test/freebsd/policy-alias.json", __DIR__)
  @external_resource @alias_fixture
  @aliases File.read!(@alias_fixture)
  @translated JSON.decode!(@aliases)

  test "translation aliases round-trip and any affected filter and rdr rebuild together" do
    assert {:ok, %{content: pf}} = PFPreviewCLI.build(@xml, @aliases)
    assert {:ok, %{policy: @translated}} = PFPreviewCLI.editable(@xml, pf)
    assert pf =~ "nat on igb3 inet from 192.168.1.0/24 to any -> 192.0.2.1 port 1024:65535"

    assert pf =~
             "rdr on igb3 inet proto tcp from any to (igb3) port 9443 -> 192.168.1.2 port 8443"

    assert pf =~ "pass in quick on igb2 inet proto icmp from 192.168.1.0/24 to (igb2)"

    assert {:ok, %{content: updated}} =
             PFPreviewCLI.build(@xml, String.replace(@aliases, "8443", "8444"))

    assert updated =~ "port 9443 -> 192.168.1.2 port 8444"
    assert updated =~ "from 192.0.2.9 to 192.168.1.2 port 8444"
    refute updated =~ "port 8443"
    assert {:error, :stale_preview} = PFPreviewCLI.verify_candidate(@xml, updated, digest(pf))
  end

  test "no implicit group selection or cross-family translation" do
    for {index, values, reason} <- [
          {2, ["192.168.1.2", "192.168.1.3"], :invalid_forward},
          {2, ["192.168.1.2", "2001:db8::1"], :invalid_forward},
          {3, ["2001:db8::1"], :invalid_nat},
          {3, ["192.0.2.1", "192.0.2.2"], :invalid_nat},
          {4, ["443", "9443"], :invalid_forward},
          {5, ["80", "8443"], :invalid_forward}
        ] do
      plan = put_in(@translated, ["aliases", Access.at(index), "values"], values)
      assert {:error, ^reason} = PFPlan.compile(@xml, JSON.encode!(plan))
    end

    for {collection, field, value} <- [
          {"nat", "target", "inside"},
          {"forwards", "port", "client"},
          {"forwards", "target", "mgmt"}
        ] do
      plan = put_in(@translated, [collection, Access.at(0), field], value)
      assert {:error, _} = FirewallPlan.validate(plan)
    end
  end

  test "ICMP filters are family-specific and cannot take ports" do
    rule = %{
      "action" => "block",
      "interface" => "wan",
      "family" => "inet6",
      "protocol" => "ipv6-icmp",
      "source" => "any",
      "destination" => "any",
      "port" => "any"
    }

    plan = %{@plan | "rules" => [rule]}
    assert {:ok, %{content: pf}} = PFPlan.compile(@xml, JSON.encode!(plan))
    assert pf =~ "inet6 proto ipv6-icmp from any to any"

    for {field, value} <- [
          {"family", "inet"},
          {"protocol", "icmp"},
          {"port", "mgmt"},
          {"port", "443"}
        ] do
      assert {:error, :invalid_rule} =
               FirewallPlan.validate(%{plan | "rules" => [Map.put(rule, field, value)]})
    end
  end

  test "editable checkpoints round-trip aliases, filter rules and both NAT forms" do
    assert {:ok, %{content: bytes}} = PFPreviewCLI.build(@xml, @data)
    assert {:ok, %{policy: @plan, sha256: sha}} = PFPreviewCLI.editable(@xml, bytes)
    assert sha == digest(bytes)
    assert {:error, :stale_preview} = PFPreviewCLI.editable(@xml, bytes <> "pass all\n")
    assert {:error, :no_snapshot} = PFPreviewCLI.editable(@xml, "# Empty GaoSense anchor\n")
  end

  test "the same operator transfer used by VNET resolves devices from the appliance" do
    assert :ok = FirewallPlan.validate(@plan)

    assert {:ok, %{rules: 3, aliases: 3, nat: 1, forwards: 1, content: pf}} =
             PFPlan.compile(@xml, @data)

    assert pf =~ "nat on igb3 inet from 192.168.1.0/24 to any -> (igb3:0)"

    assert pf =~
             "rdr on igb3 inet proto tcp from any to (igb3) port 9443 -> 192.168.1.2 port 8443"

    assert pf =~ "block drop in quick on igb2 inet proto tcp from 192.168.1.2 to (igb2) port 443"
    assert pf =~ "pass in quick on igb3 inet proto tcp from 192.0.2.9 to 192.168.1.2 port 8443"
    refute pf =~ "not exported"

    assert {:error, :invalid_interface} =
             PFPlan.compile(String.replace(@xml, "<enable/>", ""), @data)
  end

  @tag :tmp_dir
  test "approval binds the exact XML and requires a byte-identical rebuild", %{tmp_dir: dir} do
    assert {:ok, %{sha256: sha}} = PFPreviewCLI.publish(@xml, dir, fn _ -> :ok end, @data)
    body = File.read!(Path.join(dir, "filter.preview"))
    assert sha == digest(body)
    refute body =~ "not exported"
    assert {:ok, ^body} = PFPreviewCLI.verify_candidate(@xml, body, sha)
    assert {:error, :stale_preview} = PFPreviewCLI.verify_candidate(@xml <> "\n", body, sha)

    assert :ok = PFPreviewCLI.revalidate(@xml <> "\n", body)

    assert {:error, :stale_preview} =
             PFPreviewCLI.revalidate(String.replace(@xml, "igb2", "igb9"), body)

    for invalid <- [
          body <> "pass all\n",
          String.replace(body, "igb2", "igb7"),
          String.replace(body, "# plan ", "# plan !", global: false)
        ] do
      assert {:error, :stale_preview} =
               PFPreviewCLI.verify_candidate(@xml, invalid, digest(invalid))
    end

    assert {:error, :invalid_plan} = PFPreviewCLI.publish(@xml, dir, fn _ -> :ok end, "[]")
    assert File.read!(Path.join(dir, "filter.preview")) == body
  end

  test "reject duplicate JSON fields, ambiguous plans, unknown keys and excessive sizes" do
    for bad <- [
          ~s({"version":1,"version":1,"aliases":[],"rules":[],"nat":[],"forwards":[]}),
          String.replace(
            @data,
            ~s("interface": "lan"),
            ~s("interface": "wan","interface": "lan")
          ),
          @data <> "[]",
          String.duplicate(" ", 65_537),
          "{",
          "false",
          ~s({"version":2}),
          JSON.encode!(Map.put(@plan, "extra", "not allowed"))
        ] do
      assert {:error, :invalid_plan} = PFPlan.compile(@xml, bad)
    end

    assert {:error, :too_large} =
             FirewallPlan.validate(%{@plan | "rules" => List.duplicate(hd(@plan["rules"]), 65)})

    assert {:error, :invalid_rule} = FirewallPlan.validate(%{@plan | "rules" => []})
  end

  test "portable operands are typed, bounded and canonical" do
    for {kind, key, invalid, reason} <- [
          {"aliases", "name", ["__hidden", "wan", "wanip", "any", "a\nb"], :invalid_alias},
          {"aliases", "values", [[], ["192.0.2.1/24"], ["192.0.2.0/24", "192.0.2.0/24"]],
           :invalid_alias},
          {"rules", "port", ["0", "01", "65536", "inside", "5:1", "1:1", "1-5", "0:2", "1:65536"],
           :invalid_rule},
          {"rules", "protocol", ["any", "sctp"], :invalid_rule},
          {"rules", "source", ["not_found", "mgmt", "::1", "wan\n"], :invalid_rule},
          {"nat", "target", ["wan", "lanip", "igb0", "0.0.0.0/0"], :invalid_nat},
          {"forwards", "target_port", ["any", "70000", "inside"], :invalid_forward}
        ],
        value <- invalid do
      plan = put_in(@plan, [kind, Access.at(0), key], value)
      assert {:error, ^reason} = FirewallPlan.validate(plan)
    end
  end

  test "typed port spans survive review, alias refresh, SNAT and scalar redirect expansion" do
    plan =
      @translated
      |> put_in(["aliases", Access.at(4), "values"], ["9443:9445"])
      |> put_in(["aliases", Access.at(5), "values"], ["8443:8445"])
      |> update_in(
        ["aliases"],
        &(&1 ++ [%{"name" => "Clients", "type" => "port", "values" => ["4000:4010", "5000"]}])
      )
      |> update_in(["rules", Access.at(2)], &Map.put(&1, "source_port", "Clients"))
      |> update_in(
        ["nat", Access.at(0)],
        &Map.merge(&1, %{
          "protocol" => "udp",
          "source_port" => "Clients",
          "port" => "53",
          "port_mode" => "static"
        })
      )
      |> update_in(["forwards", Access.at(0)], &Map.put(&1, "source_port", "Clients"))

    assert {:ok, %{content: pf}} = PFPreviewCLI.build(@xml, JSON.encode!(plan))
    assert {:ok, %{policy: ^plan}} = PFPreviewCLI.editable(@xml, pf)

    assert pf =~
             "nat on igb3 inet proto udp from 192.168.1.0/24 port { 4000:4010 5000 } to any port 53 -> 192.0.2.1 static-port"

    assert pf =~
             "pass in quick on igb3 inet proto tcp from 192.0.2.9 port { 4000:4010 5000 } to 192.168.1.2 port 8443:8445"

    lines = Enum.filter(String.split(pf, "\n"), &String.starts_with?(&1, "rdr "))

    assert lines ==
             (for i <- 0..2 do
                "rdr on igb3 inet proto tcp from any port { 4000:4010 5000 } to (igb3) port #{9443 + i} -> 192.168.1.2 port #{8443 + i}"
              end)

    [filters, outbound, forward] = GaoSense.AliasCatalog.usages(plan, "Clients")

    assert Enum.map([filters, outbound, forward], & &1.fields) ==
             List.duplicate(["source_port"], 3)

    assert {:error, :invalid_forward} =
             GaoSense.AliasCatalog.replace(
               plan,
               put_in(plan["aliases"], [Access.at(4), "values"], ["9443:9444"])
             )
  end

  test "a range must be canonical, disjoint and single-valued for a mapping" do
    for bad <- [
          ["1:4", "4"],
          ["5:7", "1:6"],
          ["03:07"],
          ["1:65536"],
          ["5:3"],
          ["80:80"],
          ["80-90"],
          ["80:81:82"],
          ["80:81\n"],
          [nil],
          ["any"]
        ] do
      assert {:error, :invalid_alias} =
               FirewallPlan.validate(
                 put_in(@translated, ["aliases", Access.at(4), "values"], bad)
               )
    end

    for {section, key, bad, error} <- [
          {"rules", "source_port", "inside", :invalid_rule},
          {"rules", "source_port", "1:2\n", :invalid_rule},
          {"nat", "source_port", "100", :invalid_nat},
          {"nat", "protocol", "icmp", :invalid_nat},
          {"nat", "port", "mgmt", :invalid_nat},
          {"nat", "port_mode", "static-port", :invalid_nat},
          {"forwards", "port", "80:81", :invalid_forward},
          {"forwards", "source_port", "0", :invalid_forward}
        ] do
      assert {:error, ^error} =
               FirewallPlan.validate(put_in(@translated, [section, Access.at(0), key], bad))
    end
  end

  test "translation expansion is bounded per forward and across the entire policy" do
    [forward] = @plan["forwards"]
    span = %{forward | "port" => "1:64", "target_port" => "65472:65535"}

    assert {:ok, %{"forwards" => expanded}} =
             FirewallPlan.bind(%{@plan | "forwards" => List.duplicate(span, 4)})

    assert length(expanded) == 256

    assert {:error, :too_large} =
             FirewallPlan.validate(%{@plan | "forwards" => List.duplicate(span, 5)})

    assert {:error, :invalid_forward} =
             FirewallPlan.validate(%{
               @plan
               | "forwards" => [
                   %{span | "port" => "1:65", "target_port" => "65471:65535"}
                 ]
             })
  end
end
