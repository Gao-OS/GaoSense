defmodule GaoSense.AliasCatalogTest do
  use ExUnit.Case, async: true
  alias GaoSense.{AliasCatalog, FirewallPlan}

  @source Path.expand("../freebsd/policy-alias.json", __DIR__)
  @external_resource @source
  @plan JSON.decode!(File.read!(@source))

  test "an alias-only draft can be stored without weakening complete policy validation" do
    draft = %{@plan | "rules" => [], "nat" => [], "forwards" => []}
    assert :ok = FirewallPlan.validate_draft(draft)
    assert {:error, :invalid_rule} = FirewallPlan.validate(draft)
    assert {:ok, snapshot} = AliasCatalog.snapshot(1, draft["aliases"])
    assert AliasCatalog.valid?(snapshot)
    refute AliasCatalog.valid?(Map.put(snapshot, "revision", 2))
    refute AliasCatalog.valid?(Map.put(snapshot, "extra", 1))
    assert {:error, :invalid_alias} = AliasCatalog.snapshot(0, draft["aliases"])
  end

  test "changes identify every affected filter, outbound translation and forward field" do
    new = Enum.reject(@plan["aliases"], &(&1["name"] in ~w(client inside)))

    assert [
             %{
               name: "client",
               saved: nil,
               usages: [
                 %{kind: "rules", index: 0, fields: ["source"]},
                 %{kind: "rules", index: 2, fields: ["destination"]},
                 %{kind: "forwards", index: 0, fields: ["target"]}
               ]
             },
             %{
               name: "inside",
               saved: nil,
               usages: [
                 %{kind: "rules", index: 1, fields: ["source"]},
                 %{kind: "rules", index: 3, fields: ["source"]},
                 %{kind: "nat", index: 0, fields: ["source"]}
               ]
             }
           ] = AliasCatalog.changes(@plan, new)

    assert {:error, :invalid_rule} = AliasCatalog.replace(@plan, new)
  end

  test "stored groups can be valid independently but incompatible with a translation" do
    for {name, value, reason} <- [
          {"client", "192.168.1.3", :invalid_forward},
          {"egress", "2001:db8::1", :invalid_nat},
          {"private_tls", "8444", :invalid_forward}
        ] do
      rows =
        for row <- @plan["aliases"] do
          if row["name"] == name, do: Map.update!(row, "values", &[value | &1]), else: row
        end

      assert {:ok, _} = AliasCatalog.snapshot(1, rows)
      assert {:error, ^reason} = AliasCatalog.replace(@plan, rows)
    end
  end
end
