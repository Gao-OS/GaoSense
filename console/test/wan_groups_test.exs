defmodule GaoSenseWeb.WanGroupsTest do
  use ExUnit.Case, async: true
  alias GaoSenseWeb.{WanOverview, WanPanel}
  import Phoenix.LiveViewTest, only: [render_component: 2]

  @a %{"link" => 1, "tier" => 1, "weight" => 2}
  @b %{"link" => 2, "tier" => 1, "weight" => 1}
  @active %{"rules" => [1, 3], "active" => [@a, @b]}
  @blocked %{"rules" => [2], "active" => []}
  @routing %{
    "status" => "partial",
    "checked_at" => 1_700_000_000,
    "links" => ["up", "degraded"],
    "groups" => [@active, @blocked]
  }
  defp read(routing) do
    WanOverview.decode(["wan_overview"], %{
      "status" => "paused",
      "checked_at" => nil,
      "expires" => nil,
      "renew_at" => nil,
      "controls" => false,
      "services" => false,
      "lans" => [],
      "deprecated" => [],
      "routing" => routing,
      "sha256" => String.duplicate("a", 64)
    })
  end

  test "routing shows independent pools and blocked groups even when prefix delegation is paused" do
    assert {:ok, view} = read(@routing)

    html =
      render_component(&WanPanel.overview/1,
        report: view,
        live: false,
        review: nil,
        gate: nil,
        target: nil
      )

    for label <-
          ~w(Partial Degraded Blocked) ++
            [
              "Group 1",
              "Tier 1",
              "Rules 1, 3",
              "Weight 2",
              "Link 2",
              "Group 2",
              "No eligible link"
            ] do
      assert html =~ label
    end

    refute html =~ view.digest
  end

  test "untrusted group output cannot add identities or inconsistent weights, rules or states" do
    for bad <- [
          Map.put(@routing, "device", "em1"),
          %{@routing | "status" => "ready"},
          %{@routing | "links" => ["up", "Provider"]},
          %{@routing | "groups" => [@active, @active]},
          %{@routing | "groups" => [%{@active | "rules" => [1, 4]}, @blocked]},
          %{@routing | "groups" => [Map.put(@active, "name", "ISP"), @blocked]}
        ] do
      assert {:error, :unknown} = read(bad)
    end

    for invalid <- [
          @a,
          %{@b | "tier" => 2},
          %{@b | "link" => 3},
          %{@b | "weight" => 9},
          Map.put(@b, "gateway", "secret")
        ] do
      assert {:error, :unknown} =
               read(%{@routing | "groups" => [%{@active | "active" => [@a, invalid]}, @blocked]})
    end
  end
end
