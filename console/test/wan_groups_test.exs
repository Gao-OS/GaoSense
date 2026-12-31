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

  @pooled %{
    "reason" => "degraded",
    "tiers" => [1, 1],
    "changes" => 3,
    "changed_at" => 1_699_999_999,
    "previous" => [1]
  }
  @waiting %{
    "reason" => "ineligible",
    "tiers" => [nil, 1],
    "changes" => 0,
    "changed_at" => nil,
    "previous" => nil
  }
  @with_history Map.put(@routing, "decisions", [@pooled, @waiting])

  test "each rule maps to its group's verified selection, including a blocked group" do
    assert {:ok, view} = read(@with_history)
    assert view.routing.paths == [{1, 1, [1, 2]}, {2, 2, []}, {3, 1, [1, 2]}]

    html =
      render_component(&WanPanel.overview/1,
        report: view,
        live: false,
        review: nil,
        gate: nil,
        target: nil
      )

    for value <- [
          "Rule 1 · Group 1",
          "Rule 2 · Group 2",
          "Rule 3 · Group 1",
          "Links 1, 2",
          "Previous path",
          "2023-11-14 22:13:19 UTC",
          "Selection changes",
          "A degraded link remains in service.",
          "Degraded links cannot enter service."
        ] do
      assert html =~ value
    end

    refute html =~ view.digest
  end

  test "legacy decisions use the two fixed positions without exposing monitor names" do
    detail = %{@pooled | "reason" => "fallback", "tiers" => [1, 2]}

    legacy = %{
      "status" => "backup",
      "primary" => "down",
      "backup" => "up",
      "checked_at" => 1_700_000_000,
      "decisions" => [detail]
    }

    assert {:ok, view} = read(legacy)

    html =
      render_component(&WanPanel.overview/1,
        report: view,
        live: false,
        review: nil,
        gate: nil,
        target: nil
      )

    assert html =~ "Using a backup tier"
    assert html =~ "Previous path"
    assert html =~ "Primary"

    for bad <- [
          %{detail | "tiers" => [1, 3]},
          %{detail | "tiers" => [1, 1], "reason" => "reduced"},
          %{detail | "previous" => [1, 2]},
          %{detail | "reason" => "preferred"}
        ] do
      assert {:error, :unknown} = read(%{legacy | "decisions" => [bad]})
    end
  end

  test "rejects forged diagnoses, histories and references outside the approved projection" do
    for bad <- [
          Map.put(@pooled, "monitor", "private"),
          %{@pooled | "changes" => -1},
          %{@pooled | "changes" => 2_147_483_648},
          %{@pooled | "changes" => 0},
          %{@pooled | "tiers" => [1, nil]},
          %{@pooled | "tiers" => [1, 1, 1]},
          %{@pooled | "tiers" => [1, "2"]},
          %{@pooled | "tiers" => [1, 2]},
          %{@pooled | "reason" => "preferred"},
          %{@pooled | "reason" => "private"},
          %{@pooled | "previous" => [2, 1]},
          %{@pooled | "previous" => [2, 2]},
          %{@pooled | "previous" => [0]},
          %{@pooled | "previous" => [2.0]},
          %{@pooled | "previous" => nil},
          %{@pooled | "changed_at" => nil},
          %{@pooled | "changed_at" => 1_700_000_001}
        ] do
      assert {:error, :unknown} = read(%{@with_history | "decisions" => [bad, @waiting]})
    end

    for bad <- [
          nil,
          [],
          [@pooled],
          [@pooled, @waiting, @waiting],
          [@pooled, %{@waiting | "tiers" => [nil, nil]}],
          [@pooled, %{@waiting | "reason" => "outage"}],
          [
            @pooled,
            %{@waiting | "changes" => 2, "previous" => [1], "changed_at" => 1_699_999_999}
          ]
        ] do
      assert {:error, :unknown} = read(%{@with_history | "decisions" => bad})
    end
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
