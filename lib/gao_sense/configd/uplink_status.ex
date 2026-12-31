defmodule GaoSense.Configd.UplinkStatus do
  @moduledoc """
  Diagnose the confirmed selection without exposing link or endpoint names.
  Links follow grant order. A nil tier leaves that link outside this group.
  Both the reporter and the console use the same precedence.
  """

  def reason(links, tiers, active) do
    members =
      for {{health, tier}, i} <- Enum.with_index(Enum.zip(links, tiers), 1),
          tier != nil,
          do: %{health: to_string(health), tier: tier, active: i in active}

    case Enum.filter(members, & &1.active) do
      [] ->
        cond do
          Enum.any?(members, &(&1.health == "up")) -> "qualifying"
          Enum.any?(members, &(&1.health == "degraded")) -> "ineligible"
          Enum.any?(members, &(&1.health == "unknown")) -> "unverified"
          true -> "outage"
        end

      [first | _] = selected ->
        cond do
          Enum.any?(selected, &(&1.health in ["down", "unknown"])) -> "holding"
          Enum.any?(selected, &(&1.health == "degraded")) -> "degraded"
          Enum.any?(members, &(&1.tier < first.tier)) -> "fallback"
          Enum.any?(members, &(&1.tier == first.tier and not &1.active)) -> "reduced"
          true -> "preferred"
        end
    end
  end
end
