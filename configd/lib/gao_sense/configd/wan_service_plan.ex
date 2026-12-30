defmodule GaoSense.Configd.WanServicePlan do
  @moduledoc """
  Regenerate runtime-only service files from bounded, typed address rows.
  Neither daemon text nor command arguments are accepted from the journal.
  """
  alias GaoSense.Configd.WanJournal
  require EEx

  @template Path.expand("../../../priv/templates/wan_radvd.eex", __DIR__)
  EEx.function_from_file(:defp, :radvd, @template, [:lans])

  # Reserve time for validation and startup. Never replay an old RA file
  # after a restart, as radvd would reset its relative counters.
  @budget 20
  def budget, do: @budget

  # radvd suppresses zero-preference PIOs with DecrementLifetimes on.
  # Send short fixed retirement notices. Withdraw them before another
  # fixed lifetime could extend past the original retirement deadline.
  defp advertised_retired(at, rows), do: Enum.filter(rows, &(&1["expires"] > at + 40))

  def refresh?([at, _, retired], now),
    do: advertised_retired(at, retired) != advertised_retired(now, retired)

  def deadline([at, rows, retired]) do
    active = Enum.map(rows, &min(&1["preferred"] - 10, &1["expires"] - 30))
    previous = Enum.map(advertised_retired(at, retired), &(&1["expires"] - 22))
    Enum.min(active ++ previous)
  end

  def render(nil), do: %{"unbound" => %{}, "kea6" => "", "radvd" => ""}

  def render([at, rows, retired])
      when is_integer(at) and at >= 0 and is_list(rows) and length(rows) in 1..4 and
             is_list(retired) and length(retired) <= 4 do
    all = rows ++ retired
    true = WanJournal.validate_rows(all)
    true = Enum.uniq_by(all, & &1["address"]) == all
    true = Enum.uniq_by(rows, & &1["dev"]) == rows
    true = Enum.uniq_by(retired, & &1["dev"]) == retired
    true = Enum.all?(all, &(&1["expires"] <= at + 300))

    true =
      Enum.all?(retired, fn row ->
        row["preferred"] <= at and Enum.any?(rows, &(&1["dev"] == row["dev"]))
      end)

    lans =
      for row <- rows do
        dev = row["dev"]
        grace = Enum.filter(retired, &(&1["dev"] == dev))
        %{device: dev, dns: row["address"], prefixes: Enum.map([row | grace], &prefix(&1, at))}
      end

    %{
      "unbound" => Map.new(lans, &{"gw-" <> &1.device <> ".pd.home.arpa.", &1.dns}),
      "kea6" => kea6(lans),
      "radvd" => radvd(lans)
    }
  end

  defp prefix(row, at) do
    {:ok, {a, b, c, d, 0, 0, 0, 1}} =
      :inet.parse_ipv6strict_address(String.to_charlist(row["address"]))

    network = to_string(:inet.ntoa({a, b, c, d, 0, 0, 0, 0})) <> "/64"

    preferred = max(row["preferred"] - at - @budget, 0)

    valid =
      cond do
        preferred > 0 -> row["expires"] - at - @budget
        row["expires"] > at + 40 -> 20
        true -> 0
      end

    %{network: network, valid: valid, preferred: preferred}
  end

  # Information-request only. No IA_NA pools, IA_PD or persistent lease
  # database can outlive a parent delegation or overlap a static pool.
  defp kea6(lans) do
    subnets =
      for {lan, id} <- Enum.with_index(lans, 1) do
        %{
          "id" => id,
          "interface" => lan.device,
          "subnet" => hd(lan.prefixes).network,
          "option-data" => [%{"name" => "dns-servers", "data" => lan.dns}]
        }
      end

    JSON.encode!(%{
      "Dhcp6" => %{
        "interfaces-config" => %{
          "interfaces" => Enum.map(lans, & &1.device),
          "service-sockets-require-all" => true
        },
        "lease-database" => %{"type" => "memfile", "persist" => false},
        "control-socket" => %{
          "socket-type" => "unix",
          "socket-name" => "/var/run/kea/kea6-ctrl-socket"
        },
        "valid-lifetime" => 60,
        "preferred-lifetime" => 30,
        "subnet6" => subnets
      }
    }) <> "\n"
  end
end
