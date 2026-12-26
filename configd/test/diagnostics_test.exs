defmodule GaoSense.Configd.DiagnosticsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Diagnostics, Limited}

  @link %{
    "name" => "igc0",
    "network" => "<Link#12>",
    "received-bytes" => 4_294_967_297,
    "sent-bytes" => 0
  }
  @mbufs %{"mbuf-current" => 16, "mbuf-cache" => 8, "mbuf-total" => 24}

  defp interfaces(rows), do: Diagnostics.interfaces(%{"statistics" => %{"interface" => rows}})
  defp buffers(values), do: Diagnostics.buffers(%{"mbuf-statistics" => values})

  test "only AF_LINK totals are counted, once per interface in stable name order" do
    rows = [
      %{@link | "network" => "192.0.2.0/24"},
      %{@link | "name" => "lo0", "network" => "<Link#1>", "received-bytes" => 3},
      %{@link | "network" => "2001:db8::/64"},
      Map.put(@link, "address", "00:11:22:33:44:55")
    ]

    assert interfaces(rows) == [
             %{name: "igc0", rx: 4_294_967_297, tx: 0},
             %{name: "lo0", rx: 3, tx: 0}
           ]
  end

  test "missing or ambiguous interface totals are unavailable" do
    assert interfaces([]) == nil
    assert interfaces([%{@link | "network" => "192.0.2.0/24"}]) == nil
    assert interfaces([@link, %{@link | "network" => "<Link#13>"}]) == nil

    for name <- [nil, "", String.duplicate("x", 129)] do
      assert interfaces([%{@link | "name" => name}]) == nil
    end

    for network <- ["<Link#>", "<Link#-1>", "<Link#1", "<Link#2>extra", "<Link#42>\n"] do
      assert interfaces([@link, %{@link | "name" => "igc1", "network" => network}]) == nil
    end

    for key <- ["received-bytes", "sent-bytes"], value <- [-1, 1.5, nil, "1"] do
      invalid = @link |> Map.put("name", "igc1") |> Map.put(key, value)
      assert interfaces([@link, invalid]) == nil
    end

    assert interfaces([Map.delete(@link, "sent-bytes")]) == nil
  end

  test "mbuf counts use libxo integers and ignore unrelated counters" do
    assert buffers(Map.put(@mbufs, "cluster-total", 123)) == %{used: 16, cached: 8, total: 24}
    assert buffers(%{@mbufs | "mbuf-total" => 25}) == nil

    assert buffers(Map.new(@mbufs, fn {key, _} -> {key, 0} end)) == %{
             used: 0,
             cached: 0,
             total: 0
           }

    for key <- Map.keys(@mbufs) do
      assert buffers(Map.delete(@mbufs, key)) == nil

      for value <- [nil, false, -1, "8", 8.5] do
        assert buffers(Map.put(@mbufs, key, value)) == nil
      end
    end
  end

  test "absent or malformed sections never become fabricated zero counters" do
    for invalid <- [nil, %{}, [], "failed", true] do
      assert Diagnostics.interfaces(invalid) == nil
      assert Diagnostics.buffers(invalid) == nil
      assert interfaces(invalid) == nil
      assert buffers(invalid) == nil
    end
  end

  test "the output cap counts bytes across chunks, preserves order and fails before truncating" do
    assert Enum.into([], %Limited{}) == ""
    assert Enum.into(["a", "é", "", "b"], %Limited{limit: 4}) == "aéb"
    assert catch_throw(Enum.into(["a", "é", "b"], %Limited{limit: 3})) == :too_large
    assert catch_throw(Enum.into(["abcd"], %Limited{limit: 3})) == :too_large
    chunk = :binary.copy("x", 1_048_576)
    assert byte_size(Enum.into([chunk, chunk], %Limited{})) == 2_097_152
    assert catch_throw(Enum.into([chunk, chunk, "x"], %Limited{})) == :too_large
  end
end
