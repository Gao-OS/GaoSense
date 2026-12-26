defmodule GaoSense.Configd.FilterTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{Actions, Filter, FilterRegistry}
  @label "123456789abcdef0123456789abcdef0"

  setup_all do
    data =
      for {"filter." <> name, :local, :filter, options} <- FilterRegistry.definitions() do
        fields = Enum.map_join(options, "\n", fn {key, value} -> "#{key}:#{value}" end)
        "[#{name}]\n#{fields}\n"
      end

    {:ok, defs} = Actions.parse("actions_filter.conf", Enum.join(data, "\n"))
    %{defs: defs}
  end

  defp invoke(defs, name, args \\ []), do: Filter.invoke("filter." <> name, args, defs, &probe/1)

  defp probe(~w(-v -s info)) do
    """
    Status: Enabled for 1 days 01:02:03            Debug: None

    Hostid:   0xabc01234
    State Table                          Total            Rate
      current entries                       71
    Source Tracking Table
      current entries                        3
    Counters
      match                                 21           0.0/s
    Limit Counters
      states                                 0           0.0/s
    """
  end

  defp probe(~w(-s memory)), do: "states hard limit 4000\ntable-entries hard limit 8000\n"
  defp probe(~w(-s creatorids)), do: "Creator IDs:\nabc01234\n12345678\n"
  defp probe(~w(-s Tables)), do: "one\ntwo\n"

  defp probe(~w(-vv -s Tables)),
    do: "-pa----\tone\n\tAddresses: 2\n\tReferences: [ Rules: 0 ]\n-pa----\ttwo\n\tAddresses: 5\n"

  defp probe(~w(-t one -T show)), do: "   192.0.2.1\n  !2001:db8::/64\n"
  defp probe(~w(-t one -T test 2001:db8::1)), do: :miss
  defp probe(~w(-t two -T test 2001:db8::1)), do: :match

  defp probe(~w(-v -s rules)) do
    """
    pass in label "#{@label}"
      [ Evaluations: 10   Packets: 9   Bytes: 122    States: 1 ]
      [ Source Nodes: 0 Limit: 0 NAT/RDR: 0 Route: 0 ]
    block log label "sensitive-user-label"
      [ Evaluations: 1    Packets: 1   Bytes: 100    States: 0 ]
    pass out label "#{@label}"
      [ Evaluations: 21   Packets: 2   Bytes: 321    States: 5 ]
    """
  end

  defp probe(~w(-v -s states)) do
    """
    all tcp 192.0.2.7:12345 -> 198.51.100.10:443   ESTABLISHED:ESTABLISHED
       [10385224 + 245] wscale 4  [10241 + 511]
       age 01:00:05, expires in 00:10:10, 1:2 pkts, 20:30 bytes, rule 5
    igb1 udp 2001:db8::1[1] <- 2001:db8::2[2]   SINGLE:NO_TRAFFIC
       age 00:01:00, expires in 00:00:10, 10:11 pkts, 200:300 bytes
    """
  end

  test "a missing ALTQ module advisory does not change verbose table counts" do
    alias GaoSense.Configd.FilterData
    tables = "-pa-r--\tgs_diag\n\tAddresses:   1\n\tCleared:     Sat Dec 26\n"
    message = "No ALTQ support in kernel\nALTQ related functions disabled\n"
    assert FilterData.table_counts(FilterData.verbose(message <> tables)) == %{"gs_diag" => 1}
    assert FilterData.verbose(tables) == tables
    assert FilterData.verbose("unexpected\n" <> tables) == "unexpected\n" <> tables
  end

  test "state statistics distinguish source tracking and report creators", %{defs: defs} do
    assert {:ok, %{enabled: true, counters: %{"match" => 21}}} = invoke(defs, "diag.info")
    assert {:ok, %{used: 71, size: 4000}} = invoke(defs, "diag.state_size")
    assert {:ok, %{nodes: [%{local: true}, %{local: false}]}} = invoke(defs, "list.pfsync")
  end

  test "tables use kernel counts, validated numeric entries and canonical match addresses", %{
    defs: defs
  } do
    assert {:ok, %{used: 7, size: 8000, details: %{"one" => 2, "two" => 5}}} =
             invoke(defs, "diag.table_size")

    assert {:ok, ["one", "two"]} = invoke(defs, "list.tables")
    assert {:ok, %{items: ["192.0.2.1", "!2001:db8::/64"]}} = invoke(defs, "list.table", ["one"])
    assert {:ok, %{matches: ["two"]}} = invoke(defs, "find_table_references", ["2001:0db8::1"])
  end

  test "only opaque IDs survive rule aggregation", %{defs: defs} do
    assert {:ok, [@label]} = invoke(defs, "list.rule_ids")

    assert {:ok,
            %{@label => %{evaluations: 31, packets: 11, bytes: 443, states: 6, pf_rules: 2}} =
              rows} = invoke(defs, "rule.stats")

    assert map_size(rows) == 1
  end

  test "states are bounded, ranked and omit connection endpoints and sequence numbers", %{
    defs: defs
  } do
    assert {:ok,
            %{
              total: 2,
              items: [%{age: 3605, expires: 610, packets: 3, bytes: 50, direction: "out"}]
            }} = invoke(defs, "list.states", ["1"])

    assert {:ok,
            %{total: 2, details: [%{bytes: 500, protocol: "udp", direction: "in"}, %{bytes: 50}]} =
              rows} = invoke(defs, "diag.top")

    refute JSON.encode!(rows) =~ "10385224"
    refute JSON.encode!(rows) =~ "192.0.2"
    refute JSON.encode!(rows) =~ "2001:db8"
  end

  test "invalid input, unrelated commands and metadata drift stop before any probe", %{defs: defs} do
    probe = fn _ -> send(self(), :executed) end

    for {name, args} <- [
          {"list.table", ["-e"]},
          {"list.table", ["a b"]},
          {"list.table", ["one", "two"]},
          {"find_table_references", ["localhost"]},
          {"find_table_references", ["127.1"]},
          {"list.states", ["0"]},
          {"list.states", ["201"]},
          {"diag.info", ["--help"]}
        ] do
      assert {:error, :invalid_parameters} = Filter.invoke("filter." <> name, args, defs, probe)
    end

    for name <-
          ~w(monit.stop filter.add.table filter.delete.table filter.flush.states filter.unknown) do
      assert {:error, :denied} = Filter.invoke(name, [], defs, probe)
    end

    name = "filter.rule.stats"
    changed = put_in(defs, [name, Access.key!(:options), "cache_ttl"], "10")
    assert {:error, :denied} = Filter.invoke(name, [], changed, probe)
    refute_received :executed
  end

  test "refuse malformed or excessive data and propagate probe failures without raw text", %{
    defs: defs
  } do
    assert {:error, :invalid_response} =
             Filter.invoke("filter.diag.info", [], defs, fn _ -> "sensitive" end)

    assert {:error, :invalid_response} =
             Filter.invoke("filter.list.table", ["one"], defs, fn _ -> "192.0.2.1/77" end)

    assert {:error, :too_large} =
             Filter.invoke("filter.find_table_references", ["192.0.2.1"], defs, fn _ ->
               Enum.join(1..65, "\n")
             end)

    assert {:error, :unavailable} =
             Filter.invoke("filter.list.tables", [], defs, fn _ -> throw(:unavailable) end)
  end
end
