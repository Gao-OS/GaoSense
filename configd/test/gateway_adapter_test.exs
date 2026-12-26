defmodule GaoSense.Configd.GatewayAdapterTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.GatewayAdapter, as: Adapter
  @alias_add ~w(alias-add gsl0 192.168.50.3/32)
  @alias_remove ~w(alias-remove gsl0 192.168.50.3/32)
  @pf_add ~w(table-add gaosense_lab 192.168.50.3)
  @pf_delete ~w(table-delete gaosense_lab 192.168.50.3)
  @ifconfig "/sbin/ifconfig"
  @pfctl "/sbin/pfctl"
  @ifread ~w(-f inet:cidr -a inet)
  @pfread ~w(-t gaosense_lab -T show)
  @primary """
  lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384
  \tinet 127.0.0.1/8
  gsl0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
  \tdescription: lab
  \tinet 192.168.50.1/24 broadcast 192.168.50.255
  """
  @existing @primary <> "\tinet 192.168.50.4/32 broadcast 192.168.50.4\n"
  @secondary "\tinet 192.168.50.3/32 broadcast 192.168.50.3\n"
  @pf_row "   192.168.50.3\n"

  defp interfaces(data), do: fn @ifconfig, @ifread -> {:ok, data} end
  defp pf(data), do: fn @pfctl, @pfread -> {:ok, data} end

  test "both directions verify the full precondition, one structured write, and postcondition" do
    for {args, executable, probe, initial, final, forward, undo} <- [
          {@alias_add, @ifconfig, @ifread, @existing, @existing <> @secondary,
           ~w(gsl0 inet 192.168.50.3/32 alias), ~w(gsl0 inet 192.168.50.3 -alias)},
          {@alias_remove, @ifconfig, @ifread, @existing <> @secondary, @existing,
           ~w(gsl0 inet 192.168.50.3 -alias), ~w(gsl0 inet 192.168.50.3/32 alias)},
          {@pf_add, @pfctl, @pfread, "", @pf_row, ~w(-t gaosense_lab -T add 192.168.50.3),
           ~w(-t gaosense_lab -T delete 192.168.50.3)},
          {@pf_delete, @pfctl, @pfread, @pf_row, "", ~w(-t gaosense_lab -T delete 192.168.50.3),
           ~w(-t gaosense_lab -T add 192.168.50.3)}
        ] do
      ref = make_ref()
      Process.put(ref, initial)

      runner = fn
        ^executable, ^probe ->
          {:ok, Process.get(ref)}

        ^executable, ^forward ->
          ^initial = Process.put(ref, final)
          {:ok, ""}

        ^executable, ^undo ->
          ^final = Process.put(ref, initial)
          {:ok, ""}
      end

      assert {:ok, op} = Adapter.prepare(args, runner)
      assert :ok = Adapter.validate(op)
      assert Enum.all?(op, fn {k, v} -> is_binary(k) and is_binary(v) end)
      assert op == JSON.decode!(JSON.encode!(op))
      assert :before = Adapter.state(op, runner)
      assert :ok = Adapter.change(op, :after, runner)
      assert :after = Adapter.state(op, runner)
      assert {:error, :unchanged} = Adapter.prepare(args, runner)
      assert {:error, :drift} = Adapter.change(op, :after, runner)
      assert :ok = Adapter.change(op, :before, runner)
      assert :ok = Adapter.change(op, :before, runner)
      assert ^initial = Process.delete(ref)
    end
  end

  test "do not remove primary, earlier aliases, CARP, custom masks or conflicting addresses" do
    for data <- [
          @primary <> "\tinet 192.168.50.3/24 broadcast 192.168.50.255\n",
          @primary <> "\tinet 192.168.50.3/32 broadcast 192.168.50.3 vhid 99\n",
          @primary <> "\tinet 192.168.50.3/32 broadcast 192.168.50.255\n",
          @primary <> @secondary <> "\tinet 192.168.50.4/32\n",
          @primary <> @secondary <> @secondary,
          @primary <>
            "gsl1: flags=8843<UP,BROADCAST>\n\tinet 192.168.50.3/24 broadcast 192.168.50.255\n",
          String.replace(@primary, "50.1/24", "50.3/24"),
          String.replace(@primary, "50.255", "300.1"),
          String.replace(@primary, "8843", "8842"),
          String.replace(@primary, "8843", "8853"),
          String.replace(@primary, "8843", "884b"),
          String.replace(@primary, "/24", "/31"),
          String.replace(@primary, "/24", "/32"),
          ""
        ] do
      assert {:error, :drift} = Adapter.prepare(@alias_remove, interfaces(data))
      assert {:error, :drift} = Adapter.prepare(@alias_add, interfaces(data))
    end

    for ip <- ~w(192.168.50.1/32 192.168.50.0/32 192.168.50.255/32 192.168.51.3/32) do
      assert {:error, :drift} = Adapter.prepare(["alias-add", "gsl0", ip], interfaces(@primary))
    end
  end

  test "PF requires successful reads and exact plain IPv4 hosts" do
    for data <- [
          "  !192.168.50.2\n",
          "  192.168.50.0/24\n",
          "::1\n",
          @pf_row <> @pf_row,
          "pfctl: Table does not exist\n"
        ] do
      assert {:error, :drift} = Adapter.prepare(@pf_add, pf(data))
    end

    missing = fn @pfctl, @pfread -> {:error, :unavailable} end
    assert {:error, :unavailable} = Adapter.prepare(@pf_add, missing)
    assert {:ok, op} = Adapter.prepare(@pf_add, pf(""))
    assert {:error, :unavailable} = Adapter.change(op, :after, missing)
    assert {:error, :unchanged} = Adapter.prepare(@pf_delete, pf(""))
    assert {:error, :unchanged} = Adapter.prepare(@alias_remove, interfaces(@primary))
  end

  test "drift stops edits or compensation even if target membership still matches" do
    assert {:ok, op} = Adapter.prepare(@alias_add, interfaces(@primary))
    assert {:error, :drift} = Adapter.change(op, :after, interfaces(@existing))
    assert {:error, :drift} = Adapter.change(op, :before, interfaces(@existing <> @secondary))
    assert {:ok, op} = Adapter.prepare(@pf_add, pf("192.168.50.6\n192.168.50.8\n"))
    assert :before = Adapter.state(op, pf("192.168.50.8\n192.168.50.6\n"))
    assert {:error, :drift} = Adapter.change(op, :after, pf(""))
    assert {:error, :drift} = Adapter.change(op, :before, pf(@pf_row))

    assert {:error, :drift} =
             Adapter.state(%{op | "action" => "table-delete"}, pf("192.168.50.6\n192.168.50.8\n"))
  end

  test "unsupported input and tampered journals never reach the system" do
    denied = fn _, _ -> flunk("unexpected execution") end

    for args <- [
          [],
          ~w(alias-add -a 192.168.50.3/32),
          ~w(alias-remove gsl0 192.168.50.3/24),
          ~w(alias-add gsl0 0.0.0.0/32),
          ~w(alias-add gsl0 127.0.0.1/32),
          ~w(alias-add gsl0 169.254.1.1/32),
          ~w(alias-add gsl0 224.0.0.1/32),
          ~w(alias-add gsl0 192.168.50.003/32),
          ~w(table-add gaosense_ 1.1.1.1),
          ~w(table-delete root 192.168.50.3),
          ~w(table-add gaosense_../ 1.1.1.1),
          ~w(table-add gaosense_lab 192.168.50.0/24),
          ~w(table-flush gaosense_lab 192.168.50.3),
          ["alias-add", "gsl0\n", "192.168.50.3/32"],
          ["alias-add", "gsl0", nil]
        ] do
      assert {:error, :invalid_parameters} = Adapter.prepare(args, denied)
    end

    assert {:ok, op} = Adapter.prepare(@pf_add, pf(""))

    for bad <- [
          nil,
          [],
          Map.delete(op, "address"),
          Map.put(op, "cmd", "ignored"),
          %{op | "address" => "127.1"},
          %{op | "target" => "root"},
          %{op | "baseline" => String.duplicate("x", 64)}
        ] do
      assert {:error, :invalid_parameters} = Adapter.validate(bad)
      assert {:error, :invalid_parameters} = Adapter.change(bad, :before, denied)
    end
  end

  test "an ambiguous command result or failed postcondition never retries" do
    assert {:ok, op} = Adapter.prepare(@pf_add, pf(""))

    for reply <- [{:error, :unavailable}, {:ok, ""}] do
      runner = fn
        @pfctl, @pfread ->
          {:ok, ""}

        @pfctl, ~w(-t gaosense_lab -T add 192.168.50.3) ->
          send(self(), :write)
          reply
      end

      assert {:error, :unconfirmed} = Adapter.change(op, :after, runner)
      assert_received :write
      refute_received :write
    end
  end
end
