defmodule GaoSense.Configd.NetworkLoopbackTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{GatewayJournal, NetworkAdapter, NetworkBatch}

  @base "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384\n\tinet 127.0.0.1/8\n"
  @args ~w(loopback-add lo37 unassigned)
  @read ~w(-f inet:cidr -a)

  defp runner(extra) do
    fn "/sbin/ifconfig", @read -> {:ok, @base <> extra} end
  end

  defp clone(label) do
    """
    lo37: flags=8008<LOOPBACK,MULTICAST> metric 0 mtu 16384
    \tdescription: #{label}
    \toptions=680003<RXCSUM,TXCSUM,LINKSTATE,RXCSUM_IPV6,TXCSUM_IPV6>
    \tgroups: lo
    \tnd6 options=21<PERFORMNUD,AUTO_LINKLOCAL>
    """
  end

  test "uses fixed arguments and verifies the marked clone on creation and undo" do
    assert {:ok, op} = NetworkAdapter.prepare(@args, runner(""))
    assert :ok = NetworkAdapter.validate(op)
    marker = "GaoSense-" <> op["owner"]
    {:ok, state} = Agent.start_link(fn -> "" end)

    run = fn
      "/sbin/ifconfig", @read ->
        {:ok, @base <> Agent.get(state, & &1)}

      "/sbin/ifconfig", ["-n", "lo37", "create", "description", ^marker] ->
        Agent.update(state, fn "" -> clone(marker) end)
        if Process.get(:lost), do: {:error, :unavailable}, else: {:ok, ""}

      "/sbin/ifconfig", ["-n", "lo37", "destroy"] ->
        Agent.update(state, fn _ -> "" end)
        {:ok, ""}
    end

    assert :before = NetworkAdapter.state(op, run)
    assert :ok = NetworkAdapter.change(op, :after, run)
    assert :after = NetworkAdapter.state(op, run)
    assert :ok = NetworkAdapter.change(op, :before, run)
    Process.put(:lost, true)
    assert {:error, :unconfirmed} = NetworkAdapter.change(op, :after, run)
    assert :after = NetworkAdapter.state(op, run)
    assert :ok = NetworkAdapter.change(op, :before, run)
    assert :ok = NetworkAdapter.change(op, :before, run)
    Agent.stop(state)
  end

  test "a pre-existing, replaced, active, numbered or referenced clone cannot be taken over" do
    assert {:ok, op} = NetworkAdapter.prepare(@args, runner(""))
    own = clone("GaoSense-" <> op["owner"])
    assert {:error, :drift} = NetworkAdapter.prepare(@args, runner(own))

    for observed <- [
          clone("other"),
          String.replace(own, "8008", "8009"),
          String.replace(own, "16384", "1500"),
          own <> "\tinet 192.0.2.1/32\n",
          own <> "\tinet6 ::1 prefixlen 128\n",
          own <> "\tgroups: extra\n",
          own <> "\tdescription: duplicate\n",
          own <> "bridge0: flags=8002 metric 0 mtu 1500\n\tmember: lo37 flags=3\n"
        ] do
      # The reader has no write clause. Neither direction may issue a command.
      assert {:error, :drift} = NetworkAdapter.change(op, :before, runner(observed))
      assert {:error, :drift} = NetworkAdapter.change(op, :after, runner(observed))
    end
  end

  test "lo0, arbitrary names, invalid markers and XML publication are rejected" do
    for dev <- ["lo0", "lo01", "lo1000", "em0", "lo1\n", "lo1 up"] do
      assert {:error, :invalid_parameters} =
               NetworkAdapter.prepare(["loopback-add", dev, "unassigned"], fn _, _ -> flunk() end)
    end

    assert {:ok, op} = NetworkAdapter.prepare(@args, runner(""))
    assert {:error, _} = NetworkAdapter.validate(%{op | "owner" => "invalid"})
    assert {:error, _} = NetworkBatch.validate([op])

    assert {:error, _} =
             GatewayJournal.validate(%{
               "network" => op,
               "before" => String.duplicate("a", 64),
               "after" => String.duplicate("b", 64),
               "publishing" => false
             })
  end
end
