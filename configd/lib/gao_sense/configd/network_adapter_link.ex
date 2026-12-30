defmodule GaoSense.Configd.NetworkAdapter.Link do
  @moduledoc false
  alias GaoSense.Configd.NetworkAdapter.Probe
  import Bitwise, only: [band: 2]

  @mac ~r/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/

  # A name alone is never proof of ownership. A fresh token lives in the
  # private write-ahead record before the clone is created. An interrupted
  # create without a matching description requires manual inspection.
  def loopback(%{"target" => name} = op, interfaces) do
    unused(Map.delete(interfaces, name), name)

    case interfaces[name] do
      nil ->
        owned =
          Map.put_new_lazy(op, "owner", fn ->
            Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)
          end)

        {:ok, owned, :before, []}

      %{flags: flags, metric: "0", mtu: 16384, lines: lines} when flags in [0x8008, 0x8048] ->
        expected = marker(op)
        [^expected] = for "description: " <> label <- lines, do: label

        true =
          Enum.all?(lines, fn row ->
            row == "groups: lo" or
              String.starts_with?(row, ["description: ", "options=", "nd6 options="])
          end)

        {:ok, op, :after, []}
    end
  rescue
    _ -> {:error, :drift}
  end

  def create(%{"action" => "loopback-add", "target" => name} = op),
    do: [name, "create", "description", marker(op)]

  # The aggregate stays unassigned and down. Never bring up an isolated
  # port, change its MTU, or let ifconfig pick the clone name. The marker
  # precedes port attachment so a failed second attachment is reversible.
  def create(%{"target" => name, "address" => pair} = op) do
    [a, b] = String.split(pair, ",")

    ports =
      case name do
        "bridge" <> _ -> ["addm", a, "addm", b]
        "lagg" <> _ -> ["laggproto", "failover", "laggport", a, "laggport", b]
      end

    [name, "create", "description", marker(op) | ports]
  end

  defp marker(%{"action" => "loopback-add", "owner" => token}), do: "GaoSense-" <> token
  defp marker(%{"action" => "loopback-add"}), do: nil

  defp marker(op),
    do: "GaoSense-" <> op["target"] <> "-" <> String.replace(op["address"], ",", "-")

  def observe(%{"target" => name, "address" => pair} = op, interfaces) do
    [a, b] = String.split(pair, ",")
    others = Map.delete(interfaces, name)
    unused(others, name)
    lagg = String.starts_with?(name, "lagg")
    members = attached(interfaces[name], op, lagg)
    true = members in [[], [a], [a, b], [b, a]]

    # LAGG temporarily assigns the primary port's MAC to its peer. The
    # original hardware address remains visible on the peer as hwaddr.
    {first, mac} = port(others, a, not lagg and a in members, nil)

    {second, peer} =
      port(others, b, not lagg and b in members, if(lagg and b in members, do: mac))

    true = mac != peer

    state =
      cond do
        not Map.has_key?(interfaces, name) -> :absent
        length(members) == 2 -> :present
        true -> :partial
      end

    {:ok, state, [first, second]}
  rescue
    _ -> {:error, :drift}
  end

  defp port(interfaces, name, promiscuous, shared) do
    %{lines: lines, flags: flags, metric: "0", mtu: 1500} = nic = Map.fetch!(interfaces, name)
    # BROADCAST without LOOPBACK, POINTOPOINT, NOARP, or permanent promiscuity.
    true = band(flags, 0x6009A) == 2
    true = promiscuous == (band(flags, 0x100) != 0)
    unused(interfaces, name)

    false =
      Enum.any?(
        lines,
        &String.starts_with?(&1, [
          "inet ",
          "inet6 ",
          "carp:",
          "vlan:",
          "member:",
          "lagg",
          "tunnel "
        ])
      )

    [current] = for "ether " <> addr <- lines, do: addr
    original = for "hwaddr " <> addr <- lines, do: addr

    mac =
      case {shared, original} do
        {nil, []} -> current
        {^current, [saved]} -> saved
      end

    true = Regex.match?(@mac, mac) and mac != "00:00:00:00:00:00"
    desc = for "description: " <> label <- nic.lines, do: label
    {[name, mac, band(flags, 1), desc], mac}
  end

  defp unused(interfaces, name) do
    false = Probe.member?(interfaces, name)
    false = Probe.parent?(interfaces, name)
  end

  defp attached(nil, _, _), do: []

  defp attached(%{mtu: 1500, metric: "0"} = nic, op, lagg) do
    true = nic.flags in [0x8002, 0x8802, 0x8042, 0x8842]
    expected = marker(op)
    [^expected] = for "description: " <> label <- nic.lines, do: label

    # Exclude addresses, non-default attachment options, extra groups and
    # unmanaged members even when the clone still bears our description.
    true = Enum.all?(nic.lines, &known?(&1, lagg))
    members = Probe.members(nic)

    if lagg do
      [proto] = for "laggproto " <> proto <- nic.lines, do: proto

      if members != [] do
        true = proto in ["failover", "failover lagghash l2,l3,l4"]
        [primary | _] = String.split(op["address"], ",")

        [^primary] =
          for "laggport: " <> line <- nic.lines,
              String.contains?(line, "MASTER"),
              do: hd(String.split(line, " "))
      end
    else
      ["rstp"] =
        for "maxage " <> row <- nic.lines, [_, p] <- [Regex.run(~r/ proto (\w+) /, row)], do: p
    end

    members
  end

  defp known?(row, lagg) do
    String.starts_with?(row, [
      "description: ",
      "options=",
      "ether ",
      "hwaddr ",
      "nd6 options=",
      "media:",
      "status:"
    ]) or
      case lagg do
        true ->
          row == "groups: lagg" or String.starts_with?(row, ["laggproto ", "laggport: "])

        false ->
          row == "groups: bridge" or
            String.starts_with?(row, [
              "id ",
              "root id ",
              "maxage ",
              "bridge flags=",
              "        port "
            ]) or
            Regex.match?(
              ~r/\Amember: [a-z][a-z0-9]* flags=(?:3<LEARNING,DISCOVER>|143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>)\z/,
              row
            )
      end
  end
end
