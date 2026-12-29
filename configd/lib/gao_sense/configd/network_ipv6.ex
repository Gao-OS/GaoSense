defmodule GaoSense.Configd.NetworkAdapter.IPv6 do
  @moduledoc """
  Strict static /64 hosts and non-default IPv6 routes. Scope IDs are
  accepted only on observed link-local addresses, never in write requests.
  """
  alias GaoSense.Configd.NetworkAdapter.Probe
  import Bitwise, only: [bsl: 2, bsr: 2]
  @drift {:error, :drift}

  def number(ip) when is_binary(ip) and byte_size(ip) <= 39 do
    with true <- Regex.match?(~r/\A[0-9a-f:]+\z/, ip),
         {:ok, tuple} <- :inet.parse_ipv6_address(String.to_charlist(ip)),
         true <- to_string(:inet.ntoa(tuple)) == ip do
      Enum.reduce(Tuple.to_list(tuple), 0, fn x, n -> n * 65536 + x end)
    else
      _ -> nil
    end
  end

  def number(_), do: nil

  def network(cidr) when is_binary(cidr) and byte_size(cidr) <= 43 do
    with [ip, p] <- String.split(cidr, "/"),
         true <- Regex.match?(~r/\A(?:0|[1-9][0-9]{0,2})\z/, p),
         bits when bits <= 128 <- String.to_integer(p),
         n when is_integer(n) <- number(ip) do
      size = bsl(1, 128 - bits)
      lo = div(n, size) * size
      {lo, lo + size - 1, n, bits}
    else
      _ -> nil
    end
  end

  def network(_), do: nil

  defp unicast?(n), do: bsr(n, 125) == 1 or bsr(n, 121) == 126
  def host?(ip), do: static?(if is_binary(ip), do: ip <> "/64")

  def static?(cidr) do
    case network(cidr) do
      {lo, _, n, 64} when n > lo -> unicast?(n)
      _ -> false
    end
  end

  def route?(cidr, gw) do
    case network(cidr) do
      {lo, hi, lo, bits} when bits in 16..124 ->
        unicast?(lo) and host?(gw) and number(gw) not in lo..hi

      _ ->
        false
    end
  end

  def same?(a, b) do
    with {lo, _, _, 64} <- network(a), {^lo, _, _, 64} <- network(b), do: true, else: (_ -> false)
  end

  def overlap?({a, b, _, _}, {c, d, _, _}), do: a <= d and c <= b

  # FreeBSD prints 'inet6 <host> prefixlen <bits> [flags ...]' even when
  # inet:cidr is requested for the IPv4 family. Exclude scope traffic.
  def addresses(nic) do
    for "inet6 " <> row <- nic.lines,
        [ip, "prefixlen", bits | flags] = String.split(row),
        [host | scope] = String.split(ip, "%"),
        cidr = host <> "/" <> bits,
        {_, _, n, _} = net = network(cidr),
        true = scope == [] or (scope == [nic.name] and bsr(n, 118) == 0x3FA),
        unicast?(n),
        do: {cidr, net, flags}
  end

  defp enabled?(nic) do
    not Enum.any?(nic.lines, fn row ->
      String.starts_with?(row, "nd6 options=") and
        String.contains?(row, ["IFDISABLED", "ACCEPT_RTADV"])
    end)
  end

  # Check only before introducing a new address. A later sysctl change
  # must not block compensation of the in-flight operation.
  def dad?(dev, run) do
    with {:ok, nics} <- Probe.interfaces(run),
         {:ok, nic} <- Probe.ethernet(nics, dev),
         false <-
           Enum.any?(
             nic.lines,
             &(String.starts_with?(&1, "nd6 options=") and String.contains?(&1, "NO_DAD"))
           ),
         {:ok, count} <- run.("/sbin/sysctl", ["-n", "net.inet6.ip6.dad_count"]) do
      String.trim(count) in ~w(1 2 3)
    else
      _ -> false
    end
  end

  def observe(%{"action" => action, "target" => dev, "address" => addr} = op, nics, _)
      when action in ~w(address6-set address6-add address6-delete) do
    with {:ok, nic} <- Probe.ethernet(nics, dev),
         true <- enabled?(nic),
         false <-
           Enum.any?(nics, fn {other, v} ->
             dev != other and
               Enum.any?(addresses(v), fn {_, net, _} -> overlap?(net, network(addr)) end)
           end),
         entries = addresses(nic),
         rows = Enum.map(entries, &elem(&1, 0)),
         previous = previous(op, rows),
         {before, after_rows} = states(action, addr, previous),
         phase when not is_nil(phase) <- phase(entries, rows, before, after_rows) do
      {:ok, Map.put(op, "previous", previous), phase, [Probe.identity(nic), nic.addresses]}
    else
      _ -> @drift
    end
  rescue
    _ -> @drift
  end

  def observe(op, nics, run) do
    with {:ok, routes} <- Probe.routes6(run), do: observe_route(op, nics, routes)
  end

  @doc false
  def observe_route(%{"target" => net, "address" => ip, "action" => action} = op, nics, routes) do
    gw = number(ip)
    all = for {dev, nic} <- nics, {_, range, flags} <- addresses(nic), do: {dev, range, flags}

    with false <- Enum.any?(all, fn {_, range, _} -> overlap?(network(net), range) end),
         [{dev, {lo, _, own, 64}, []}] when own != gw <-
           Enum.filter(all, fn {_, {first, last, _, _}, _} -> gw in first..last end),
         {:ok, nic} <- Probe.ethernet(nics, dev),
         true <- enabled?(nic),
         {target, others} = Enum.split_with(routes, &(&1.destination == net)),
         true <- valid_route?(target, ip, nic),
         false <- Enum.any?(others, &conflict?(&1.destination, network(net))),
         [connected] <- Enum.filter(others, &direct?(&1, gw)),
         %{flags: "U", gateway: "link#" <> index, netif: ^dev, special: false} <- connected,
         true <- Regex.match?(~r/\A[1-9][0-9]*\z/, index),
         {^lo, _, ^lo, 64} <- network(connected.destination) do
      phase = if action == "route6-add" == (target != []), do: :after, else: :before

      {:ok, Map.put(op, "device", dev), phase,
       [Probe.identity(nic), Integer.to_string(own), connected]}
    else
      _ -> @drift
    end
  rescue
    _ -> @drift
  end

  defp previous(%{"previous" => old}, _), do: old
  defp previous(%{"action" => "address6-add"}, _), do: ""
  defp previous(%{"action" => "address6-delete", "address" => addr}, _), do: addr

  defp previous(%{"action" => "address6-set", "address" => addr}, [old]) do
    true = static?(old) and same?(old, addr)
    old
  end

  defp states("address6-set", new, old), do: {[old], [new]}
  defp states("address6-add", new, ""), do: {[], [new]}
  defp states("address6-delete", old, old), do: {[old], []}

  defp phase(entries, rows, before, after_rows) do
    both = Enum.sort(before ++ after_rows)

    cond do
      Enum.sort(rows) not in [before, after_rows, both] ->
        nil

      Enum.all?(entries, fn {_, _, flags} -> flags == [] end) ->
        cond do
          rows == after_rows -> :after
          rows == before -> :before
          true -> :both
        end

      # Only undo an unfinished new address when the original remains
      # usable. Never remove a working address for a tentative replacement.
      Enum.sort(rows) == both and
          Enum.all?(entries, fn {cidr, _, flags} ->
            if cidr in before, do: flags == [], else: flags in [["tentative"], ["duplicated"]]
          end) ->
        :partial

      true ->
        nil
    end
  end

  defp valid_route?([], _, _), do: true

  defp valid_route?([r], gw, nic),
    do:
      r.flags == "UGS" and r.gateway == gw and r.netif == nic.name and r.weight == 1 and
        r.mtu == nic.mtu and not r.special

  defp valid_route?(_, _, _), do: false

  defp conflict?(dest, _) when dest in ["default", "::/0"], do: false
  defp conflict?(dest, target), do: overlap?(network(dest), target)

  defp direct?(row, gw) do
    case network(row.destination) do
      {lo, hi, _, bits} -> bits >= 64 and gw in lo..hi
      _ -> false
    end
  end
end
