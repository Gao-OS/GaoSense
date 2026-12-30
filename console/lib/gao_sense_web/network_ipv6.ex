defmodule GaoSenseWeb.NetworkIPv6 do
  @moduledoc """
  Shortlist IPv6 proposals from the current snapshot. The watchdog still
  checks both live and saved prefixes, ownership and routing constraints.
  """
  @subnet_size 18_446_744_073_709_551_616

  def address(interfaces, op, fields) do
    with %{device: device} = nic <- Enum.find(interfaces, &(&1.device == fields["device"])),
         {:ok, ip, 64} <- prefix(fields["address"]),
         true <- rem(ip, @subnet_size) != 0,
         true <- eligible?(op, observed(nic), ip),
         false <-
           Enum.any?(interfaces, fn other ->
             other.device != device and Enum.any?(observed(other), &(subnet(&1) == subnet(ip)))
           end) do
      {:ok, device, fields["address"]}
    else
      _ ->
        {:error,
         "Use one canonical global or unique local IPv6 address with /64. Add to an unnumbered IPv6 link, change within the same prefix or remove the current address."}
    end
  end

  defp eligible?("address6-add", [], _), do: true
  defp eligible?("address6-set", [old], ip), do: old != ip and subnet(old) == subnet(ip)
  defp eligible?("address6-delete", [ip], ip), do: true
  defp eligible?(_, _, _), do: false

  def static?(cidr) do
    case prefix(cidr) do
      {:ok, ip, 64} -> rem(ip, @subnet_size) != 0
      _ -> false
    end
  end

  def destination?(cidr) do
    case prefix(cidr) do
      {:ok, ip, bits} when bits in 16..124 -> rem(ip, Integer.pow(2, 128 - bits)) == 0
      _ -> false
    end
  end

  def delegated?(cidr, gateway) do
    with {:ok, _, bits} when bits in 49..64 <- prefix(cidr),
         true <- destination?(cidr),
         {:ok, hop} <- parse(gateway) do
      rem(hop, @subnet_size) != 0 and hop not in range(cidr)
    else
      _ -> false
    end
  end

  def route(ctx, op, fields) do
    definition =
      if op == "route6-delete", do: "interface.route.del", else: "interface.routes.configure"

    with true <- definition in ctx.actions,
         true <- destination?(fields["prefix"]),
         {:ok, hop} <- next_hop(ctx, fields["gateway"]),
         destination = range(fields["prefix"]),
         false <- hop in destination,
         false <-
           Enum.any?(Enum.flat_map(ctx.assignments, &observed/1), fn own ->
             first = subnet(own) * @subnet_size
             not Range.disjoint?(first..(first + @subnet_size - 1), destination)
           end) do
      {:ok, fields["prefix"], fields["gateway"]}
    else
      _ ->
        {:error,
         "Use a canonical IPv6 network (/16–/124) and an on-link gateway outside it. Import the matching route action."}
    end
  end

  def next_hop(ctx, value) do
    with {:ok, hop} <- parse(value),
         true <- rem(hop, @subnet_size) != 0,
         addresses = Enum.flat_map(ctx.assignments, &observed/1),
         false <- hop in addresses,
         true <- Enum.count(addresses, &(subnet(&1) == subnet(hop))) == 1 do
      {:ok, hop}
    else
      _ -> :error
    end
  end

  defp subnet(ip), do: div(ip, @subnet_size)

  defp observed(nic) do
    for text <- String.split(nic.addresses, ", ", trim: true), {:ok, ip} <- [parse(text)], do: ip
  end

  def range(value) do
    {:ok, ip, bits} = prefix(value)
    ip..(ip + Integer.pow(2, 128 - bits) - 1)
  end

  defp prefix(value) when is_binary(value) and byte_size(value) <= 43 do
    with [address, bits] <- String.split(value, "/"),
         true <- Regex.match?(~r/\A[1-9][0-9]{1,2}\z/, bits),
         {:ok, ip} <- parse(address) do
      {:ok, ip, String.to_integer(bits)}
    else
      _ -> :error
    end
  end

  defp prefix(_), do: :error

  defp parse(value) when is_binary(value) and byte_size(value) <= 39 do
    with {:ok, {a, _, _, _, _, _, _, _} = parts} when a in 0x2000..0x3FFF or a in 0xFC00..0xFDFF <-
           :inet.parse_ipv6strict_address(:binary.bin_to_list(value)),
         ^value <- to_string(:inet.ntoa(parts)) do
      {:ok, Enum.reduce(Tuple.to_list(parts), 0, fn word, ip -> ip * 65_536 + word end)}
    else
      _ -> :error
    end
  end

  defp parse(_), do: :error
end
