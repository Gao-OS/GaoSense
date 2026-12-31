defmodule GaoSenseWeb.ServiceImpact do
  @moduledoc "Summaries of generated service files. The full reviewed diff remains authoritative."
  alias GaoSense.Configd.{DNSPolicy, KeaReservations}

  def compare("unbound", %{previous: old, content: new}) do
    delta = DNSPolicy.delta(old, new)

    stats =
      for {label, pattern} <- [
            {"Records", ~r/^    local-data: /m},
            {"Forwarders", ~r/^forward-zone:$/m}
          ],
          a = length(Regex.scan(pattern, old)),
          b = length(Regex.scan(pattern, new)),
          a != b,
          do: "#{label} #{a} → #{b}"

    stats ++ count("Block", delta.block) ++ count("Remove block", delta.remove)
  end

  def compare(service, %{previous: old, content: new}) when service in ~w(dnsmasq kea kea6) do
    bindings = if service in ~w(kea kea6), do: reservations(service, old, new), else: []
    old = pools(service, old)
    new = pools(service, new)

    stats =
      for {key, title} <- [v4: "IPv4 capacity", v6: "IPv6 capacity", bindings: "Reservations"],
          old[key] != new[key],
          do: "#{title} #{old[key]} → #{new[key]}"

    stats ++ bindings
  rescue
    _ -> []
  end

  def compare(_, _), do: []
  defp count(_, []), do: []
  defp count(label, list), do: ["#{label} × #{length(list)}"]

  defp reservations(service, old, new) do
    rows = KeaReservations.edits(old, new, service)

    count("Add binding", Enum.filter(rows, &is_nil(&1.old))) ++
      count("Edit binding", Enum.filter(rows, &(&1.old && &1.new))) ++
      count("Remove binding", Enum.filter(rows, &is_nil(&1.new)))
  end

  defp pools(_, ""), do: %{v4: 0, v6: 0, bindings: 0}

  defp pools("dnsmasq", bytes) do
    ranges = Regex.scan(~r/^dhcp-range=tag:[^,\n]+,set:gaosense(6?),([^,\n]+),([^,\n]+),/m, bytes)
    true = ranges != [] and length(ranges) == length(Regex.scan(~r/^dhcp-range=/m, bytes))
    bindings = length(Regex.scan(~r/^dhcp-host=/m, bytes))

    Enum.reduce(ranges, %{v4: 0, v6: 0, bindings: bindings}, fn [_, suffix, first, last], acc ->
      key = if suffix == "6", do: :v6, else: :v4
      Map.update!(acc, key, &(&1 + capacity(first, last)))
    end)
  end

  defp pools(service, bytes) do
    {family, key} = if service == "kea6", do: {"6", :v6}, else: {"4", :v4}
    [subnet] = get_in(JSON.decode!(bytes), ["Dhcp" <> family, "subnet" <> family])

    count =
      Enum.reduce(subnet["pools"], 0, fn %{"pool" => range}, acc ->
        [first, last] = String.split(range, " - ")
        acc + capacity(first, last)
      end)

    Map.put(%{v4: 0, v6: 0, bindings: length(Map.get(subnet, "reservations", []))}, key, count)
  end

  defp capacity(first, last) do
    a = integer(first)
    b = integer(last)
    true = b >= a and b - a < 18_446_744_073_709_551_616
    b - a + 1
  end

  defp integer(ip) do
    {:ok, tuple} = :inet.parse_strict_address(String.to_charlist(ip))
    base = if tuple_size(tuple) == 4, do: 256, else: 65_536
    Enum.reduce(Tuple.to_list(tuple), 0, &(&1 + base * &2))
  end
end
