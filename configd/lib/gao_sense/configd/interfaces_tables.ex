defmodule GaoSense.Configd.Interfaces.Tables do
  @moduledoc false

  # Each input is FreeBSD 15.1 libxo JSON from a fixed numeric-mode probe.
  # Keep addresses scoped and retain separate paths to the same destination.
  def parse(key, bytes) do
    result = project(key, JSON.decode!(bytes))
    if byte_size(JSON.encode!(result)) > 524_288, do: {:error, :too_large}, else: {:ok, result}
  rescue
    _ -> {:error, :invalid_response}
  end

  defp project(:ifstats, %{"statistics" => %{"interface" => rows}}) when is_list(rows) do
    # Only AF_LINK rows represent device totals. IPv4 and IPv6 address
    # rows can repeat those counters and must never be summed.
    links =
      for %{"network" => "<Link#" <> _ = link} = row <- rows do
        true = Regex.match?(~r/\A<Link#[0-9]+>\z/, link)

        %{
          name: field(row["name"]),
          rx: counter(row["received-bytes"]),
          tx: counter(row["sent-bytes"]),
          rx_packets: counter(row["received-packets"]),
          tx_packets: counter(row["sent-packets"]),
          rx_errors: counter(row["received-errors"]),
          tx_errors: counter(row["send-errors"]),
          collisions: counter(row["collisions"]),
          rx_drops: counter(row["dropped-packets"])
        }
      end

    true = links != [] and length(links) == length(Enum.uniq_by(links, & &1.name))
    Enum.sort_by(links, & &1.name)
  end

  defp project(:routes, %{"statistics" => %{"route-information" => %{"route-table" => table}}}) do
    for family <- entries(table, "rt-family"),
        name = Map.fetch!(family, "address-family"),
        name in ["Internet", "Internet6"],
        row <- entries(family, "rt-entry") do
      %{
        destination: field(row["destination"]),
        gateway: field(row["gateway"]),
        netif: field(row["interface-name"]),
        flags: field(row["flags"]),
        proto: if(name == "Internet", do: "ipv4", else: "ipv6"),
        mtu: optional_counter(row["mtu"]),
        weight: optional_counter(row["weight"])
      }
    end
  end

  defp project(:arp, %{"arp" => arp}) do
    for row <- entries(arp, "arp-cache"), not flag(row, "incomplete") do
      %{
        ip: field(row["ip-address"]),
        mac: field(row["mac-address"]),
        intf: field(row["interface"]),
        permanent: flag(row, "permanent"),
        expired: flag(row, "expired"),
        expires: optional_counter(row["expires"])
      }
    end
  end

  defp project(:ndp, %{"ndp" => ndp}) do
    for row <- entries(ndp, "neighbor-cache"),
        row["mac-address"] != "(incomplete)" and row["neighbor-state"] != "I" do
      %{
        ip: field(row["address"]),
        mac: field(row["mac-address"]),
        intf: field(row["interface"]),
        permanent: flag(row, "permanent")
      }
    end
  end

  # Only project actual counters. Drop libxo formatting and explanatory text.
  defp project(:protocol, %{"statistics" => statistics}) when is_map(statistics) do
    protocols =
      for {name, fields} <- statistics,
          is_map(fields),
          counters = Map.filter(fields, fn {_, count} -> is_integer(count) and count >= 0 end),
          map_size(counters) > 0,
          into: %{},
          do: {name, counters}

    true = map_size(protocols) > 0
    protocols
  end

  # libxo omits lists that have no entries on some builds.
  defp entries(map, _) when map_size(map) == 0, do: []

  defp entries(map, key) do
    rows = Map.fetch!(map, key)
    true = is_list(rows)
    rows
  end

  defp field(value) when is_binary(value) and byte_size(value) in 1..256 do
    true = String.printable?(value) and not String.contains?(value, ["\n", "\r", "\t"])
    value
  end

  defp counter(n) when is_integer(n) and n >= 0, do: n
  defp optional_counter(nil), do: nil
  defp optional_counter(n), do: counter(n)

  defp flag(row, field) do
    value = Map.get(row, field, false)
    true = is_boolean(value)
    value
  end
end
