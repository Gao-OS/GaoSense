defmodule GaoSenseWeb.ServiceDraft do
  @moduledoc """
  Typed rows for one profile. The server owns row counts, ordering and
  permitted fields. The watchdog separately validates against the live XML.
  """
  @rows %{
    "hosts" => {16, %{"domain" => "", "address" => "", "ttl" => "300"}},
    "blocked" => {16, %{"domain" => ""}},
    "forwards" => {8, %{"domain" => "", "address" => ""}},
    "pools" => {8, %{"start" => "", "end" => ""}},
    "dhcp6" => {1, %{"start" => "", "end" => "", "dns" => ""}},
    "delegation" => {1, %{"prefix" => "", "length" => "56", "size" => "64"}},
    "reservations6" => {16, %{"duid" => "", "address" => "", "hostname" => ""}},
    "reservations" => {16, %{"mac" => "", "address" => "", "hostname" => ""}}
  }

  def groups("unbound"), do: ~w(hosts forwards blocked)
  def groups("dnsmasq"), do: ~w(pools reservations dhcp6)
  def groups("kea6"), do: ~w(dhcp6 reservations6 delegation)
  def groups("radvd"), do: []
  def groups("kea"), do: ~w(pools reservations)

  def limit(group), do: elem(Map.fetch!(@rows, group), 0)
  defp blank(group), do: elem(Map.fetch!(@rows, group), 1)

  def defaults("unbound", demo, _) do
    record = %{"domain" => "printer.example.test", "address" => "192.0.2.10", "ttl" => "300"}
    %{"hosts" => [if(demo, do: record, else: blank("hosts"))], "forwards" => [], "blocked" => []}
  end

  def defaults("kea6", demo, interfaces) do
    pool = %{"start" => "2001:db8:1::100", "end" => "2001:db8:1::1ff", "dns" => "2001:db8:1::53"}

    %{
      "interface" => (List.first(interfaces) || %{})[:id] || "",
      "lease" => "3600",
      "dhcp6" => [if(demo, do: pool, else: blank("dhcp6"))],
      "reservations6" => [],
      "delegation" => []
    }
  end

  def defaults("radvd", demo, interfaces) do
    %{
      "interface" => (List.first(interfaces) || %{})[:id] || "",
      "mode" => "managed",
      "dns6" => if(demo, do: "2001:db8:1::53", else: "")
    }
  end

  def defaults("dnsmasq", demo, interfaces),
    do: Map.put(defaults("kea", demo, interfaces), "dhcp6", [])

  def defaults("kea", demo, interfaces) do
    pool = %{"start" => "192.0.2.210", "end" => "192.0.2.229"}

    %{
      "interface" => (List.first(interfaces) || %{})[:id] || "",
      "lease" => "3600",
      "domain" => "",
      "dns" => if(demo, do: "192.0.2.1", else: ""),
      "pools" => [if(demo, do: pool, else: blank("pools"))],
      "reservations" => []
    }
  end

  def add(fields, group) do
    case Map.get(fields, group) do
      rows when is_list(rows) ->
        if length(rows) < limit(group),
          do: Map.put(fields, group, rows ++ [blank(group)]),
          else: fields

      _ ->
        fields
    end
  end

  def remove(fields, group, index) do
    with false <- group == "dhcp6" and Map.has_key?(fields, "delegation"),
         rows when is_list(rows) <- Map.get(fields, group),
         true <- is_binary(index) and byte_size(index) in 1..2,
         {i, ""} when i >= 0 and i < length(rows) <- Integer.parse(index),
         true <- index == Integer.to_string(i) and (group != "pools" or length(rows) > 1) do
      Map.put(fields, group, List.delete_at(rows, i))
    else
      _ -> fields
    end
  end

  # LiveView sends numeric string keys and omits empty row groups.
  def change(expected, input) when is_map(input) do
    empty = Map.filter(expected, fn {k, v} -> v == [] or (k == "domain" and v == "") end)
    fields = Map.merge(empty, input)
    {:ok, read(expected, fields)}
  rescue
    _ -> :error
  end

  def change(_, _), do: :error

  defp read(expected, received)
       when is_map(expected) and map_size(received) == map_size(expected) do
    Map.new(expected, fn {key, value} ->
      entry = Map.fetch!(received, key)

      if key == "duid" and is_binary(entry) and byte_size(entry) <= 383,
        do: {key, entry},
        else: {key, read(value, entry)}
    end)
  end

  defp read(expected, received)
       when is_list(expected) and map_size(received) == length(expected) do
    Enum.with_index(expected, fn row, i ->
      read(row, Map.fetch!(received, Integer.to_string(i)))
    end)
  end

  defp read([], []), do: []
  defp read(expected, value) when is_binary(expected) and byte_size(value) <= 254, do: value

  # Legacy single-entry profiles can be opened as a new draft.
  def load("unbound", %{"domain" => _} = params) when map_size(params) == 3,
    do: load("unbound", %{"hosts" => [params], "forwards" => []})

  def load(service, %{"start" => _, "end" => _} = params)
      when service in ~w(dnsmasq kea) and map_size(params) in 5..6 do
    if Map.drop(params, ~w(interface start end lease dns domain)) == %{} do
      {pool, common} = Map.split(params, ~w(start end))
      load(service, Map.merge(common, %{"pools" => [pool], "reservations" => []}))
    end
  end

  def load(service, %{"domain" => ""}) when service in ~w(dnsmasq kea), do: nil

  def load("dnsmasq", %{"dhcp6" => []}), do: nil

  def load("kea6", %{"reservations6" => _}), do: nil

  def load(service, params) when is_map(params) do
    params =
      if service == "kea6" do
        {rows, params} = Map.pop(params, "reservations", [])
        Map.put(params, "reservations6", rows)
      else
        params
      end

    params = if service in ~w(dnsmasq kea), do: Map.put_new(params, "domain", ""), else: params

    params = if service == "dnsmasq", do: Map.put_new(params, "dhcp6", []), else: params
    params = if service == "unbound", do: Map.put_new(params, "blocked", []), else: params

    case encode(service, params, :stored) do
      {:ok, _} -> params
      _ -> nil
    end
  end

  def load(_, _), do: nil

  def encode(service, fields, interfaces) do
    expected = defaults(service, false, [])
    true = map_size(fields) == map_size(expected)

    true =
      Enum.all?(expected, fn {key, _} -> valid?(key, Map.fetch!(fields, key), interfaces) end)

    true = service != "unbound" or unique_records?(fields)

    true =
      service != "kea6" or
        (fields["dhcp6"] != [] and
           Enum.all?(fields["delegation"], fn pd ->
             String.to_integer(pd["size"]) > String.to_integer(pd["length"])
           end))

    # Omit an empty optional suffix to preserve the previous wire format and hash.
    params = if fields["domain"] == "", do: Map.delete(fields, "domain"), else: fields
    params = if fields["dhcp6"] == [], do: Map.delete(params, "dhcp6"), else: params
    params = if fields["blocked"] == [], do: Map.delete(params, "blocked"), else: params

    params =
      case Map.pop(params, "reservations6", []) do
        {[], rest} -> rest
        {rows, rest} -> Map.put(rest, "reservations", rows)
      end

    json = JSON.encode!(params)

    if byte_size(json) <= 4096,
      do: {:ok, json},
      else: {:error, "The profile exceeds 4 KiB. Remove some entries."}
  rescue
    _ -> {:error, "Check the required fields, names, addresses and durations."}
  end

  defp unique_records?(%{"hosts" => hosts, "forwards" => forwards, "blocked" => blocks}) do
    identities =
      for row <- hosts do
        name = row["domain"] |> String.downcase() |> String.trim_trailing(".")
        {name, String.contains?(row["address"], ":")}
      end

    existing = for row <- hosts ++ forwards, do: normalize(row)

    Enum.reduce(blocks, ~w(localhost local arpa onion) ++ existing, fn row, names ->
      name = normalize(row)

      false =
        Enum.any?(
          names,
          &(name == &1 or String.ends_with?(name, "." <> &1) or
              String.ends_with?(&1, "." <> name))
        )

      [name | names]
    end)

    (hosts != [] or forwards != []) and Enum.uniq(identities) == identities
  end

  defp normalize(row),
    do: row["domain"] |> String.downcase(:ascii) |> String.replace_suffix(".", "")

  defp valid?(group, rows, _) when is_map_key(@rows, group) do
    template = blank(group)

    is_list(rows) and length(rows) <= limit(group) and (group != "pools" or rows != []) and
      Enum.all?(rows, fn row ->
        map_size(row) == map_size(template) and
          Enum.all?(template, fn {key, _} -> valid?(key, row[key], group) end)
      end)
  end

  defp valid?("duid", duid, "reservations6"), do: GaoSense.Configd.KeaReservations.duid?(duid)
  defp valid?("domain", "", context) when context == :stored or is_list(context), do: true
  defp valid?(_, v, _) when not is_binary(v) or byte_size(v) not in 1..254, do: false
  defp valid?("interface", id, :stored), do: Regex.match?(~r/\A(?:lan|opt[1-9][0-9]{0,4})\z/, id)
  defp valid?("interface", id, interfaces), do: Enum.any?(interfaces, &(&1.id == id))
  defp valid?("mode", mode, _), do: mode in ~w(managed assisted slaac)
  defp valid?("dns6", ip, _), do: ipv6?(ip)
  defp valid?("prefix", ip, "delegation"), do: ipv6?(ip)
  defp valid?("length", value, "delegation"), do: duration?(value, 48..63)
  defp valid?("size", value, "delegation"), do: duration?(value, 49..64)
  defp valid?("lease", seconds, _), do: duration?(seconds, 600..604_800)
  defp valid?("ttl", seconds, _), do: duration?(seconds, 60..86_400)

  defp valid?("hostname", name, _) do
    label?(name) and not Regex.match?(~r/\A(?:ignore|infinite|wpad|[0-9]+[wdhms]?)\z/i, name)
  end

  defp valid?("mac", mac, _) do
    Regex.match?(~r/\A[0-9a-f][02468ace](?::[0-9a-f]{2}){5}\z/i, mac) and
      mac != "00:00:00:00:00:00"
  end

  defp valid?("domain", name, _) do
    domain = String.replace_suffix(name, ".", "")

    byte_size(domain) <= 253 and String.contains?(domain, ".") and
      not Regex.match?(~r/\A[0-9.]+\z/, domain) and
      Enum.all?(String.split(domain, "."), &label?/1)
  end

  defp valid?("address", ip, group) when group in ~w(hosts forwards), do: ipv6?(ip) or ipv4?(ip)
  defp valid?("address", ip, "reservations6"), do: ipv6?(ip)
  defp valid?(_, ip, "dhcp6"), do: ipv6?(ip)
  defp valid?(_, ip, _), do: ipv4?(ip)

  def ipv6?(ip) do
    with true <- Regex.match?(~r/\A[0-9A-Fa-f:]{2,39}\z/, ip),
         {:ok, {prefix, _, _, _, _, _, _, _}} <-
           :inet.parse_ipv6strict_address(String.to_charlist(ip)) do
      prefix in 0x2000..0x3FFF or prefix in 0xFC00..0xFDFF
    else
      _ -> false
    end
  end

  defp label?(name), do: Regex.match?(~r/\A[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\z/, name)

  def ipv4?(ip) do
    case :inet.parse_ipv4strict_address(String.to_charlist(ip)) do
      {:ok, {a, b, _, _} = address} when a in 1..223 and a != 127 and {a, b} != {169, 254} ->
        to_string(:inet.ntoa(address)) == ip

      _ ->
        false
    end
  end

  defp duration?(seconds, range) do
    case Integer.parse(seconds) do
      {n, ""} -> n in range and Integer.to_string(n) == seconds
      _ -> false
    end
  end
end
