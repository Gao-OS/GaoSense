defmodule GaoSenseWeb.ServiceDraft do
  @moduledoc """
  Typed rows for one profile. The server owns row counts, ordering and
  permitted fields. The watchdog separately validates against the live XML.
  """
  @rows %{
    "hosts" => {16, %{"domain" => "", "address" => "", "ttl" => "300"}},
    "forwards" => {8, %{"domain" => "", "address" => ""}},
    "pools" => {8, %{"start" => "", "end" => ""}},
    "reservations" => {16, %{"mac" => "", "address" => "", "hostname" => ""}}
  }

  def groups("unbound"), do: ~w(hosts forwards)
  def groups(service) when service in ~w(dnsmasq kea), do: ~w(pools reservations)

  def limit(group), do: elem(Map.fetch!(@rows, group), 0)
  defp blank(group), do: elem(Map.fetch!(@rows, group), 1)

  def defaults("unbound", demo, _) do
    record = %{"domain" => "printer.example.test", "address" => "192.0.2.10", "ttl" => "300"}
    %{"hosts" => [if(demo, do: record, else: blank("hosts"))], "forwards" => []}
  end

  def defaults(service, demo, interfaces) when service in ~w(dnsmasq kea) do
    pool = %{"start" => "192.0.2.210", "end" => "192.0.2.229"}

    %{
      "interface" => (List.first(interfaces) || %{})[:id] || "",
      "lease" => "3600",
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
    with rows when is_list(rows) <- Map.get(fields, group),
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
    fields = Map.merge(Map.filter(expected, fn {_, v} -> v == [] end), input)
    {:ok, read(expected, fields)}
  rescue
    _ -> :error
  end

  def change(_, _), do: :error

  defp read(expected, received)
       when is_map(expected) and map_size(received) == map_size(expected) do
    Map.new(expected, fn {key, value} -> {key, read(value, Map.fetch!(received, key))} end)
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
      when service in ~w(dnsmasq kea) and map_size(params) == 5 do
    {pool, common} = Map.split(params, ~w(start end))
    load(service, Map.merge(common, %{"pools" => [pool], "reservations" => []}))
  end

  def load(service, params) when is_map(params) do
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

    true = service != "unbound" or fields["hosts"] != [] or fields["forwards"] != []
    json = JSON.encode!(fields)

    if byte_size(json) <= 4096,
      do: {:ok, json},
      else: {:error, "The profile exceeds 4 KiB. Remove some entries."}
  rescue
    _ -> {:error, "Check the required fields, names, addresses and durations."}
  end

  defp valid?(group, rows, _) when is_map_key(@rows, group) do
    template = blank(group)

    is_list(rows) and length(rows) <= limit(group) and (group != "pools" or rows != []) and
      Enum.all?(rows, fn row ->
        map_size(row) == map_size(template) and
          Enum.all?(template, fn {key, _} -> valid?(key, row[key], nil) end)
      end)
  end

  defp valid?(_, v, _) when not is_binary(v) or byte_size(v) not in 1..254, do: false
  defp valid?("interface", id, :stored), do: Regex.match?(~r/\A(?:lan|opt[1-9][0-9]{0,4})\z/, id)
  defp valid?("interface", id, interfaces), do: Enum.any?(interfaces, &(&1.id == id))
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

  defp valid?(_, ip, _), do: ipv4?(ip)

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
