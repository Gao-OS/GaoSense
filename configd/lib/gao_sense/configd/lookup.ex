defmodule GaoSense.Configd.Lookup do
  @moduledoc """
  Unprivileged local reference data from fixed OS files and read-only probes.
  MAC queries join passive ARP/NDP observations to
  the installed IEEE database, without using a capture or writable cache.
  """
  alias GaoSense.Configd.{HostDiscovery, Interfaces, Probe}
  @contrib "/usr/local/opnsense/contrib/"
  @files %{
    suites: {"/usr/local/opnsense/scripts/system/rfc5246_cipher_suites.csv", 262_144},
    shells: {"/etc/shells", 65_536},
    dhcp4: {@contrib <> "iana/dhcpv4-options.csv", 262_144},
    dhcp6: {@contrib <> "iana/dhcpv6-parameters-2.csv", 262_144},
    geoip: {"/usr/local/share/GeoIP/alias.stats", 65_536},
    oui: {@contrib <> "ieee/oui.csv", 12_582_912}
  }
  @page 100
  @mac ~r/\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z/i

  def invoke(name, args, read \\ &read/1) do
    with {:ok, data} <- dispatch(name, args, read) do
      if byte_size(JSON.encode!(data)) <= 524_288, do: {:ok, data}, else: {:error, :too_large}
    end
  rescue
    _ -> {:error, :invalid_response}
  catch
    code when code in [:too_large, :unavailable] -> {:error, code}
  end

  defp read(id) when is_map_key(@files, id) do
    {path, size} = Map.fetch!(@files, id)

    with {:ok, %{type: :regular, uid: 0, size: actual, mode: mode}} <- File.lstat(path),
         true <- Bitwise.band(mode, 0o022) == 0 and actual in 1..size,
         {:ok, data} when is_binary(data) and byte_size(data) == actual <-
           File.open(path, [:read, :binary], &IO.binread(&1, actual + 1)) do
      {:ok, data}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp read(:hostwatch), do: HostDiscovery.enabled()
  defp read(key) when key in [:hosts, :hosts_full], do: HostDiscovery.load(key)
  defp read(id), do: Probe.run(id)

  @doc false
  def oui, do: read(:oui)

  @doc false
  def manufacturers(records, data) do
    wanted = MapSet.new(records, &prefix(&1.mac))
    names = for {id, org} <- vendors(data), MapSet.member?(wanted, id), into: %{}, do: {id, org}
    Enum.map(records, &Map.put(&1, :manufacturer, names[prefix(&1.mac)]))
  end

  defp dispatch("openssh.query", [], read) do
    Enum.reduce_while(~w(kex mac cipher key key-sig), {:ok, %{}}, fn key, {:ok, acc} ->
      case read.({:ssh, key}) do
        {:ok, data} ->
          names = String.split(data, "\n", trim: true)
          true = length(names) in 1..1024
          true = Enum.all?(names, &Regex.match?(~r/\A[a-zA-Z0-9._@+-]{1,192}\z/, &1))
          {:cont, {:ok, Map.put(acc, key, names)}}

        error ->
          {:halt, error}
      end
    end)
  end

  # The pinned utility lists the single registered IDPS divert target.
  # It does not claim that Suricata is running or listening.
  defp dispatch("filter.list.diverts", args, _) when args in [[], ["json"]],
    do: {:ok, %{"8000" => "Intrusion Detection"}}

  defp dispatch("filter.geoip.stats", [], read) do
    with {:ok, data} <- read.(:geoip) do
      %{"address_count" => addresses, "file_count" => files} = stats = JSON.decode!(data)
      true = is_integer(addresses) and addresses >= 0 and is_integer(files) and files >= 0

      extra =
        for key <- ~w(timestamp locations_filename address_sources),
            Map.has_key?(stats, key),
            into: %{},
            do: {key, metadata(key, stats[key])}

      {:ok, Map.merge(%{address_count: addresses, file_count: files}, extra)}
    end
  end

  defp dispatch("kea.list.dhcp_options", [], read), do: iana(:dhcp4, 255, read)
  defp dispatch("kea.list.dhcp_options6", [], read), do: iana(:dhcp6, 65535, read)

  defp dispatch("dnsmasq.list.dhcp_options", [], read), do: options(:dhcp4, :help4, 255, read)
  defp dispatch("dnsmasq.list.dhcp_options6", [], read), do: options(:dhcp6, :help6, 65535, read)

  defp dispatch("interface.list.macdb" = name, [], read), do: dispatch(name, ["0"], read)

  defp dispatch("interface.list.macdb", [offset], read) do
    if Regex.match?(~r/\A(?:0|[1-9][0-9]{0,4})\z/, offset) do
      start = String.to_integer(offset)

      with {:ok, data} <- read.(:oui) do
        # Produce deterministic pages of the complete indexed database.
        # A digest lets callers detect replacement between pages.
        index = data |> vendors() |> Map.new()
        if map_size(index) > 100_000, do: throw(:too_large)
        page = index |> Map.keys() |> Enum.sort() |> Enum.slice(start, @page)
        next = if start + @page < map_size(index), do: start + @page
        digest = Base.encode16(:crypto.hash(:sha256, data), case: :lower)

        {:ok,
         %{
           offset: start,
           next: next,
           total: map_size(index),
           sha256: digest,
           vendors: Map.take(index, page)
         }}
      end
    else
      {:error, :invalid_parameters}
    end
  end

  defp dispatch("interface.capture.macinfo", args, read) when length(args) <= 1 do
    if args == [] or Regex.match?(@mac, hd(args)) do
      with {:ok, arp} <- Interfaces.numeric_neighbors(:arp, read),
           {:ok, ndp} <- Interfaces.numeric_neighbors(:ndp, read),
           {:ok, data} <- read.(:oui) do
        # A no-argument console preview is limited to 32 observed MACs.
        macs =
          if args == [],
            do: for(row <- arp ++ ndp, Regex.match?(@mac, row.mac), do: row.mac),
            else: args

        keys = macs |> Enum.map(&String.downcase/1) |> Enum.uniq() |> Enum.take(32)
        wanted = MapSet.new(keys, &prefix/1)

        names =
          for {id, org} <- vendors(data), MapSet.member?(wanted, id), into: %{}, do: {id, org}

        matches =
          for mac <- keys do
            %{
              mac: mac,
              org: names[prefix(mac)],
              ip: addresses(arp, mac),
              ip6: addresses(ndp, mac)
            }
          end

        {:ok, if(args == [], do: matches, else: hd(matches))}
      end
    else
      {:error, :invalid_parameters}
    end
  end

  defp dispatch(name, [], read) when name in ~w(hostwatch.dump hostwatch.dump_full) do
    case read.(:hostwatch) do
      {:ok, true} ->
        key = if name == "hostwatch.dump_full", do: :hosts_full, else: :hosts
        with {:ok, bytes} <- read.(key), do: {:ok, HostDiscovery.records(key, bytes)}

      {:ok, false} ->
        neighbors(name, read)

      {:error, _} = error ->
        error
    end
  end

  defp dispatch(name, args, read), do: GaoSense.Configd.SystemCatalog.invoke(name, args, read)

  defp neighbors(name, read) do
    full = name == "hostwatch.dump_full"

    with {:ok, arp} <- Interfaces.numeric_neighbors(:arp, read),
         {:ok, ndp} <- Interfaces.numeric_neighbors(:ndp, read),
         {:ok, data} <- if(full, do: read.(:oui), else: {:ok, nil}) do
      rows = Enum.filter(arp ++ ndp, &Regex.match?(@mac, &1.mac))
      rows = if full, do: manufacturers(rows, data), else: rows

      records =
        for row <- rows do
          ip = hd(String.split(row.ip, "%", parts: 2))

          entry = %{
            source: "arp-ndp",
            ip_address: ip,
            ether: String.downcase(row.mac),
            ifname: row.intf
          }

          if full,
            do: Map.merge(entry, %{vendor: row.manufacturer, first_seen: nil, last_seen: nil}),
            else: entry
        end

      {:ok, records}
    end
  end

  defp metadata(_, nil), do: nil

  defp metadata("timestamp", value) do
    {:ok, timestamp} = NaiveDateTime.from_iso8601(value)
    NaiveDateTime.to_iso8601(timestamp)
  end

  defp metadata("address_sources", map) when is_map(map) do
    for key <- ~w(IPv4 IPv6), into: %{}, do: {key, metadata("filename", map[key])}
  end

  defp metadata(key, text) when key in ~w(filename locations_filename) and is_binary(text) do
    basename = Path.basename(text)
    true = Regex.match?(~r/\A[A-Za-z0-9_-][A-Za-z0-9_.-]{0,190}\.csv\z/, basename)
    basename
  end

  defp prefix(mac), do: mac |> String.replace(":", "") |> binary_part(0, 6) |> String.upcase()

  defp addresses(rows, mac) do
    for row <- rows, String.downcase(row.mac) == mac, do: row.ip
  end

  defp vendors(data) do
    data
    |> csv()
    |> Stream.filter(fn
      [_, id, org | _] -> Regex.match?(~r/\A[0-9A-F]{6}\z/, id) and byte_size(org) in 1..512
      _ -> false
    end)
    |> Stream.map(fn [_, id, org | _] -> {id, String.trim(org)} end)
  end

  defp options(file, mode, max, read) do
    with {:ok, data} <- read.(file), {:ok, help} <- read.(mode) do
      common =
        for line <- String.split(help, "\n"),
            [_, code, label] <- Regex.scan(~r/\A\s*([0-9]{1,5})\s+(\S[^\r\n]{0,191})\s*\z/, line),
            String.to_integer(code) <= max,
            into: %{},
            do: {code, "#{String.trim(label)} [#{code}]"}

      true = map_size(common) > 0

      %{"Assigned" => assigned, "Unassigned" => unassigned} = assigned(data, max)
      keys = Map.keys(common)

      {:ok,
       %{
         "Common" => common,
         "Assigned" => Map.drop(assigned, keys),
         "Unassigned" => Map.drop(unassigned, keys)
       }}
    end
  end

  defp iana(file, max, read) do
    with {:ok, data} <- read.(file), do: {:ok, assigned(data, max)}
  end

  defp assigned(data, max) do
    {assigned, unassigned, _} =
      Enum.reduce(csv(data), {%{}, %{}, 0}, fn
        [range, name | _], acc ->
          case Regex.run(~r/\A([0-9]{1,5})(?:-([0-9]{1,5}))?\z/, range) do
            [_, n] -> add_codes(n, n, name, max, acc)
            [_, lo, hi] -> add_codes(lo, hi, name, max, acc)
            _ -> acc
          end

        _, acc ->
          acc
      end)

    true = map_size(assigned) > 0
    %{"Assigned" => assigned, "Unassigned" => unassigned}
  end

  defp add_codes(lo, hi, name, max, {a, u, cost} = acc) do
    first = String.to_integer(lo)
    last = String.to_integer(hi)
    true = first <= last and last <= max
    label = name |> String.trim() |> String.downcase() |> String.replace(~r/\r?\n/, " ")
    unused = label in ["unassigned", "removed/unassigned"]

    cond do
      label in ["", "pad", "end", "reserved"] or (unused and max == 65535) ->
        acc

      last - first + 1 + cost > 2048 or byte_size(label) > 256 ->
        throw(:too_large)

      true ->
        entries = Map.new(first..last, &{Integer.to_string(&1), "#{label} [#{&1}]"})
        count = cost + map_size(entries)
        if unused, do: {a, Map.merge(u, entries), count}, else: {Map.merge(a, entries), u, count}
    end
  end

  # Walk one record at a time. IANA descriptions may contain embedded
  # CRLF and IEEE vendor names can contain quotes or commas.
  defp csv(data) do
    true = String.valid?(data)

    Stream.unfold(data, fn
      "" -> nil
      rest -> fields(rest, [])
    end)
  end

  @field ~r/\A(?:"((?:[^"]++|"")*+)"|([^,"\r\n]*+))(,|\r?\n|\z)/
  defp fields(data, acc) when length(acc) < 32 do
    [matched, quoted, plain, separator] = Regex.run(@field, data)
    value = if quoted == "", do: plain, else: String.replace(quoted, "\"\"", "\"")
    bytes = byte_size(matched)
    remaining = binary_part(data, bytes, byte_size(data) - bytes)

    if separator == ",",
      do: fields(remaining, [value | acc]),
      else: {Enum.reverse([value | acc]), remaining}
  end
end
