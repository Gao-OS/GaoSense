defmodule GaoSense.Configd.Interfaces do
  @moduledoc """
  Passive local interface diagnostics. Arguments only select an already
  collected interface or a supported representation. They never become
  arguments to a FreeBSD executable.
  """

  alias GaoSense.Configd.{Interfaces.Tables, Lookup, Probe}

  @with_name ~w(interface.address interface.list.ifconfig interface.list.stats)
  @actions @with_name ++ ~w(interface.show.traffic interface.routes.list interface.list.arp
                            interface.list.ndp interface.show.protocol)

  def invoke(name, args, sample, config), do: invoke(name, args, sample, config, &read/1)

  @doc false
  def invoke(name, args, sample, config, read) do
    case {name, args} do
      {"interface.routes.list", values}
      when values in [[], ["-n"], ["json"], ["-n", "json"], ["json", "-n"]] ->
        # The newer definition groups equal-cost paths. Preserve flat
        # records for consumers explicitly requesting the older numeric view.
        with {:ok, rows} <- tables(:routes, read) do
          if values == [], do: bounded(Tables.multipath(rows)), else: {:ok, rows}
        end

      {"interface.list.arp", values}
      when values in [[], ["json"], ["-r"], ["-r", "json"], ["json", "-r"]] ->
        neighbors(:arp, "-r" in values, read)

      {"interface.list.ndp", values} when values in [[], ["json"]] ->
        neighbors(:ndp, false, read)

      {"interface.show.protocol", []} ->
        tables(:protocol, read)

      {"interface.show.traffic", []} ->
        with {:ok, rows} <- stats(sample, read) do
          by_device = Map.new(rows, &{&1.name, &1})

          mapped =
            for %{enabled: true, id: id, device: device} <- config.interfaces,
                row = by_device[device],
                into: %{},
                do: {id, row}

          {:ok, %{time: System.system_time(:microsecond) / 1_000_000, interfaces: mapped}}
        end

      {action, []} when action in @with_name ->
        select(action, nil, sample, config, read)

      {action, [key]} when action in @with_name and is_binary(key) and byte_size(key) in 1..64 ->
        if Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]*\z/, key),
          do: select(action, key, sample, config, read),
          else: {:error, :invalid_parameters}

      {action, _} when action in @actions ->
        {:error, :invalid_parameters}

      _ ->
        {:error, :unsupported}
    end
  end

  defp read(:addresses) do
    with {:unix, :freebsd} <- :os.type(),
         {:ok, [_ | _] = rows} <- :inet.getifaddrs() do
      {:ok, rows}
    else
      {:error, _} -> {:error, :unavailable}
      {:ok, []} -> {:error, :unavailable}
      _ -> {:error, :unsupported}
    end
  end

  defp read(:oui), do: Lookup.oui()

  defp read(:hosts_file) do
    {:ok, GaoSense.Configd.Inspection.regular("/etc/hosts", true)}
  catch
    :unavailable -> {:error, :unavailable}
  end

  defp read(key), do: Probe.run(key)

  @doc false
  def numeric_neighbors(key, read) when key in [:arp, :ndp], do: tables(key, read)

  defp neighbors(key, names?, read) do
    with {:ok, rows} <- numeric_neighbors(key, read),
         {:ok, hosts} <- if(names?, do: read.(:hosts_file), else: {:ok, ""}) do
      aliases =
        for line <- String.split(hosts, "\n"),
            [ip, name | _] <- [String.split(hd(String.split(line, "#", parts: 2)))],
            Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9._-]{0,252}\z/, name),
            into: %{},
            do: {ip, name}

      rows = if names?, do: Enum.map(rows, &Map.put(&1, :hostname, aliases[&1.ip])), else: rows

      case rows == [] || read.(:oui) do
        true -> {:ok, []}
        {:ok, data} -> bounded(Lookup.manufacturers(rows, data))
        {:error, :unavailable} -> bounded(Enum.map(rows, &Map.put(&1, :manufacturer, nil)))
        error -> error
      end
    end
  rescue
    _ -> {:error, :invalid_response}
  end

  defp bounded(value) do
    if byte_size(JSON.encode!(value)) <= 524_288, do: {:ok, value}, else: {:error, :too_large}
  end

  defp tables(key, read) do
    with {:ok, bytes} <- read.(key), do: Tables.parse(key, bytes)
  end

  # Respect the same collection switch as the monitor. An explicit request
  # must not let callers obtain statistics when collection is disabled.
  defp stats(%{traffic: rows}, read) when is_list(rows), do: tables(:ifstats, read)
  defp stats(_, _), do: {:error, :unavailable}

  defp select("interface.list.stats", key, sample, config, read) do
    with {:ok, rows} <- stats(sample, read), do: filter(rows, key, config)
  end

  defp select("interface.list.ifconfig", key, _, config, read) do
    with {:ok, rows} <- devices(read), do: filter(rows, key, config)
  end

  defp select("interface.address", key, _, config, read) do
    with {:ok, rows} <- devices(read) do
      # An explicitly selected kernel name is also useful on a fresh host
      # where the saved assignments do not match the installed hardware.
      targets =
        if key do
          [%{id: key, device: device(config, key)}]
        else
          config.interfaces
        end

      by_name = Map.new(rows, &{&1.name, &1})

      result =
        for %{id: id, device: name} <- targets, row = by_name[name], into: %{} do
          {id, Enum.map(["inet", "inet6"], &primary(row, id, &1))}
        end

      if key && map_size(result) == 0, do: {:error, :unavailable}, else: {:ok, result}
    end
  end

  defp device(config, key) do
    case Enum.filter(config.interfaces, &(&1.id == key)) do
      [] -> key
      [mapping] -> mapping.device
      _ -> nil
    end
  end

  defp filter(rows, nil, _), do: {:ok, rows}

  defp filter(rows, key, config) do
    name = device(config, key)

    case Enum.filter(rows, &(&1.name == name)) do
      [] -> {:error, :unavailable}
      matches -> {:ok, matches}
    end
  end

  # getifaddrs retains the netmask alongside each address. Avoid deriving
  # network metadata from human-readable strings in the dashboard sample.
  defp devices(read) do
    with {:ok, rows} <- read.(:addresses) do
      devices =
        for {name, properties} <- rows do
          details = addresses(properties) |> Enum.uniq()

          state =
            case Enum.uniq(for {:flags, flags} <- properties, do: :up in flags) do
              [true] -> "running"
              [false] -> "stopped"
              _ -> "unknown"
            end

          flags =
            for {:flags, values} <- properties,
                flag <- values,
                is_atom(flag),
                uniq: true,
                do: Atom.to_string(flag)

          mac =
            case properties[:hwaddr] do
              bytes when is_list(bytes) and length(bytes) == 6 ->
                Enum.map_join(bytes, ":", &Base.encode16(<<&1>>, case: :lower))

              _ ->
                nil
            end

          %{
            name: to_string(name),
            flags: flags,
            mac: mac,
            status: state,
            addresses: Enum.map(details, & &1.address),
            details: details
          }
        end

      {:ok, Enum.sort_by(devices, & &1.name)}
    end
  end

  defp addresses([{:addr, ip} | rest]) when tuple_size(ip) in [4, 8] do
    {attrs, next} = Enum.split_while(rest, fn {key, _} -> key != :addr end)
    {network, bits} = subnet(ip, attrs[:netmask])

    row = %{
      address: to_string(:inet.ntoa(ip)),
      family: if(tuple_size(ip) == 4, do: "inet", else: "inet6"),
      broadcast: endpoint(attrs[:broadaddr], ip),
      peer: endpoint(attrs[:dstaddr], ip),
      network: network,
      bits: bits
    }

    [row | addresses(next)]
  end

  defp addresses([_ | rest]), do: addresses(rest)
  defp addresses([]), do: []

  defp endpoint(addr, ip) when tuple_size(addr) == tuple_size(ip), do: to_string(:inet.ntoa(addr))
  defp endpoint(_, _), do: nil

  defp subnet(ip, mask) when tuple_size(mask) == tuple_size(ip) do
    width = if tuple_size(ip) == 4, do: 8, else: 16
    binary = for word <- Tuple.to_list(mask), into: <<>>, do: <<word::size(width)>>

    case prefix(binary, 0) do
      nil ->
        {nil, nil}

      bits ->
        net = Enum.zip_with(Tuple.to_list(ip), Tuple.to_list(mask), &Bitwise.band/2)
        {to_string(:inet.ntoa(List.to_tuple(net))) <> "/#{bits}", bits}
    end
  end

  defp subnet(_, _), do: {nil, nil}

  defp prefix(<<1::1, rest::bitstring>>, n), do: prefix(rest, n + 1)
  defp prefix(rest, n), do: if(rest == <<0::size(bit_size(rest))>>, do: n)

  # Keep kernel order within a family. Avoid link-local and unspecified
  # addresses and prefer routable IPv6 over unique-local aliases.
  defp primary(row, id, family) do
    candidates = Enum.filter(row.details, &(&1.family == family and not link_local?(&1.address)))

    candidate =
      Enum.find(
        candidates,
        &(family != "inet6" or not String.starts_with?(&1.address, ["fc", "fd"]))
      ) || List.first(candidates)

    data = candidate || %{address: nil, bits: nil, network: nil, family: family}
    Map.merge(data, %{device: row.name, interface: id})
  end

  defp link_local?(<<"fe", h, _::binary>>) when h in ~c"89ab", do: true
  defp link_local?("169.254." <> _), do: true
  defp link_local?(s), do: s in ["::", "0.0.0.0"]
end
