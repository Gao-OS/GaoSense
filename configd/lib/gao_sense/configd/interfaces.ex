defmodule GaoSense.Configd.Interfaces do
  @moduledoc """
  Passive local interface diagnostics. Arguments only select an already
  collected interface or a supported representation. They never become
  arguments to a FreeBSD executable.
  """

  alias GaoSense.Configd.{Interfaces.Tables, Probe}

  @with_name ~w(interface.address interface.list.ifconfig interface.list.stats)
  @actions @with_name ++ ~w(interface.show.traffic interface.routes.list interface.list.arp
                            interface.list.ndp interface.show.protocol)

  def invoke(name, args, sample, config), do: invoke(name, args, sample, config, &read/1)

  @doc false
  def invoke(name, args, sample, config, read) do
    case {name, args} do
      {"interface.routes.list", values} when values in [[], ["-n"]] ->
        tables(:routes, read)

      {"interface.list.arp", values} when values in [[], ["json"]] ->
        tables(:arp, read)

      {"interface.list.ndp", values} when values in [[], ["json"]] ->
        tables(:ndp, read)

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

  defp read(key), do: Probe.run(key)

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

          %{
            name: to_string(name),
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
      network: network,
      bits: bits
    }

    [row | addresses(next)]
  end

  defp addresses([_ | rest]), do: addresses(rest)
  defp addresses([]), do: []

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

  # Kernel order is authoritative here. PHP-specific IPv6 prefix tracking
  # and lifetime preferences require additional configuration and stay local
  # to OPNsense. Never report a link-local address as a global primary.
  defp primary(row, id, family) do
    candidate = Enum.find(row.details, &(&1.family == family and not link_local?(&1.address)))
    data = candidate || %{address: nil, bits: nil, network: nil, family: family}
    Map.merge(data, %{device: row.name, interface: id})
  end

  defp link_local?(<<"fe", h, _::binary>>) when h in ~c"89ab", do: true
  defp link_local?(_), do: false
end
