defmodule GaoSense.Configd.ServiceProfile do
  @moduledoc """
  Compile one local A record or one IPv4 pool against the current OPNsense
  XML. Unbound and dnsmasq consume include fragments. Kea consumes a full
  DHCPv4 file for a single subnet in manual configuration mode.

  Rendering is pure. The caller checks the result with the daemon's parser
  and rebuilds it from fresh XML before accepting a reviewed digest.
  """
  require EEx
  alias GaoSense.Configd.{Config, NetworkAdapter}

  @templates Path.expand("../../../priv/templates", __DIR__)
  EEx.function_from_file(:defp, :unbound, Path.join(@templates, "service_unbound.eex"), [:record])
  EEx.function_from_file(:defp, :dnsmasq, Path.join(@templates, "service_dnsmasq.eex"), [:pool])
  EEx.function_from_file(:defp, :kea, Path.join(@templates, "service_kea.eex"), [:pool])

  @spec render(binary(), map() | binary(), binary()) ::
          {:ok, %{service: binary(), content: binary(), sha256: binary()}}
          | {:error, :invalid_config | :invalid_parameters}
  def render(service, params, xml) when service in ~w(unbound dnsmasq kea) and is_binary(xml) do
    with {:ok, fields} <- decode(params),
         {:ok, tree} <- Config.parse(xml) do
      content = compile(service, fields, tree)
      digest = :crypto.hash(:sha256, [service, 0, xml, 0, content])
      {:ok, %{service: service, content: content, sha256: Base.encode16(digest, case: :lower)}}
    else
      {:error, :invalid_parameters} = error -> error
      _ -> {:error, :invalid_config}
    end
  rescue
    # Pattern failures on malformed or ambiguous XML can contain private values.
    _ -> {:error, :invalid_parameters}
  end

  def render(_, _, _), do: {:error, :invalid_parameters}

  defp decode(bytes) when is_binary(bytes) and byte_size(bytes) in 1..4096 do
    push = fn key, value, pairs ->
      if List.keymember?(pairs, key, 0), do: throw(:duplicate)
      [{key, value} | pairs]
    end

    {params, :ok, ""} = :json.decode(bytes, :ok, %{object_push: push})
    true = is_map(params)
    decode(params)
  catch
    _, _ -> {:error, :invalid_parameters}
  end

  defp decode(params) when is_map(params) and map_size(params) in [3, 5] do
    if Enum.all?(params, fn {_, v} -> is_binary(v) and byte_size(v) in 1..254 end),
      do: {:ok, params},
      else: {:error, :invalid_parameters}
  end

  defp decode(_), do: {:error, :invalid_parameters}

  defp compile("unbound", %{"domain" => domain, "address" => ip, "ttl" => ttl} = fields, tree)
       when map_size(fields) == 3 do
    name = canonical(domain)
    true = byte_size(name) <= 253
    [_, _ | _] = labels = String.split(name, ".")
    true = Enum.all?(labels, &Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/, &1))
    false = Regex.match?(~r/\A[0-9.]+\z/, name)
    false = registered?(tree, name)
    ipv4(ip)
    unbound(%{domain: name, address: ip, ttl: seconds(ttl, 60..86_400)})
  end

  defp compile(
         service,
         %{"interface" => id, "start" => first, "end" => last, "lease" => lease, "dns" => dns} =
           fields,
         tree
       )
       when service in ["dnsmasq", "kea"] and map_size(fields) == 5 do
    {nic, device} = assignment(tree, id)
    router = field(nic, "ipaddr")
    local = ipv4(router)

    {net, broadcast, ^local, width} =
      NetworkAdapter.network(router <> "/" <> field(nic, "subnet"))

    true = width in 8..30 and net < local and local < broadcast
    low = ipv4(first)
    high = ipv4(last)
    server = ipv4(dns)
    true = net < low and low <= high and high < broadcast
    false = local in low..high or server in low..high or server in [net, broadcast]
    false = reserved?(tree, low, high)
    if service == "dnsmasq", do: check_ranges(tree, low, high)

    pool = %{
      device: device,
      network: format(net) <> "/" <> Integer.to_string(width),
      mask: format(0xFFFFFFFF - (broadcast - net)),
      first: first,
      last: last,
      router: router,
      dns: dns,
      lease: seconds(lease, 600..604_800)
    }

    if service == "kea", do: kea(pool), else: dnsmasq(pool)
  end

  defp assignment(tree, id) do
    true = Regex.match?(~r/\A(?:lan|opt[1-9][0-9]{0,4})\z/, id)
    [interfaces] = Config.select(tree, ["interfaces"])
    [nic] = Config.select(interfaces, [id])
    true = field(nic, "enable") in ["", "1"] and field(nic, "virtual") in [nil, "", "0"]
    device = field(nic, "if")
    true = Regex.match?(~r/\A[a-z][a-z0-9_.-]{0,13}[0-9]\z/, device)
    false = String.starts_with?(device, ["lo", "ppp", "tun", "gif", "gre"])
    [^nic] = for %Config{} = item <- interfaces.content, field(item, "if") == device, do: item
    {nic, device}
  end

  defp canonical(name), do: name |> String.downcase(:ascii) |> String.replace_suffix(".", "")

  defp registered?(tree, name) do
    entries =
      Config.select(tree, ["system"]) ++
        Config.select(tree, ~w(OPNsense unboundplus hosts host)) ++
        Config.select(tree, ~w(OPNsense unboundplus aliases alias))

    Enum.any?(entries, fn node ->
      host = field(node, "hostname")
      zone = field(node, "domain") || ""
      fqdn = if host in [nil, ""], do: zone, else: host <> "." <> zone
      field(node, "enabled") != "0" and canonical(fqdn) == name
    end)
  end

  # Dnsmasq loads all local fragments alongside the generated ranges. Kea
  # is a standalone replacement and never inherits those ranges.
  defp check_ranges(tree, low, high) do
    for pool <- Config.select(tree, ~w(dnsmasq dhcp_ranges)) do
      first = field(pool, "start_addr")

      unless String.contains?(first, ":") do
        left = ipv4(first)
        last = field(pool, "end_addr")
        right = if last in [nil, ""], do: left, else: ipv4(last)
        true = left <= right and (right < low or left > high)
      end
    end
  end

  defp reserved?(tree, low, high) do
    paths = [
      ~w(dnsmasq hosts ip),
      ~w(OPNsense Kea dhcp4 reservations reservation ip_address),
      ~w(OPNsense Gateways gateway_item gateway),
      ~w(virtualip vip subnet)
    ]

    [interfaces] = Config.select(tree, ["interfaces"])

    assigned =
      for %Config{} = nic <- interfaces.content, ip <- Config.select(nic, ["ipaddr"]), do: ip

    (assigned ++ Enum.flat_map(paths, &Config.select(tree, &1)))
    |> Enum.any?(fn node ->
      Config.text(node)
      |> String.split(",", trim: true)
      |> Enum.any?(fn value ->
        ip = String.trim(value)

        case NetworkAdapter.network(ip <> "/32") do
          {_, _, n, 32} -> n in low..high
          _ -> false
        end
      end)
    end)
  end

  defp field(tree, key) do
    case Config.select(tree, [key]) do
      [] -> nil
      [leaf] -> String.trim(Config.text(leaf))
    end
  end

  defp seconds(text, allowed) do
    true = Regex.match?(~r/\A[1-9][0-9]{0,5}\z/, text)
    n = String.to_integer(text)
    true = n in allowed
    n
  end

  defp ipv4(ip) when byte_size(ip) <= 15 do
    {_, _, n, 32} = NetworkAdapter.network(ip <> "/32")
    <<a, b, _, _>> = <<n::32>>
    true = a in 1..223 and a != 127 and {a, b} != {169, 254} and format(n) == ip
    n
  end

  defp format(n) do
    <<a, b, c, d>> = <<n::32>>
    :inet.ntoa({a, b, c, d}) |> to_string()
  end
end
