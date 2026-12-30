defmodule GaoSense.Configd.WanDHCP6 do
  @moduledoc """
  Directly connected DHCPv6 requesting router. Each uplink has one IA_PD,
  a configured server DUID and a fixed prefix length. No executable hooks, relays,
  address requests, DNS changes or server-selected interfaces.
  """
  import Bitwise
  alias GaoSense.Configd.{PFPlan, NetworkAdapter.IPv6}

  def config(bytes) do
    {:ok, data} = PFPlan.decode(bytes)
    {:ok, parse(data)}
  rescue
    _ -> {:error, :invalid_parameters}
  end

  # A pair shares the LAN and service policy. Never use one provider's
  # identity, prefix hint or delegated address space on the other link.
  defp parse(%{"version" => 3, "upstreams" => [a, b]} = data)
       when map_size(data) == 5 and map_size(a) == 6 and map_size(b) == 6 do
    shared = data |> Map.take(~w(lans grace services)) |> Map.put("version", 2)
    true = map_size(shared) == 4
    primary = single(Map.merge(a, shared))
    backup = single(Map.merge(b, shared))
    true = primary.wan != backup.wan
    true = {primary.client, primary.iaid} != {backup.client, backup.iaid}
    true = Range.disjoint?(primary.range, backup.range)

    %{
      version: 3,
      services: primary.services,
      upstreams: [primary, backup]
    }
  end

  defp parse(data), do: single(data)

  defp single(
         %{
           "wan" => wan,
           "client" => client,
           "server" => server,
           "iaid" => id,
           "aggregate" => pool,
           "length" => width
         } = m
       ) do
    {lo, hi, lo, bits} = IPv6.network(pool)
    true = bits in 32..64 and width in 48..64 and width >= bits
    true = lo >>> 125 == 1 or lo >>> 121 == 126
    true = client != server and id in 0..0xFFFFFFFF

    {lans, grace, services} = downstream(m)

    targets =
      Enum.map(lans, fn %{"lan" => dev, "subnet" => n} = target ->
        true = map_size(target) == 2 and is_integer(n) and n >= 0 and n < 1 <<< (64 - width)
        %{lan: dev, subnet: n}
      end)

    names = [wan | Enum.map(targets, & &1.lan)]
    true = Enum.all?(names, &Regex.match?(~r/\A[a-z][a-z0-9]{0,14}\z/, &1))
    true = length(names) == length(Enum.uniq(names))
    true = length(targets) == length(Enum.uniq_by(targets, & &1.subnet))

    %{
      wan: wan,
      lans: targets,
      grace: grace,
      services: services,
      version: m["version"],
      iaid: id,
      client: duid(client),
      server: duid(server),
      range: lo..hi,
      width: width
    }
  end

  defp downstream(%{"version" => 1, "lan" => lan, "subnet" => n} = m)
       when map_size(m) == 9,
       do: {[%{"lan" => lan, "subnet" => n}], 0, false}

  defp downstream(%{"version" => 2, "lans" => lans, "grace" => grace, "services" => services} = m)
       when map_size(m) == 10 and is_list(lans) and length(lans) in 1..4 and
              grace in 0..300 and is_boolean(services),
       do: {lans, grace, services}

  def address(prefix, subnet) do
    ip = prefix + (subnet <<< 64) + 1
    words = for <<(word::16 <- <<ip::128>>)>>, do: word
    words |> List.to_tuple() |> :inet.ntoa() |> to_string()
  end

  defp duid(text) do
    true = is_binary(text) and byte_size(text) <= 389
    true = Regex.match?(~r/\A(?:[a-f0-9]{2}:){3,129}[a-f0-9]{2}\z/, text)
    Base.decode16!(String.replace(text, ":", ""), case: :lower)
  end

  defp option(key, data), do: <<key::16, byte_size(data)::16, data::binary>>

  # The scheduler retries failed exchanges. Never reuse an ID for a
  # different request or hold the serialized writer through a long retry.
  def exchange(cfg, previous, now, send_receive) do
    cond do
      previous == nil or now >= previous.expires ->
        with {:ok, %{prefix: offered}} <- query(1, cfg, 0, send_receive),
             {:ok, %{prefix: ^offered} = reply} <- query(3, cfg, offered, send_receive) do
          {:ok, reply}
        else
          {:error, :timeout} -> {:error, :timeout}
          _ -> {:error, :no_binding}
        end

      now >= previous.rebind ->
        query(6, cfg, previous.prefix, send_receive)

      now >= previous.renew ->
        query(5, cfg, previous.prefix, send_receive)

      true ->
        {:ok, :unchanged}
    end
  end

  defp query(kind, cfg, hint, send_receive) do
    xid = :crypto.strong_rand_bytes(3)
    server = if kind in [3, 5], do: option(2, cfg.server), else: ""
    prefix = option(26, <<0::64, cfg.width, hint::128>>)
    ia = option(25, <<cfg.iaid::32, 0::64, prefix::binary>>)

    packet =
      IO.iodata_to_binary([
        kind,
        xid,
        option(1, cfg.client),
        server,
        option(8, <<0, 0>>),
        option(6, <<0, 82>>),
        ia
      ])

    type = if kind == 1, do: 2, else: 7

    with {:ok, <<^type, ^xid::binary-size(3), body::binary>>} when byte_size(body) <= 4092 <-
           send_receive.(packet) do
      decode(body, cfg, hint)
    else
      # Only a receive deadline can trigger a switch. An unexpected
      # datagram, malformed reply or rejected offer must never do so.
      {:error, :timeout} when cfg.version == 3 -> {:error, :timeout}
      _ -> {:error, :no_binding}
    end
  rescue
    _ -> {:error, :no_binding}
  end

  # Require singleton identity, status and IA options at their own level.
  # A zero lifetime can release only the binding that was actually sent.
  defp decode(body, cfg, hint) do
    opts = options(body)
    true = opts[1] == [cfg.client] and opts[2] == [cfg.server]
    [<<id::32, t1::32, t2::32, tail::binary>>] = opts[25]
    true = cfg.iaid == id and (t2 == 0 or t1 <= t2)
    nested = options(tail)
    values = nested[26]
    true = length(values) in 1..2

    results =
      Enum.map(values, fn <<p::32, v::32, bits, n::128, more::binary>> ->
        extra = options(more)
        false = Map.has_key?(extra, 67)
        true = bits == cfg.width and n in cfg.range and (n >>> (128 - bits)) <<< (128 - bits) == n
        true = p <= v
        {n, p, v}
      end)

    {retired, active} = Enum.split_with(results, fn {_, _, v} -> v == 0 end)
    true = retired == [] or (hint != 0 and retired == [{hint, 0, 0}])

    case active do
      [] ->
        {:ok, :withdraw}

      [{n, p, v}] ->
        true = retired == [] or n != hint
        true = p >= 30 and v >= 60
        renew = if t1 == 0, do: div(p, 2), else: t1
        rebind = if t2 == 0, do: div(4 * p, 5), else: t2
        true = renew > 0 and renew <= rebind and rebind < v
        address = address(n, hd(cfg.lans).subnet)

        {:ok,
         %{
           prefix: n,
           address: address,
           preferred: p,
           valid: v,
           t1: renew,
           t2: rebind,
           withdrawn: retired != []
         }}
    end
  end

  defp options(data) do
    opts = parse(data, %{}, 64)

    case opts[13] do
      nil -> opts
      [<<0::16, _::binary>>] -> opts
    end
  end

  defp parse("", acc, _), do: acc

  defp parse(<<k::16, len::16, v::binary-size(len), rest::binary>>, acc, count) when count > 0,
    do: parse(rest, Map.update(acc, k, [v], &[v | &1]), count - 1)

  def request(dev, local, cfg, lease, now) do
    with {:ok, index} <- :net.if_name2index(String.to_charlist(dev)),
         {:ok, sock} <- :socket.open(:inet6, :dgram, :udp) do
      try do
        source = %{family: :inet6, addr: local, port: 546, scope_id: index}
        dest = %{source | addr: {0xFF02, 0, 0, 0, 0, 0, 1, 2}, port: 547}

        with :ok <- :socket.bind(sock, source) do
          exchange(cfg, lease, now, fn packet ->
            with :ok <- :socket.sendto(sock, packet, dest, [], 500) do
              case :socket.recvfrom(sock, 4097, [], 1800) do
                {:ok, {%{port: 547, scope_id: ^index, addr: {first, _, _, _, _, _, _, _}}, bytes}}
                when first in 0xFE80..0xFEBF ->
                  {:ok, bytes}

                {:error, :timeout} ->
                  {:error, :timeout}

                _ ->
                  {:error, :no_binding}
              end
            else
              _ -> {:error, :no_binding}
            end
          end)
        end
      after
        :socket.close(sock)
      end
    end
  end
end
