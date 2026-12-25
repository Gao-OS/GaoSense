defmodule GaoSense.Policy do
  @moduledoc """
  Renders a standalone FreeBSD PF candidate for a two-interface IPv4 lab.

  Assumes distinct, statically addressed interfaces, a single WAN default
  route, and an RFC 1918 LAN. The management IP identifies the client.
  Verify that the LAN address and mask match the supplied CIDR and that
  the client address is unused by the gateway on the target host.

  Only replies to permitted traffic can leave the gateway untagged. There
  is no exception for loopback, DHCP, DNS, IPv6 or host-initiated traffic.
  This module never probes interfaces, enables forwarding or loads rules.
  Validate candidates with FreeBSD pfctl -nf on a matching isolated target.

  See the [FreeBSD pf.conf manual](https://man.freebsd.org/cgi/man.cgi?query=pf.conf&sektion=5)
  and the [FreeBSD Handbook](https://docs.freebsd.org/en/books/handbook/firewalls/).
  """

  @type config :: %{
          wan: String.t(),
          lan: String.t(),
          lan_cidr: String.t(),
          management_ip: String.t(),
          management_port: 1..65_535
        }

  @spec render(config()) :: {:ok, String.t()} | {:error, atom()}
  def render(
        %{wan: wan, lan: lan, lan_cidr: cidr, management_ip: ip, management_port: port} = cfg
      )
      when map_size(cfg) == 5 do
    with :ok <- interfaces(wan, lan),
         {:ok, network, broadcast} <- subnet(cidr),
         :ok <- client(ip, network, broadcast),
         :ok <- tcp_port(port) do
      {:ok, rules(cfg, dotted(network), dotted(broadcast))}
    end
  end

  def render(_), do: {:error, :invalid_config}

  # Restrict interpolation to conventional numbered NIC names, never PF
  # expressions, interface groups, aliases or user-supplied macro definitions.
  defp interfaces(wan, lan) do
    if wan != lan and nic?(wan) and nic?(lan), do: :ok, else: {:error, :invalid_interfaces}
  end

  defp nic?(name) when is_binary(name) and byte_size(name) in 2..15 do
    Regex.match?(~r/\A[a-z][a-z0-9]*[0-9]\z/, name) and
      not Regex.match?(~r/\A(?:lo|pflog|pfsync|enc)[0-9]+\z/, name)
  end

  defp nic?(_), do: false

  defp subnet(cidr) when is_binary(cidr) and byte_size(cidr) <= 18 do
    with [base, bits] <- :binary.split(cidr, "/"),
         {:ok, network} <- ipv4(base),
         {prefix, ""} when prefix in 8..30 <- Integer.parse(bits),
         true <- Integer.to_string(prefix) == bits,
         size = Integer.pow(2, 32 - prefix),
         true <- rem(network, size) == 0,
         true <- private_network?(network, prefix) do
      {:ok, network, network + size - 1}
    else
      _ -> {:error, :invalid_lan_cidr}
    end
  end

  defp subnet(_), do: {:error, :invalid_lan_cidr}

  defp private_network?(address, prefix) do
    case <<address::32>> do
      <<10, _::24>> -> prefix >= 8
      <<172, b, _::16>> when b in 16..31 -> prefix >= 12
      <<192, 168, _::16>> -> prefix >= 16
      _ -> false
    end
  end

  defp client(ip, network, broadcast) do
    case ipv4(ip) do
      {:ok, address} when network < address and address < broadcast -> :ok
      _ -> {:error, :invalid_management_ip}
    end
  end

  defp tcp_port(value) when value in 1..65_535, do: :ok
  defp tcp_port(_), do: {:error, :invalid_management_port}

  defp ipv4(text) when is_binary(text) and byte_size(text) in 7..15 do
    with {:ok, {a, b, c, d}} <- :inet.parse_ipv4strict_address(:binary.bin_to_list(text)),
         <<address::32>> = <<a, b, c, d>>,
         true <- dotted(address) == text do
      {:ok, address}
    else
      _ -> :error
    end
  end

  defp ipv4(_), do: :error

  defp dotted(address) do
    <<a, b, c, d>> = <<address::32>>
    "#{a}.#{b}.#{c}.#{d}"
  end

  # Bind states to each interface so LAN ingress cannot bypass WAN filtering.
  # FreeBSD's separate NAT ruleset translates before outbound filtering.
  # The tag preserves LAN provenance after the source address has changed.
  defp rules(cfg, network, broadcast) do
    %{wan: wan, lan: lan, lan_cidr: subnet, management_ip: ip, management_port: port} = cfg

    """
    set state-policy if-bound
    nat on #{wan} inet from #{subnet} to any tagged GAOSENSE_LAN -> (#{wan}:0)
    block all
    block in quick on #{lan} inet from self to any
    block in quick on #{lan} inet from { #{network}, #{broadcast} } to any
    pass in quick on #{lan} inet proto tcp from #{ip} to (#{lan}:0) port #{port} flags S/SA keep state
    block in quick on #{lan} inet from any to self
    block in quick on #{lan} inet from any to { #{subnet}, (#{wan}:broadcast), 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 }
    pass in quick on #{lan} inet from #{subnet} to any tag GAOSENSE_LAN keep state
    pass out quick on #{wan} inet from (#{wan}:0) to any tagged GAOSENSE_LAN keep state
    """
  end
end
