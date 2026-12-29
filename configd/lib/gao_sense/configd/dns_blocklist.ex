defmodule GaoSense.Configd.DNSBlocklist do
  @moduledoc """
  Test local Unbound blocklist entries offline, using the loopback client.
  Return unavailable for a relevant pass regex instead of guessing a verdict
  or evaluating administrator-supplied expressions as root.
  """
  alias GaoSense.Configd.FilterData

  @doc false
  def normalize(input) when is_binary(input) and byte_size(input) in 1..254 do
    domain = input |> String.replace_suffix(".", "") |> String.downcase(:ascii)
    labels = String.split(domain, ".")

    unless byte_size(domain) <= 253 and Enum.all?(labels, &valid_label?/1),
      do: throw(:invalid_parameters)

    domain
  end

  def normalize(_), do: throw(:invalid_parameters)

  def test([input], probe) do
    domain = normalize(input)
    labels = String.split(domain, ".")

    %{"data" => entries, "config" => %{"general" => settings} = policies} =
      JSON.decode!(probe.(:dnsbl))

    true = is_map(entries)
    use_parents = Map.get(settings, "has_wildcards", false)
    true = is_boolean(use_parents)
    match = lookup(labels, true, use_parents, entries, policies)

    %{
      domain: domain,
      source: "127.0.0.1",
      action: if(match, do: :block, else: :pass),
      match: match
    }
  end

  def test(_, _), do: throw(:invalid_parameters)

  defp valid_label?(label), do: Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/, label)
  defp lookup([], _, _, _, _), do: nil

  defp lookup([_ | rest] = labels, full, parents, entries, policies) do
    name = Enum.join(labels, ".")
    candidates = Map.get(entries, name, [])
    true = is_list(candidates)

    cond do
      Enum.any?(candidates, &blocked?(&1, full, policies)) -> name
      parents -> lookup(rest, false, true, entries, policies)
      true -> nil
    end
  end

  defp blocked?(%{"idx" => index} = row, full, policies)
       when is_integer(index) or is_binary(index) do
    wildcard = Map.get(row, "wildcard", false)
    true = is_boolean(wildcard)

    if full or wildcard do
      policy = Map.fetch!(policies, to_string(index))
      networks = Map.get(policy, "source_nets", [])
      true = is_list(networks)

      if networks == [] or Enum.any?(networks, &loopback?/1) do
        if Map.get(policy, "passlist") not in [nil, "", false], do: throw(:unavailable)
        true
      else
        false
      end
    else
      false
    end
  end

  defp loopback?(network) do
    [addr | prefix] = String.split(network, "/")
    {:ok, ip} = FilterData.ip(addr)
    width = if tuple_size(ip) == 4, do: 32, else: 128

    bits =
      case prefix do
        [] -> width
        [text] when byte_size(text) in 1..3 -> String.to_integer(text)
      end

    true = bits in 0..width

    if width == 32 do
      <<net::size(bits), _::bitstring>> = :erlang.list_to_binary(Tuple.to_list(ip))
      match?(<<^net::size(bits), _::bitstring>>, <<127, 0, 0, 1>>)
    else
      false
    end
  end
end
