defmodule GaoSense.Configd.TrafficTop do
  @moduledoc """
  One-shot local operator read. Resolve the entire request against enabled
  assignments and the running kernel before starting any sampling. Return
  numeric host counters only, never names, packets or iftop diagnostics.
  """
  alias GaoSense.Configd.Config

  @selector ~r/\A[A-Za-z][A-Za-z0-9_.-]{0,14}\z/
  @units %{"b" => 1, "kb" => 1_000, "mb" => 1_000_000, "gb" => 1_000_000_000}

  def collect(csv, read) when is_binary(csv) and byte_size(csv) <= 63 do
    tokens = String.split(csv, ",")

    with true <- length(tokens) <= 4 and Enum.all?(tokens, &Regex.match?(@selector, &1)),
         {:ok, tree} <- Config.parse(read.(:xml)),
         devices = read.(:devices),
         interfaces = Config.summary(tree).interfaces,
         names = Enum.map(tokens, &resolve(&1, interfaces, devices)),
         true <- nil not in names and Enum.uniq(names) == names do
      local = MapSet.new(Enum.flat_map(devices, &elem(&1, 1)))

      samples =
        Task.async_stream(names, &sample(&1, local, read),
          max_concurrency: 4,
          timeout: 6500,
          on_timeout: :kill_task
        )

      {:ok,
       Map.new(Enum.zip(names, samples), fn
         {name, {:ok, sample}} -> {name, sample}
         {name, _} -> {name, %{status: :timeout, records: []}}
       end)}
    else
      false -> {:error, :invalid_parameters}
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  def collect(_, _), do: {:error, :invalid_parameters}

  defp resolve(token, interfaces, devices) do
    case Enum.filter(interfaces, &(token in [&1.id, &1.device])) do
      [%{device: name, enabled: true}] when is_binary(name) ->
        if Regex.match?(@selector, name), do: Enum.find(Map.keys(devices), &(&1 == name))

      _ ->
        nil
    end
  end

  defp sample(name, local, read) do
    Process.flag(:sensitive, true)

    case read.({:iftop, name}) do
      {:ok, output} when byte_size(output) in 1..131_072 ->
        %{status: :ok, records: records(output, local)}

      :timeout ->
        %{status: :timeout, records: []}

      _ ->
        %{status: :unavailable, records: []}
    end
  catch
    _, _ -> %{status: :unavailable, records: []}
  end

  defp records(output, local) do
    # Each row pair represents two directions of the same conversation.
    # Break pairing across malformed or truncated output.
    {_, pairs} =
      output
      |> String.split("\n")
      |> Enum.reduce({nil, []}, fn line, {peer, pairs} ->
        case row(String.split(line), local) do
          {"=>", item} -> {item, pairs}
          {"<=", host} when is_map(peer) -> {nil, [{host, peer} | pairs]}
          _ -> {nil, pairs}
        end
      end)

    pairs
    |> Enum.group_by(fn {host, _} -> host.address end)
    |> Enum.map(fn {address, [{host, _} | _] = flows} ->
      {outbound, inbound} = Enum.unzip(flows)
      rx = Enum.sum_by(inbound, & &1.rate_bits)
      tx = Enum.sum_by(outbound, & &1.rate_bits)
      received = Enum.sum_by(inbound, & &1.cumulative_bytes)
      sent = Enum.sum_by(outbound, & &1.cumulative_bytes)

      %{
        address: address,
        tags: host.tags,
        rate_bits_in: rx,
        rate_bits_out: tx,
        rate_bits: rx + tx,
        cumulative_bytes_in: received,
        cumulative_bytes_out: sent,
        cumulative_bytes: received + sent,
        details: Enum.reverse(inbound)
      }
    end)
    |> Enum.sort_by(&{-&1.rate_bits, &1.address})
    |> Enum.take(200)
  end

  defp row([index | rest], local) when length(rest) == 6 do
    if Regex.match?(~r/\A[0-9]{1,6}\z/, index), do: row(rest, local)
  end

  defp row([address, arrow, rate, _, _, total], local)
       when arrow in ["=>", "<="] and byte_size(address) <= 45 do
    with {:ok, ip} <- :inet.parse_strict_address(String.to_charlist(address)),
         bits when is_integer(bits) <- amount(rate),
         bytes when is_integer(bytes) <- amount(total) do
      canonical = to_string(:inet.ntoa(ip))
      tags = for {tag, true} <- [local: canonical in local, private: private?(ip)], do: tag
      {arrow, %{address: canonical, tags: tags, rate_bits: bits, cumulative_bytes: bytes}}
    else
      _ -> nil
    end
  end

  defp row(_, _), do: nil

  # iftop text reports decimal SI units. Keep integer precision.
  defp amount(raw) do
    with [_, n, fraction, suffix] <-
           Regex.run(~r/\A([0-9]{1,9})(?:\.([0-9]{1,6}))?([kmg]?b)\z/i, raw) do
      div(
        String.to_integer(n <> fraction) * @units[String.downcase(suffix)],
        Integer.pow(10, byte_size(fraction))
      )
    end
  end

  defp private?({10, _, _, _}), do: true
  defp private?({172, second, _, _}) when second in 16..31, do: true
  defp private?({192, 168, _, _}), do: true
  defp private?({first, _, _, _, _, _, _, _}) when first in 0xFC00..0xFDFF, do: true
  defp private?(_), do: false
end
