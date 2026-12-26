defmodule GaoSense.Configd.InterfaceExtra.Counters do
  @moduledoc false
  alias GaoSense.Configd.Interfaces

  @counters ~w(rx tx rx_packets tx_packets rx_errors tx_errors collisions rx_drops)a

  # Return one bounded observation. Both reads go through the existing
  # collection policy and match enabled assignments to kernel devices.
  def traffic(sample, config, read, wait) do
    get = fn -> Interfaces.invoke("interface.show.traffic", [], sample, config, read) end

    with {:ok, first} <- get.(),
         start = System.monotonic_time(:millisecond),
         :ok <- wait.(1000),
         {:ok, last} <- get.() do
      devices =
        for {key, current} <- last.interfaces,
            previous = first.interfaces[key],
            into: %{} do
          deltas =
            Map.new(@counters, fn k -> {k, Map.fetch!(current, k) - Map.fetch!(previous, k)} end)

          row = if Enum.any?(deltas, fn {_, v} -> v < 0 end), do: %{reset: true}, else: deltas
          {key, Map.put(row, :name, current.name)}
        end

      {:ok, %{interfaces: devices, elapsed_ms: System.monotonic_time(:millisecond) - start}}
    end
  end

  def parse(:netisr, bytes, _) do
    %{"netisr" => %{"protocol" => [_ | _] = protocols, "workstream" => [_ | _] = streams}} =
      JSON.decode!(bytes)

    queues =
      Enum.map(protocols, fn row ->
        %{
          name: name(row["name"]),
          protocol: number(row["protocol"]),
          limit: number(row["queue-limit"])
        }
      end)

    work =
      for %{"work" => rows} <- streams, row <- rows do
        %{
          cpu: number(row["cpu"]),
          workstream: number(row["workstream"]),
          name: name(row["name"]),
          length: number(row["length"]),
          watermark: number(row["watermark"]),
          dispatched: number(row["dispatched"]),
          hybrid: number(row["hybrid-dispatched"]),
          dropped: number(row["queue-drops"]),
          queued: number(row["queued"]),
          handled: number(row["handled"])
        }
      end

    true = work != []
    %{protocols: queues, work: work}
  end

  def parse(:bpf, bytes, _) do
    # FreeBSD netstat -B can finish without opening the libxo container
    # when the kernel returns no BPF descriptors.
    rows =
      case String.trim(bytes) do
        "" ->
          []

        json ->
          case JSON.decode!(json) do
            m when map_size(m) == 0 -> []
            %{"bpf-statistics" => %{"bpf-entry" => list}} when is_list(list) -> list
          end
      end

    Enum.map(rows, fn row ->
      %{
        interface: name(row["interface-name"]),
        received: number(row["received-packets"]),
        dropped: number(row["dropped-packets"]),
        matched: number(row["filter-packets"]),
        stored_bytes: number(row["store-buffer-length"]),
        held_bytes: number(row["hold-buffer-length"])
      }
    end)
  end

  def parse(key, bytes, visibility) when key in [:sockets, :sockstat] do
    # The two tools report different populations (kernel endpoints vs open
    # descriptors). Publish only bucket counts, never process or peer data.
    {container, protocol} =
      if key == :sockets, do: {"statistics", "protocol"}, else: {"sockstat", "proto"}

    %{^container => data} = JSON.decode!(bytes)
    rows = Map.get(data, "socket", [])
    true = is_list(rows)

    counts =
      Enum.frequencies_by(rows, fn row ->
        case row do
          %{^protocol => proto} when is_binary(proto) -> family(String.trim(proto))
          %{"type" => type} when is_binary(type) and key == :sockets -> "unix"
        end
      end)

    %{visibility: visibility, total: length(rows), protocols: counts}
  end

  defp family(protocol)
       when protocol in ~w(tcp tcp4 tcp6 tcp46 udp udp4 udp6 udp46 sctp sctp4 sctp6 sctp46),
       do: protocol

  defp family(_), do: "other"

  defp number(n) when is_integer(n) and n >= 0, do: n

  defp number(s) when is_binary(s) and byte_size(s) in 1..20,
    do: s |> String.trim() |> String.to_integer() |> number()

  defp name(s) when is_binary(s) and byte_size(s) in 1..64 do
    name = String.trim(s)
    true = Regex.match?(~r/\A[A-Za-z0-9_.-]+\z/, name)
    name
  end
end
