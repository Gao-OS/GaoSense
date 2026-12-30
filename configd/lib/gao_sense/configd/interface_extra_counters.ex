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

  # Join queues locally. Process IDs, user names, paths, endpoints and
  # ports are deliberately absent from the response, even in full visibility.
  def sockets(key, bytes, visibility, queues) do
    {container, protocol} =
      if key == :sockets, do: {"statistics", "protocol"}, else: {"sockstat", "proto"}

    %{^container => data} = JSON.decode!(bytes)
    rows = Map.get(data, "socket", [])
    true = is_list(rows)
    listeners = listen_queues(queues)

    entries =
      for row <- rows do
        proto =
          case row do
            %{^protocol => proto} when is_binary(proto) -> family(String.trim(proto))
            %{"type" => type} when is_binary(type) and key == :sockets -> "unix"
          end

        queue = Map.get(listeners, {proto, local(row)})
        state = row["state"] || row["tcp-state"]

        %{
          protocol: proto,
          state:
            if(
              state in ~w(CLOSED LISTEN SYN_SENT SYN_RCVD ESTABLISHED CLOSE_WAIT FIN_WAIT_1 FIN_WAIT_2 CLOSING LAST_ACK TIME_WAIT),
              do: state
            ),
          rx_queue: optional(row["receive-queue"] || row["recv-q"]),
          tx_queue: optional(row["send-queue"] || row["send-q"]),
          listen: queue
        }
      end

    %{
      visibility: visibility,
      total: length(entries),
      protocols: Enum.frequencies_by(entries, & &1.protocol),
      entries: entries
    }
  end

  defp optional(nil), do: nil
  defp optional(n), do: number(n)

  defp local(%{"local" => %{"address" => address, "port" => port}}), do: "#{address}:#{port}"
  defp local(row), do: row["local"] || row["local-address"] || row["path"]

  defp listen_queues(nil), do: %{}

  defp listen_queues(bytes) do
    [_, header | lines] = String.split(bytes, "\n", trim: true)
    true = String.contains?(header, "Proto")

    for line <- lines, into: %{} do
      [protocol, sizes, endpoint] = String.split(line, ~r/\s+/, parts: 3, trim: true)
      [pending, incomplete, limit] = String.split(sizes, "/") |> Enum.map(&number/1)
      # Only the final dot separates the port. IPv4 address dots remain.
      key =
        if protocol == "unix",
          do: endpoint,
          else: Regex.replace(~r/\.([0-9*]+)\z/, endpoint, ":\\1")

      {{family(protocol), key}, %{pending: pending, incomplete: incomplete, limit: limit}}
    end
  end

  defp family(protocol) when protocol in ~w(unix stream dgram seqpac seqpacket), do: "unix"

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
