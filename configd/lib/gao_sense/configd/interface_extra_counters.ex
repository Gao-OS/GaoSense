defmodule GaoSense.Configd.InterfaceExtra.Counters do
  @moduledoc false
  alias GaoSense.Configd.Interfaces

  @counters ~w(rx tx rx_packets tx_packets rx_errors tx_errors collisions rx_drops)a

  # Return one bounded observation. Both reads go through the existing
  # collection policy and match enabled assignments to kernel devices.
  def traffic(sample, config, read, wait, ms \\ 1000) do
    get = fn -> Interfaces.invoke("interface.show.traffic", [], sample, config, read) end

    with {:ok, first} <- get.(),
         start = System.monotonic_time(:millisecond),
         :ok <- wait.(ms),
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

  def top_hosts(data, interfaces, selected) do
    devices =
      for %{id: id, device: device, enabled: true} <- interfaces,
          is_binary(device),
          selected == [] or id in selected or device in selected,
          into: MapSet.new(),
          do: device

    rows = GaoSense.Configd.ReportTables.rows(:flow_hosts, data)

    start =
      case Enum.uniq_by(rows, & &1["time"]) do
        [] -> nil
        [row] -> row["time"]
      end

    ranked =
      rows
      |> Enum.filter(&MapSet.member?(devices, &1["device"]))
      |> Enum.group_by(&{&1["device"], &1["address"]})
      |> Enum.map(fn {{device, address}, group} ->
        directions = Map.new(group, &{&1["direction"], &1["bytes"]})
        true = map_size(directions) == length(group)
        rx = Map.get(directions, "in", 0)
        tx = Map.get(directions, "out", 0)

        %{
          device: device,
          address: address,
          rx_bytes: rx,
          tx_bytes: tx,
          total_bytes: rx + tx,
          mean_bits_per_second: div((rx + tx) * 8, 300)
        }
      end)
      |> Enum.sort_by(&{-&1.total_bytes, &1.device, &1.address})
      |> Enum.take(20)

    %{scope: "hosts", source: "netflow", window_start: start, window_seconds: 300, ranked: ranked}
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
        state = row["state"] || row["tcp-state"] || row["conn-state"]
        state = if is_binary(state), do: String.trim(state)

        %{
          protocol: proto,
          state:
            if(
              state in ~w(CLOSED LISTEN SYN_SENT SYN_RCVD ESTABLISHED CLOSE_WAIT FIN_WAIT_1 FIN_WAIT_2 CLOSING LAST_ACK TIME_WAIT),
              do: state
            ),
          rx_queue:
            optional(row["receive-bytes-waiting"] || row["receive-queue"] || row["recv-q"]),
          tx_queue: optional(row["send-bytes-waiting"] || row["send-queue"] || row["send-q"]),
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

  defp local(%{"local" => %{"path" => path}}) when is_binary(path), do: path

  defp local(%{"local" => %{"address" => address, "port" => port}})
       when is_binary(address) and (is_integer(port) or is_binary(port)),
       do: "#{address}:#{port}"

  defp local(row), do: row["local"] || row["local-address"] || row["path"]

  defp listen_queues(nil), do: %{}

  # Under see_other_uids=0 netstat can see only UNIX sockets. Its text
  # heading is produced by the Internet protocol printer, so it can be
  # absent. Use the structured table for both families, including paths
  # containing spaces, and keep all join keys inside this function.
  defp listen_queues(bytes) do
    %{"statistics" => data} = JSON.decode!(bytes)
    rows = Map.get(data, "socket", [])
    true = is_list(rows)
    Enum.reduce(rows, %{}, &listen_queue/2)
  end

  # FreeBSD 15.1 opens an instance even for a non-listening UNIX PCB,
  # then skips the body if its queue limit is zero.
  defp listen_queue(row, acc) when map_size(row) == 0, do: acc

  defp listen_queue(
         %{
           "queue-length" => pending,
           "incomplete-queue-length" => incomplete,
           "queue-limit" => limit
         } = row,
         acc
       ) do
    queue = %{pending: number(pending), incomplete: number(incomplete), limit: number(limit)}

    case row["path"] do
      nil -> acc
      "" -> acc
      path when is_binary(path) -> Map.put(acc, {"unix", path}, queue)
    end
  end

  defp listen_queue(
         %{
           "protocol" => protocol,
           "listen-queue-sizes" => sizes,
           "local" => %{"address" => _, "port" => _}
         } = row,
         acc
       ) do
    [pending, incomplete, limit] =
      sizes |> String.trim() |> String.split("/") |> Enum.map(&number/1)

    endpoint = local(row)
    true = is_binary(endpoint)

    Map.put(acc, {family(String.trim(protocol)), endpoint}, %{
      pending: pending,
      incomplete: incomplete,
      limit: limit
    })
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
