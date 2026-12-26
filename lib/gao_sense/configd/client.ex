defmodule GaoSense.Configd.Client do
  @moduledoc """
  Local, one-request client. Connect only to the provisioned Configd socket.
  Callers choose a typed action. A lost write acknowledgement is never replayed.
  """
  alias GaoSense.Configd.Catalog

  @path "/var/run/gaosense-configd/control.sock"
  @errors ~w(invalid_request unavailable starting timeout unsupported invalid_response
             invalid_ticket invalid_interval busy stale_revision unchanged storage not_imported
             invalid_import unknown_action catalog_only)a
  @errors_by_name Map.new(@errors, &{Atom.to_string(&1), &1})
  @states %{"running" => :running, "stopped" => :stopped, "unknown" => :unknown}
  @intervals [5, 10, 15, 30, 60]

  def snapshot(path \\ @path), do: call(path, ["monitor.snapshot"], &sample/1)
  def status(path \\ @path), do: call(path, ["settings.status"], &settings/1)
  def refresh(path \\ @path), do: call(path, ["monitor.refresh"], &ack/1)

  def compatibility(path \\ @path), do: call(path, ["compat.snapshot"], &compatibility_reply/1)

  def invoke(name, path \\ @path)

  def invoke(name, path) when is_binary(name) and byte_size(name) in 1..192,
    do: call(path, ["compat.invoke", name], &diagnostic(name, &1))

  def invoke(_, _), do: {:error, :invalid_request}

  def stage(revision, interval, path \\ @path),
    do: call(path, ["settings.stage", revision, interval], &ticket/1)

  def confirm(ticket, path \\ @path), do: call(path, ["settings.confirm", ticket], &ack/1)
  def cancel(ticket, path \\ @path), do: call(path, ["settings.cancel", ticket], &ack/1)

  defp call(path, args, decode) do
    opts = [:binary, active: false, packet: 4, packet_size: 1_048_576, send_timeout: 1000]

    case :gen_tcp.connect({:local, path}, 0, opts, 500) do
      {:ok, socket} ->
        try do
          with :ok <- :gen_tcp.send(socket, JSON.encode!([1 | args])),
               {:ok, response} <- :gen_tcp.recv(socket, 0, 2000) do
            decode_reply(response, decode)
          else
            _ -> {:error, :unconfirmed}
          end
        after
          :gen_tcp.close(socket)
        end

      _ ->
        {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  defp decode_reply(data, decode) do
    case JSON.decode!(data) do
      [1, "ok", value] -> decode.(value)
      [1, "error", error] -> {:error, Map.get(@errors_by_name, error, :invalid_response)}
      _ -> {:error, :invalid_response}
    end
  rescue
    _ -> {:error, :invalid_response}
  end

  defp ack(true), do: :ok
  defp ticket(value) when is_binary(value) and byte_size(value) == 43, do: {:ok, value}

  defp settings(%{
         "revision" => rev,
         "interval" => sec,
         "confirmed" => saved,
         "pending" => pending,
         "remaining_ms" => remaining
       })
       when is_integer(rev) and rev >= 0 and sec in @intervals and saved in @intervals and
              is_boolean(pending) and is_integer(remaining) and remaining >= 0 do
    {:ok,
     %{revision: rev, interval: sec, confirmed: saved, pending: pending, remaining_ms: remaining}}
  end

  defp sample(
         %{
           "version" => version,
           "interfaces" => interfaces,
           "services" => processes,
           "visibility" => visibility,
           "sampled_at" => time,
           "settings" => config,
           "traffic" => traffic,
           "mbuf" => mbuf
         } = payload
       )
       when is_binary(version) and
              is_list(interfaces) and is_list(processes) and visibility in ["restricted", "full"] do
    {:ok, settings} = settings(config)

    {:ok,
     %{
       version: version,
       interfaces: Enum.map(interfaces, &row/1),
       services: Enum.map(processes, &row/1),
       visibility: if(visibility == "full", do: :full, else: :restricted),
       sampled_at: DateTime.from_unix!(time, :millisecond),
       compat: compatibility_field(payload["compat"]),
       settings: settings,
       traffic: counters(traffic),
       mbuf: buffers(mbuf)
     }}
  end

  defp compatibility_reply(value) do
    with {:ok, data} <- Catalog.decode(value) do
      {:ok, %{data | imported_at: DateTime.from_unix!(data.imported_at, :millisecond)}}
    end
  end

  defp compatibility_field(nil), do: nil

  defp compatibility_field(value) do
    case compatibility_reply(value) do
      {:ok, catalog} -> catalog
      _ -> :invalid
    end
  end

  defp diagnostic(name, %{"value" => value, "sampled_at" => time}) when not is_nil(value) do
    data =
      case name do
        "interface.show.interfaces" -> counters(value)
        n when n in ["interface.show.memory", "system.show.mbuf"] -> buffers(value)
      end

    {:ok, %{value: data, sampled_at: DateTime.from_unix!(time, :millisecond)}}
  end

  defp row(%{"name" => name, "description" => description, "status" => status})
       when is_binary(name) and is_binary(description),
       do: %{
         name: name,
         description: description,
         status: Map.fetch!(@states, status),
         locked: true
       }

  defp counters(nil), do: nil
  defp counters(rows) when is_list(rows), do: Enum.map(rows, &counter/1)

  defp counter(%{"name" => name, "rx" => rx, "tx" => tx})
       when is_binary(name) and is_integer(rx) and rx >= 0 and is_integer(tx) and tx >= 0,
       do: %{name: name, rx: rx, tx: tx}

  defp buffers(nil), do: nil

  defp buffers(%{"used" => used, "cached" => cached, "total" => total})
       when is_integer(used) and used >= 0 and is_integer(cached) and cached >= 0 and
              is_integer(total) and total >= 0,
       do: %{used: used, cached: cached, total: total}
end
