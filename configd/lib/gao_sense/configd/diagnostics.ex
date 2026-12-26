defmodule GaoSense.Configd.Diagnostics do
  @moduledoc """
  Native equivalents for selected OPNsense netstat actions. No client-supplied
  executable, argument, environment variable, interface name or output path.
  """

  alias GaoSense.Configd.{Settings, Probe}

  def sample do
    with {:ok, snapshot} <- GaoSense.Local.snapshot() do
      if Settings.status(Settings).counters do
        {:ok,
         Map.merge(snapshot, %{
           traffic: read(:ifstats, &interfaces/1),
           mbuf: read(:mbuf, &buffers/1)
         })}
      else
        {:ok, Map.merge(snapshot, %{traffic: nil, mbuf: nil})}
      end
    end
  end

  defp read(probe, project) do
    case Probe.run(probe) do
      {:ok, data} -> project.(:json.decode(data))
      _ -> nil
    end
  rescue
    _ -> nil
  end

  @doc false
  def interfaces(%{"statistics" => %{"interface" => rows}}) when is_list(rows) do
    # AF_LINK carries totals. IPv4 and IPv6 rows can repeat the same bytes.
    links = for %{"network" => "<Link#" <> _} = row <- rows, do: row

    result =
      for %{"network" => network, "name" => name, "received-bytes" => rx, "sent-bytes" => tx} <-
            links,
          Regex.match?(~r/\A<Link#[0-9]+>\z/, network),
          is_binary(name) and byte_size(name) in 1..128,
          is_integer(rx) and rx >= 0 and is_integer(tx) and tx >= 0,
          do: %{name: name, rx: rx, tx: tx}

    if result != [] and length(result) == length(links) and
         length(Enum.uniq_by(result, & &1.name)) == length(result) do
      Enum.sort_by(result, & &1.name)
    end
  end

  def interfaces(_), do: nil

  @doc false
  def buffers(%{
        "mbuf-statistics" => %{
          "mbuf-current" => used,
          "mbuf-cache" => cache,
          "mbuf-total" => total
        }
      })
      when is_integer(used) and used >= 0 and is_integer(cache) and cache >= 0 and
             is_integer(total) and total == used + cache,
      do: %{used: used, cached: cache, total: total}

  def buffers(_), do: nil
end
