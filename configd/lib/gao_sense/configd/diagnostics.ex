defmodule GaoSense.Configd.Diagnostics do
  @moduledoc """
  Native equivalents for selected OPNsense netstat actions. No client-supplied
  executable, argument, environment variable, interface name or output path.
  """

  def sample do
    with {:ok, snapshot} <- GaoSense.Local.snapshot() do
      {:ok, Map.merge(snapshot, %{traffic: traffic(), mbuf: mbuf()})}
    end
  end

  defp traffic do
    case read(~w(-i -n -W -b --libxo json)) do
      {:ok, doc} -> interfaces(doc)
      _ -> nil
    end
  end

  defp mbuf do
    case read(~w(-m --libxo json)) do
      {:ok, doc} -> buffers(doc)
      _ -> nil
    end
  end

  # Bound runtime and the amount of data accumulated per probe. Throwing
  # from the collectable closes the port. timeout also caps the OS child.
  defp read(args) do
    env = for {key, _} <- System.get_env(), do: {key, nil}

    case System.cmd("/bin/timeout", ["-k", "1", "2", "/usr/bin/netstat" | args],
           env: env,
           stderr_to_stdout: true,
           into: %GaoSense.Configd.Limited{}
         ) do
      {data, 0} -> {:ok, :json.decode(data)}
      _ -> :error
    end
  catch
    _, _ -> :error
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
