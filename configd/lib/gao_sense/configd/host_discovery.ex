defmodule GaoSense.Configd.HostDiscovery do
  @moduledoc false
  alias GaoSense.Configd.{Inspection, ReportTables}

  @rc "/etc/rc.conf.d/hostwatch"

  def enabled do
    case File.lstat(@rc) do
      {:error, :enoent} ->
        {:ok, false}

      {:ok, _} ->
        case Regex.scan(~r/^hostwatch_enable="(YES|NO)"$/m, Inspection.regular(@rc, true)) do
          [[_, state]] -> {:ok, state == "YES"}
          _ -> {:error, :invalid_response}
        end

      _ ->
        {:error, :unavailable}
    end
  end

  def load(key) do
    {:ok, Inspection.read({:reporting, {:table, key}})}
  end

  def records(key, bytes) do
    for row <- ReportTables.rows(key, bytes) do
      addr = row["address"]
      {:ok, binary} = :inet.parse_strict_address(String.to_charlist(addr))
      family = if tuple_size(binary) == 4, do: "inet", else: "inet6"
      true = row["protocol"] == family
      true = Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z/, row["device"])
      true = Regex.match?(~r/\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z/i, row["ether"])

      info = %{
        source: "discovery",
        ip_address: addr,
        ether: String.downcase(row["ether"]),
        ifname: row["device"]
      }

      if key == :hosts_full do
        {:ok, first} = NaiveDateTime.from_iso8601(row["first_seen"])
        {:ok, last} = NaiveDateTime.from_iso8601(row["last_seen"])
        true = NaiveDateTime.compare(first, last) != :gt
        Map.merge(info, %{vendor: row["vendor"], first_seen: utc(first), last_seen: utc(last)})
      else
        info
      end
    end
  end

  defp utc(value), do: NaiveDateTime.to_iso8601(value) <> "Z"
end
