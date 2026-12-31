defmodule GaoSense.Configd.LeaseView do
  @moduledoc """
  A bounded snapshot of active DHCP leases for the operator. The lease
  database is controlled in part by clients. Never relay raw rows, identifiers,
  user context or malformed names to the console.
  """
  alias GaoSense.Configd.{FilterData, Inspection, KeaReservations}
  @limit 128
  @label ~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i

  def read(name, probe \\ &Inspection.read/1, now \\ System.system_time(:second)) do
    leases =
      case name do
        "dnsmasq" -> dnsmasq(probe.(:leases), now)
        "kea" -> kea(probe.(:kea4), now)
      end

    {:ok, %{service: name, leases: Enum.take(leases, @limit), truncated: length(leases) > @limit}}
  catch
    _, _ -> {:error, :unavailable}
  end

  # This view is private to the writer. Never return lease DUIDs on the
  # operator socket. Ignore delegated prefixes, which have a separate pool.
  @doc false
  def addresses6(probe \\ &Inspection.read/1, now \\ System.system_time(:second)) do
    push = fn key, value, pairs ->
      false = List.keymember?(pairs, key, 0)
      [{key, value} | pairs]
    end

    {reply, :ok, ""} =
      :json.decode(String.trim_trailing(probe.(:kea6)), :ok, %{object_push: push})

    rows =
      case reply do
        %{"result" => 3} ->
          [] = Map.get(Map.get(reply, "arguments", %{}), "leases", [])

        %{"result" => 0, "arguments" => %{"leases" => rows}} when length(rows) <= 8192 ->
          rows
      end

    leases = Enum.flat_map(rows, &address6(&1, now))
    {:ok, %{leases: Enum.take(leases, @limit), truncated: length(leases) > @limit}}
  catch
    _, _ -> {:error, :unavailable}
  end

  defp address6(%{"type" => "IA_PD"}, _), do: []

  defp address6(
         %{"type" => type, "ip-address" => ip, "cltt" => start, "valid-lft" => seconds} = row,
         now
       )
       when type in ~w(IA_NA IA_TA) and start in 0..253_402_300_799 and seconds in 0..0xFFFFFFFF do
    state = Map.get(row, "state", 0)
    true = state in 0..3

    if state in [2, 3] or seconds == 0 or (seconds != 0xFFFFFFFF and start + seconds <= now) do
      []
    else
      # A live decline or an ambiguous identity cannot prove availability.
      true = state == 0 and KeaReservations.duid?(row["duid"])
      {:ok, {_, _, _, _, _, _, _, _} = addr} = FilterData.ip(ip)
      [%{address: to_string(:inet.ntoa(addr)), duid: String.downcase(row["duid"], :ascii)}]
    end
  end

  defp dnsmasq(data, now) do
    for line <- String.split(data, "\n", trim: true),
        not String.starts_with?(line, "duid "),
        reduce: [] do
      acc ->
        [expiry, hw, ip, host, _] = String.split(line)
        {:ok, addr} = FilterData.ip(ip)
        true = Regex.match?(~r/\A[0-9]{1,12}\z/, expiry)
        expires = String.to_integer(expiry)

        # DHCPv6 lease rows carry an IAID in place of the MAC and a
        # DUID in the final column. Keep both private.
        ipv4 = tuple_size(addr) == 4
        supported = ipv4 or elem(addr, 0) in 0x2000..0x3FFF or elem(addr, 0) in 0xFC00..0xFDFF

        if supported and
             (expires == 0 or (expires > now and expires <= 253_402_300_799)),
           do: [entry(addr, if(ipv4, do: hw), host, expires) | acc],
           else: acc
    end
    |> Enum.reverse()
  end

  defp kea(data, now) do
    case JSON.decode!(data) do
      %{"result" => 3} ->
        []

      %{"result" => 0, "arguments" => %{"leases" => rows}}
      when is_list(rows) and length(rows) <= 8192 ->
        for row <- rows, Map.get(row, "state", 0) == 0, reduce: [] do
          acc ->
            %{"ip-address" => ip, "cltt" => start, "valid-lft" => seconds} = row
            {:ok, addr} = FilterData.ip(ip)

            true =
              tuple_size(addr) == 4 and start in 0..253_402_300_799 and seconds in 0..0xFFFFFFFF

            expires = if seconds == 0xFFFFFFFF, do: 0, else: start + seconds

            if seconds > 0 and (expires == 0 or (expires > now and expires <= 253_402_300_799)),
              do: [entry(addr, row["hw-address"], row["hostname"], expires) | acc],
              else: acc
        end
        |> Enum.reverse()
    end
  end

  defp entry(ip, hw, host, expires) do
    mac =
      if is_binary(hw) and Regex.match?(~r/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/i, hw),
        do: String.downcase(hw, :ascii),
        else: ""

    name = if is_binary(host), do: String.replace_suffix(host, ".", ""), else: ""

    hostname =
      if byte_size(name) in 1..253 and
           Enum.all?(String.split(name, "."), &Regex.match?(@label, &1)),
         do: name,
         else: ""

    %{address: to_string(:inet.ntoa(ip)), mac: mac, hostname: hostname, expires: expires}
  end
end
