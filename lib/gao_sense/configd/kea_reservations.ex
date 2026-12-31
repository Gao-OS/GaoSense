defmodule GaoSense.Configd.KeaReservations do
  @moduledoc """
  Compare generated, single-subnet Kea profiles. Normal deployments may
  bootstrap DHCPv4 or keep existing bindings. An edit to established bindings must
  be reviewed separately and leave every other DHCP setting in place.
  """

  @groups %{"kea" => "kea-reservations", "kea6" => "kea6-reservations"}
  def group(name \\ "kea"), do: Map.fetch!(@groups, name)
  def groups, do: ~w(kea kea6) |> Enum.map(&group/1)

  # Kea uses the DUID as an opaque identifier across the address IAs.
  def duid?(text) when is_binary(text) do
    Regex.match?(~r/\A[0-9a-f]{2}(?::[0-9a-f]{2}){3,127}\z/i, text) and
      not Regex.match?(~r/\A[0:]+\z/, text)
  end

  def duid?(_), do: false

  def allowed?(old, new, mode, name \\ "kea") do
    {settings, before} = split(name, old)
    {other, proposed} = split(name, new)
    special = group(name)

    case mode do
      # A new DHCPv6 server must be running before checking its lease database.
      nil -> (name == "kea" and old == "") or before == proposed
      ^special -> settings === other and before != proposed
      _ -> false
    end
  rescue
    _ -> false
  end

  def delta(old, new, name \\ "kea") do
    {_, before} = split(name, old)
    {_, proposed} = split(name, new)
    %{remove: before -- proposed, add: proposed -- before}
  end

  def edits(old, new, name \\ "kea") do
    changes = delta(old, new, name)
    key = identifier(name)
    before = Map.new(changes.remove, &{&1[key], &1})
    proposed = Map.new(changes.add, &{&1[key], &1})
    ids = Enum.sort(Enum.uniq(Map.keys(before) ++ Map.keys(proposed)))
    for id <- ids, do: %{key => id, old: before[id], new: proposed[id]}
  end

  # An active lease touching an edited identity or IP must match a new
  # binding. A rollback cannot revoke a lease obtained during a trial.
  def compatible?(%{add: add, remove: remove}, leases, name \\ "kea") do
    changed = add ++ remove
    key = identifier(name)

    Enum.all?(leases, fn %{^key => id, address: ip} ->
      is_binary(id) and id != "" and
        (Enum.any?(add, &(&1[key] == id and &1.ip == ip)) or
           not Enum.any?(changed, &(&1[key] == id or &1.ip == ip)))
    end)
  end

  defp identifier("kea"), do: :mac
  defp identifier("kea6"), do: :duid

  defp split(_, ""), do: {nil, []}

  defp split(name, bytes) when byte_size(bytes) in 1..16_384 do
    push = fn key, value, pairs ->
      false = List.keymember?(pairs, key, 0)
      [{key, value} | pairs]
    end

    {server, key} = if name == "kea6", do: {"Dhcp6", "subnet6"}, else: {"Dhcp4", "subnet4"}

    {%{^server => %{^key => [subnet]}} = profile, :ok, ""} =
      :json.decode(bytes, :ok, %{object_push: push})

    {rows, rest} = Map.pop(subnet, "reservations", [])
    true = length(rows) <= 16
    entries = Enum.map(rows, &reservation(name, &1))

    for field <- [identifier(name), :ip, :host],
        do: true = Enum.uniq_by(entries, & &1[field]) == entries

    {put_in(profile, [server, key], [rest]), Enum.sort(entries)}
  end

  defp reservation("kea6", %{"duid" => id, "ip-addresses" => [ip], "hostname" => host} = row)
       when map_size(row) == 3 and byte_size(ip) in 2..39 and byte_size(host) in 1..63 do
    true = duid?(id) and String.downcase(id, :ascii) == id
    true = Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/, host)

    {:ok, {first, _, _, _, _, _, _, _} = address} =
      :inet.parse_ipv6strict_address(String.to_charlist(ip))

    true = first in 0x2000..0x3FFF or first in 0xFC00..0xFDFF
    ^ip = to_string(:inet.ntoa(address))
    %{duid: id, ip: ip, host: host}
  end

  defp reservation("kea", %{"hw-address" => mac, "ip-address" => ip, "hostname" => host} = row)
       when map_size(row) == 3 and byte_size(mac) == 17 and byte_size(ip) in 7..15 and
              byte_size(host) in 1..63 do
    true = Regex.match?(~r/\A[a-f0-9][02468ace](?::[a-f0-9]{2}){5}\z/, mac)
    false = mac == "00:00:00:00:00:00"
    true = Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/, host)
    {:ok, {_, _, _, _}} = :inet.parse_strict_address(String.to_charlist(ip))
    %{mac: mac, ip: ip, host: host}
  end
end
