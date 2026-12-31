defmodule GaoSense.Configd.KeaReservations do
  @moduledoc """
  Compare generated, single-subnet DHCPv4 profiles. Normal deployments may
  bootstrap Kea or keep its bindings. An edit to established bindings must
  be reviewed separately and leave every other DHCP setting in place.
  """

  @group "kea-reservations"
  def group, do: @group

  def allowed?(old, new, mode) do
    {settings, before} = split(old)
    {other, proposed} = split(new)

    case mode do
      nil -> old == "" or before == proposed
      @group -> settings === other and before != proposed
      _ -> false
    end
  rescue
    _ -> false
  end

  def delta(old, new) do
    {_, before} = split(old)
    {_, proposed} = split(new)
    %{remove: before -- proposed, add: proposed -- before}
  end

  def edits(old, new) do
    changes = delta(old, new)
    before = Map.new(changes.remove, &{&1.mac, &1})
    proposed = Map.new(changes.add, &{&1.mac, &1})
    macs = Enum.sort(Enum.uniq(Map.keys(before) ++ Map.keys(proposed)))
    for mac <- macs, do: %{mac: mac, old: before[mac], new: proposed[mac]}
  end

  # A lease touching an edited MAC or address must match the new binding
  # exactly. This also permits a client to obtain the intended address in
  # the trial window. The rollback cannot revoke an issued lease.
  def compatible?(%{add: add, remove: remove}, leases) do
    changed = add ++ remove

    Enum.all?(leases, fn %{mac: mac, address: ip} ->
      mac != "" and
        (Enum.any?(add, &(&1.mac == mac and &1.ip == ip)) or
           not Enum.any?(changed, &(&1.mac == mac or &1.ip == ip)))
    end)
  end

  defp split(""), do: {nil, []}

  defp split(bytes) when byte_size(bytes) in 1..16_384 do
    push = fn key, value, pairs ->
      false = List.keymember?(pairs, key, 0)
      [{key, value} | pairs]
    end

    {%{"Dhcp4" => %{"subnet4" => [subnet]}} = profile, :ok, ""} =
      :json.decode(bytes, :ok, %{object_push: push})

    {rows, rest} = Map.pop(subnet, "reservations", [])
    true = length(rows) <= 16
    entries = Enum.map(rows, &reservation/1)
    for key <- [:mac, :ip, :host], do: true = Enum.uniq_by(entries, & &1[key]) == entries
    {put_in(profile, ["Dhcp4", "subnet4"], [rest]), Enum.sort(entries)}
  end

  defp reservation(%{"hw-address" => mac, "ip-address" => ip, "hostname" => host} = row)
       when map_size(row) == 3 and byte_size(mac) == 17 and byte_size(ip) in 7..15 and
              byte_size(host) in 1..63 do
    true = Regex.match?(~r/\A[a-f0-9][02468ace](?::[a-f0-9]{2}){5}\z/, mac)
    false = mac == "00:00:00:00:00:00"
    true = Regex.match?(~r/\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/, host)
    {:ok, {_, _, _, _}} = :inet.parse_strict_address(String.to_charlist(ip))
    %{mac: mac, ip: ip, host: host}
  end
end
