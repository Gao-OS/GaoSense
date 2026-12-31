defmodule GaoSense.Configd.RcOptions do
  @moduledoc """
  Typed inputs for the two rc targets with variable options. A disabled
  service is false. An unsupported projection is nil and cannot be staged.
  The import admits only device names already exposed by the interface list.
  """

  def validate!(%{"hostwatch" => h, "suricata" => s} = opts, interfaces)
      when map_size(opts) == 2 do
    devices = MapSet.new(interfaces, & &1.device)

    for {name, value} <- [{"hostwatch", h}, {"suricata", s}] do
      validate_target!(name, value, devices)
    end

    opts
  end

  def validate_target!(_, disabled, _) when disabled in [false, nil], do: disabled

  def validate_target!(
        "hostwatch",
        %{"promisc" => p, "expire4" => v4, "expire6" => v6, "interfaces" => ids} = row,
        allowed
      )
      when map_size(row) == 4 and is_boolean(p) do
    true = Enum.all?([v4, v6], &(is_nil(&1) or &1 in 3600..2_147_483_647))
    if ids != nil, do: devices!(ids, allowed)
    row
  end

  def validate_target!(
        "suricata",
        %{"mode" => mode, "verbosity" => verbosity, "listeners" => n, "interfaces" => ids} = row,
        allowed
      )
      when map_size(row) == 4 and mode in ["pcap", "netmap", "divert"] and
             verbosity in ["", "v", "vv", "vvv", "vvvv"] and n in 1..16 do
    true = if mode == "pcap", do: ids != [], else: ids == []
    devices!(ids, allowed)
    row
  end

  defp devices!(ids, allowed) when is_list(ids) and length(ids) <= 32 do
    for id <- ids do
      true = Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}\z/, id)
      true = allowed == :operator or MapSet.member?(allowed, id)
    end
  end
end
