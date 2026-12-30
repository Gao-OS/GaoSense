defmodule GaoSense.Configd.WanJournal do
  @moduledoc """
  Boot-local address ownership. The entries preceding a write and every
  attempted successor are recoverable even if ifconfig loses its reply.
  Keep the 0.18 single-port format readable during an upgrade.
  """
  alias GaoSense.Configd.{PrivateFiles, PFPlan}
  alias GaoSense.Configd.NetworkAdapter.IPv6

  @max 4096

  def read(s) do
    case PrivateFiles.read(s.file, s.uid, @max) do
      :missing ->
        {"ready", [], [], []}

      {:ok, data} ->
        {:ok, journal} = PFPlan.decode(data)
        decode(journal)

      _ ->
        throw(:storage)
    end
  end

  defp decode([1, rows]) when is_list(rows) and length(rows) <= 3 do
    validate_rows(rows)
    true = length(Enum.uniq_by(rows, & &1["dev"])) <= 1
    true = length(Enum.uniq_by(rows, & &1["address"])) <= 2
    {"ready", rows, [], []}
  end

  defp decode([2, "draining", rows]) when is_list(rows) and length(rows) in 1..16 do
    validate_rows(rows)
    {"draining", rows, [], []}
  end

  # At most one active and one deprecated prefix per LAN between calls.
  # During a trial the journal also holds the new lifetimes for both.
  defp decode([2, phase, before, active, retired])
       when phase in ["ready", "staging", "serving", "published", "restoring"] and
              is_list(before) and length(before) <= 8 and
              is_list(active) and length(active) <= 4 and
              is_list(retired) and length(retired) <= 4 do
    true = if phase == "ready", do: active == [] and retired == [], else: active != []
    true = phase in ["published", "restoring"] or retired == []
    true = Enum.uniq_by(active, & &1["dev"]) == active
    true = Enum.uniq_by(retired, & &1["dev"]) == retired
    true = Enum.uniq_by(active, & &1["address"]) == active

    if phase != "restoring",
      do: true = Enum.uniq_by(active ++ retired, & &1["address"]) == active ++ retired

    true = Enum.uniq_by(before, & &1["address"]) == before
    true = Enum.all?(Enum.frequencies_by(before, & &1["dev"]), fn {_, n} -> n <= 2 end)
    validate_rows(before ++ active ++ retired)

    for row <- retired do
      if phase == "restoring" do
        [attempt] = Enum.filter(active, &(&1["address"] == row["address"]))
        true = row["preferred"] <= attempt["preferred"] and row["expires"] <= attempt["expires"]
      end

      [old] = Enum.filter(before, &(&1["address"] == row["address"]))
      true = row["preferred"] <= old["preferred"] and row["expires"] <= old["expires"]
    end

    {phase, before, active, retired}
  end

  @doc false
  def validate_rows(rows) when is_list(rows) do
    Enum.each(rows, fn %{
                         "dev" => dev,
                         "mac" => mac,
                         "address" => ip,
                         "preferred" => p,
                         "expires" => e
                       } = row ->
      true = map_size(row) == 5 and is_integer(p) and is_integer(e) and e >= p and p >= 0
      true = Regex.match?(~r/\A[a-z][a-z0-9]{0,14}\z/, dev)
      true = Regex.match?(~r/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/, mac)
      true = IPv6.host?(ip) and rem(IPv6.number(ip), 0x10000000000000000) == 1
    end)

    # Every candidate lifetime for the same IP must refer to one port.
    devices = Enum.group_by(rows, &Map.fetch!(&1, "dev"))
    true = map_size(devices) <= 4

    true =
      Enum.all?(devices, fn {_, candidates} ->
        length(Enum.uniq_by(candidates, & &1["mac"])) == 1
      end)

    true = map_size(devices) == length(Enum.uniq_by(rows, & &1["mac"]))

    true =
      length(Enum.uniq_by(rows, & &1["address"])) ==
        length(Enum.uniq_by(rows, &{&1["dev"], &1["address"]}))
  end

  def entries({_, before, active, retired}), do: active ++ retired ++ before

  def save(s, phase, before, active, retired \\ []) do
    data = [2, phase, before, active, retired]
    decode(data)
    write(s, data)
  end

  def draining(s, rows) do
    data = [2, "draining", rows]
    decode(data)
    write(s, data)
  end

  def settle(s, rows) when length(rows) < 2, do: write(s, [1, rows])
  def settle(s, rows), do: save(s, "ready", rows, [])

  defp write(s, data) do
    bytes = JSON.encode!(data)
    true = byte_size(bytes) <= @max
    if PrivateFiles.replace(s.file, bytes) != :ok, do: throw(:storage)
  end
end
