defmodule GaoSense.Configd.KeaMemfile do
  @moduledoc """
  Latest lease per address in a bounded Kea memfile. A zero lifetime
  tombstones the previous lease. Never include client-provided text.
  """
  alias GaoSense.Configd.{FilterData, Inspection}
  @dir "/var/db/kea"
  @files %{
    inet: ~w(kea-leases4.csv gaosense-leases4.csv),
    inet6: ~w(kea-leases6.csv gaosense-leases6.csv)
  }

  # Kea writes current changes to the base file and the last compacted
  # snapshot to .2. Never read in-flight cleanup files or merge providers.
  def read(family) do
    before = snapshot(family)
    files = Enum.map(before, fn {path, _stat} -> Inspection.regular(path, false) end)
    unless snapshot(family) == before, do: throw(:unavailable)
    files
  end

  defp snapshot(family) do
    names = Map.fetch!(@files, family)

    with {:ok, %{type: :directory, mode: mode}} when Bitwise.band(mode, 0o022) == 0 <-
           File.lstat(@dir),
         {:ok, files} when length(files) <= 256 <- File.ls(@dir),
         [name] <- Enum.filter(names, &(&1 in files)),
         found = Enum.filter(files, &String.starts_with?(&1, names)),
         [] <- found -- [name, name <> ".2"] do
      for file <- [name <> ".2", name], file in found do
        path = Path.join(@dir, file)

        case File.lstat(path) do
          {:ok, %{type: :regular} = stat} -> {path, %{stat | atime: nil}}
          _ -> throw(:unavailable)
        end
      end
    else
      _ -> throw(:unavailable)
    end
  end

  def project(family, files) when length(files) in 1..2 do
    {rows, _} =
      Enum.reduce(files, {%{}, 25_000}, fn raw, {prior, left} ->
        apply_rows(family, raw, prior, left)
      end)

    if map_size(rows) > 8192, do: throw(:too_large)
    %{source: :memfile, records: rows |> Enum.sort() |> Enum.map(&elem(&1, 1))}
  end

  defp apply_rows(family, raw, prior, left) do
    unless String.ends_with?(raw, "\n"), do: throw(:unavailable)
    [head | lines] = String.split(raw, "\n", trim: true)
    if length(lines) > left, do: throw(:too_large)
    columns = fields(head)
    required = ~w(address valid_lifetime expire subnet_id state)
    required = if family == :inet6, do: ["prefix_len", "lease_type" | required], else: required
    true = length(Enum.uniq(columns)) == length(columns) and required -- columns == []

    rows =
      Enum.reduce(lines, prior, fn line, acc ->
        values = fields(line)
        true = length(values) == length(columns)
        row = Map.new(Enum.zip(columns, values))
        {:ok, ip} = FilterData.ip(row["address"])
        bits = if family == :inet6, do: 128, else: 32
        true = tuple_size(ip) == if(family == :inet6, do: 8, else: 4)
        type = number(Map.get(row, "lease_type", "0"))
        true = type in 0..2 and (family == :inet6 or type == 0)
        prefix = if type == 2, do: number(row["prefix_len"]), else: bits
        true = prefix in 1..bits//1
        lifetime = number(row["valid_lifetime"])
        key = {ip, type}

        if lifetime == 0 do
          Map.delete(acc, key)
        else
          Map.put(acc, key, %{
            address: to_string(:inet.ntoa(ip)),
            valid_lifetime: lifetime,
            expire: number(row["expire"]),
            prefix_len: prefix,
            subnet_id: number(row["subnet_id"]),
            state: number(row["state"])
          })
        end
      end)

    {rows, left - length(lines)}
  end

  # Kea encodes embedded commas as escapes. Do not attempt to recover
  # shifted columns or parse arbitrary user context as JSON.
  defp fields(line) when byte_size(line) <= 8192 do
    values = String.split(String.trim_trailing(line, "\r"), ",", parts: 65)
    true = length(values) in 5..64
    values
  end

  defp number(value) when byte_size(value) in 1..12 do
    true = Regex.match?(~r/\A[0-9]+\z/, value)
    String.to_integer(value)
  end
end
