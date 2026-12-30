defmodule GaoSense.Configd.PortalTemplate do
  @moduledoc """
  Strip the installed Captive Portal assets from an operator-supplied
  base64 ZIP. No extraction, installation, uploaded paths or URL fetches.
  """
  alias GaoSense.Configd.Inspection

  @limit 2_097_152
  @max_entries 128

  def convert([]) do
    path = Path.join(System.fetch_env!("RELEASE_TMP"), "portal-input")
    input = Inspection.regular(path, true)

    # Reuse the root-owned, bounded inventory used by fetch_template.
    # Nothing from the submitted archive contributes to a host path.
    originals =
      Map.new(Inspection.read({:reporting, :portal}), fn {file, data} ->
        {List.to_string(file), data}
      end)

    true = Map.has_key?(originals, "exclude.list")
    strip(input, &Map.get(originals, &1))
  rescue
    _ -> {:error, :unavailable}
  catch
    reason when reason in [:unavailable, :too_large] -> {:error, reason}
  end

  def convert(_), do: {:error, :invalid_parameters}

  @doc false
  def strip(input, read) when byte_size(input) <= @limit do
    archive = Base.decode64!(input, ignore: :whitespace)
    entries = entries(archive)

    # Require an unambiguous root. Never collapse sibling folders or
    # silently take the last of several conflicting files.
    paths = Enum.map(entries, &elem(&1, 0))
    true = length(Enum.uniq_by(paths, &String.downcase/1)) == length(paths)
    [index] = Enum.filter(paths, &(Path.basename(&1) == "index.html"))
    prefix = String.replace_suffix(index, "index.html", "")
    true = Enum.all?(paths, &String.starts_with?(&1, prefix))

    excluded =
      read.("exclude.list")
      |> String.split("\n")
      |> Enum.map(&String.trim/1)
      |> MapSet.new()

    reduced =
      for {path, body} <- entries,
          relative = String.replace_prefix(path, prefix, ""),
          relative != "exclude.list" and not MapSet.member?(excluded, relative),
          read.(relative) != body do
        {String.to_charlist(relative), body}
      end

    {:ok, {_, bytes}} = :zip.create(~c"portal.zip", reduced, [:memory])
    payload = Base.encode64(bytes)
    if byte_size(payload) > @limit, do: throw(:too_large)
    {:ok, %{payload: payload, size: byte_size(payload)}}
  rescue
    _ -> {:error, :invalid_parameters}
  catch
    reason when reason in [:unavailable, :too_large] -> {:error, reason}
  end

  def strip(_, _), do: {:error, :too_large}

  # Classic single-disk ZIP, no comment, encryption, descriptors or ZIP64.
  # OTP reads directory metadata only. Bound expansion while decoding each
  # file, even when a header lies about the uncompressed size.
  defp entries(archive) do
    tail = byte_size(archive) - 22

    <<_::binary-size(tail), "PK", 5, 6, 0::32, n::little-16, n::little-16, size::little-32,
      offset::little-32, 0::16>> = archive

    true = n in 1..@max_entries and offset + size == tail
    {:ok, [{:zip_comment, []} | rows]} = :zip.list_dir(archive)
    true = length(rows) == n

    {entries, _} =
      Enum.map_reduce(rows, @limit, fn {:zip_file, filename, info, _, start, compressed}, left ->
        name = List.to_string(filename)
        true = byte_size(name) in 1..220
        parts = name |> String.replace_suffix("/", "") |> String.split("/")
        true = length(parts) <= 10

        true =
          Enum.all?(parts, &(&1 not in [".", ".."] and Regex.match?(~r/\A[A-Za-z0-9_.-]+\z/, &1)))

        %{size: length, type: type} = File.Stat.from_record(info)
        if length > left, do: throw(:too_large)
        body = data(archive, start, name, compressed, length, offset)

        entry =
          cond do
            type == :directory and body == "" -> nil
            type != :regular or String.ends_with?(name, "/") -> throw(:unavailable)
            Enum.any?(parts, &(&1 in ["__MACOSX", ".DS_Store", "._."])) -> nil
            true -> {name, body}
          end

        {entry, left - length}
      end)

    Enum.reject(entries, &is_nil/1)
  end

  defp data(archive, start, name, compressed, length, offset) do
    <<_::binary-size(start), "PK", 3, 4, _::16, flags::little-16, method::little-16, _::32,
      crc::little-32, ^compressed::little-32, ^length::little-32, n::little-16, extra::little-16,
      ^name::binary-size(n), _::binary-size(extra), block::binary-size(compressed),
      _::binary>> = archive

    true = start + 30 + n + extra + compressed <= offset
    true = Bitwise.band(flags, 0xF7F9) == 0

    bytes =
      case method do
        0 -> block
        8 -> inflate(block, length)
      end

    true = byte_size(bytes) == length and :erlang.crc32(bytes) == crc
    bytes
  end

  defp inflate(block, length) do
    stream = :zlib.open()

    try do
      :ok = :zlib.inflateInit(stream, -15)
      data = drain(stream, block, length, [])
      :ok = :zlib.inflateEnd(stream)
      data
    after
      :zlib.close(stream)
    end
  end

  defp drain(stream, block, left, acc) do
    {status, chunk} = :zlib.safeInflate(stream, block)
    remaining = left - IO.iodata_length(chunk)
    if remaining < 0, do: throw(:too_large)

    case status do
      :finished -> IO.iodata_to_binary(Enum.reverse([chunk | acc]))
      :continue -> drain(stream, "", remaining, [chunk | acc])
    end
  end
end
