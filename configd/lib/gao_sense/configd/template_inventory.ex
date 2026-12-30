defmodule GaoSense.Configd.TemplateInventory do
  @moduledoc """
  Inventory installed namespaces and unique target sources. Target contents,
  destinations and cleanup expressions never leave the reader or run as code.
  """

  @root "/usr/local/opnsense/service/templates"
  @max_entries 8192
  @max_modules 512
  @max_bytes 1_048_576

  def list, do: list(@root)

  @doc false
  def list(root) do
    case File.lstat(root) do
      {:error, :enoent} ->
        {:ok, []}

      {:ok, %{type: :directory}} ->
        state = walk(root, [], %{entries: 0, bytes: 0, rows: []})
        {:ok, state.rows |> Enum.sort() |> Enum.map(fn {name, n} -> "#{name} [#{n}]" end)}

      _ ->
        {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  end

  defp walk(dir, parts, state) do
    names = File.ls!(dir)
    entries = state.entries + length(names)
    true = entries <= @max_entries and length(parts) <= 8
    state = %{state | entries: entries}

    state =
      if length(parts) >= 2 do
        name = Enum.join(parts, "/")
        true = byte_size(name) <= 192 and length(state.rows) < @max_modules
        {count, bytes} = count(dir, names, state.bytes)
        %{state | rows: [{name, count} | state.rows], bytes: bytes}
      else
        state
      end

    Enum.reduce(names, state, fn name, acc ->
      path = Path.join(dir, name)

      case File.lstat!(path).type do
        :directory ->
          true = Regex.match?(~r/\A[A-Za-z0-9_+][A-Za-z0-9_.+-]{0,63}\z/, name)
          walk(path, parts ++ [name], acc)

        :regular ->
          acc

        _ ->
          raise ArgumentError
      end
    end)
  end

  # Ordered overlays replace a source with the same name. Distinct sources
  # mapping to the same target are still counted separately upstream.
  defp count(dir, names, bytes) do
    base = if "+TARGETS" in names, do: [Path.join(dir, "+TARGETS")], else: []

    extra =
      if "+TARGETS.D" in names do
        path = Path.join(dir, "+TARGETS.D")
        :directory = File.lstat!(path).type
        files = File.ls!(path)
        true = length(files) <= 256

        for name <- files,
            String.ends_with?(name, ".TARGET"),
            not String.starts_with?(name, "."),
            do: Path.join(path, name)
      else
        []
      end

    {keys, bytes} =
      Enum.reduce(base ++ extra, {MapSet.new(), bytes}, fn path, {keys, used} ->
        %{type: :regular, links: 1, size: n} = File.lstat!(path)
        true = n <= 65_536 and used + n <= @max_bytes
        {:ok, data} = File.open(path, [:read, :binary], &IO.binread(&1, n + 1))
        data = if data == :eof, do: "", else: data
        true = byte_size(data) == n and String.valid?(data)
        keys = Enum.reduce(String.split(data, "\n"), keys, &source/2)
        {keys, used + n}
      end)

    {MapSet.size(keys), bytes}
  end

  defp source(line, keys) do
    case String.split(line, ":", parts: 2) do
      [key, _] ->
        case String.trim(key) do
          "" -> keys
          "#" <> _ -> keys
          key -> MapSet.put(keys, String.trim_leading(key, "!") |> String.trim())
        end

      _ ->
        keys
    end
  end
end
