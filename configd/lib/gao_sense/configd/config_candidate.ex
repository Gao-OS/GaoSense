defmodule GaoSense.Configd.ConfigCandidate do
  @moduledoc """
  Prepare an offline identity change without serializing a configuration tree.
  Only existing plain system/hostname and system/domain leaves may change.
  The candidate contains the same private data as the input. Do not log it.
  """
  alias GaoSense.Configd.Config

  @label ~r/\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/
  @plain ~r/\A[A-Za-z0-9_.-]{1,253}\z/
  # The input has already passed SAX validation. Account for quoted attribute
  # values when locating the end of a start tag, including embedded > and />.
  @start ~r/\A([^\s\/>]+)(?:[^'">]++|"[^"]*+"|'[^']*+')*+>/

  @spec edit(binary(), map()) ::
          {:ok, binary()} | {:error, :invalid_change | :invalid_config | :too_large}
  def edit(xml, changes) do
    with :ok <- validate(changes),
         {:ok, tree} <- Config.parse(xml),
         [system] <- Config.select(tree, ["system"]),
         fields = Map.new(changes, fn {k, v} -> {Atom.to_string(k), v} end),
         true <- Enum.all?(fields, fn {name, _} -> plain?(Config.select(system, [name])) end),
         expected = replace_fields(tree, system, fields),
         edits = locate(xml, [], fields, []),
         candidate = IO.iodata_to_binary(splice(xml, edits)),
         {:ok, ^expected} <- Config.parse(candidate) do
      {:ok, candidate}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_config}
    end
  rescue
    _ -> {:error, :invalid_config}
  end

  @spec validate(map()) :: :ok | {:error, :invalid_change}
  def validate(changes)
      when is_map(changes) and not is_struct(changes) and map_size(changes) in 1..2 do
    if Enum.all?(changes, &valid?/1), do: :ok, else: {:error, :invalid_change}
  end

  def validate(_), do: {:error, :invalid_change}

  defp valid?({:hostname, name}) when is_binary(name) and byte_size(name) in 1..63,
    do: Regex.match?(@label, name)

  defp valid?({:domain, domain}) when is_binary(domain) and byte_size(domain) in 1..253,
    do: Enum.all?(String.split(domain, "."), &Regex.match?(@label, &1))

  defp valid?(_), do: false

  defp plain?([%Config{attrs: attrs, content: [value]}])
       when map_size(attrs) == 0 and is_binary(value),
       do: Regex.match?(@plain, value)

  defp plain?(_), do: false

  # Build an independent expected tree. No other value, attribute or node
  # ordering may change on reparsing the edited bytes.
  defp replace_fields(tree, system, fields) do
    content =
      Enum.map(system.content, fn
        %Config{tag: tag} = node when is_map_key(fields, tag) ->
          %{node | content: [Map.fetch!(fields, tag)]}

        node ->
          node
      end)

    updated = %{system | content: content}

    %{
      tree
      | content:
          Enum.map(tree.content, fn
            ^system -> updated
            node -> node
          end)
    }
  end

  # XML comments and CDATA may contain well-formed lookalikes. Skip those
  # entire regions, and consider only direct children of the sole system.
  defp locate(_, _, pending, edits) when map_size(pending) == 0, do: edits

  defp locate(xml, parents, pending, edits) do
    [_, tag] = :binary.split(xml, "<")

    case tag do
      "!--" <> rest ->
        locate(skip(rest, "-->"), parents, pending, edits)

      "![CDATA[" <> rest ->
        locate(skip(rest, "]]>"), parents, pending, edits)

      "?" <> rest ->
        locate(skip(rest, "?>"), parents, pending, edits)

      "/" <> rest ->
        locate(skip(rest, ">"), tl(parents), pending, edits)

      _ ->
        [token, name] = Regex.run(@start, tag)
        size = byte_size(token)
        <<_::binary-size(size), rest::binary>> = tag

        cond do
          parents == ["system", "opnsense"] and is_map_key(pending, name) ->
            [raw, close] = :binary.split(rest, "<")
            true = String.starts_with?(close, "/" <> name <> ">")
            true = Regex.match?(@plain, raw)
            {value, pending} = Map.pop!(pending, name)
            edit = {byte_size(rest), byte_size(raw), value}
            locate(skip(close, ">"), parents, pending, [edit | edits])

          String.ends_with?(token, "/>") ->
            locate(rest, parents, pending, edits)

          true ->
            locate(rest, [name | parents], pending, edits)
        end
    end
  end

  defp skip(input, delimiter) do
    [_, rest] = :binary.split(input, delimiter)
    rest
  end

  # Offsets are measured from the end of the original binary. Consume
  # left-to-right to keep every subsequent offset valid.
  defp splice(xml, edits) do
    {parts, tail} =
      Enum.map_reduce(Enum.reverse(edits), xml, fn {offset, size, value}, remaining ->
        count = byte_size(remaining) - offset
        <<prefix::binary-size(count), _::binary-size(size), tail::binary>> = remaining
        {[prefix, value], tail}
      end)

    [parts, tail]
  end
end
