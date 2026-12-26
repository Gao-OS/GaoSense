defmodule GaoSense.Configd.NetworkXML.Splice do
  @moduledoc false

  # The caller validates the document using Config.parse before and after
  # the splice. Only find byte boundaries here. In particular, quoted '>'
  # characters, comments and CDATA must not affect the element path.
  @start ~r/\A([^\s\/>]+)(?:[^'">]++|"[^"]*+"|'[^']*+')*+>/

  def edit(xml, path, index, change) do
    target = Enum.reverse(["opnsense" | path])
    span = locate(xml, [], target, index, nil)
    {offset, length, replacement} = patch(xml, span, change)
    size = byte_size(xml) - offset
    <<prefix::binary-size(size), _::binary-size(length), tail::binary>> = xml
    IO.iodata_to_binary([prefix, replacement, tail])
  end

  # Measure offsets from the end of the original document, so recursion
  # only needs to pass the remaining sub-binary.
  defp locate(xml, stack, path, index, opening) do
    [_, tag] = :binary.split(xml, "<")

    case tag do
      "!--" <> rest ->
        locate(skip(rest, "-->"), stack, path, index, opening)

      "![CDATA[" <> rest ->
        locate(skip(rest, "]]>"), stack, path, index, opening)

      "?" <> rest ->
        locate(skip(rest, "?>"), stack, path, index, opening)

      "/" <> rest ->
        tail = skip(rest, ">")

        if stack == path and opening != nil do
          {start, body} = opening
          {start, body, byte_size(tag) + 1, byte_size(tail)}
        else
          locate(tail, tl(stack), path, index, opening)
        end

      _ ->
        [token, name] = Regex.run(@start, tag)
        size = byte_size(token)
        <<_::binary-size(size), tail::binary>> = tag
        current = [name | stack]
        empty = String.ends_with?(token, "/>")
        next = if empty, do: stack, else: current

        cond do
          current != path ->
            locate(tail, next, path, index, opening)

          index > 0 ->
            locate(tail, next, path, index - 1, opening)

          empty ->
            {:empty, name, byte_size(tail)}

          true ->
            locate(tail, next, path, index, {byte_size(tag) + 1, byte_size(tail)})
        end
    end
  end

  defp skip(input, delimiter) do
    [_, rest] = :binary.split(input, delimiter)
    rest
  end

  defp patch(_, {:empty, name, tail}, {:append, child}),
    do: {tail + 2, 2, [">", child, "</", name, ">"]}

  defp patch(_, {_, _, close, _}, {:append, child}), do: {close, 0, child}

  defp patch(xml, {_, body, close, _}, {:replace, old, new}) do
    ^old = binary_part(xml, byte_size(xml) - body, body - close)
    {body, body - close, new}
  end

  defp patch(xml, {start, _, _, tail}, :delete) do
    # Never delete comments, CDATA or processing instructions along with
    # an otherwise matching entry.
    raw = binary_part(xml, byte_size(xml) - start, start - tail)
    false = String.contains?(raw, ["<!", "<?"])
    {start, start - tail, ""}
  end
end
