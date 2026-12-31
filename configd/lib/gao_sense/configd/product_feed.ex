defmodule GaoSense.Configd.ProductFeed do
  @moduledoc """
  Read the title and publication date from an archived RSS feed. Ignore
  markup, body text, links, attributes and namespace-qualified extensions.
  """

  @fields ~w(title pubDate)

  def parse(bytes) when byte_size(bytes) <= 131_072 do
    # Accept UTF-8 only. Reject DTDs before parsing, including subsets.
    true = String.valid?(bytes) and not String.contains?(bytes, [<<0>>, "<!DOCTYPE"])

    false =
      Regex.match?(~r/\A(?:\xEF\xBB\xBF)?<\?xml[^?]*\bencoding\s*=\s*["'](?!utf-?8["'])/i, bytes)

    options = [
      :disallow_entities,
      external_entities: :none,
      event_fun: &event/3,
      event_state: %{stack: [], count: 0, channel: false, current: nil, items: []}
    ]

    {:ok, %{channel: true, stack: [], items: items}, tail} =
      :xmerl_sax_parser.stream(bytes, options)

    true = Regex.match?(~r/\A[ \r\n\t]*\z/, tail)
    %{items: Enum.reverse(items)}
  end

  defp event({:startElement, ns, tag, _, _}, _, state) do
    true = state.count < 1024 and length(state.stack) < 16
    name = if ns == [], do: to_string(tag)
    path = [name | state.stack]
    state = %{state | stack: path, count: state.count + 1}

    case path do
      ["rss"] ->
        state

      [_] ->
        throw(:invalid_feed)

      ["channel", "rss"] when not state.channel ->
        %{state | channel: true}

      ["channel", "rss"] ->
        throw(:invalid_feed)

      ["item", "channel", "rss"] when length(state.items) < 32 ->
        %{state | current: %{}}

      ["item", "channel", "rss"] ->
        throw(:too_large)

      [field, "item", "channel", "rss"] when field in @fields ->
        false = Map.has_key?(state.current, field)
        put_in(state.current[field], [])

      [_, field, "item", "channel", "rss"] when field in @fields ->
        throw(:invalid_feed)

      _ ->
        state
    end
  end

  defp event({:characters, chars}, _, %{stack: [field, "item", "channel", "rss"]} = state)
       when field in @fields do
    update_in(state.current[field], &[to_string(chars) | &1])
  end

  defp event({:endElement, _, _, _}, _, %{stack: ["item", "channel", "rss"]} = state) do
    %{"title" => title} = state.current
    row = %{title: text(title), published: text(state.current["pubDate"])}
    true = valid?(row.title, row.published)
    %{state | stack: tl(state.stack), current: nil, items: [row | state.items]}
  end

  defp event({:endElement, _, _, _}, _, state), do: %{state | stack: tl(state.stack)}

  defp event({kind, _}, _, state)
       when kind in [:characters, :ignorableWhitespace, :comment, :endPrefixMapping],
       do: state

  defp event({:startPrefixMapping, _, _}, _, state), do: state

  defp event(kind, _, state) when kind in [:startDocument, :endDocument, :startCDATA, :endCDATA],
    do: state

  defp event(_, _, _), do: throw(:invalid_feed)

  def valid?(title, date) do
    is_binary(title) and byte_size(title) in 1..240 and
      (is_nil(date) or (is_binary(date) and byte_size(date) in 1..96)) and
      not Regex.match?(~r/[<>\p{Cc}\p{Cf}]/u, title <> (date || ""))
  end

  defp text(nil), do: nil
  defp text(chunks), do: chunks |> Enum.reverse() |> IO.iodata_to_binary() |> String.trim()
end
