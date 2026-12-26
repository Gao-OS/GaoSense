defmodule GaoSense.Configd.Config do
  @moduledoc """
  Read-only OPNsense config.xml tree for local consumers.

  Names are case-sensitive binaries. Child order, repeated elements, leaf
  content and attributes survive parsing. Nodes may contain secrets. Keep
  them inside the reader and only publish the explicit `summary/1` projection.
  """

  @max_bytes 8 * 1024 * 1024
  @max_depth 64
  @max_nodes 100_000

  @derive {Inspect, only: []}
  defstruct [:tag, :attrs, content: []]

  @opaque t :: %__MODULE__{
            tag: binary(),
            attrs: %{optional(binary()) => binary()},
            content: [binary() | t()]
          }

  def max_bytes, do: @max_bytes

  @spec parse(binary()) :: {:ok, t()} | {:error, :invalid_config | :too_large}
  def parse(xml) when is_binary(xml) and byte_size(xml) > @max_bytes, do: {:error, :too_large}

  def parse(xml) when is_binary(xml) do
    xml = String.replace_prefix(xml, "\uFEFF", "")
    # SAX keeps XML names out of the atom table. Reject DTD events as well
    # as preventing the parser from loading or expanding external content.
    options = [
      :disallow_entities,
      external_entities: :none,
      event_fun: &event/3,
      event_state: {[], 0}
    ]

    with true <- String.valid?(xml) and not String.contains?(xml, <<0>>) and utf8?(xml),
         {:ok, {%__MODULE__{tag: "opnsense"} = tree, _}, tail} <-
           :xmerl_sax_parser.stream(xml, options),
         true <- Regex.match?(~r/\A[ \r\n\t]*\z/, tail) do
      {:ok, tree}
    else
      {:too_large, _, _, _, _} -> {:error, :too_large}
      _ -> {:error, :invalid_config}
    end
  catch
    _, _ -> {:error, :invalid_config}
  end

  def parse(_), do: {:error, :invalid_config}

  # An explicit XML encoding otherwise overrides xmerl's UTF-8 default.
  defp utf8?("<?xml" <> xml) do
    case Regex.run(~r/\A[^?]*?\bencoding\s*=\s*["']([^"']+)["']/i, xml) do
      [_, encoding] -> String.downcase(encoding, :ascii) in ["utf-8", "utf8"]
      nil -> true
    end
  end

  defp utf8?(_), do: true

  defp event({:startElement, [], tag, {[], _}, attributes}, _, {stack, count}) do
    if count >= @max_nodes or length(stack) >= @max_depth do
      throw({:too_large, ~c"size limit"})
    end

    attrs = Map.new(attributes, fn {[], [], key, val} -> {to_string(key), to_string(val)} end)
    node = %__MODULE__{tag: to_string(tag), attrs: attrs}
    {[node | stack], count + 1}
  end

  defp event({:endElement, _, _, _}, _, {[node | stack], count}) do
    node = %{node | content: Enum.reverse(node.content)}

    case stack do
      [] -> {node, count}
      [parent | rest] -> {[%{parent | content: [node | parent.content]} | rest], count}
    end
  end

  defp event({kind, text}, _, {[node | rest], count})
       when kind in [:characters, :ignorableWhitespace] do
    {[%{node | content: [to_string(text) | node.content]} | rest], count}
  end

  defp event(kind, _, state) when kind in [:startDocument, :endDocument, :startCDATA, :endCDATA],
    do: state

  defp event({:comment, _}, _, state), do: state
  defp event(_, _, _), do: throw({:invalid_config, ~c"unsupported XML construct"})

  @doc "Select direct descendants along a relative path, preserving repetitions in document order."
  @spec select(t(), [binary()]) :: [t()]
  def select(%__MODULE__{} = node, []), do: [node]

  def select(%__MODULE__{content: content}, [key | tail]) when is_binary(key) do
    for %__MODULE__{tag: ^key} = child <- content, found <- select(child, tail), do: found
  end

  @spec attribute(t(), binary()) :: binary() | nil
  def attribute(%__MODULE__{attrs: attrs}, key) when is_binary(key), do: Map.get(attrs, key)

  @doc "Read a scalar leaf. Empty elements return an empty string and nested nodes return nil."
  @spec text(t()) :: binary() | nil
  def text(%__MODULE__{content: content}) do
    if Enum.all?(content, &is_binary/1), do: IO.iodata_to_binary(content)
  end

  @doc "Allow only interface assignment and system identity fields onto the local socket."
  def summary(%__MODULE__{} = tree) do
    interfaces =
      for section <- select(tree, ["interfaces"]),
          %__MODULE__{tag: id} = entry <- section.content,
          valid_name?(id, 64) do
        # Legacy OPNsense interfaces use isset(enable), including <enable/>.
        %{id: id, device: field(entry, ["if"], 64), enabled: select(entry, ["enable"]) != []}
      end

    %{
      hostname: field(tree, ["system", "hostname"], 253),
      domain: field(tree, ["system", "domain"], 253),
      interfaces: interfaces,
      sections: Enum.count(tree.content, &is_struct(&1, __MODULE__))
    }
  end

  defp field(node, path, limit) do
    with [leaf] <- select(node, path),
         value when is_binary(value) <- text(leaf),
         true <- valid_name?(value, limit) do
      value
    else
      _ -> nil
    end
  end

  defp valid_name?(name, limit) do
    byte_size(name) <= limit and Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]*\z/, name)
  end
end
