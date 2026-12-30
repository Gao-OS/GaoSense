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
  @max_heap_words 8_388_608
  @timeout_ms 10_000

  @derive {Inspect, only: []}
  defstruct [:tag, :attrs, content: []]

  @opaque t :: %__MODULE__{
            tag: binary(),
            attrs: %{optional(binary()) => binary()},
            content: [binary() | t()]
          }

  def max_bytes, do: @max_bytes

  @spec parse(binary()) :: {:ok, t()} | {:error, :invalid_config | :too_large}
  def parse(xml), do: parse_bounded(xml, @max_heap_words, @timeout_ms)

  # Even one large text node can consume much more memory than its UTF-8
  # source before SAX emits an event. Bound the parser independently of
  # the caller and disable heap-limit crash reports for private inputs.
  @doc false
  def parse_bounded(xml, _, _) when is_binary(xml) and byte_size(xml) > @max_bytes,
    do: {:error, :too_large}

  def parse_bounded(xml, words, timeout)
      when is_binary(xml) and words in 1_024..@max_heap_words and timeout in 1..@timeout_ms do
    reply = Process.alias()
    limit = %{size: words, kill: true, error_logger: false, include_shared_binaries: true}

    {pid, monitor} =
      :erlang.spawn_opt(
        fn ->
          Process.flag(:sensitive, true)
          send(reply, {reply, parse_tree(xml)})
        end,
        [:monitor, max_heap_size: limit]
      )

    try do
      receive do
        {^reply, result} -> result
        {:DOWN, ^monitor, :process, ^pid, :killed} -> {:error, :too_large}
        {:DOWN, ^monitor, :process, ^pid, _} -> {:error, :invalid_config}
      after
        timeout ->
          Process.exit(pid, :kill)
          {:error, :too_large}
      end
    after
      Process.unalias(reply)
      Process.demonitor(monitor, [:flush])
      # A completed result may have crossed the timeout before unalias.
      receive do
        {^reply, _} -> :ok
      after
        0 -> :ok
      end
    end
  end

  def parse_bounded(_, _, _), do: {:error, :invalid_config}

  defp parse_tree(xml) do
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

  # Fixed policy inputs for native reads. No VIPs, plugin settings, or raw XML cross the import boundary.
  def read_options(tree) do
    {:ok,
     %{
       ipv6: not set?(tree, ~w(OPNsense Interfaces settings disableipv6)),
       share_forward: set?(tree, ~w(system pf_share_forward)),
       hostwatch_enabled: enabled?(tree, ~w(OPNsense Hostwatch general enabled)),
       development: field(tree, ~w(system deployment), 32) == "development",
       no_root: set?(tree, ~w(system webgui noroot)),
       ikev1:
         Enum.any?(select(tree, ~w(OPNsense Swanctl Connections Connection)), fn conn ->
           enabled?(conn, ["enabled"]) and field(conn, ["version"], 1) in ["0", "1"]
         end),
       legacy_ikev1:
         select(tree, ~w(ipsec enable)) != [] and
           Enum.any?(select(tree, ~w(ipsec phase1)), fn entry ->
             not set?(entry, ["disabled"]) and
               field(entry, ["iketype"], 32) in [nil, "ike", "ikev1"]
           end),
       maintenance: set?(tree, ["virtualip_carp_maintenancemode"]),
       carp_vips:
         Enum.count(select(tree, ~w(virtualip vip)), &(field(&1, ["mode"], 16) == "carp"))
     }}
  rescue
    MatchError -> {:error, :invalid_config}
    CaseClauseError -> {:error, :invalid_config}
  end

  defp enabled?(tree, path), do: select(tree, path) == [] or set?(tree, path)

  defp set?(tree, path) do
    case select(tree, path) do
      [] ->
        false

      [node] ->
        value = text(node)
        true = is_binary(value)
        String.trim(value) not in ["", "0"]
    end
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
