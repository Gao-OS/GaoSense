defmodule GaoSense.Configd.Actions do
  @moduledoc """
  Reads OPNsense actions_*.conf as inert, case-sensitive action paths and
  case-insensitive INI options. Imported values are never interpolated,
  executed or included in the public inventory.

  Both the legacy conf directory and actions.d share a topic namespace.
  Call merge/2 to combine files. Duplicate paths and leaf/subtree conflicts
  reject the catalog so that traversal order cannot change the result.
  """

  @derive {Inspect, only: [:name, :type]}
  @enforce_keys [:name, :source, :type, :options]
  defstruct @enforce_keys

  @opaque definition :: %__MODULE__{
            name: binary(),
            source: binary(),
            type: binary(),
            options: map()
          }
  @type catalog :: %{optional(binary()) => definition()}
  @type result :: {:ok, catalog()} | {:error, :invalid_actions | :too_large}

  @max_bytes 1_048_576
  @max_lines 32_768
  @max_actions 2_048
  @types ~w(script script_output stream_output inline none)
  @path ~r/\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\z/
  @section ~r/\A\[([A-Za-z0-9_.-]{1,192})\]\s*(?:[#;].*)?\z/
  @option ~r/\A([a-zA-Z0-9_.-]{1,128})\s*[:=]\s*(.*)\z/

  # Match the installed definition. The dispatcher uses its own fixed
  # probes and never obtains an executable or arguments from this table.
  @interfaces "/usr/bin/netstat -i -n -W -b -d --libxo json"
  @buffers "/usr/bin/netstat -m --libxo json"
  @native %{
    "interface.show.interfaces" => {"actions_interface.conf", @interfaces},
    "interface.show.memory" => {"actions_interface.conf", @buffers},
    "system.show.mbuf" => {"actions_system.conf", @buffers}
  }

  @spec parse(binary(), binary()) :: result()
  def parse(_filename, data) when is_binary(data) and byte_size(data) > @max_bytes,
    do: {:error, :too_large}

  def parse(filename, data) when is_binary(filename) and is_binary(data) do
    unless String.valid?(filename) and String.valid?(data) and
             not String.contains?(filename, <<0>>) and not String.contains?(data, <<0>>),
           do: invalid()

    source = Path.basename(filename)
    topic = topic(source)
    {defaults, sections} = data |> read_ini() |> Map.pop("DEFAULT", %{})

    actions =
      Map.new(sections, fn {section, fields} ->
        name = topic <> "." <> section
        unless byte_size(name) <= 192 and Regex.match?(@path, name), do: invalid()
        options = Map.merge(defaults, fields)
        type = Map.get(options, "type")
        type = if type in @types, do: type, else: "none"

        if type != "none" and Map.get(options, "command", "") == "", do: invalid()
        {name, %__MODULE__{name: name, source: source, type: type, options: options}}
      end)

    merge(%{}, actions)
  catch
    reason when reason in [:invalid_actions, :too_large] -> {:error, reason}
  end

  def parse(_, _), do: {:error, :invalid_actions}

  @spec merge(catalog(), catalog()) :: result()
  def merge(left, right) when map_size(left) + map_size(right) > @max_actions,
    do: {:error, :too_large}

  def merge(left, right) do
    combined = Map.merge(left, right)

    if map_size(combined) != map_size(left) + map_size(right) or subtree_conflict?(combined),
      do: {:error, :invalid_actions},
      else: {:ok, combined}
  end

  defp subtree_conflict?(actions) do
    Enum.any?(actions, fn {name, _} ->
      Enum.any?(:binary.matches(name, "."), fn {pos, _} ->
        Map.has_key?(actions, binary_part(name, 0, pos))
      end)
    end)
  end

  @doc "Only unchanged, unrestricted definitions can map to a native read."
  @spec native?(binary(), definition()) :: boolean()
  def native?(name, %__MODULE__{name: name, type: "script_output", source: source, options: opts}) do
    Map.get(@native, name) == {source, opts["command"]} and
      Map.get(opts, "parameters", "") == "" and
      Enum.all?(Map.keys(opts), &(&1 in ~w(command type parameters message description)))
  end

  def native?(_, _), do: false

  @spec summary(catalog()) :: [map()]
  def summary(actions) do
    actions
    |> Enum.map(fn {name, definition} ->
      %{
        name: name,
        type: definition.type,
        parameterized: String.contains?(Map.get(definition.options, "parameters", ""), "%s"),
        native: native?(name, definition)
      }
    end)
    |> Enum.sort_by(& &1.name)
  end

  # As in configd, actions_example.addon.conf contributes to topic example.
  defp topic("actions_" <> _ = source) do
    unless String.ends_with?(source, ".conf") and byte_size(source) <= 255 and
             Regex.match?(@path, source),
           do: invalid()

    case source |> String.split("actions_") |> List.last() |> String.split(".", parts: 2) do
      [topic, _] when topic != "" -> topic
      _ -> invalid()
    end
  end

  defp topic(_), do: invalid()

  # RawConfigParser preserves inline comment markers and blank lines within
  # continued values. Only whole-line comments disappear.
  defp read_ini(data) do
    lines =
      data
      |> String.replace(["\r\n", "\r"], "\n")
      |> String.split("\n", parts: @max_lines + 1)

    if length(lines) > @max_lines and List.last(lines) != "", do: throw(:too_large)

    lines
    |> Enum.reduce({%{}, nil, nil}, &line/2)
    |> flush()
    |> elem(0)
  end

  defp line(raw, {sections, section, option} = state) do
    text = String.trim_leading(raw)
    indent = byte_size(raw) - byte_size(text)
    value = String.trim_trailing(text)

    cond do
      String.starts_with?(value, ["#", ";"]) ->
        state

      option != nil and (value == "" or indent > elem(option, 1)) ->
        {key, start, lines} = option
        {sections, section, {key, start, [value | lines]}}

      value == "" ->
        state

      true ->
        field(value, indent, flush(state))
    end
  end

  defp field("[" <> _ = text, _, {sections, _, nil}) do
    case Regex.run(@section, text) do
      [_, name] when not is_map_key(sections, name) ->
        if map_size(sections) >= @max_actions + 1, do: throw(:too_large)
        {Map.put(sections, name, %{}), name, nil}

      _ ->
        invalid()
    end
  end

  defp field(_, _, {_, nil, _}), do: invalid()

  defp field(text, indent, {sections, section, nil}) do
    case Regex.run(@option, text) do
      [_, key, value] -> {sections, section, {String.downcase(key, :ascii), indent, [value]}}
      _ -> invalid()
    end
  end

  defp flush({_, _, nil} = state), do: state

  defp flush({sections, section, {key, _, lines}}) do
    options = Map.fetch!(sections, section)
    if Map.has_key?(options, key), do: invalid()
    if map_size(options) >= 128, do: throw(:too_large)
    value = lines |> Enum.reverse() |> Enum.join("\n") |> String.trim_trailing()
    {Map.put(sections, section, Map.put(options, key, value)), section, nil}
  end

  defp invalid, do: throw(:invalid_actions)
end
