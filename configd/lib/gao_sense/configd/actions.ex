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
  defstruct @enforce_keys ++ [stock_267: false]

  @opaque definition :: %__MODULE__{
            name: binary(),
            source: binary(),
            type: binary(),
            stock_267: boolean(),
            options: map()
          }
  @type catalog :: %{optional(binary()) => definition()}
  @type result :: {:ok, catalog()} | {:error, :invalid_actions | :too_large}

  # Source identities for the 26.7 tag, core commit 821598263289e177b40971600f06f5a91d9faef3.
  @stock_267 %{
    "actions_captiveportal.conf" =>
      "0ba34ebc7b4bdae9366228f2983c0dcf81f19c065bc8c4818de1f064239a96c5",
    "actions_dnsmasq.conf" => "220885fe3466af1b49ba4bf4b31c568728c6144805a563e9208cf5f2f24b768c",
    "actions_filter.conf" => "c5b01e56e341ad5118e4dbea9fcacdf60915047da78b78f3331f8123ad816e9b",
    "actions_firmware.conf" => "bae2ab7272b3c9d5b1a514d3601a44bb189d95588e48f5769b806957a6d54005",
    "actions_hostwatch.conf" =>
      "3f3e3eade432b328781d63e523ca1f2104f6f5192b803181f12a28c5c53f61fb",
    "actions_ids.conf" => "3c00642e4d47a8ebf83f75a99b46506610b1ad4f94f4472616c4b70f4d920e64",
    "actions_interface.conf" =>
      "4ca2c5fa033888dc262bd84767be7ef600968dfcbe3768b4f920f602190354cb",
    "actions_ipfw.conf" => "fd6b310fbdc2d81cd5de4afaa3d5b93558a0536d01947b6bd6a913e354e0202e",
    "actions_ipsec.conf" => "a2ea6be5de452c1a442a1ddee0bd1e473a0f384f5cc56b40bf25f3b1554223f4",
    "actions_kea.conf" => "786dc3502e1715f614b1f09340e2cb9117a609aadcd0047785ae44bdc2d8c564",
    "actions_monit.conf" => "e96e54fef94dd8bced0165a63aefcc623da75f2945ff61babcdf92223584d556",
    "actions_netflow.conf" => "d1b172a464038db838ef3d182af2cf119d83d5266403e29a5965cd7018e2469a",
    "actions_radvd.conf" => "ac7e8de6d1338939a24c1877bb0c732a111356b253f2bedd5f90f5e0156e971e",
    "actions_syslog.conf" => "998d09710c3fae1ecb4d6ed386d493e3a29ec501c0e08b286c2f76e99859349f",
    "actions_system.conf" => "070e5241f20a41c8943dffa1cdbc6bf7ece4648b124ae0bec56a7b170050c4b6",
    "actions_unbound.conf" => "b0d649a4b7f5871076623ac9eae1d475b99969af61931ffa5d195728f5b9d8be",
    "actions_openssh.conf" => "7e9fa485e95dfc675594c4c0da0c625a5a1c22a87056bf06b1e1882e90559287",
    "actions_openvpn.conf" => "963b4c5183c5f5a3094672a0b0c3025aeeaecac6c98b17e61cd7e97679d148a5",
    "actions_wireguard.conf" =>
      "2e3daf31096280d5303cec06501b3a07f0603e8fcdd253b68437f7b1c799d1e7",
    "actions_zfs.conf" => "72b8cc080b6a46a9c2c992485b68cff2a91d1720eb31dbc017e3490ed0e800e4"
  }

  @max_bytes 1_048_576
  @max_lines 32_768
  @max_actions 2_048
  @types ~w(script script_output stream_output inline none)
  @path ~r/\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\z/
  @section ~r/\A\[([A-Za-z0-9_.-]{1,192})\]\s*(?:[#;].*)?\z/
  @option ~r/\A([a-zA-Z0-9_.-]{1,128})\s*[:=]\s*(.*)\z/

  alias GaoSense.Configd.ActionRegistry

  @spec parse(binary(), binary()) :: result()
  def parse(_filename, data) when is_binary(data) and byte_size(data) > @max_bytes,
    do: {:error, :too_large}

  def parse(filename, data) when is_binary(filename) and is_binary(data) do
    unless String.valid?(filename) and String.valid?(data) and
             not String.contains?(filename, <<0>>) and not String.contains?(data, <<0>>),
           do: invalid()

    source = Path.basename(filename)
    topic = topic(source)

    stock_267 =
      Map.has_key?(@stock_267, source) and
        Base.encode16(:crypto.hash(:sha256, data), case: :lower) == @stock_267[source]

    {defaults, sections} = data |> read_ini() |> Map.pop("DEFAULT", %{})

    actions =
      Map.new(sections, fn {section, fields} ->
        name = topic <> "." <> section
        unless byte_size(name) <= 192 and Regex.match?(@path, name), do: invalid()
        options = Map.merge(defaults, fields)
        type = Map.get(options, "type")
        type = if type in @types, do: type, else: "none"

        if type != "none" and Map.get(options, "command", "") == "", do: invalid()

        {name,
         %__MODULE__{
           name: name,
           source: source,
           type: type,
           options: options,
           stock_267: stock_267
         }}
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

  def mode(name, %__MODULE__{name: name, source: source, options: options, stock_267: stock}),
    do: ActionRegistry.match_definition(name, source, options, stock)

  def mode(_, _), do: :catalog

  def native?(name, definition), do: mode(name, definition) == :native

  @spec summary(catalog()) :: [map()]
  def summary(actions) do
    actions
    |> Enum.map(fn {name, definition} ->
      scope = mode(name, definition)

      row = %{
        name: name,
        type: definition.type,
        parameterized: String.contains?(Map.get(definition.options, "parameters", ""), "%s"),
        native: scope == :native
      }

      if scope in [:partial, :local], do: Map.put(row, :support, Atom.to_string(scope)), else: row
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
