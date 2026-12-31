defmodule GaoSense.Configd.RcTemplates do
  @moduledoc """
  Compile the Hostdiscovery and IDS rc targets. Validate the variable
  fields at import, on catalog load, and again before rendering.
  """
  require EEx
  alias GaoSense.Configd.{Config, RcOptions}
  @source Path.expand("../../../priv/templates", __DIR__)
  EEx.function_from_file(:defp, :hostwatch, Path.join(@source, "hostwatch.eex"), [
    :opts,
    :networks
  ])

  EEx.function_from_file(:defp, :suricata, Path.join(@source, "suricata.eex"), [
    :opts,
    :supervised
  ])

  def inputs(tree, scope \\ :socket) do
    devices = MapSet.new(Config.summary(tree).interfaces, & &1.device)
    allowed = if scope == :operator, do: :operator, else: devices

    Map.new([{"hostwatch", "Hostwatch"}, {"suricata", "IDS"}], fn {key, model} ->
      {key, project(tree, model, key, allowed)}
    end)
  end

  defp project(tree, model, key, allowed) do
    get = fn field -> leaf(tree, ["OPNsense", model, "general", field]) end

    case get.("enabled") do
      "" ->
        false

      "1" ->
        opts = settings(tree, key, get, allowed)
        RcOptions.validate_target!(key, opts, allowed)

      _ ->
        nil
    end
  rescue
    _ -> nil
  end

  defp settings(tree, "hostwatch", get, allowed) do
    # Configured networks stay with the root-only generation. The socket
    # refuses this target rather than publishing an incomplete file.
    true = allowed == :operator or get.("skip_nets") == ""
    promisc = get.("promisc")
    true = promisc in ["", "1"]

    %{
      "promisc" => promisc == "1",
      "expire4" => integer(get.("expire4_interval"), nil),
      "expire6" => integer(get.("expire6_interval"), nil),
      "interfaces" => devices(tree, get.("interface"), :skip)
    }
  end

  defp settings(tree, "suricata", get, _allowed) do
    mode =
      case get.("mode") do
        "" -> "pcap"
        value -> value
      end

    %{
      "mode" => mode,
      "verbosity" => get.("verbosity"),
      "listeners" => if(mode == "divert", do: integer(get.("divert_listeners"), 1), else: 1),
      "interfaces" => if(mode == "pcap", do: devices(tree, get.("interfaces"), :keep), else: [])
    }
  end

  defp leaf(tree, path) do
    case Config.select(tree, path) do
      [] ->
        ""

      [node] ->
        case Config.text(node) do
          "0" -> ""
          value when is_binary(value) -> value
        end
    end
  end

  defp devices(_, "", _), do: nil

  defp devices(tree, csv, missing) when byte_size(csv) <= 2048 do
    names = String.split(csv, ",")
    true = length(names) <= 32

    for name <- names do
      true = Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z/, name)

      case leaf(tree, ["interfaces", name, "if"]) do
        "" when missing == :keep -> name
        "" -> nil
        device -> device
      end
    end
    |> Enum.reject(&is_nil/1)
  end

  defp integer("", default), do: default

  defp integer(value, _) when byte_size(value) <= 10 do
    n = String.to_integer(value)
    ^value = Integer.to_string(n)
    n
  end

  defp networks(tree) do
    case leaf(tree, ~w(OPNsense Hostwatch general skip_nets)) do
      "" ->
        []

      csv when byte_size(csv) <= 1024 ->
        items = String.split(csv, ",")
        true = length(items) <= 32

        for item <- items do
          [_, ip, prefix] = Regex.run(~r/\A([0-9a-fA-F:.]{2,45})\/([0-9]{1,3})\z/, item)
          {:ok, address} = :inet.parse_strict_address(to_charlist(ip))
          bits = if tuple_size(address) == 4, do: 32, else: 128
          true = integer(prefix, nil) in 0..bits//1
          item
        end
    end
  end

  def render(key, options, supervised, tree \\ nil) do
    row = Map.fetch!(options, key)
    true = row != nil
    RcOptions.validate_target!(key, row, :operator)

    case key do
      "hostwatch" -> hostwatch(row, if(row && tree, do: networks(tree), else: []))
      "suricata" -> suricata(row, supervised)
    end
  end
end
