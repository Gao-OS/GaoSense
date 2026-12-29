defmodule GaoSense.Configd.VPNPlan do
  @moduledoc """
  Project device presence for MVC WireGuard and OpenVPN instances. Do not
  load key files, resolve remote hosts, or return credentials or peer IDs.
  """
  alias GaoSense.Configd.Config
  @uuid ~r/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/i

  def dispatch(action, [], read) when action in ~w(wireguard.configure openvpn.configure),
    do: configuration(action, read, nil)

  def dispatch(action, [id], read)
      when action in ~w(wireguard.start wireguard.stop wireguard.restart
          openvpn.start openvpn.stop openvpn.restart) do
    unless Regex.match?(@uuid, id), do: throw(:invalid_parameters)
    [topic, verb] = String.split(action, ".")
    %{steps: [step]} = configuration(topic <> ".configure", read, String.downcase(id, :ascii))

    blocker =
      cond do
        verb == "stop" -> if not step.present, do: :device_absent
        not step.enabled -> :disabled
        verb == "start" and step.present -> :already_present
        Map.get(step, :unavailable_peers, 0) > 0 -> :unavailable_peers
        true -> nil
      end

    operations =
      cond do
        blocker != nil -> []
        verb == "stop" -> [:stop]
        verb == "restart" and step.present -> [:stop, :start]
        true -> [:start]
      end

    %{
      preview: true,
      action: action,
      target: Map.delete(step, :operation),
      steps: operations,
      blocker: blocker
    }
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp configuration("wireguard.configure" = action, read, id) do
    {:ok, tree} = Config.parse(read.(:xml))

    enabled =
      case Config.select(tree, ~w(OPNsense wireguard general)) do
        [row] -> bool(row, "enabled", "0")
        [] -> false
      end

    peers =
      for node <- Config.select(tree, ~w(OPNsense wireguard client clients client)),
          bool(node, "enabled", "1"),
          do: uuid!(Config.attribute(node, "uuid"))

    peer_ids = MapSet.new(peers)
    true = MapSet.size(peer_ids) == length(peers)

    servers = Config.select(tree, ~w(OPNsense wireguard server servers server))

    plan(action, servers, read, id, fn row ->
      number = number(row, "instance", 0..65_535)

      references =
        (field(row, "peers") || "") |> String.split(",", trim: true) |> Enum.map(&uuid!/1)

      missing = Enum.count(references, &(not MapSet.member?(peer_ids, &1)))

      %{
        device: "wg" <> Integer.to_string(number),
        enabled: enabled and bool(row, "enabled", "1"),
        port: port(row),
        peers: length(references),
        unavailable_peers: missing,
        routes: not bool(row, "disableroutes", "0")
      }
    end)
  end

  defp configuration("openvpn.configure" = action, read, id) do
    {:ok, tree} = Config.parse(read.(:xml))
    nodes = Config.select(tree, ~w(OPNsense OpenVPN Instances Instance))

    plan(action, nodes, read, id, fn row ->
      role = choice(row, "role", ~w(server client))
      id = number(row, "vpnid", 1..65_535)

      %{
        device: "ovpn" <> String.first(role) <> Integer.to_string(id),
        enabled: bool(row, "enabled", "1"),
        port: port(row),
        role: role,
        protocol: choice(row, "proto", ~w(udp udp4 udp6 tcp tcp4 tcp6)),
        type: choice(row, "dev_type", ~w(tun tap ovpn))
      }
    end)
  end

  defp plan(action, nodes, read, id, project) do
    if length(nodes) > 256, do: throw(:too_large)
    live = read.(:devices)

    steps =
      for node <- nodes do
        step = project.(node)
        present = Map.has_key?(live, step.device)

        operation =
          case {step.enabled, present} do
            {true, true} -> :configure
            {true, false} -> :create
            {false, true} -> :review_disabled
            {false, false} -> :inactive
          end

        Map.merge(step, %{present: present, operation: operation})
      end

    true = length(Enum.uniq_by(steps, & &1.device)) == length(steps)

    selected =
      if is_nil(id) do
        steps
      else
        case for(
               {node, step} <- Enum.zip(nodes, steps),
               uuid!(Config.attribute(node, "uuid")) == id,
               do: step
             ) do
          [] -> throw(:unavailable)
          [_] = one -> one
          _ -> throw(:unavailable)
        end
      end

    %{preview: true, action: action, steps: selected}
  end

  defp field(row, key) do
    case Config.select(row, [key]) do
      [] ->
        nil

      [element] ->
        case Config.text(element) do
          "" -> nil
          value when is_binary(value) and byte_size(value) <= 16_384 -> value
        end
    end
  end

  defp bool(row, key, default) do
    case field(row, key) || default do
      "0" -> false
      "1" -> true
    end
  end

  defp uuid!(value) do
    true = Regex.match?(@uuid, value)
    String.downcase(value, :ascii)
  end

  defp choice(row, key, [default | _] = options) do
    value = field(row, key) || default
    true = value in options
    value
  end

  defp number(row, key, range) do
    text = field(row, key)
    true = Regex.match?(~r/\A[0-9]{1,5}\z/, text)
    value = String.to_integer(text)
    true = value in range
    value
  end

  defp port(row), do: if(field(row, "port"), do: number(row, "port", 1..65_535))
end
