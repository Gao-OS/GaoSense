defmodule GaoSenseWeb.PolicyTrace do
  @moduledoc """
  Evaluate hypothetical first packets against a validated portable draft.
  No DNS, route lookup, sockets, client-supplied rules or filter state.
  Missing netmasks cannot be inferred from interface address strings.
  """
  alias GaoSenseWeb.{NetworkPlan, PolicyOrder}

  @fields ~w(ingress egress protocol source destination source_port port)
  @derive {Inspect, only: [:error]}
  defstruct [:fields, :error, :steps]

  def new(plan, interfaces, demo) do
    kind = if plan["forwards"] == [], do: "rules", else: "forwards"
    {first, _} = hd(PolicyOrder.entries(plan, kind))
    egress = Enum.find(interfaces, &(&1.id != first.interface))

    fields = %{
      "ingress" => first.interface,
      "egress" => if(demo and egress, do: egress.id, else: ""),
      "protocol" =>
        case first.protocol do
          "any" -> "tcp"
          "ipv6-icmp" -> "icmp"
          proto -> proto
        end,
      "source" => "",
      "destination" => "",
      "source_port" => "",
      "port" => ""
    }

    %__MODULE__{fields: if(demo, do: sample(fields, first), else: fields)}
  end

  # Only prefill the original listening endpoint. The packet check must
  # still resolve the first matching redirect and filter independently.
  def from_forward(plan, interfaces, %{index: index, listen: {port, _}}) do
    {row, ^index} = Enum.fetch!(PolicyOrder.entries(plan, "forwards"), index)

    with %{addresses: text} <- Enum.find(interfaces, &(&1.id == row.interface)) do
      source =
        case row.source do
          [{n, n}] -> ipv4(n)
          _ -> ""
        end

      %__MODULE__{
        fields: %{
          "ingress" => row.interface,
          "egress" => "",
          "protocol" => row.protocol,
          "source" => source,
          "source_port" => sample_port(row.source_ports, "51000"),
          "destination" => single_ipv4(snapshot(text)) || "",
          "port" => Integer.to_string(port)
        }
      }
    end
  end

  defp sample(fields, first) do
    {source, destination} =
      cond do
        first.family == "inet6" -> {"2001:db8::9", "2001:db8:1::9"}
        first.interface == "wan" -> {"203.0.113.9", "198.51.100.1"}
        true -> {"192.0.2.5", "203.0.113.9"}
      end

    %{
      fields
      | "source" => source,
        "destination" => destination,
        "source_port" => sample_port(first.source_ports, "51000"),
        "port" => sample_port(first.ports, "443")
    }
  end

  defp sample_port(:any, default), do: default
  defp sample_port([{n, _} | _], _), do: Integer.to_string(n)

  def invalidate(nil), do: nil
  def invalidate(trace), do: %{trace | steps: nil, error: nil}

  def input(trace, fields, event, plan, interfaces) do
    if bounded?(fields) do
      trace = %{invalidate(trace) | fields: Map.merge(trace.fields, fields)}

      if event == "packet-test" do
        case run(plan, interfaces, [fields]) do
          {:ok, [steps]} -> %{trace | steps: steps}
          {:error, _, error} -> %{trace | error: error}
        end
      else
        trace
      end
    else
      %{invalidate(trace) | error: "Check the packet fields."}
    end
  end

  defp bounded?(fields) do
    is_map(fields) and map_size(fields) <= length(@fields) and
      Enum.all?(fields, fn {k, v} ->
        k in @fields and is_binary(v) and byte_size(v) <= 45 and String.valid?(v)
      end)
  end

  # Validate the draft and resolve its aliases just once per run. Each
  # packet starts independently, even after an unresolved earlier case.
  @max_packets 16
  def limit, do: @max_packets

  def run(plan, interfaces, cases) when length(cases) in 1..@max_packets do
    with {:ok, _} <- NetworkPlan.export(plan, interfaces) do
      rules = Map.new(~w(forwards rules nat), &{&1, PolicyOrder.entries(plan, &1)})
      addresses = Map.new(interfaces, &{&1.id <> "ip", snapshot(&1.addresses)})
      ids = Enum.map(interfaces, & &1.id)

      cases
      |> Enum.with_index(1)
      |> Enum.reduce_while({:ok, []}, fn {fields, n}, {:ok, checked} ->
        with true <-
               bounded?(fields) and fields["ingress"] in ids and fields["egress"] in ["" | ids],
             {:ok, packet} <- packet(fields) do
          {redirect, translated} = forward(rules, packet, fields["ingress"], addresses)
          filter = filter(rules, translated, fields["ingress"], addresses)
          nat = nat(rules, translated, filter, fields["egress"], addresses)
          {:cont, {:ok, [[redirect, filter, nat] | checked]}}
        else
          {:error, error} -> {:halt, {:error, n, error}}
          _ -> {:halt, {:error, n, "Check the packet fields and select active interfaces."}}
        end
      end)
      |> case do
        {:ok, checked} -> {:ok, Enum.reverse(checked)}
        error -> error
      end
    else
      _ -> {:error, nil, "Check the draft and select active interfaces."}
    end
  end

  def run(_, _, _), do: {:error, nil, "Use 1 to #{@max_packets} packets."}

  defp packet(fields) do
    with {family, src} <- ip(fields["source"]),
         {^family, dst} <- ip(fields["destination"]) do
      ports = {decimal(fields["source_port"]), decimal(fields["port"])}

      case {fields["protocol"], ports} do
        {"icmp", _} ->
          proto = if family == "inet", do: "icmp", else: "ipv6-icmp"
          {:ok, %{family: family, proto: proto, src: src, dst: dst, sport: nil, port: nil}}

        {proto, {sport, port}}
        when proto in ~w(udp tcp) and sport in 1..65535 and port in 1..65535 ->
          {:ok, %{family: family, proto: proto, src: src, dst: dst, sport: sport, port: port}}

        _ ->
          {:error, "Choose TCP, UDP or ICMP. TCP and UDP require two ports from 1 to 65535."}
      end
    else
      _ -> {:error, "Enter two host addresses from the same IP family."}
    end
  end

  defp decimal(port) do
    case GaoSense.FirewallPlan.port_span(port) do
      {n, n} -> n
      _ -> nil
    end
  end

  defp ip(text) when is_binary(text) and byte_size(text) in 1..45 do
    with true <- Regex.match?(~r/\A[0-9a-fA-F:.]+\z/, text),
         {:ok, addr} <- :inet.parse_strict_address(String.to_charlist(text)) do
      {if(tuple_size(addr) == 4, do: "inet", else: "inet6"), PolicyOrder.number(addr)}
    else
      _ -> nil
    end
  end

  defp ip(_), do: nil

  defp snapshot(text) when is_binary(text) and byte_size(text) <= 4096 do
    parsed = text |> String.split(", ") |> Enum.map(&ip/1)
    if nil in parsed, do: [], else: parsed
  end

  defp snapshot(_), do: []

  defp first(plan, kind, packet, id, addresses) do
    Enum.find_value(plan[kind], fn {r, i} ->
      if r.interface == id and r.family == packet.family and r.protocol in ["any", packet.proto] and
           member?(r.ports, packet.port) and member?(r.source_ports, packet.sport) do
        src = endpoint(r.source, packet.src, packet.family, addresses)
        dst = endpoint(r.destination, packet.dst, packet.family, addresses)

        # Eliminate definitive mismatches before considering an unresolved
        # operand. Never skip an ambiguous earlier quick rule.
        cond do
          false in [src, dst] -> nil
          src == true and dst == true -> {:match, i, r.action}
          true -> {:unknown, i, if(src == true, do: dst, else: src)}
        end
      end
    end)
  end

  defp member?(:any, _), do: true
  defp member?(ranges, value), do: Enum.any?(ranges, fn {lo, hi} -> value in lo..hi end)

  defp endpoint({:dynamic, name}, n, family, addresses) do
    case addresses[name] do
      # PF also includes fe80::/10 for IPv6 interface network operands.
      nil when family == "inet6" and Bitwise.bsr(n, 118) == 0x3FA ->
        true

      nil ->
        "Missing network prefix for #{name}."

      ips ->
        if Enum.any?(ips, fn {version, _} -> version == family end),
          do: {family, n} in ips,
          else: "Missing address data for #{name}."
    end
  end

  defp endpoint(values, n, _, _), do: member?(values, n)

  defp forward(plan, packet, id, addresses) do
    case first(plan, "forwards", packet, id, addresses) do
      nil ->
        {step("forwards", nil, :none, "Destination unchanged"), packet}

      {:unknown, i, reason} ->
        {step("forwards", i, :unknown, reason), nil}

      {:match, i, {[target], offset}} ->
        {"inet", n} = ip(target)
        port = packet.port + offset

        result = step("forwards", i, :redirect, "Port #{packet.port} → #{target}:#{port}")

        {Map.put(result, :translation, %{"target" => target, "port" => port}),
         %{packet | dst: n, port: port}}
    end
  end

  defp filter(_, nil, _, _), do: step("rules", nil, :skipped, "Destination unresolved")

  defp filter(plan, packet, id, addresses) do
    case first(plan, "rules", packet, id, addresses) do
      nil -> step("rules", nil, :none, "Parent policy decides")
      {:unknown, i, reason} -> step("rules", i, :unknown, reason)
      {:match, i, action} -> step("rules", i, action, "First quick match on #{String.upcase(id)}")
    end
  end

  defp nat(_, _, %{status: status}, _, _) when status != "pass",
    do: step("nat", nil, :skipped, "Requires a matching pass rule")

  defp nat(_, _, _, "", _), do: step("nat", nil, :skipped, "No egress selected")

  defp nat(plan, packet, _, id, addresses) do
    case first(plan, "nat", packet, id, addresses) do
      nil ->
        step("nat", nil, :none, "Source unchanged")

      {:unknown, i, reason} ->
        step("nat", i, :unknown, reason)

      {:match, i, {[target], mode}} ->
        port =
          cond do
            is_nil(packet.sport) -> ""
            mode == "static" -> " · Keep source port #{packet.sport}"
            true -> " · PF chooses the source port"
          end

        case nat_target(target, addresses[target]) do
          nil ->
            step("nat", i, :unknown, "Cannot select one primary IPv4 address for #{target}.")

          ip ->
            step("nat", i, :translate, "Source → #{ip}#{port}")
            |> Map.put(:translation, %{"target" => ip, "port_mode" => mode})
        end
    end
  end

  defp nat_target(literal, nil), do: literal

  defp nat_target(_, ips), do: single_ipv4(ips)

  defp single_ipv4(ips) do
    case for({"inet", n} <- ips, do: n) do
      [n] -> ipv4(n)
      _ -> nil
    end
  end

  defp ipv4(n) do
    <<a, b, c, d>> = <<n::32>>
    "#{a}.#{b}.#{c}.#{d}"
  end

  defp step(group, index, status, text),
    do: %{group: group, index: index, status: status, text: text}
end
