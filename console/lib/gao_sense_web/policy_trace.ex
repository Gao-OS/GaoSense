defmodule GaoSenseWeb.PolicyTrace do
  @moduledoc """
  Evaluate hypothetical first packets against a validated portable draft.
  No DNS, route lookup, sockets, client-supplied rules or filter state.
  Missing netmasks cannot be inferred from interface address strings.
  """
  alias GaoSenseWeb.PolicyOrder
  alias GaoSense.PacketPath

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
          "destination" => PacketPath.single_ipv4(PacketPath.snapshot(text)) || "",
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
    if PacketPath.bounded?(fields) do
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

  defdelegate limit(), to: PacketPath
  defdelegate run(plan, interfaces, packets), to: PacketPath

  defp ipv4(n) do
    <<a, b, c, d>> = <<n::32>>
    "#{a}.#{b}.#{c}.#{d}"
  end
end
