defmodule GaoSense.Configd.Passive do
  @moduledoc """
  Read-only reports under Configd's own UID. No credentials, privilege changes
  or control channel. The local operator keeps its live Kea reader.
  """
  alias GaoSense.Configd.{Inspection, KeaMemfile, ReportRead}

  @tables ~w(captiveportal.fetch_template captiveportal.list_clients ids.list.rules
    ids.list.rulemetadata ids.query.rules netflow.aggregate.metadata netflow.aggregate.fetch
    netflow.aggregate.top netflow.aggregate.export)
  @events ~w(filter.read.log filter.stream.log ids.query.alerts interface.capture.list
    interface.ping.list interface.ping.view dnsmasq.list.leases filter.list.automatic_source_nat
    filter.list.automatic_destination_nat)
  @leases ~w(kea.list.leases4 kea.list.leases6)

  def invoke(name, args, read \\ &Inspection.read/1) do
    value =
      case {name, args} do
        {"kea.list.leases4", []} ->
          KeaMemfile.project(:inet, read.({:memfile, :inet}))

        {"kea.list.leases6", []} ->
          KeaMemfile.project(:inet6, read.({:memfile, :inet6}))

        {n, _} when n in @leases ->
          throw(:invalid_parameters)

        {"dnsmasq.list.leases", []} ->
          %{records: rows} = operator(name, args, read)
          %{records: Enum.map(rows, &Map.take(&1, [:address, :expire]))}

        _ ->
          operator(name, args, read)
      end

    if byte_size(JSON.encode!(value)) <= 524_288, do: {:ok, value}, else: {:error, :too_large}
  rescue
    _ -> {:error, :invalid_response}
  catch
    code when code in [:unavailable, :too_large, :invalid_parameters] -> {:error, code}
  end

  def operator("firmware.audit" = name, args, read),
    do: GaoSense.Configd.OfflineReport.dispatch(name, args, read)

  def operator(name, args, read)
      when name in ~w(firmware.connection firmware.check firmware.probe),
      do: GaoSense.Configd.PackagePlan.dispatch(name, args, read)

  def operator(name, args, read) when name in @tables, do: ReportRead.dispatch(name, args, read)

  def operator(name, args, read) when name in @events or name in @leases,
    do: Inspection.dispatch(name, args, read)

  def operator(_, _, _), do: throw(:invalid_parameters)
end
