defmodule GaoSense.Configd.ReportRead do
  @moduledoc """
  Local operator reports. No returned packet contents, session identifiers,
  VPN identities, DNS names or authentication material.
  """
  alias GaoSense.Configd.{OperatorProbe, QueryArchive, ReportTables}

  def dispatch("unbound.qstats." <> kind, args, read), do: QueryArchive.report(kind, args, read)

  def dispatch("netflow.aggregate.metadata", args, read) when args in [[], ["json"]],
    do: ReportTables.flow("metadata", rows(read, :flow_meta))

  def dispatch("netflow.aggregate." <> kind, args, read)
      when kind in ~w(top fetch export) and args in [[], ["FlowInterfaceTotals"]],
      do: ReportTables.flow(kind, rows(read, :flows))

  def dispatch("ids.list.rules", [], read), do: rows(read, :ids_list)
  def dispatch("ids.list.rulemetadata", [], read), do: rows(read, :ids_histogram)

  def dispatch("ids.query.rules", args, read) do
    maximum = QueryArchive.limit(args)
    Enum.take(rows(read, :ids_query), maximum)
  end

  def dispatch("captiveportal.list_clients", args, read) when length(args) <= 1 do
    filter =
      case args do
        [] ->
          nil

        [arg] ->
          unless Regex.match?(~r/\A[0-9]{1,6}\z/, arg), do: throw(:invalid_parameters)
          String.to_integer(arg)
      end

    Enum.filter(rows(read, :clients), &(is_nil(filter) or &1["zone"] == filter))
  end

  def dispatch("captiveportal.fetch_template", args, read) when args in [[], ["default"]] do
    {:ok, {_, bytes}} = :zip.create(~c"default.zip", read.({:reporting, :portal}), [:memory])
    payload = Base.encode64(bytes)
    %{payload: payload, size: byte_size(payload)}
  end

  def dispatch("firmware.running", [], read) do
    # A firmware launcher holds an open descriptor on its progress file
    # during the job. Observe without acquiring a lock or creating a file.
    count =
      case read.({:reporting, :progress_users}) do
        :absent ->
          0

        data ->
          ["USER" <> _ | opens] = String.split(data, "\n", trim: true)
          length(opens)
      end

    %{observation: "open_descriptors", busy: count > 0, count: count}
  end

  def dispatch("firmware.health", [], read) do
    packages = GaoSense.Configd.ApplianceInspection.dispatch("firmware.local", [], read)

    %{"product_version" => version} =
      GaoSense.Configd.FirmwareRead.dispatch("firmware.product", [], read)

    installed =
      Enum.find_value(packages, fn p ->
        if p.origin in ["opnsense/opnsense", "opnsense/core"] or
             p.name in ["opnsense", "opnsense-devel"],
           do: p.version
      end)

    %{
      installed: installed,
      expected: version,
      version_matches: installed == version,
      locked: for(p <- packages, p.locked, do: p.name)
    }
  end

  def dispatch("ipsec.get.swanctl", [], read) do
    text = read.({:reporting, :swan})
    # Return structural counts from generated configuration only. Do not
    # interpret includes, nested key-value assignments, or secret content.
    %{
      connections: blocks(text, "connections"),
      pools: blocks(text, "pools"),
      children: length(Regex.scan(~r/^\s*children\s*\{/m, text))
    }
  end

  def dispatch("ipsec.list.sad", [], read) do
    # The raw kernel SAD dump includes authentication and encryption keys.
    # The strongSwan CHILD_SA headers provide the installed state without keys.
    data = read.(:sas)

    rows =
      for [_, id, req, state, mode, protocol] <-
            Regex.scan(
              ~r/^\s*[^:\n]+: #(\d+), reqid (\d+), ([A-Z_]+), ([A-Z_]+), (ESP|AH)(?=[:\s,]|$)/m,
              data
            ) do
        %{
          child: String.to_integer(id),
          reqid: String.to_integer(req),
          state: state,
          mode: mode,
          protocol: protocol
        }
      end

    if rows == [] and String.contains?(data, "reqid "), do: throw(:unavailable)
    rows
  end

  def dispatch("monit.fetch", args, read) when args in [[], ["text"]] do
    entries =
      for [_, type, name, status] <-
            Regex.scan(
              ~r/^([A-Za-z ]+) '([a-zA-Z0-9_.-]{1,128})'\r?\n\s*status\s+([^\r\n]*)/m,
              read.({:reporting, :monit})
            ) do
        %{
          type: String.trim(type),
          name: name,
          ok: String.trim(status) in ~w(OK Running Accessible Online)
        }
      end

    if entries == [], do: throw(:unavailable)
    entries
  end

  def dispatch("openvpn.connections", args, read) when args in [[], ["server"], ["client"]] do
    for {name, text} <- read.({:reporting, :vpn}),
        row = vpn(name, text),
        args == [] or args == [row.role],
        do: row
  end

  def dispatch("interface.capture.view", [id], read) do
    unless OperatorProbe.valid_job?(id), do: throw(:invalid_parameters)

    for {dev, pcap} <- read.({:reporting, {:capture, id}}),
        do: Map.put(summary(pcap), :device, dev)
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp rows(read, table), do: ReportTables.rows(table, read.({:reporting, {:table, table}}))

  defp blocks(text, name) do
    case Regex.run(~r/^#{name}\s*\{[ \t]*\r?\n([\s\S]*?)^\}/m, text) do
      nil ->
        0

      [_, contents] ->
        names = Regex.scan(~r/^([ \t]+)[^\s{}=]+\s*\{/m, contents)
        indents = for [_, ws] <- names, do: byte_size(ws)
        depth = Enum.min(indents, fn -> 0 end)
        Enum.count(indents, &(&1 == depth))
    end
  end

  defp vpn(name, text) do
    case Regex.run(~r/^TCP\/UDP read bytes,(\d+)\r?$/m, text) do
      [_, rx] ->
        [_, tx] = Regex.run(~r/^TCP\/UDP write bytes,(\d+)\r?$/m, text)

        %{
          name: name,
          role: "client",
          rx_bytes: String.to_integer(rx),
          tx_bytes: String.to_integer(tx)
        }

      nil ->
        true = String.contains?(text, "HEADER\tCLIENT_LIST")
        %{name: name, role: "server", clients: length(Regex.scan(~r/^CLIENT_LIST\t/m, text))}
    end
  end

  # Count lengths in existing classic pcap files. Headers are decoded
  # directly and payload bytes skipped without starting any capture.
  defp summary(<<magic::32, _::binary-size(20), rest::binary>>) do
    order =
      case magic do
        n when n in [0xA1B2C3D4, 0xA1B23C4D] -> :big
        n when n in [0xD4C3B2A1, 0x4D3CB2A1] -> :little
      end

    records(rest, order, %{packets: 0, captured_bytes: 0, wire_bytes: 0})
  end

  defp records("", _, totals), do: totals

  defp records(
         <<_time::64, inc::binary-size(4), orig::binary-size(4), rest::binary>>,
         order,
         totals
       ) do
    take = :binary.decode_unsigned(inc, order)
    size = :binary.decode_unsigned(orig, order)
    true = take <= size
    <<_::binary-size(take), more::binary>> = rest

    records(more, order, %{
      packets: totals.packets + 1,
      captured_bytes: totals.captured_bytes + take,
      wire_bytes: totals.wire_bytes + size
    })
  end
end
