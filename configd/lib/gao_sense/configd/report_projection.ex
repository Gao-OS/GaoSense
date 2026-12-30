defmodule GaoSense.Configd.ReportProjection do
  @moduledoc """
  Additional opt-in reports. Restricted upstream diagnostics are only read
  by the privileged collector. The shared file contains aggregate results,
  never log headers, command names or PIDs. Publishing host addresses and
  rates requires the manual traffic command with an explicit device list.
  """
  alias GaoSense.Configd.{FilterData, QueryArchive}

  @host_fields ~w(address tags rate_bits_in rate_bits_out rate_bits cumulative_bytes_in cumulative_bytes_out cumulative_bytes)a

  def collect("queries", source), do: QueryArchive.summaries(source)

  def collect("traffic", source) do
    case GaoSense.Configd.TrafficTop.collect(source.(:traffic_selection), source) do
      {:ok, samples} ->
        # Host addresses and rates are opt-in. Do not disclose peers, ports
        # or individual flow details in the shared projection.
        unless Enum.any?(samples, fn {_, sample} -> sample.status == :ok end),
          do: throw(:unavailable)

        devices =
          Map.new(samples, fn {name, sample} ->
            records = sample.records |> Enum.take(20) |> Enum.map(&Map.take(&1, @host_fields))
            {name, %{status: sample.status, records: records}}
          end)

        %{"interface.show.top" => %{scope: "host_rates", devices: devices}}

      {:error, reason} ->
        throw(reason)
    end
  end

  def collect("tables", source) do
    names = FilterData.tables(source.(~w(-s Tables)))
    if length(names) > 16, do: throw(:too_large)
    true = names == Enum.uniq(names)

    {tables, _} =
      Enum.reduce(names, {%{}, 4096}, fn name, {tables, left} ->
        data = source.(["-t", name, "-T", "show"])
        if byte_size(data) > 262_144, do: throw(:too_large)
        rows = FilterData.addresses(data)
        if length(rows) > left, do: throw(:too_large)
        {Map.put(tables, name, rows), left - length(rows)}
      end)

    ^names = FilterData.tables(source.(~w(-s Tables)))

    references =
      for {name, rows} <- tables, row <- rows, reduce: %{} do
        acc -> Map.update(acc, row, [name], &[name | &1])
      end

    %{"filter.list.table" => tables, "filter.find_table_references" => references}
  end

  # Optional socket parameters only filter the completed index. Never issue
  # tests to PF or read a file named by a request.
  def valid?(_, []), do: true
  def valid?("filter.list.table", [table]), do: FilterData.table_name?(table)
  def valid?("filter.find_table_references", [ip]), do: match?({:ok, _}, FilterData.ip(ip))
  def valid?(_, _), do: false

  def select(_, [], sample), do: {:ok, sample}

  def select("filter.list.table", [name], sample) do
    case Map.fetch(sample.value, name) do
      {:ok, rows} -> {:ok, %{sample | value: %{"items" => rows}}}
      :error -> {:error, :unavailable}
    end
  end

  def select("filter.find_table_references", [text], sample) do
    {:ok, ip} = FilterData.ip(text)
    address = packed(ip)

    # A more specific positive entry can re-include an address in an
    # excluded block. Compute the longest matching prefix per table.
    matching =
      for {entry, names} <- sample.value,
          {network, length, included} = prefix(entry),
          bit_size(network) == bit_size(address),
          <<head::size(length), _::bitstring>> = network,
          <<^head::size(length), _::bitstring>> <- [address],
          name <- names,
          reduce: %{} do
        acc ->
          Map.update(acc, name, {length, included}, fn
            {n, _} when n == length -> throw(:unavailable)
            {n, _} when n < length -> {length, included}
            longer -> longer
          end)
      end

    names = for {name, {_, true}} <- matching, do: name
    {:ok, %{sample | value: %{"matches" => Enum.sort(names)}}}
  end

  defp prefix(entry) do
    [host | size] = String.split(String.replace_prefix(entry, "!", ""), "/")
    {:ok, ip} = FilterData.ip(host)
    network = packed(ip)
    length = if size == [], do: bit_size(network), else: String.to_integer(hd(size))
    {network, length, not String.starts_with?(entry, "!")}
  end

  defp packed(ip) do
    width = if tuple_size(ip) == 4, do: 8, else: 16
    for n <- Tuple.to_list(ip), into: <<>>, do: <<n::size(width)>>
  end

  def activity(rows) do
    for {row, rank} <- Enum.with_index(rows, 1) do
      %{rank: rank, cpu_percent: row.cpu_percent, rss_kib: row.rss_kib}
    end
  end

  def events(rows) do
    rows
    |> Enum.frequencies_by(&{&1.facility, &1.severity})
    |> Enum.sort()
    |> Enum.map(fn {{f, s}, n} -> %{facility: f, severity: s, count: n} end)
  end
end
