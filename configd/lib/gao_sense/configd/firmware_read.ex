defmodule GaoSense.Configd.FirmwareRead do
  @moduledoc """
  Offline firmware metadata for local operators. Repository reads use pkg's
  cache only. Never return mirror URLs, license keys or update log lines.
  """
  @version ~r/\A[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,6})*(?:\.r[0-9]{1,4})?\z/
  @package ~r/\A[A-Za-z0-9][A-Za-z0-9_+.-]{0,127}\z/
  @product ~w(product_id product_name product_version product_series product_arch product_abi product_nickname)

  def dispatch("firmware.product", [], read), do: product(read)
  def dispatch("firmware.changelog.current", [], read), do: current(read)
  def dispatch("firmware.changelog.list", [], read), do: index(read)

  def dispatch("firmware.changelog.latest", [], read) do
    version = current(read)
    [year, half | _] = String.split(version, ".")
    series = year <> "." <> half

    index(read)
    |> Enum.filter(&(&1.series == series and Regex.match?(@version, &1.version)))
    |> Enum.map(& &1.version)
    |> List.insert_at(0, version)
    |> Enum.max_by(&order/1)
  end

  def dispatch("firmware.changelog." <> kind, [version], read) when kind in ~w(date html text) do
    unless Regex.match?(@version, version), do: throw(:invalid_parameters)
    entry = Enum.find(index(read), &(&1.version == version)) || throw(:unavailable)

    case kind do
      "date" ->
        entry.date

      _ ->
        ext = if kind == "html", do: "htm", else: "txt"
        %{format: kind, version: version, content: document(read.({:changelog, version, ext}))}
    end
  end

  def dispatch("firmware.plugin", [plugin], read) do
    package!(plugin)
    %{plugin: plugin, installed: plugin in read.(:versions)}
  end

  def dispatch("firmware.license", [name], read) do
    package!(name)

    licenses =
      for line <- lines(read.(:licenses)),
          [^name, version, names] <- [String.split(line, " ", parts: 3)],
          license <- String.split(names, [",", " "], trim: true),
          Regex.match?(@package, license),
          Regex.match?(~r/\A[0-9a-zA-Z][a-zA-Z0-9_.+,-]{0,127}\z/, version) do
        {version, license}
      end
      |> Enum.uniq()

    if length(licenses) > 16, do: throw(:too_large)
    if licenses == [], do: throw(:unavailable)

    for {version, id} <- licenses do
      %{license: id, text: document(read.({:license, name <> "-" <> version, id}))}
    end
  end

  def dispatch("firmware.details", [name], read) do
    package!(name)

    for line <- lines(read.({:pkg_info, name})) do
      [^name, version, comment] = String.split(line, " ", parts: 3)
      %{name: name, version: label(version), summary: label(comment)}
    end
  end

  # Limit large repositories to a single package when requested. No
  # pkg pattern, path, remote host or update flag can be supplied.
  def dispatch(name, [package], read) when name in ~w(firmware.remote firmware.tiers) do
    package!(package)
    result = dispatch(name, [], fn key -> read.({key, package}) end)
    rows = if is_map(result), do: result.packages, else: result
    true = Enum.all?(rows, &(&1.name == package))
    result
  end

  def dispatch("firmware.remote", [], read) do
    rows =
      for line <- lines(read.(:remote_packages)) do
        [name, version, origin] = String.split(line)
        %{name: label(name), version: label(version), origin: label(origin)}
      end

    %{source: :cache, packages: rows}
  end

  def dispatch("firmware.tiers", [], read) do
    for line <- lines(read.(:annotations)),
        [name, "product_tier", tier] <- [String.split(line, " ", parts: 3)] do
      true = Regex.match?(~r/\A\d{1,3}\z/, tier)
      %{name: label(name), tier: String.to_integer(tier)}
    end
  end

  def dispatch("firmware.status", [], read), do: progress(read.(:upgrade_progress))
  def dispatch("firmware.log.show", [], read), do: progress(read.(:upgrade_log))

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  # Both files can contain credentials or client-controlled URLs. Project
  # known event types rather than trying to redact unrestricted log text.
  defp progress(bytes) do
    events =
      for line <- lines(bytes), event = event(line), do: event

    %{events: Enum.take(events, -100), count: length(events), last_event: List.last(events)}
  end

  defp event("***GOT REQUEST TO " <> _), do: :request
  defp event("***DONE***"), do: :done
  defp event("***REBOOT***"), do: :reboot
  defp event("Currently running " <> _), do: :version
  defp event("Fetching " <> _), do: :fetch
  defp event("Installing " <> _), do: :install
  defp event("Updating " <> _), do: :update
  defp event("Checking " <> _), do: :check
  defp event("pkg: " <> _), do: :package_diagnostic
  defp event(_), do: nil

  defp product(read) do
    data = JSON.decode!(read.(:product))
    %{"product_version" => _} = data
    Map.new(Map.take(data, @product), fn {key, val} -> {key, label(val)} end)
  end

  defp current(read) do
    [version | _] = String.split(product(read)["product_version"], ~r/[p_-]/, parts: 2)
    true = Regex.match?(@version, version)
    version
  end

  # Compare version components numerically. A release follows its RCs.
  defp order(version) do
    [base | rc] = String.split(version, ".r")
    parts = base |> String.split(".") |> Enum.map(&String.to_integer/1)
    {parts, rc == [], Enum.map(rc, &String.to_integer/1)}
  end

  defp index(read) do
    entries = JSON.decode!(read.(:changelog_index))
    true = is_list(entries)

    for item <- entries do
      %{"version" => version, "date" => date, "series" => series} = item
      %{version: label(version), date: label(date), series: label(series)}
    end
  end

  defp label(value) when is_binary(value) and byte_size(value) in 1..512 do
    true = String.printable?(value)
    value
  end

  defp package!(value) do
    unless Regex.match?(@package, value), do: throw(:invalid_parameters)
  end

  defp lines(data), do: String.split(data, "\n", trim: true)

  defp document(value) do
    if byte_size(value) > 512 * 1024, do: throw(:too_large)
    true = String.valid?(value) and not String.contains?(value, <<0>>)
    value
  end
end
