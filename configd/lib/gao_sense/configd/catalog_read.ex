defmodule GaoSense.Configd.CatalogRead do
  @moduledoc """
  Public appliance data with no path arguments. The Configd process has
  access to the installed catalogs but not the appliance XML or leases.
  """
  alias GaoSense.Configd.{Config, FirmwareRead, Inspection}

  @directories %{
    rulesets: "/usr/local/opnsense/scripts/suricata/metadata/rules",
    syslog: "/usr/local/opnsense/service/templates/OPNsense/Syslog/local",
    trust_sources: "/usr/local/etc/ssl/ext_sources"
  }

  # Core sync options shared by the two pinned versions of core.inc.
  # Do not infer which options are enabled or expose any HA credentials.
  @core %{
    "users" => "Users and Groups",
    "authservers" => "Authentication Servers",
    "certs" => "Certificates and Authorities",
    "virtualip" => "Virtual IPs",
    "staticroutes" => "Static Routes",
    "syslog-ng" => "System logging",
    "cron" => "Cron",
    "sysctl" => "System Tunables",
    "webgui" => "Web GUI"
  }
  @public ~w(firmware.product firmware.changelog.current firmware.changelog.list
             firmware.changelog.latest firmware.changelog.date
             firmware.changelog.html firmware.changelog.text
             firmware.license firmware.details firmware.remote firmware.plugin firmware.tiers)

  def invoke(name, args, read \\ &read/1) do
    value = dispatch(name, args, read)
    if byte_size(JSON.encode!(value)) <= 524_288, do: {:ok, value}, else: {:error, :too_large}
  rescue
    _ -> {:error, :invalid_response}
  catch
    code when code in [:unavailable, :too_large, :invalid_parameters] -> {:error, code}
  end

  defp dispatch(name, args, read) when name in @public,
    do: FirmwareRead.dispatch(name, args, read)

  defp dispatch(name, [], read)
       when name in ~w(system.sensors zfs.snapshot.supported system.list.nameservers health.list),
       do: GaoSense.Configd.ApplianceInspection.dispatch(name, [], read)

  defp dispatch("system.ha.options", [], _), do: @core

  defp dispatch("configd.environment", [], read) do
    # Project only recognizable locale settings. No environment enumeration.
    for key <- ["LANG", "LC_ALL", "LC_CTYPE"],
        value = read.({:locale, key}),
        Regex.match?(~r/\A(?:C|POSIX|[a-z]{2}_[A-Z]{2})(?:\.[uU][tT][fF]-?8)?\z/, value),
        into: %{},
        do: {key, value}
  end

  defp dispatch("syslog.list.applications", [], read) do
    for {name, data} <- read.(:syslog),
        [_, program] <- Regex.scan(~r/\bprogram\(\s*"([A-Za-z0-9_.-]{1,64})"\s*\)/, data),
        uniq: true,
        do: %{facility: Path.rootname(name), program: program}
  end

  defp dispatch("system.trust.ext_sources", [], read) do
    # A location can point outside the appliance. Never follow the path or
    # evaluate the configured regular expression.
    for {name, data} <- read.(:trust_sources),
        [_, section] <- Regex.scan(~r/^\[location\]\s*\n([^\[]*)/m, data),
        Regex.match?(~r/^base\s*=\s*\S/m, section),
        Regex.match?(~r/^pattern\s*=\s*\S/m, section),
        do: Path.rootname(name)
  end

  defp dispatch("ids.list.installablerulesets", [], read) do
    # Reverse lexical order determines which manifest owns each filename.
    # Even a retired or required entry masks a duplicate in an older file.
    sources = read.(:rulesets) |> Enum.reverse() |> Enum.map(&rules/1)

    items =
      sources
      |> Enum.flat_map(& &1.files)
      |> Enum.uniq_by(& &1.file)
      |> Enum.reject(& &1.skip)
      |> Enum.map(&Map.delete(&1, :skip))

    properties = sources |> Enum.flat_map(& &1.properties) |> Enum.uniq() |> Enum.sort()
    %{items: items, count: length(items), properties: properties}
  end

  defp dispatch(_, _, _), do: throw(:invalid_parameters)

  defp rules({manifest, raw}) do
    xml = Regex.replace(~r/\A<\?xml[^?]*\?>/, raw, "")
    {:ok, tree} = Config.parse("<opnsense>" <> xml <> "</opnsense>")
    [ruleset] = Config.select(tree, ["ruleset"])
    [location] = Config.select(ruleset, ["location"])
    true = is_binary(Config.attribute(location, "url"))

    properties =
      for node <- Config.select(ruleset, ~w(properties property)),
          name = Config.attribute(node, "name"),
          Regex.match?(~r/\A[A-Za-z0-9_.-]{1,128}\z/, name),
          do: name

    files =
      for node <- Config.select(ruleset, ~w(files file)),
          file = String.trim(Config.text(node)),
          Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9_.+-]{0,189}\z/, file) do
        attr = fn key ->
          (Config.attribute(node, key) || "") |> String.trim() |> String.downcase()
        end

        skip =
          attr.("type") == "dataset" or attr.("required") == "true" or
            attr.("deprecated") == "true"

        %{file: file, manifest: manifest, skip: skip}
      end

    %{properties: properties, files: files}
  end

  @doc false
  def read_rulesets, do: read(:rulesets)

  defp read({:locale, name}), do: System.get_env(name)

  defp read({kind, _} = key) when kind in [:pkg_info, :remote_packages, :annotations],
    do: Inspection.read(key)

  defp read({:license, _, _} = key), do: Inspection.read(key)
  defp read(:licenses), do: Inspection.read(:licenses)
  defp read({:changelog, _, _} = key), do: Inspection.read(key)

  defp read(key)
       when key in [
              :product,
              :changelog_index,
              :formats,
              :rootfs,
              :resolvers,
              :reports,
              :versions,
              :remote_packages,
              :annotations
            ],
       do: Inspection.read(key)

  defp read(key) do
    dir = Map.fetch!(@directories, key)
    ext = if key == :rulesets, do: ".xml", else: ".conf"

    with {:ok, %{type: :directory, uid: 0, mode: m}} when Bitwise.band(m, 0o022) == 0 <-
           File.lstat(dir),
         {:ok, names} when length(names) <= 128 <- File.ls(dir) do
      {docs, _} =
        names
        |> Enum.sort()
        |> Enum.filter(
          &(String.ends_with?(&1, ext) and
              Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9_.-]{1,95}\z/, &1))
        )
        |> Enum.map_reduce(1_048_576, fn file, left ->
          data = Inspection.regular(Path.join(dir, file), true)
          if byte_size(data) > left, do: throw(:too_large)
          {{file, data}, left - byte_size(data)}
        end)

      docs
    else
      {:error, :enoent} when key == :trust_sources -> []
      _ -> throw(:unavailable)
    end
  end
end
