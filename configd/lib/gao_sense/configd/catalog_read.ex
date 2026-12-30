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

  # Pinned stock xmlrpc_sync and syslog plugin declarations. Preserve the
  # historic syslog ID for Netflow, separate from the syslog-ng setting.
  @core %{
    "aliases" => "Aliases",
    "authservers" => "Authentication Servers",
    "captiveportal" => "Captive Portal",
    "categories" => "Firewall Categories",
    "certs" => "Certificates and Authorities",
    "cron" => "Cron",
    "dhcrelay" => "DHCRelay",
    "dnsforwarder" => "Dnsmasq DNS/DHCP",
    "dnsresolver" => "Unbound DNS",
    "hostwatch" => "Host discovery service",
    "ifgroups" => "Firewall Groups",
    "ipsec" => "IPsec",
    "kea" => "Kea DHCP",
    "lvtemplate" => "Firewall Log Templates",
    "monit" => "Monit System Monitoring",
    "nat" => "NAT",
    "ntpd" => "Network Time",
    "openvpn" => "OpenVPN",
    "radvd" => "Router Advertisements",
    "rules" => "Firewall Rules",
    "schedules" => "Firewall Schedules",
    "shaper" => "Shaper",
    "ssh" => "OpenSSH",
    "staticroutes" => "Static Routes",
    "suricata" => "Intrusion Detection",
    "sysctl" => "System Tunables",
    "syslog" => "Netflow / Insight",
    "syslog-ng" => "System logging",
    "users" => "Users and Groups",
    "virtualip" => "Virtual IPs",
    "webgui" => "Web GUI",
    "wireguard" => "WireGuard"
  }
  @programs %{
    "audit" => ~w(audit),
    "configd" => ~w(configd.py),
    "kernel" => ~w(kernel),
    "lighttpd" => ~w(lighttpd),
    "pkg" => ~w(pkg pkg-static),
    "ppps" => ~w(ppp),
    "resolver" => ~w(unbound),
    "routing" => ~w(routed olsrd zebra ospfd bgpd),
    "wireless" => ~w(hostapd),
    "firewall" => ~w(firewall),
    "filter" => ~w(filterlog),
    "gateways" => ~w(dpinger),
    "ntpd" => ~w(ntp ntpd ntpdate),
    "portalauth" => ~w(captiveportal),
    "wireguard" => ~w(wireguard),
    "monit" => ~w(monit),
    "dnsmasq" => ~w(dnsmasq),
    "kea" => ~w(kea-dhcp4 kea-dhcp6 kea-ctrl-agent kea-dhcp-ddns),
    "hostwatch" => ~w(hostwatch),
    "openvpn" => ~w(openvpn),
    "ipsec" => ~w(charon),
    "dhcrelay" => ~w(dhcrelay),
    "suricata" => ~w(suricata)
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

  defp dispatch("system.ha.options", [], read) do
    # OpenDNS is present in 26.7 but absent from the pinned main tree.
    if read.(:opendns), do: Map.put(@core, "opendns", "OpenDNS"), else: @core
  end

  defp dispatch("configd.environment", [], read) do
    # Never enumerate inherited variables. A proxy can carry credentials,
    # so only advertise whether one was set.
    locales =
      for key <- ~w(LANG LC_ALL LC_CTYPE LC_COLLATE LC_MONETARY LC_NUMERIC LC_TIME LC_MESSAGES),
          value = read.({:environment, key}),
          is_binary(value) and byte_size(value) <= 16,
          Regex.match?(~r/\A(?:C|POSIX|[a-z]{2}_[A-Z]{2})(?:\.[uU][tT][fF]-?8)?\z/, value),
          into: %{},
          do: {key, value}

    proxy =
      for key <- ~w(http_proxy https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY),
          value = read.({:environment, key}),
          is_binary(value) and value != "",
          into: %{},
          do: {key, true}

    Map.merge(locales, proxy)
  end

  defp dispatch("syslog.list.applications", [], read) do
    stock =
      for {group, names} <- @programs, program <- names, do: %{facility: group, program: program}

    extensions =
      for {name, data} <- read.(:syslog),
          line <- String.split(data, "\n"),
          not String.starts_with?(String.trim_leading(line), "#"),
          [_, program] <- Regex.scan(~r/\bprogram\(\s*"([A-Za-z0-9_.-]{1,64})"\s*\)/, line),
          do: %{facility: Path.rootname(name), program: program}

    (stock ++ extensions) |> Enum.uniq_by(& &1.program) |> Enum.sort_by(& &1.program)
  end

  defp dispatch("system.trust.ext_sources", args, read) when args in [[], ["inventory"]],
    do: GaoSense.Configd.TrustSources.list(read.(:trust_sources), args, read)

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

  defp read(:opendns) do
    case File.lstat("/usr/local/etc/inc/plugins.inc.d/opendns.inc") do
      {:ok, %{type: :regular, uid: 0, mode: mode}} -> Bitwise.band(mode, 0o022) == 0
      _ -> false
    end
  end

  defp read({:environment, name}), do: System.get_env(name)
  defp read(:public_certificates), do: GaoSense.Configd.TrustSources.read()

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
      {:error, :enoent} when key in [:trust_sources, :syslog] -> []
      _ -> throw(:unavailable)
    end
  end
end
