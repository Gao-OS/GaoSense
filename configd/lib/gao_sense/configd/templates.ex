defmodule GaoSense.Configd.Templates do
  @moduledoc """
  Compile rc.conf.d and companion service files into the release. EEx only receives validated
  fields from the XML. The socket stages private previews. The separately
  locked local operator can publish a whole private bundle.
  """
  require EEx
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{Catalog, Config, PrivateFiles, RcTemplates, TemplateInventory}

  @source Path.expand("../../../priv/templates", __DIR__)
  @targets %{
    "OPNsense/Captiveportal" => "captiveportal",
    "OPNsense/Dnsmasq" => "dnsmasq",
    "OPNsense/Hostdiscovery" => "hostwatch",
    "OPNsense/IDS" => "suricata",
    "OPNsense/IPFW" => "ipfw",
    "OPNsense/Kea" => "kea",
    "OPNsense/Monit" => "monit",
    "OPNsense/Netflow" => "netflow",
    "OPNsense/Shaper" => "dnctl",
    "OPNsense/Syslog" => "syslog_ng"
  }
  @names Map.keys(@targets)
  @aliases Map.new(@names, fn path -> {String.replace(path, "/", "."), path} end)
  @rc_files Enum.sort(["flowd", "flowd_aggregate" | Map.values(@targets)])
  @files Enum.sort(["keactrl.conf", "flowd.conf" | @rc_files])
  def files, do: @files
  # Keep both exact historic layouts readable and restorable. A partial
  # generation still has to match the fingerprint in its own manifest.
  def generation?(names), do: names in [@files, @rc_files, @rc_files -- ~w(hostwatch suricata)]

  EEx.function_from_file(:defp, :captiveportal, Path.join(@source, "captiveportal.eex"), [
    :enabled
  ])

  EEx.function_from_file(:defp, :dnsmasq, Path.join(@source, "dnsmasq.eex"), [:enabled])
  EEx.function_from_file(:defp, :ipfw, Path.join(@source, "ipfw.eex"), [:enabled])
  EEx.function_from_file(:defp, :kea, Path.join(@source, "kea.eex"), [:enabled, :setup])
  EEx.function_from_file(:defp, :keactrl, Path.join(@source, "keactrl.eex"), [:flags])
  EEx.function_from_file(:defp, :flowd_conf, Path.join(@source, "flowd_conf.eex"), [:setup])
  EEx.function_from_file(:defp, :monit, Path.join(@source, "monit.eex"), [:enabled])
  EEx.function_from_file(:defp, :netflow, Path.join(@source, "netflow.eex"), [:service, :enabled])
  EEx.function_from_file(:defp, :shaper, Path.join(@source, "shaper.eex"), [:enabled])
  EEx.function_from_file(:defp, :syslog, Path.join(@source, "syslog.eex"), [])

  def inputs(tree) do
    portal = any_enabled?(tree, ~w(OPNsense captiveportal zones zone))

    %{
      captiveportal: portal,
      dnsmasq: nonempty?(tree, ~w(dnsmasq enable)),
      flowd: leaf(tree, ~w(OPNsense Netflow collect enable)) == "1",
      ipfw: portal or any_enabled?(tree, ~w(OPNsense TrafficShaper rules rule)),
      # keactrl switches are independent of rc startup and interface selection.
      kea_dhcp4: nonempty?(tree, ~w(OPNsense Kea dhcp4 general enabled)),
      kea_dhcp6: nonempty?(tree, ~w(OPNsense Kea dhcp6 general enabled)),
      kea_ddns: nonempty?(tree, ~w(OPNsense Kea ddns general enabled)),
      kea_ctrl_agent: nonempty?(tree, ~w(OPNsense Kea ctrl_agent general enabled)),
      kea:
        Enum.any?(~w(dhcp4 dhcp6), fn family ->
          general = ["OPNsense", "Kea", family, "general"]
          nonempty?(tree, general ++ ["enabled"]) and nonempty?(tree, general ++ ["interfaces"])
        end),
      monit: leaf(tree, ~w(OPNsense monit general enabled)) == "1",
      netflow:
        String.trim(leaf(tree, ~w(OPNsense Netflow capture interfaces))) != "" and
          String.trim(leaf(tree, ~w(OPNsense Netflow capture targets))) != "",
      shaper: any_enabled?(tree, ~w(OPNsense TrafficShaper pipes pipe))
    }
  end

  defp nonempty?(tree, path), do: String.trim(leaf(tree, path)) not in ["", "0"]

  defp any_enabled?(tree, path) do
    Enum.any?(Config.select(tree, path), &(leaf(&1, ["enabled"]) == "1"))
  end

  defp leaf(tree, path) do
    case Config.select(tree, path) do
      [entry] -> Config.text(entry) || ""
      _ -> ""
    end
  end

  def invoke("template.list", [], _, _), do: TemplateInventory.list()

  def invoke(action, [name], config, directory)
      when action in ["template.reload", "template.cleanup"] and is_binary(name) and
             byte_size(name) in 1..256 do
    with {:ok, names} <- selection(name),
         {:ok, outputs} <- outputs(action, Enum.flat_map(names, &targets/1), config) do
      # A single BEAM owns the socket. Serialize overlapping sets, including
      # requests from separate clients for Netflow and the complete set.
      lock = {{__MODULE__, Path.expand(directory)}, self()}

      case :global.trans(lock, fn -> stage(directory, outputs) end, [node()], 0) do
        {:ok, rows} when length(names) > 1 -> {:ok, %{outputs: rows}}
        {:ok, [single]} -> {:ok, single}
        {:ok, [primary | _] = rows} -> {:ok, Map.put(primary, :outputs, rows)}
        _ -> {:error, :storage}
      end
    end
  end

  def invoke(_, _, _, _), do: {:error, :invalid_parameters}

  defp selection("OPNsense.*"), do: {:ok, Enum.sort(@names)}

  defp selection(selector) do
    names = for part <- String.split(selector, ","), do: Map.get(@aliases, part, part)

    if length(names) <= length(@names) and Enum.all?(names, &(&1 in @names)) and
         Enum.uniq(names) == names,
       do: {:ok, names},
       else: {:error, :invalid_parameters}
  end

  defp targets("OPNsense/Kea"),
    do: [{"rc.kea.preview", "kea"}, {"keactrl.conf.preview", "keactrl.conf"}]

  defp targets("OPNsense/Netflow") do
    rc = for key <- ~w(netflow flowd flowd_aggregate), do: {"rc.#{key}.preview", key}
    rc ++ [{"flowd.conf.preview", "flowd.conf"}]
  end

  defp targets("OPNsense/" <> service = name),
    do: [{"rc.#{String.downcase(service)}.preview", Map.fetch!(@targets, name)}]

  defp outputs("template.cleanup", targets, _),
    do: {:ok, for({file, _} <- targets, do: {file, :missing})}

  defp outputs("template.reload", targets, config) do
    with %{templates: flags} when is_map(flags) <- config,
         true <- Enum.all?(Catalog.template_keys(), &is_boolean(flags[&1])) do
      setup = kea_setup?()

      render = fn
        key when key in ["hostwatch", "suricata"] ->
          RcTemplates.render(key, config.rc_options, setup)

        key ->
          render(key, flags, setup)
      end

      {:ok, for({file, key} <- targets, do: {file, {:ok, render.(key)}})}
    else
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  end

  # The 26.7 layout uses pluginctl and daemonized Suricata. The pinned
  # newer tree installs setup.sh and enables rc_supervise for Suricata.
  # Only test the presence of the fixed path, never read or run the script.
  defp kea_setup?, do: File.regular?("/usr/local/opnsense/scripts/kea/setup.sh")

  def bundle(tree, setup \\ kea_setup?()) when is_boolean(setup) do
    flags = inputs(tree)
    options = RcTemplates.inputs(tree, :operator)

    for name <- @files do
      case name do
        key when key in ["hostwatch", "suricata"] ->
          [key, RcTemplates.render(key, options, setup, tree)]

        _ ->
          [name, render(name, flags, setup)]
      end
    end
  end

  defp render("captiveportal", flags, _), do: captiveportal(flags.captiveportal)
  defp render("dnsmasq", flags, _), do: dnsmasq(flags.dnsmasq)
  defp render("ipfw", flags, _), do: ipfw(flags.ipfw)
  defp render("keactrl.conf", flags, _), do: keactrl(flags)
  defp render("flowd.conf", _, setup), do: flowd_conf(setup)
  defp render("kea", flags, setup), do: kea(flags.kea, setup)
  defp render("monit", flags, _), do: monit(flags.monit)
  defp render("netflow", flags, _), do: netflow("netflow", flags.netflow)

  defp render(name, flags, _) when name in ["flowd", "flowd_aggregate"],
    do: netflow(name, flags.flowd)

  defp render("dnctl", flags, _), do: shaper(flags.shaper)
  defp render("syslog_ng", _, _), do: syslog()

  # Validate every destination before touching any. A preview is disposable,
  # so recovery on an I/O error is best effort, with no journal or live effects.
  defp stage(directory, outputs) do
    with {:ok, %{type: :directory, mode: mode, uid: uid}} <- File.lstat(directory),
         0o700 <- band(mode, 0o7777) do
      changes =
        for {file, next} <- outputs do
          path = Path.join(directory, file)
          {path, PrivateFiles.read(path, uid, 8192), next}
        end

      if Enum.any?(changes, &match?({_, {:error, _}, _}, &1)) do
        {:error, :storage}
      else
        apply_changes(changes, uid, [])
      end
    end
  end

  defp apply_changes([], _, done) do
    rows =
      for {path, old, next} <- Enum.reverse(done) do
        case next do
          :missing -> %{file: Path.basename(path), removed: old != :missing}
          {:ok, body} -> %{file: Path.basename(path), content: body}
        end
      end

    {:ok, rows}
  end

  defp apply_changes([{path, old, next} = change | rest], uid, done) do
    with ^old <- PrivateFiles.read(path, uid, 8192),
         :ok <- if(old == next, do: :ok, else: write(path, next)) do
      apply_changes(rest, uid, [change | done])
    else
      _ ->
        for {file, prior, expected} <- [change | done],
            prior != expected,
            PrivateFiles.read(file, uid, 8192) == expected,
            do: write(file, prior)

        {:error, :storage}
    end
  end

  defp write(path, {:ok, body}), do: PrivateFiles.replace(path, body)

  defp write(path, :missing) do
    with :ok <- File.rm(path), do: PrivateFiles.sync(Path.dirname(path))
  end
end
