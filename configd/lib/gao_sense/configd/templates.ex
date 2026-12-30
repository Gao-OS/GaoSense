defmodule GaoSense.Configd.Templates do
  @moduledoc """
  Compile rc.conf.d snippets into the release. Only boolean conditions from
  the XML enter EEx. The socket stages individual previews. The separately
  locked local operator can publish a whole private bundle.
  """
  require EEx
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{Catalog, Config, PrivateFiles, TemplateInventory}

  @source Path.expand("../../../priv/templates", __DIR__)
  @targets %{
    "OPNsense/Captiveportal" => "captiveportal",
    "OPNsense/Dnsmasq" => "dnsmasq",
    "OPNsense/IPFW" => "ipfw",
    "OPNsense/Kea" => "kea",
    "OPNsense/Monit" => "monit",
    "OPNsense/Netflow" => "netflow",
    "OPNsense/Shaper" => "dnctl",
    "OPNsense/Syslog" => "syslog_ng"
  }
  @names Map.keys(@targets)
  @aliases Map.new(@names, fn path -> {String.replace(path, "/", "."), path} end)
  @files Enum.sort(["flowd", "flowd_aggregate" | Map.values(@targets)])
  def files, do: @files

  EEx.function_from_file(:defp, :captiveportal, Path.join(@source, "captiveportal.eex"), [
    :enabled
  ])

  EEx.function_from_file(:defp, :dnsmasq, Path.join(@source, "dnsmasq.eex"), [:enabled])
  EEx.function_from_file(:defp, :ipfw, Path.join(@source, "ipfw.eex"), [:enabled])
  EEx.function_from_file(:defp, :kea, Path.join(@source, "kea.eex"), [:enabled, :setup])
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
      when action in ["template.reload", "template.cleanup"] and is_map_key(@aliases, name),
      do: invoke(action, [Map.fetch!(@aliases, name)], config, directory)

  def invoke("template.cleanup", [name], _, directory) when name in @names do
    file = filename(name)
    path = Path.join(directory, file)

    with {:ok, %{type: :directory, mode: mode, uid: uid}} <- File.lstat(directory),
         0o700 <- band(mode, 0o7777) do
      case File.lstat(path) do
        {:error, :enoent} ->
          {:ok, %{file: file, removed: false}}

        {:ok, %{type: :regular, uid: ^uid, links: 1, mode: m}} when band(m, 0o7777) == 0o600 ->
          with :ok <- File.rm(path), :ok <- PrivateFiles.sync(directory) do
            {:ok, %{file: file, removed: true}}
          else
            _ -> {:error, :storage}
          end

        _ ->
          {:error, :storage}
      end
    else
      _ -> {:error, :storage}
    end
  end

  def invoke("template.reload", [name], config, directory) when name in @names do
    with %{templates: flags} when is_map(flags) <- config,
         true <- Enum.all?(Catalog.template_keys(), &is_boolean(flags[&1])) do
      file = filename(name)
      content = render(Map.fetch!(@targets, name), flags, kea_setup?())
      with :ok <- stage(directory, file, content), do: {:ok, %{file: file, content: content}}
    else
      _ -> {:error, :unavailable}
    end
  end

  def invoke(_, _, _, _), do: {:error, :invalid_parameters}

  defp filename("OPNsense/" <> service), do: "rc." <> String.downcase(service) <> ".preview"

  # The 26.7 release used pluginctl. The pinned newer tree installs setup.sh.
  # Only test the presence of the fixed path, never read or run the script.
  defp kea_setup?, do: File.regular?("/usr/local/opnsense/scripts/kea/setup.sh")

  def bundle(tree, setup \\ kea_setup?()) when is_boolean(setup) do
    flags = inputs(tree)
    for name <- @files, do: [name, render(name, flags, setup)]
  end

  defp render("captiveportal", flags, _), do: captiveportal(flags.captiveportal)
  defp render("dnsmasq", flags, _), do: dnsmasq(flags.dnsmasq)
  defp render("ipfw", flags, _), do: ipfw(flags.ipfw)
  defp render("kea", flags, setup), do: kea(flags.kea, setup)
  defp render("monit", flags, _), do: monit(flags.monit)
  defp render("netflow", flags, _), do: netflow("netflow", flags.netflow)

  defp render(name, flags, _) when name in ["flowd", "flowd_aggregate"],
    do: netflow(name, flags.flowd)

  defp render("dnctl", flags, _), do: shaper(flags.shaper)
  defp render("syslog_ng", _, _), do: syslog()

  defp stage(directory, file, content) do
    with {:ok, %{type: :directory, mode: mode}} <- File.lstat(directory),
         0o700 <- band(mode, 0o7777),
         :ok <- PrivateFiles.replace(Path.join(directory, file), content) do
      :ok
    else
      _ -> {:error, :storage}
    end
  end
end
