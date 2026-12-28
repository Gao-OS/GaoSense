defmodule GaoSense.Configd.Templates do
  @moduledoc """
  Compile selected rc.conf.d snippets into the release. The importer supplies
  only enablement flags. A reload stages a private preview on the appliance
  and has no authority to change the live service configuration.
  """

  require EEx
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.Config

  @source Path.expand("../../../priv/templates", __DIR__)
  @names ~w(OPNsense/Dnsmasq OPNsense/Monit OPNsense/Netflow)

  @aliases Map.new(@names, fn path -> {String.replace(path, "/", "."), path} end)

  EEx.function_from_file(:defp, :dnsmasq, Path.join(@source, "dnsmasq.eex"), [:enabled])
  EEx.function_from_file(:defp, :monit, Path.join(@source, "monit.eex"), [:enabled])
  EEx.function_from_file(:defp, :netflow, Path.join(@source, "netflow.eex"), [:enabled])

  @doc "Project the conditions used by the three upstream rc.conf.d templates."
  def inputs(tree) do
    %{
      dnsmasq: String.trim(leaf(tree, ~w(dnsmasq enable))) not in ["", "0"],
      monit: leaf(tree, ~w(OPNsense monit general enabled)) == "1",
      netflow:
        String.trim(leaf(tree, ~w(OPNsense Netflow capture interfaces))) != "" and
          String.trim(leaf(tree, ~w(OPNsense Netflow capture targets))) != ""
    }
  end

  defp leaf(tree, path) do
    case Config.select(tree, path) do
      [entry] -> Config.text(entry) || ""
      _ -> ""
    end
  end

  def invoke("template.list", [], _, _), do: {:ok, @names}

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
          case File.rm(path) do
            :ok -> {:ok, %{file: file, removed: true}}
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
    case config do
      %{templates: %{dnsmasq: dns, monit: mon, netflow: net} = flags}
      when is_boolean(dns) and is_boolean(mon) and is_boolean(net) ->
        file = filename(name)
        content = render(name, flags)
        with :ok <- stage(directory, file, content), do: {:ok, %{file: file, content: content}}

      _ ->
        {:error, :unavailable}
    end
  end

  def invoke(_, _, _, _), do: {:error, :invalid_parameters}

  defp filename("OPNsense/" <> service), do: "rc." <> String.downcase(service) <> ".preview"

  defp render("OPNsense/Dnsmasq", flags), do: dnsmasq(flags.dnsmasq)
  defp render("OPNsense/Monit", flags), do: monit(flags.monit)
  defp render("OPNsense/Netflow", flags), do: netflow(flags.netflow)

  defp stage(directory, file, content) do
    target = Path.join(directory, file)
    temp = target <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12))

    with {:ok, %{type: :directory, mode: mode}} <- File.lstat(directory),
         0o700 <- band(mode, 0o777),
         {:ok, fd} <- File.open(temp, [:write, :binary, :raw, :exclusive]) do
      try do
        result =
          with :ok <- File.chmod(temp, 0o600), :ok <- :file.write(fd, content), do: :file.sync(fd)

        closed = File.close(fd)

        with :ok <- result, :ok <- closed, :ok <- File.rename(temp, target) do
          :ok
        else
          _ -> {:error, :storage}
        end
      after
        File.rm(temp)
      end
    else
      _ -> {:error, :storage}
    end
  end
end
