defmodule GaoSense.Configd.ActionEnvironment do
  @moduledoc """
  Read the stock action environment independently of the BEAM runtime.
  Only approved locale strings, presence and default flags leave this module.
  """

  alias GaoSense.Configd.Inspection
  @root "/usr/local/opnsense/service/conf"
  @locales ~w(LANG LC_ALL LC_CTYPE LC_COLLATE LC_MONETARY LC_NUMERIC LC_TIME LC_MESSAGES)
  @proxies ~w(http_proxy https_proxy ftp_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY FTP_PROXY ALL_PROXY NO_PROXY)
  @defaults %{
    "PATH" => "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin",
    "HOME" => "/",
    "REQUESTS_CA_BUNDLE" => "/usr/local/etc/ssl/cert.pem"
  }

  def snapshot(read) do
    # A release cookie, Erlang arguments and unrelated custom variables
    # must never be enumerable, even by name.
    runtime =
      for key <- @locales ++ @proxies,
          value = read.({:environment, key}),
          is_binary(value),
          into: %{},
          do: {key, value}

    runtime = project(runtime)

    configured =
      case read.(:action_environment) do
        :unavailable ->
          %{source: :unavailable}

        :inherited ->
          %{source: :inherited, values: runtime}

        vars when is_map(vars) ->
          %{source: :configured, values: project(vars), variables: map_size(vars)}
      end

    Map.put(runtime, "action_environment", configured)
  end

  defp project(vars) do
    Enum.reduce(vars, %{}, fn {key, value}, acc ->
      cond do
        key in @locales and byte_size(value) <= 16 and
            Regex.match?(~r/\A(?:C|POSIX|[a-z]{2}_[A-Z]{2})(?:\.[uU][tT][fF]-?8)?\z/, value) ->
          Map.put(acc, key, value)

        key in @proxies ->
          Map.put(acc, key, value != "")

        is_map_key(@defaults, key) ->
          Map.put(acc, key, %{set: value != "", stock: value == @defaults[key]})

        true ->
          acc
      end
    end)
  end

  # A malformed or unreadable override must not be silently ignored.
  def load do
    :ok = directory!(@root)
    base = load_file(Path.join(@root, "configd.conf"))
    parse([base | dropins(:conf)])
  catch
    _, _ -> :unavailable
  end

  def proxy_override do
    :ok = directory!(@root)
    if Enum.any?(dropins(:all), &Regex.match?(~r/_proxy=/i, &1)), do: :notice, else: :ok
  catch
    _, _ -> :unknown
  end

  defp dropins(kind) do
    path = Path.join(@root, "configd.conf.d")

    case File.lstat(path) do
      {:error, :enoent} ->
        []

      _ ->
        :ok = directory!(path)
        {:ok, names} = File.ls(path)
        true = length(names) <= 32

        for name <- Enum.sort(names),
            not String.starts_with?(name, "."),
            kind == :all or String.ends_with?(name, ".conf") do
          true = Regex.match?(~r/\A[A-Za-z0-9_-][A-Za-z0-9_.-]{0,95}\z/, name)
          load_file(Path.join(path, name))
        end
    end
  end

  defp directory!(path) do
    {:ok, %{type: :directory, uid: 0, mode: mode}} = File.lstat(path)
    true = Bitwise.band(mode, 0o022) == 0
    :ok
  end

  defp load_file(file) do
    {:ok, %{type: :regular, size: size}} = File.lstat(file)
    true = size <= 16_384
    bytes = Inspection.regular(file, true)
    true = byte_size(bytes) == size
    bytes
  end

  # ConfigParser uses case-sensitive option names in configd. A section
  # can be extended by later files. Never interpolate secret values.
  @doc false
  def parse(files) do
    {variables, configured?} =
      Enum.reduce(files, {%{}, false}, fn file, {vars, configured?} ->
        lines = String.split(file, "\n")
        {_, sections, entries} = Enum.reduce(lines, {nil, MapSet.new(), %{}}, &line/2)
        {Map.merge(vars, entries), configured? or MapSet.member?(sections, "environment")}
      end)

    if configured?, do: variables, else: :inherited
  rescue
    _ -> :unavailable
  end

  defp line(raw, {section, sections, entries} = previous) do
    case String.trim(raw) do
      "" ->
        previous

      <<char, _::binary>> when char in [?#, ?;] ->
        previous

      "[" <> _ = value ->
        [_, name] = Regex.run(~r/\A\[([a-zA-Z0-9._-]+)\]\z/, value)
        false = MapSet.member?(sections, name)
        {name, MapSet.put(sections, name), entries}

      value when section == "environment" ->
        [_, key, content] = Regex.run(~r/\A([A-Za-z_][A-Za-z0-9_]{0,127})\s*[=:]\s*(.*)\z/, value)
        false = Map.has_key?(entries, key)
        {section, sections, Map.put(entries, key, content)}

      _ when section in [nil, "DEFAULT"] ->
        raise ArgumentError

      _ ->
        previous
    end
  end
end
