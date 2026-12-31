defmodule GaoSense.Configd.Import do
  @moduledoc """
  One-shot, unprivileged reader. The launcher opens the root-only XML on
  stdin before dropping privileges. Only the projection is persisted.
  """

  alias GaoSense.Configd.{ActionRegistry, Actions, Catalog, Config}
  import Bitwise, only: [band: 2]

  @directory "/usr/local/opnsense/service/conf"
  @destination "/var/db/gaosense-configd/compatibility.json"
  @file_limit 1_048_576
  @total_limit 8_388_608

  def destination, do: @destination

  def run do
    result =
      try do
        size = System.fetch_env!("GAOSENSE_IMPORT_BYTES") |> String.to_integer()
        from_stdin(size, @directory, @destination)
      catch
        _, _ -> {:error, :invalid_config}
      end

    case result do
      {:ok, summary} ->
        counts = Enum.frequencies_by(summary.actions, &ActionRegistry.support/1)

        breakdown =
          Enum.map_join([:native, :partial, :local, :catalog], ", ", fn mode ->
            "#{Map.get(counts, mode, 0)} #{mode}"
          end)

        IO.puts(
          "Imported #{summary.config.sections} sections and #{length(summary.actions)} actions (#{breakdown})"
        )

      {:error, reason} ->
        IO.puts(:stderr, "GaoSense import failed (#{reason})")
        System.halt(1)
    end
  end

  @doc false
  def from_stdin(size, directory, destination) do
    # Read UTF-8 codepoints and check the original byte count. A short read
    # or a file that changed size must never publish a partial snapshot.
    with true <- size > 0 and size <= Config.max_bytes(),
         xml when is_binary(xml) and byte_size(xml) == size <- IO.read(:stdio, size + 1) do
      publish(xml, directory, destination)
    else
      _ -> {:error, :invalid_config}
    end
  end

  @doc "Validate both inputs before publishing one generation in a trusted, private directory."
  def publish(xml, directory, destination) do
    with {:ok, tree} <- Config.parse(xml),
         {:ok, opts} <- Config.read_options(tree),
         {:ok, actions} <- inventory(directory),
         stock = match?(%{stock_267: true}, actions["system.status"]),
         projection = %{
           imported_at: System.system_time(:millisecond),
           config:
             Config.summary(tree)
             |> Map.put(:templates, GaoSense.Configd.Templates.inputs(tree))
             |> Map.put(:rc_options, GaoSense.Configd.RcTemplates.inputs(tree))
             |> Map.put(:read_options, Map.put(opts, :stock_system_267, stock)),
           actions: Actions.summary(actions)
         },
         {:ok, bytes} <- encode(projection, xml),
         :ok <- replace(destination, bytes) do
      {:ok, projection}
    end
  end

  @doc false
  def inventory(directory) do
    with {:ok, legacy} <- filenames(directory, false),
         {:ok, current} <- filenames(Path.join(directory, "actions.d"), true),
         files when length(files) in 1..256 <- legacy ++ current do
      load_files(files, %{}, @total_limit)
    else
      _ -> {:error, :invalid_actions}
    end
  end

  defp filenames(directory, optional) do
    with {:ok, %{type: :directory}} <- File.lstat(directory),
         {:ok, names} <- File.ls(directory) do
      paths =
        for "actions_" <> _ = name <- names,
            String.ends_with?(name, ".conf"),
            do: Path.join(directory, name)

      {:ok, Enum.sort(paths)}
    else
      {:error, :enoent} when optional -> {:ok, []}
      _ -> {:error, :invalid_actions}
    end
  end

  defp load_files([], actions, _) when map_size(actions) == 0, do: {:error, :invalid_actions}
  defp load_files([], actions, _), do: {:ok, actions}

  defp load_files([path | rest], actions, budget) do
    with {:ok, %{type: :regular, size: size}} <- File.lstat(path),
         true <- size <= min(@file_limit, budget),
         {:ok, data} <- read(path, size),
         {:ok, incoming} <- Actions.parse(Path.basename(path), data),
         {:ok, merged} <- Actions.merge(actions, incoming) do
      load_files(rest, merged, budget - size)
    else
      false -> {:error, :too_large}
      {:error, :too_large} -> {:error, :too_large}
      _ -> {:error, :invalid_actions}
    end
  end

  defp read(path, size) do
    case File.open(path, [:read, :binary, :raw], fn fd -> :file.read(fd, size + 1) end) do
      {:ok, {:ok, data}} when byte_size(data) == size -> {:ok, data}
      {:ok, :eof} when size == 0 -> {:ok, ""}
      _ -> :error
    end
  end

  # Keep the source identity in the private on-disk envelope. Catalog.decode/1
  # deliberately discards this field before the projection leaves Configd.
  defp encode(projection, xml) do
    identity = xml_id(xml)
    bytes = JSON.encode!([1, Map.put(projection, :xml_id, identity)])

    if byte_size(bytes) <= Catalog.max_bytes() do
      with {:ok, ^projection, ^identity} <- decode(bytes), do: {:ok, bytes}
    else
      {:error, :too_large}
    end
  end

  defp decode(bytes) do
    case JSON.decode!(bytes) do
      [1, data] ->
        with {:ok, catalog} <- Catalog.decode(data), do: {:ok, catalog, data["xml_id"]}

      _ ->
        {:error, :invalid_import}
    end
  rescue
    _ -> {:error, :invalid_import}
  end

  @doc "Only open the importer's bounded, private, regular snapshot."
  def load(path \\ @destination) do
    with {:ok, catalog, _identity} <- load_for_dispatch(path), do: {:ok, catalog}
  end

  @doc false
  def xml_id(xml), do: Base.encode16(:crypto.hash(:sha256, xml), case: :lower)

  @doc false
  def load_for_dispatch(path) do
    with {:ok, %{type: :regular, mode: mode, size: size}} <- File.lstat(path),
         true <- band(mode, 0o777) == 0o600 and size <= Catalog.max_bytes(),
         {:ok, data} <- read(path, size) do
      decode(data)
    else
      {:error, :enoent} -> {:error, :not_imported}
      _ -> {:error, :invalid_import}
    end
  end

  defp replace(path, data) do
    temp = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(12))

    case File.open(temp, [:write, :binary, :raw, :exclusive]) do
      {:ok, fd} ->
        try do
          written =
            with :ok <- File.chmod(temp, 0o600), :ok <- :file.write(fd, data), do: :file.sync(fd)

          closed = File.close(fd)

          with :ok <- written, :ok <- closed, :ok <- File.rename(temp, path) do
            :ok
          else
            _ -> {:error, :storage}
          end
        after
          File.rm(temp)
        end

      _ ->
        {:error, :storage}
    end
  end
end
