defmodule GaoSense.Configd.CandidateCLI do
  @moduledoc "Local, root-only candidate workspace. There is no apply operation."
  alias GaoSense.Configd.{Candidates, Config}
  import Bitwise, only: [band: 2]

  @source "/conf/config.xml"
  @directory "/var/db/gaosense-candidates"

  def run do
    count = System.fetch_env!("GAOSENSE_COUNT") |> String.to_integer()
    args = for index <- 1..count, do: System.fetch_env!("GAOSENSE_ARG#{index}")

    result =
      try do
        with :ok <- ensure_directory(),
             {:ok, xml} <- read_source() do
          Candidates.run(xml, @directory, args)
        end
      catch
        _, _ -> {:error, :invalid_config}
      end

    case result do
      {:ok, map} ->
        IO.puts(JSON.encode!(map))

      {:error, code} when is_atom(code) ->
        IO.puts(:stderr, "Candidate operation failed (#{code})")
        System.halt(1)
    end
  end

  defp ensure_directory do
    case File.mkdir(@directory) do
      :ok -> File.chmod(@directory, 0o700)
      {:error, :eexist} -> :ok
      _ -> :error
    end
    |> case do
      :ok ->
        case File.lstat(@directory) do
          {:ok, %{type: :directory, uid: 0, mode: mode}} when band(mode, 0o7777) == 0o700 -> :ok
          _ -> {:error, :storage}
        end

      _ ->
        {:error, :storage}
    end
  end

  defp read_source do
    with {:ok, %{type: :regular, uid: 0, mode: mode, size: size}} <- File.lstat(@source),
         true <-
           band(mode, 0o7777) in [0o400, 0o440, 0o600, 0o640] and size in 1..Config.max_bytes(),
         {:ok, data} when is_binary(data) and byte_size(data) == size <-
           File.open(@source, [:read, :binary], &IO.binread(&1, size + 1)) do
      {:ok, data}
    else
      _ -> {:error, :invalid_config}
    end
  end
end
