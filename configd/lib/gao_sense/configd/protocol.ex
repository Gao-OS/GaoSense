defmodule GaoSense.Configd.Protocol do
  @moduledoc "Versioned JSON arrays with exact arity. Respond only with typed results and public errors."
  alias GaoSense.Configd.{Import, Monitor, Settings}

  def handle(data, path \\ Import.destination()) do
    data |> :json.decode() |> dispatch(path) |> encode()
  rescue
    _ -> encode({:error, :invalid_request})
  catch
    :exit, _ -> encode({:error, :unavailable})
  end

  defp dispatch([1, "settings.status"], _), do: {:ok, Settings.status(Settings)}

  defp dispatch([1, "settings.stage", revision, interval], _)
       when is_integer(revision) and revision >= 0 and is_integer(interval) do
    Settings.stage(Settings, revision, interval)
  end

  defp dispatch([1, "settings.confirm", ticket], _)
       when is_binary(ticket) and byte_size(ticket) == 43,
       do: Settings.confirm(Settings, ticket)

  defp dispatch([1, "settings.cancel", ticket], _)
       when is_binary(ticket) and byte_size(ticket) == 43,
       do: Settings.cancel(Settings, ticket)

  defp dispatch([1, "monitor.refresh"], _), do: Monitor.refresh()

  defp dispatch([1, "monitor.snapshot"], path) do
    with {:ok, sample} <- Monitor.current() do
      compat =
        case Import.load(path) do
          {:ok, projection} -> projection
          {:error, :not_imported} -> nil
          {:error, _} -> :invalid
        end

      {:ok, Map.merge(sample, %{settings: Settings.status(Settings), compat: compat})}
    end
  end

  # Preserve the original, independent diagnostic endpoints.
  defp dispatch([1, name], _) when name in ["interface.show.interfaces", "system.show.mbuf"],
    do: diagnostic(name)

  defp dispatch([1, "compat.snapshot"], path), do: Import.load(path)

  # Never forward a name to the general dispatcher. Even an imported
  # "settings.*" action cannot reach the settings writer through this API.
  defp dispatch([1, "compat.invoke", name], path)
       when is_binary(name) and byte_size(name) in 1..192 do
    with {:ok, catalog} <- Import.load(path) do
      case Enum.find(catalog.actions, &(&1.name == name)) do
        %{native: true} -> diagnostic(name)
        %{native: false} -> {:error, :catalog_only}
        nil -> {:error, :unknown_action}
      end
    end
  end

  defp dispatch(_, _), do: {:error, :invalid_request}

  defp diagnostic(name) do
    with {:ok, sample} <- Monitor.current() do
      case name do
        "interface.show.interfaces" ->
          metric(sample.traffic, sample.sampled_at)

        n when n in ["system.show.mbuf", "interface.show.memory"] ->
          metric(sample.mbuf, sample.sampled_at)

        _ ->
          {:error, :unknown_action}
      end
    end
  end

  defp metric(nil, _), do: {:error, :unavailable}
  defp metric(value, time), do: {:ok, %{value: value, sampled_at: time}}
  defp encode(:ok), do: encode({:ok, true})

  defp encode({result, payload}) do
    JSON.encode!([1, result, payload])
  end
end
