defmodule GaoSense.Configd.Protocol do
  @moduledoc "Versioned JSON arrays with exact arity. Respond only with typed results and public errors."
  alias GaoSense.Configd.{Executor, Import, Monitor, Services, Settings, SystemInfo}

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

  defp dispatch([1, "settings.history"], _), do: {:ok, Settings.history(Settings)}

  defp dispatch([1, "settings.restore", revision, target], _)
       when is_integer(revision) and revision >= 0 and is_integer(target) and target >= 0,
       do: Settings.restore(Settings, revision, target)

  defp dispatch([1, "settings.stage", revision, values], _)
       when is_integer(revision) and revision >= 0 and is_map(values) do
    if Enum.all?(Map.keys(values), &(&1 in ["interval", "counters"])) do
      changes =
        Map.new(values, fn
          {"interval", n} -> {:interval, n}
          {"counters", c} -> {:counters, c}
        end)

      Settings.stage(Settings, revision, changes)
    else
      {:error, :invalid_settings}
    end
  end

  defp dispatch([1, "system.overview"], _), do: SystemInfo.overview()
  defp dispatch([1, "services.list"], _), do: Services.list()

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

      revision = Settings.snapshot(Settings)
      current = Executor.mask(sample, revision.settings)
      {:ok, Map.merge(current, Map.put(revision, :compat, compat))}
    end
  end

  # Preserve the original, independent diagnostic endpoints.
  defp dispatch([1, name], _) when name in ["interface.show.interfaces", "system.show.mbuf"],
    do: Executor.metric(name)

  defp dispatch([1, "compat.snapshot"], path), do: Import.load(path)

  defp dispatch([1, "compat.invoke", name], path),
    do: dispatch([1, "compat.invoke", name, []], path)

  defp dispatch([1, "compat.invoke", name, args], path)
       when is_binary(name) and byte_size(name) in 1..192 and is_list(args),
       do: Executor.invoke(path, name, args)

  defp dispatch(_, _), do: {:error, :invalid_request}

  defp encode(:ok), do: encode({:ok, true})

  defp encode({result, payload}) do
    data = JSON.encode!([1, result, payload])
    if byte_size(data) <= 1_048_576, do: data, else: JSON.encode!([1, "error", "too_large"])
  end
end
