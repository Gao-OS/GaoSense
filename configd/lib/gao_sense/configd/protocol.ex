defmodule GaoSense.Configd.Protocol do
  @moduledoc "Versioned JSON arrays with exact arity. Respond only with typed results and public errors."
  alias GaoSense.Configd.{Monitor, Settings}

  def handle(data) do
    data |> :json.decode() |> dispatch() |> encode()
  rescue
    _ -> encode({:error, :invalid_request})
  catch
    :exit, _ -> encode({:error, :unavailable})
  end

  defp dispatch([1, "settings.status"]), do: {:ok, Settings.status(Settings)}

  defp dispatch([1, "settings.stage", revision, interval])
       when is_integer(revision) and revision >= 0 and is_integer(interval) do
    Settings.stage(Settings, revision, interval)
  end

  defp dispatch([1, "settings.confirm", ticket])
       when is_binary(ticket) and byte_size(ticket) == 43,
       do: Settings.confirm(Settings, ticket)

  defp dispatch([1, "settings.cancel", ticket])
       when is_binary(ticket) and byte_size(ticket) == 43,
       do: Settings.cancel(Settings, ticket)

  defp dispatch([1, "monitor.refresh"]), do: Monitor.refresh()

  defp dispatch([1, action])
       when action in ["monitor.snapshot", "interface.show.interfaces", "system.show.mbuf"] do
    with {:ok, sample} <- Monitor.current() do
      case action do
        "monitor.snapshot" -> {:ok, Map.put(sample, :settings, Settings.status(Settings))}
        "interface.show.interfaces" -> metric(sample.traffic, sample.sampled_at)
        "system.show.mbuf" -> metric(sample.mbuf, sample.sampled_at)
      end
    end
  end

  defp dispatch(_), do: {:error, :invalid_request}
  defp metric(nil, _), do: {:error, :unavailable}
  defp metric(value, time), do: {:ok, %{value: value, sampled_at: time}}
  defp encode(:ok), do: encode({:ok, true})

  defp encode({result, payload}) do
    JSON.encode!([1, result, payload])
  end
end
