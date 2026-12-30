defmodule GaoSense.Configd.Executor do
  @moduledoc """
  Closed native dispatch. Imported definitions can select a previously
  compiled read or a private preview. The service mutation CLI is separate.
  """
  alias GaoSense.Configd.{
    ActionRegistry,
    Import,
    Interfaces,
    InterfaceExtra,
    Monitor,
    Services,
    Settings,
    SystemInfo,
    Templates
  }

  def invoke(path, name, args) do
    with true <-
           length(args) <= 3 and Enum.all?(args, &(is_binary(&1) and byte_size(&1) in 1..256)),
         {:ok, catalog, xml_id} <- Import.load_for_dispatch(path),
         row when not is_nil(row) <- Enum.find(catalog.actions, &(&1.name == name)) do
      case ActionRegistry.support(row) do
        :catalog ->
          {:error, :catalog_only}

        :local ->
          {:error, :local_only}

        scope ->
          %{mode: ^scope, handler: handler} = ActionRegistry.lookup(name)

          cond do
            name == "interface.show.top" and args == ["--recent"] ->
              if Settings.status(Settings).counters,
                do: GaoSense.Configd.Published.invoke(name, [], catalog.imported_at, xml_id),
                else: {:error, :unavailable}

            handler == :published ->
              GaoSense.Configd.Published.invoke(name, args, catalog.imported_at, xml_id)

            true ->
              dispatch(handler, name, args, catalog, Path.dirname(path))
          end
      end
    else
      nil -> {:error, :unknown_action}
      false -> {:error, :invalid_parameters}
      error -> error
    end
  end

  defp dispatch(handler, name, args, _, _)
       when handler in [:catalog_read, :firmware_public, :system_public],
       do: fresh(GaoSense.Configd.CatalogRead.invoke(name, args))

  defp dispatch(handler, name, args, _, _) when handler in [:passive, :firmware_cache],
    do: fresh(GaoSense.Configd.Passive.invoke(name, args))

  defp dispatch(:observation, name, args, _, _) do
    with {:ok, sample} <- sample() do
      fresh(GaoSense.Configd.Observation.invoke(name, args, sample.visibility))
    end
  end

  defp dispatch(:lookup, name, args, _, _), do: fresh(GaoSense.Configd.Lookup.invoke(name, args))

  defp dispatch(:metric, name, [], _, _), do: metric(name)

  defp dispatch(:system, name, args, catalog, _),
    do: fresh(SystemInfo.invoke(name, args, nil, catalog.config))

  defp dispatch(:interface, name, args, catalog, _) do
    with {:ok, sample} <- sample() do
      fresh(Interfaces.invoke(name, args, sample, catalog.config))
    end
  end

  defp dispatch(:interface_extra, name, args, catalog, _) do
    with {:ok, sample} <- sample() do
      reply = InterfaceExtra.invoke(name, args, sample, catalog.config)

      # A collection change can race a multi-second observation.
      if name in ["interface.show.top", "interface.stream.traffic"] and
           not Settings.status(Settings).counters,
         do: {:error, :unavailable},
         else: fresh(reply)
    end
  end

  defp dispatch(:service, name, [], _, _) do
    with {:ok, sample} <- sample() do
      fresh(Services.status(String.replace_suffix(name, ".status", ""), sample.visibility))
    end
  end

  defp dispatch(:inventory, "configd.lookup", [query], catalog, _) do
    name = String.replace(query, " ", ".")
    found = Enum.any?(catalog.actions, &(&1.name == name))
    metric_reply(if(found, do: "OK", else: "ERR"), catalog.imported_at)
  end

  defp dispatch(:inventory, "configd.actions", args, catalog, _)
       when args in [[], ["json"], ["JSON"]] do
    # Generate display names from validated identifiers. Imported messages,
    # descriptions and executable strings never cross the socket.
    rows =
      Enum.map(catalog.actions, fn row ->
        command = String.replace(row.name, ".", " ")
        description = command |> String.replace(["_", "-"], " ") |> String.capitalize()

        Map.merge(row, %{
          action: command,
          description: description,
          mode: ActionRegistry.support(row)
        })
      end)

    if byte_size(JSON.encode!(rows)) <= 524_288,
      do: metric_reply(rows, catalog.imported_at),
      else: {:error, :too_large}
  end

  defp dispatch(:templates, name, args, catalog, dir),
    do: fresh(Templates.invoke(name, args, catalog.config, dir))

  defp dispatch(_, _, _, _, _), do: {:error, :invalid_parameters}

  # Suppress cached counters immediately when the collection switch is off,
  # even if a previous collection has not finished yet.
  defp sample do
    with {:ok, sample} <- Monitor.current(), do: {:ok, mask(sample, Settings.status(Settings))}
  end

  def mask(sample, %{counters: true}), do: sample
  def mask(sample, %{counters: false}), do: Map.merge(sample, %{traffic: nil, mbuf: nil})

  def metric(name) do
    with {:ok, sample} <- sample() do
      case name do
        "interface.show.interfaces" ->
          metric_reply(sample.traffic, sample.sampled_at)

        n when n in ["interface.show.memory", "system.show.mbuf"] ->
          metric_reply(sample.mbuf, sample.sampled_at)

        _ ->
          {:error, :unknown_action}
      end
    end
  end

  defp fresh({:ok, value}), do: metric_reply(value, System.system_time(:millisecond))
  defp fresh(error), do: error
  defp metric_reply(nil, _), do: {:error, :unavailable}
  defp metric_reply(value, time), do: {:ok, %{value: value, sampled_at: time}}
end
