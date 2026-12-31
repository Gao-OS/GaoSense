defmodule GaoSense.Configd.Filter do
  @moduledoc """
  One-shot firewall, interface and DNS diagnostics for a local root
  operator. Imported commands never contribute to the argument vector.
  """
  alias GaoSense.Configd.{ActionRegistry, Actions, FilterData, Import, Limited}

  @actions "/usr/local/opnsense/service/conf"
  @max_tables 64

  def operator do
    name = System.fetch_env!("GAOSENSE_ACTION")

    args =
      case System.fetch_env!("GAOSENSE_COUNT") do
        "1" -> []
        "2" -> [System.fetch_env!("GAOSENSE_ARG")]
      end

    with {:ok, definitions} <- Import.inventory(@actions),
         {:ok, value} <- operation(name, args, definitions) do
      IO.puts(JSON.encode!(value))
    else
      {:error, code} ->
        IO.puts(:stderr, "Diagnostic failed (#{code})")
        System.halt(if code in [:denied, :invalid_parameters], do: 64, else: 1)
    end
  end

  # This authenticated read runs outside the gateway writer. Reserve one
  # process name for the entire request so competing probes return busy
  # without occupying the edit listener while a rollback timer is running.
  @doc false
  def live(name) do
    task =
      Task.async(fn ->
        Process.flag(:sensitive, true)

        try do
          Process.register(self(), __MODULE__.LiveRead)

          GaoSense.Configd.Published.live(
            name,
            &GaoSense.Configd.ReportSampler.enabled/0,
            fn -> Import.inventory(@actions) end,
            &sample_probe/1
          )
        rescue
          ArgumentError -> {:error, :busy}
        end
      end)

    case Task.yield(task, 8_000) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      _ -> {:error, :unavailable}
    end
  end

  @doc false
  def sample(group, definitions),
    do: GaoSense.Configd.Published.sample(group, definitions, &sample_probe/1)

  # The daemon owns its resolver configuration. Run the resolver tools as
  # that account and pin the control address to the local appliance.
  defp sample_probe(:checkconf), do: GaoSense.Configd.Inspection.read(:sample_checkconf)

  defp sample_probe({:unbound, verb}),
    do: GaoSense.Configd.Inspection.read({:sample_unbound, verb})

  defp sample_probe(source), do: run(source)

  # Publication is deliberately outside both the action registry and invoke/4.
  # The privileged collector accepts only an explicit list of assignments.
  # The sampler and the daemon cannot choose devices or start iftop.
  defp operation("publish-traffic", [csv], definitions) do
    GaoSense.Configd.Published.publish("traffic", definitions, fn
      :traffic_selection -> csv
      source -> run(source)
    end)
  end

  defp operation("publish-" <> group, [selection], definitions)
       when group in ~w(capture dns dnsbl) do
    GaoSense.Configd.Published.publish(group, definitions, fn
      :selection -> selection
      source -> run(source)
    end)
  end

  defp operation("publish", [group], definitions) do
    if GaoSense.Configd.ReportGroups.manual?(group),
      do: {:error, :invalid_parameters},
      else: GaoSense.Configd.Published.publish(group, definitions, &run/1)
  end

  defp operation(verb, [name], definitions) when verb in ~w(cache-report publish-report) do
    with ttl when is_integer(ttl) <- GaoSense.Configd.OfflineRegistry.lifetime(name),
         :native <- Actions.mode(name, definitions[name]) do
      if verb == "cache-report" do
        GaoSense.Configd.OfflineReport.import_snapshot(name)
      else
        GaoSense.Configd.Published.publish(
          GaoSense.Configd.ReportGroups.group(name),
          definitions,
          fn
            :archive_input -> GaoSense.Configd.OfflineReport.input!()
            source -> run(source)
          end
        )
      end
    else
      _ -> {:error, :denied}
    end
  end

  # Never expose public PEM payloads through invoke/4, Configd or the web API.
  defp operation("system.trust.ext_sources" = name, ["opnsense"], definitions) do
    Process.flag(:sensitive, true)
    GaoSense.Configd.CatalogRead.trust_export(definitions[name])
  end

  # Only the root launcher can consume a template from stdin or stage a
  # key file. Neither the reader nor any report calls these operations.
  defp operation(name, args, definitions) do
    case ActionRegistry.local_scope(name) do
      kind when kind in [:transform, :keygen] ->
        case Actions.mode(name, definitions[name]) do
          :local when kind == :keygen -> GaoSense.Configd.KeyStage.generate(name, args)
          :local -> GaoSense.Configd.PortalTemplate.convert(args)
          _ -> {:error, :denied}
        end

      _ ->
        invoke(name, args, definitions, &run/1)
    end
  end

  @doc false
  def invoke("interface.show.top" = name, [csv], definitions, probe) do
    case Actions.mode(name, definitions[name]) do
      :native -> GaoSense.Configd.TrafficTop.collect(csv, probe)
      _ -> {:error, :denied}
    end
  end

  def invoke("interface.show.bpf" = name, [], definitions, probe) do
    case Actions.mode(name, definitions[name]) do
      :native -> GaoSense.Configd.InterfaceExtra.bpf(probe)
      _ -> {:error, :denied}
    end
  end

  def invoke(name, args, definitions, probe) do
    with %{handler: handler, mode: mode}
         when handler in [
                :state_preview,
                :power_preview,
                :impact_review,
                :published,
                :firmware_cache,
                :review,
                :transition,
                :observation,
                :passive,
                :change_impact,
                :retention_plan,
                :access_plan,
                :ssh_service,
                :firmware_public,
                :system_public,
                :network_preview,
                :storage_plan,
                :package_plan,
                :impact,
                :vpn_plan
              ] <-
           ActionRegistry.lookup(name),
         ^mode <- Actions.mode(name, definitions[name]) do
      value =
        case handler do
          :published
          when name in ~w(firmware.feed system.ha.services_cached interface.traceroute interface.portprobe) ->
            GaoSense.Configd.OfflineReport.dispatch(name, args, probe)

          h when h in [:state_preview, :power_preview] ->
            GaoSense.Configd.OutagePreview.dispatch(name, args, probe)

          :impact_review ->
            GaoSense.Configd.ImpactReview.dispatch(name, args, probe)

          :published when name == "filter.list.non_mvc_rules" and args == [] ->
            if definitions[name].options["cache_ttl"] == "60" do
              # Stock 26.7 runs PHP plugins at query time and has no
              # rules_internal.json. Only return the static XML projection.
              %{scope: :legacy_xml, rules: dispatch("filter.list.legacy_rules", [], probe)}
            else
              dispatch(name, args, probe)
            end

          h when h in [:access_plan, :ssh_service] ->
            GaoSense.Configd.AccessPlan.dispatch(name, args, probe)

          :change_impact ->
            GaoSense.Configd.ChangeImpact.dispatch(name, args, probe)

          :transition ->
            GaoSense.Configd.TransitionReview.dispatch(name, args, probe)

          :review ->
            GaoSense.Configd.MaintenanceReview.dispatch(name, args, probe)

          h when h in [:passive, :firmware_cache] ->
            GaoSense.Configd.Passive.operator(name, args, probe)

          :retention_plan ->
            GaoSense.Configd.RetentionPlan.dispatch(name, args, probe)

          :observation when name in ~w(firmware.health firmware.running) ->
            GaoSense.Configd.ReportRead.dispatch(name, args, probe)

          :published
          when name in ~w(ipsec.list.sad ipsec.get.swanctl monit.fetch openvpn.connections) ->
            GaoSense.Configd.ReportRead.dispatch(name, args, probe)

          :published
          when name in ~w(unbound.qstats.clients unbound.qstats.details unbound.qstats.query unbound.qstats.rolling unbound.qstats.totals) ->
            GaoSense.Configd.ReportRead.dispatch(name, args, probe)

          :published when name == "interface.capture.view" ->
            GaoSense.Configd.ReportRead.dispatch(name, args, probe)

          :storage_plan ->
            GaoSense.Configd.StoragePlan.dispatch(name, args, probe)

          :package_plan ->
            GaoSense.Configd.PackagePlan.dispatch(name, args, probe)

          :impact ->
            GaoSense.Configd.NetworkImpact.dispatch(name, args, probe)

          :vpn_plan ->
            GaoSense.Configd.VPNPlan.dispatch(name, args, probe)

          :network_preview ->
            GaoSense.Configd.NetworkPreview.dispatch(name, args, probe)

          :published when name == "unbound.domain.test" ->
            GaoSense.Configd.DNSBlocklist.test(args, probe)

          _ ->
            dispatch(name, args, probe)
        end

      if byte_size(JSON.encode!(value)) > 1_048_576, do: {:error, :too_large}, else: {:ok, value}
    else
      _ -> {:error, :denied}
    end
  rescue
    _ -> {:error, :invalid_response}
  catch
    code when code in [:too_large, :unavailable, :invalid_parameters] -> {:error, code}
  end

  defp dispatch("filter.diag.info", [], probe) do
    Map.put(info(probe), :limits, limits(probe))
  end

  defp dispatch("filter.diag.state_size", [], probe) do
    %{used: info(probe).states, size: limits(probe)["states"]}
  end

  defp dispatch("filter.diag.table_size", [], probe) do
    details = FilterData.table_counts(probe.(~w(-vv -s Tables)))
    %{used: Enum.sum(Map.values(details)), size: limits(probe)["table-entries"], details: details}
  end

  defp dispatch("filter.list.tables", [], probe), do: tables(probe)

  defp dispatch("filter.list.table", [name], probe) do
    unless FilterData.table_name?(name), do: throw(:invalid_parameters)
    %{items: FilterData.addresses(probe.(["-t", name, "-T", "show"]))}
  end

  defp dispatch("filter.find_table_references", [address], probe) do
    ip =
      case FilterData.ip(address) do
        {:ok, ip} -> ip |> :inet.ntoa() |> List.to_string()
        _ -> throw(:invalid_parameters)
      end

    names = tables(probe)
    if length(names) > @max_tables, do: throw(:too_large)
    matches = for name <- names, probe.(["-t", name, "-T", "test", ip]) == :match, do: name
    %{matches: matches}
  end

  defp dispatch("filter.list.rule_ids", [], probe) do
    rules(probe) |> Map.keys() |> Enum.sort()
  end

  defp dispatch("filter.rule.stats", [], probe), do: rules(probe)

  defp dispatch("filter.list.pfsync", [], probe) do
    host = info(probe).hostid
    ids = FilterData.creators(probe.(~w(-s creatorids)))
    %{hostid: host, nodes: Enum.map(ids, &%{creatorid: &1, local: &1 == host})}
  end

  defp dispatch("filter.list.states", [], probe),
    do: dispatch("filter.list.states", ["50"], probe)

  defp dispatch("filter.list.states", [n], probe) when is_binary(n) and byte_size(n) in 1..3 do
    case Integer.parse(n) do
      {limit, ""} when limit in 1..200 ->
        rows = states(probe)
        %{total: length(rows), items: Enum.take(rows, limit)}

      _ ->
        throw(:invalid_parameters)
    end
  end

  defp dispatch("filter.diag.top", [], probe) do
    rows = states(probe) |> Enum.sort_by(& &1.bytes, :desc)
    %{total: length(rows), details: Enum.take(rows, 20)}
  end

  defp dispatch(name, args, probe), do: GaoSense.Configd.Inspection.dispatch(name, args, probe)

  defp info(probe), do: FilterData.info(probe.(~w(-v -s info)))
  defp limits(probe), do: FilterData.limits(probe.(~w(-s memory)))
  defp tables(probe), do: FilterData.tables(probe.(~w(-s Tables)))
  defp states(probe), do: FilterData.states(probe.(~w(-v -s states)))
  defp rules(probe), do: FilterData.rules(probe.(~w(-v -s rules)))

  # Only the root CLI can request this bounded diagnostic. The selector
  # has been mapped to an exact kernel device, independently of action text.
  defp run({:iftop, device}) do
    {:unix, :freebsd} = :os.type()
    true = Regex.match?(~r/\A[A-Za-z][A-Za-z0-9_.-]{0,14}\z/, device)
    env = for {key, _} <- System.get_env(), key != "HOME", do: {key, nil}
    args = ~w(-k 1 4 /usr/local/sbin/iftop -nNb -i) ++ [device, "-s", "2", "-t"]

    case System.cmd("/bin/timeout", args,
           cd: "/",
           env: [{"HOME", "/nonexistent"} | env],
           stderr_to_stdout: true,
           into: %Limited{limit: 131_072}
         ) do
      {data, 0} -> {:ok, data}
      {_, 124} -> :timeout
      _ -> :unavailable
    end
  end

  defp run(:bpf), do: GaoSense.Configd.Probe.run(:bpf)
  defp run(source) when not is_list(source), do: GaoSense.Configd.Inspection.read(source)

  defp run(argv) do
    env = for {key, _} <- System.get_env(), do: {key, nil}
    flags = ~w(-k 1 2 /sbin/pfctl -q -P -S)

    result =
      System.cmd("/bin/timeout", flags ++ argv,
        cd: "/",
        env: env,
        stderr_to_stdout: true,
        into: %Limited{}
      )

    # FreeBSD pfctl -q -T test returns 2 for an address outside the table.
    case {argv, result} do
      {["-t", _, "-T", "test", _], {"", 0}} ->
        :match

      {["-t", _, "-T", "test", _], {"", 2}} ->
        :miss

      {["-t", _, "-T", "test", _], _} ->
        throw(:unavailable)

      {[flag | _], {data, 0}} when flag in ["-v", "-vv"] ->
        FilterData.verbose(data)

      {_, {data, 0}} ->
        data

      _ ->
        throw(:unavailable)
    end
  rescue
    _ -> throw(:unavailable)
  end
end
