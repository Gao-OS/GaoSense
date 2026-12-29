defmodule GaoSense.Configd.MaintenanceReview do
  @moduledoc """
  Compute concrete changes from local inputs only. Never fetch or install
  software, signal a daemon, clear logs, read log contents or execute hooks.
  """
  alias GaoSense.Configd.{ApplianceInspection, Config, FirmwareRead, PackagePlan, ReportTables}

  @logs ~w(system filter dhcpd resolver routing vpn)
  @plugin ~r/\Aos-[A-Za-z0-9][A-Za-z0-9_.+-]{0,124}\z/

  def dispatch(action, args, read) do
    result = review(action, args, read)
    Map.merge(result, %{action: action, preview: true})
  end

  defp review("firmware.poll", [], read) do
    scheduled = scheduled(xml(read), "firmware poll")

    case read.({:retention, :progress}) do
      [] ->
        %{scheduled: scheduled, cache: :missing}

      [file] ->
        status = PackagePlan.dispatch("firmware.connection", [], read)
        %{scheduled: scheduled, cache: status, modified: file.modified}
    end
  end

  defp review("firmware.auto-update", [], read) do
    plan = PackagePlan.dispatch("firmware.update", [], read)
    blocked = Enum.reject(plan.changes, &is_nil(&1.blocker))

    %{
      scheduled: scheduled(xml(read), "firmware auto-update"),
      packages: length(plan.changes),
      last_check: plan.last_check,
      reboot: plan.reboot,
      blocked: blocked,
      removals: Enum.count(plan.changes, &(&1.operation == "remove_packages"))
    }
  end

  defp review(action, [], read) when action in ~w(firmware.resync firmware.sync) do
    tree = xml(read)
    persisted = field(tree, ~w(system firmware plugins)) || ""
    configured = String.split(persisted, ",", trim: true)
    true = Enum.all?(configured, &Regex.match?(@plugin, &1))

    installed =
      for row <- ApplianceInspection.dispatch("firmware.local", [], read),
          Regex.match?(@plugin, row.name),
          do: row.name

    missing = Enum.sort(Enum.uniq(configured) -- installed)
    extra = Enum.sort(Enum.uniq(installed) -- configured)

    if action == "firmware.resync" do
      %{source: :installed_packages, register: extra, unregister: missing}
    else
      # sync.subr.sh considers only missing configured plugins. Keep the
      # proposed installs separate from the offline core-version check.
      %{"product_id" => core, "product_version" => version} =
        FirmwareRead.dispatch("firmware.product", [], read)

      %{packages: packages} = FirmwareRead.dispatch("firmware.remote", [], read)
      names = MapSet.new(packages, & &1.name)
      {available, absent} = Enum.split_with(missing, &MapSet.member?(names, &1))
      aligned = Enum.any?(packages, &(&1.name == core and &1.version == version))

      %{
        source: :cache,
        core_matches: aligned,
        install: if(aligned, do: available, else: []),
        missing: missing,
        unavailable: absent
      }
    end
  end

  defp review(action, [], read)
       when action in ~w(firmware.changelog.cron firmware.changelog.fetch) do
    files = read.({:retention, :changelog})
    names = MapSet.new(files, & &1.name)
    archive = MapSet.member?(names, "changelog.txz")
    signature = MapSet.member?(names, "changelog.txz.sig")
    replace = Enum.reject(files, &String.starts_with?(&1.name, "changelog.txz"))
    result = %{archive: archive, signature: signature, replace: size(replace)}

    if action == "firmware.changelog.cron" do
      Map.merge(result, %{
        scheduled: scheduled(xml(read), "firmware changelog cron"),
        jitter_seconds: [600, 43_800]
      })
    else
      versions =
        if MapSet.member?(names, "index.json"),
          do: FirmwareRead.dispatch("firmware.changelog.list", [], read),
          else: []

      missing =
        for row <- versions,
            ext <- ~w(htm txt),
            not MapSet.member?(names, row.version <> "." <> ext),
            do: ext

      Map.merge(result, %{indexed: length(versions), missing: Enum.frequencies(missing)})
    end
  end

  defp review(action, [], read) when action in ~w(ids.install.rules ids.reload ids.update) do
    # Aggregate the entire ruleset in one read-only query, independently
    # of pagination in the rule browser. Never return rule bodies.
    rows = ReportTables.rows(:ids_plan, read.({:reporting, {:table, :ids_plan}}))
    enabled = Enum.filter(rows, & &1["enabled"])

    actions =
      for row <- enabled, into: %{} do
        true = row["action"] in ~w(alert drop pass reject rejectsrc rejectdst rejectboth)
        {row["action"], row["count"]}
      end

    base = %{
      rules: sum(rows, "count"),
      enabled: sum(enabled, "count"),
      overrides: sum(rows, "overrides"),
      actions: actions
    }

    case action do
      "ids.install.rules" ->
        base

      "ids.reload" ->
        Map.put(base, :running, suricata?(read))

      "ids.update" ->
        {:ok, %{items: files}} =
          GaoSense.Configd.CatalogRead.invoke("ids.list.installablerulesets", [], read)

        Map.merge(base, %{
          running: suricata?(read),
          available_files: length(files),
          manifests: length(Enum.uniq_by(files, & &1.manifest))
        })
    end
  end

  defp review("system.clear.log", [log], read) when log in @logs do
    direct = Enum.filter(read.({:retention, :logs}), &(&1.name == log <> ".log"))
    rows = logs(log, read) ++ direct
    %{core: log, remove: size(rows), reload_dhcp: log == "dhcpd" and direct != []}
  end

  defp review("syslog.reset", [], read) do
    files = read.({:retention, :logs})

    for name <- @logs, into: %{} do
      direct = Enum.filter(files, &(&1.name == name <> ".log"))
      {name, size(direct ++ logs(name, read))}
    end
    |> then(&%{core_logs: &1})
  end

  defp review("syslog.archive", [], read) do
    tree = xml(read)
    preserve = number(field(tree, ~w(OPNsense Syslog general maxpreserve)), 31)
    limit = number(field(tree, ~w(OPNsense Syslog general maxfilesize)), 0)

    reports =
      for name <- @logs, rows = logs(name, read), rows != [], into: %{} do
        [latest | _] = rows

        rotate =
          limit > 0 and latest.size > limit * 1_048_576 and
            Regex.match?(~r/_\d{8}\.log\z/, latest.name)

        {name, %{rotate: rotate, expire: size(Enum.drop(rows, preserve))}}
      end

    %{preserve: preserve, limit_mib: limit, core_logs: reports}
  end

  defp review("netflow.flush", [], read) do
    db = Enum.filter(read.({:retention, :flows}), &String.ends_with?(&1.name, ".sqlite"))
    logs = Enum.filter(read.({:retention, :logs}), &String.starts_with?(&1.name, "flowd.log"))
    %{databases: size(db), logs: size(logs), services: ~w(flowd flowd_aggregate)}
  end

  defp review("ipfw.flush", [], read) do
    rules =
      for line <- String.split(read.(:shaper), "\n", trim: true) do
        [id, packets, bytes, _, verb | _] = String.split(line)
        {number(id, nil), number(packets, nil), number(bytes, nil), verb}
      end

    # ipfw's default rule is immutable.
    active = Enum.reject(rules, &(elem(&1, 0) == 65_535))

    %{
      rules: length(active),
      packets: Enum.sum(Enum.map(active, &elem(&1, 1))),
      bytes: Enum.sum(Enum.map(active, &elem(&1, 2))),
      pipe_rules: Enum.count(active, &(elem(&1, 3) == "pipe")),
      queue_rules: Enum.count(active, &(elem(&1, 3) == "queue"))
    }
  end

  defp review("system.trust.crl", [], read) do
    tree = xml(read)

    refs =
      for ca <- Config.select(tree, ["ca"]),
          id = field(ca, ["refid"]),
          id != "",
          into: MapSet.new(),
          do: id

    lists = Config.select(tree, ["crl"])

    %{
      lists: length(lists),
      missing_ca: Enum.count(lists, &(not MapSet.member?(refs, field(&1, ["caref"])))),
      revoked: length(Config.select(tree, ~w(crl cert))),
      external: Enum.count(lists, &(field(&1, ["method"]) == "existing"))
    }
  end

  defp review(_, _, _), do: throw(:invalid_parameters)

  defp xml(read) do
    {:ok, tree} = Config.parse(read.(:xml))
    tree
  end

  defp logs(name, read) do
    read.({:retention, {:log, name}})
    |> Enum.filter(
      &(String.starts_with?(&1.name, name <> "_") and
          Regex.match?(~r/\A[a-z]+_[0-9]{8}(?:\.[0-9]{1,8})?\.log\z/, &1.name))
    )
    |> Enum.sort_by(& &1.name, :desc)
  end

  defp scheduled(tree, command) do
    tree
    |> Config.select(~w(OPNsense cron jobs job))
    |> Enum.count(fn job ->
      field(job, ["enabled"]) in ["1", nil] and field(job, ["command"]) == command
    end)
  end

  defp suricata?(read), do: Regex.match?(~r/^\s*\d+\s+suricata\s*$/m, read.(:processes))
  defp sum(rows, key), do: Enum.sum(Enum.map(rows, &Map.fetch!(&1, key)))
  defp size(rows), do: %{files: length(rows), bytes: sum(rows, :size)}

  defp field(tree, path) do
    case Config.select(tree, path) do
      [] -> nil
      [row] -> Config.text(row)
    end
  end

  defp number(value, default) when value in [nil, ""] and is_integer(default), do: default

  defp number(value, _) do
    true = Regex.match?(~r/\A[0-9]{1,20}\z/, value)
    String.to_integer(value)
  end
end
