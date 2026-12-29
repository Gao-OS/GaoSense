defmodule GaoSense.Configd.PackagePlan do
  @moduledoc """
  Read installed packages and cached firmware results without fetching data or
  invoking the updater. Report a change's inputs and blockers, never a solver
  guarantee. The upstream cache can contain arbitrary URLs and release HTML.
  """
  alias GaoSense.Configd.{ApplianceInspection, FirmwareRead}

  @changes ~w(new_packages upgrade_packages downgrade_packages reinstall_packages remove_packages)
  @name ~r/\A[A-Za-z0-9][A-Za-z0-9_+.-]{0,127}\z/
  @version ~r/\A[A-Za-z0-9][A-Za-z0-9_+.,~-]{0,127}\z/

  def dispatch("firmware.connection", [], read), do: connection(cache(read))

  def dispatch("firmware.check", [], read) do
    data = cache(read)
    counts = Map.new(@changes, fn key -> {key, length(items(data, key))} end)
    Map.merge(connection(data), %{counts: counts, reboot: flag(data, "needs_reboot")})
  end

  # Compare the installed package database to the last successful solver
  # result. A later local install or new lock invalidates that result.
  def dispatch("firmware.probe", [], read) do
    plan = dispatch("firmware.update", [], read)

    %{
      source: plan.source,
      last_check: plan.last_check,
      checked: length(plan.changes),
      conflicts: Enum.reject(plan.changes, &is_nil(&1.blocker))
    }
  end

  def dispatch("firmware.update", [], read) do
    data = reviewed(read)
    installed = installed(read)

    changes =
      for kind <- @changes, row <- items(data, kind) do
        name = valid(row["name"], @name)

        {old, next} =
          case kind do
            "new_packages" ->
              {nil, version(row["version"])}

            "remove_packages" ->
              {version(row["version"]), nil}

            "reinstall_packages" ->
              v = version(row["version"])
              {v, v}

            _ ->
              {version(row["current_version"]), version(row["new_version"])}
          end

        local = installed[name]

        blocker =
          cond do
            local && local.locked -> :locked
            (local && local.version) != old -> :inventory_changed
            true -> nil
          end

        %{name: name, operation: kind, current: old, target: next, blocker: blocker}
      end

    %{
      preview: true,
      source: :cache,
      last_check: date(data),
      changes: changes,
      reboot: flag(data, "needs_reboot")
    }
  end

  def dispatch("firmware.upgrade", [], read) do
    data = reviewed(read)

    sets =
      for row <- items(data, "upgrade_sets") do
        true = row["name"] in ~w(base kernel packages)

        %{
          name: row["name"],
          current: version(row["current_version"]),
          target: version(row["new_version"])
        }
      end

    target = if data["upgrade_major_version"] != "", do: version(data["upgrade_major_version"])

    %{
      preview: true,
      source: :cache,
      last_check: date(data),
      target: target,
      sets: sets,
      reboot: flag(data, "upgrade_needs_reboot")
    }
  end

  def dispatch("firmware." <> op, [name], read)
      when op in ~w(install remove reinstall lock unlock) do
    unless Regex.match?(@name, name), do: throw(:invalid_parameters)
    local = installed(read)[name]

    remote =
      if op in ~w(install reinstall) do
        %{packages: all} = FirmwareRead.dispatch("firmware.remote", [name], read)
        for %{name: ^name, version: v} <- all, uniq: true, do: version(v)
      end

    blocker =
      cond do
        op == "install" and not is_nil(local) ->
          :already_installed

        op != "install" and is_nil(local) ->
          :not_installed

        op == "unlock" ->
          if not local.locked, do: :already_unlocked

        local && local.locked ->
          :locked

        op == "remove" and name in ~w(pkg opnsense opnsense-devel os-gaosense) ->
          :protected_package

        remote == [] ->
          :missing_from_cache

        op == "reinstall" and local.version not in remote ->
          :version_unavailable

        true ->
          nil
      end

    %{
      preview: true,
      operation: op,
      package: name,
      installed: local && local.version,
      cached: remote,
      locked: local && local.locked,
      blocker: blocker
    }
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp installed(read) do
    rows = ApplianceInspection.dispatch("firmware.local", [], read)

    by_name =
      Map.new(rows, fn p ->
        {valid(p.name, @name), %{version: version(p.version), locked: p.locked}}
      end)

    true = map_size(by_name) == length(rows)
    by_name
  end

  defp cache(read) do
    %{"api_version" => "2"} = JSON.decode!(read.(:upgrade_plan))
  end

  defp reviewed(read) do
    data = cache(read)

    unless match?(%{connection: "ok", repository: "ok"}, connection(data)),
      do: throw(:unavailable)

    data
  end

  defp connection(data) do
    true = data["connection"] in ~w(ok error unresolved misconfigured unauthenticated)
    true = data["repository"] in ~w(ok error forbidden unsigned revoked untrusted incomplete)

    %{
      source: :cache,
      last_check: date(data),
      connection: data["connection"],
      repository: data["repository"]
    }
  end

  defp date(data), do: valid(data["last_check"], ~r/\A[A-Za-z0-9 :+.-]{1,64}\z/)
  defp version(v), do: valid(v, @version)

  defp valid(value, pattern) do
    true = Regex.match?(pattern, value)
    value
  end

  defp items(data, key) do
    entries = Map.fetch!(data, key)
    if length(entries) > 4096, do: throw(:too_large)
    entries
  end

  defp flag(data, key) do
    case Map.fetch!(data, key) do
      "0" -> false
      "1" -> true
    end
  end
end
