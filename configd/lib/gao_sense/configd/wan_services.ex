defmodule GaoSense.Configd.WanServices do
  @moduledoc """
  A gateway-owned, boot-local deployment. A pending journal always means
  quiesce both possible generations. Only a fresh DHCP exchange can resume
  service after recovery. Repeated checks do not reset RA lifetimes.
  """
  alias GaoSense.Configd.{
    Actions,
    ChangeAudit,
    DependencyGraph,
    Import,
    IPv6Live,
    PFPlan,
    PrivateFiles,
    ProfileDeploy,
    WanDNS,
    WanServicePlan
  }

  @services ~w(radvd kea6 unbound)
  @edges [{"unbound", "kea6"}, {"kea6", "radvd"}]
  @recovery {:error, :recovery_required}
  @denied {:error, :wan_conflict}

  defp order do
    {:ok, names} = DependencyGraph.sort(@services, @edges)
    names
  end

  defp root(s), do: Path.dirname(s.file)
  defp path(s), do: Path.join(root(s), "wan-services.json")

  defp sub(s, name) do
    dir = Path.join([root(s), "wan-services", name])
    Map.merge(s.profiles, %{dir: dir, name: name, clock: s.clock})
  end

  def sync(s, rows, retired) do
    with :ok <- expire(s),
         {current, nil} <- journal(s) do
      cond do
        rows == [] ->
          drain(s, current, nil)

        current != nil and (not s.services_enabled or not grant?(s)) ->
          if drain(s, current, nil) == :ok, do: @denied, else: @recovery

        not s.services_enabled ->
          @denied

        match?([_, ^rows, ^retired], current) and not WanServicePlan.refresh?(current, s.clock.()) ->
          check(s, current)

        true ->
          deploy(s, current, [s.clock.(), rows, retired])
      end
    else
      _ -> @recovery
    end
  catch
    _, _ -> @recovery
  end

  # Also run during a failed exchange or when another trial blocks renewal.
  def expire(nil), do: :ok

  def expire(s) do
    case journal(s) do
      {nil, nil} ->
        :ok

      {current, nil} ->
        if live?(s, current), do: :ok, else: drain(s, current, nil)

      {current, pending} ->
        drain(s, current, pending)
    end
  catch
    _, _ -> @recovery
  end

  defp live?(s, [at, rows, _] = current) do
    now = s.clock.()

    now >= at and now < WanServicePlan.deadline(current) and
      Enum.all?(rows, &(&1["preferred"] > now + 20))
  end

  defp journal(s) do
    case PrivateFiles.read(path(s), s.uid, 16_384) do
      :missing ->
        {nil, nil}

      {:ok, bytes} ->
        :ok = PrivateFiles.directory(%{uid: s.uid, dir: root(s)})
        {:ok, [1, current, pending]} = PFPlan.decode(bytes)
        true = current != nil or pending != nil
        WanServicePlan.render(current)
        WanServicePlan.render(pending)
        {current, pending}
    end
  end

  defp save(s, current, pending) do
    PrivateFiles.replace(path(s), JSON.encode!([1, current, pending]))
  end

  @doc false
  def contracts?(defs) do
    plugins = ~w(plugins.configure.dns plugins.configure.dhcp)

    if Enum.any?(plugins, &Map.has_key?(defs, &1)) do
      Enum.all?(plugins, &(Actions.mode(&1, defs[&1]) == :local))
    else
      # Stock 26.7 omits both plugin hooks. Require the exact pinned core
      # files for the WAN, resolver, DHCPv6 and RA service actions together.
      required =
        ~w(interface.newipv6 unbound.restart kea.start kea.restart radvd.configure radvd.start radvd.restart)

      Enum.all?(required, fn key ->
        match?(%Actions{stock_267: true}, defs[key]) and Actions.mode(key, defs[key]) == :local
      end)
    end
  end

  defp grant?(s) do
    store = s.profiles
    {:ok, defs} = Import.inventory(s.directory)
    true = contracts?(defs)
    true = s.current?.()
    :ok = PrivateFiles.directory(store)
    {:error, :enoent} = File.lstat(Path.join(store.dir, "transaction.json"))
    dnsmasq = Map.merge(store, %{name: "dnsmasq", dir: Path.join(store.dir, "dnsmasq")})
    {:ok, ""} = ProfileDeploy.committed(dnsmasq)

    Enum.all?(@services, fn name ->
      profile = Map.merge(store, %{dir: Path.join(store.dir, name), name: name})
      :ok = PrivateFiles.directory(profile)

      ProfileDeploy.enabled?(profile) and
        (name == "unbound" or
           (ProfileDeploy.committed(profile) == {:ok, ""} and
              File.lstat(Path.join(profile.dir, "active.conf")) == {:error, :enoent}))
    end)
  catch
    _, _ -> false
  end

  defp directories(s) do
    for dir <- [
          root(s),
          Path.join(root(s), "wan-services"),
          sub(s, "kea6").dir,
          sub(s, "radvd").dir
        ] do
      :ok = PrivateFiles.directory(%{dir: dir, uid: s.uid})
    end

    :ok
  end

  defp preflight(s, old, next, rows) do
    true = grant?(s)
    :ok = directories(s)
    true = WanDNS.check(WanDNS.adapter(s.profiles), old["unbound"], next["unbound"])

    for name <- ~w(kea6 radvd) do
      :ok = IPv6Live.wan_check(sub(s, name), old[name], next[name], rows)
    end

    :ok
  catch
    _, _ -> @denied
  end

  defp check(s, [_, rows, _] = current) do
    plan = WanServicePlan.render(current)

    # An Unbound reload can discard runtime records. Repair only missing
    # entries after verifying the reserved names still have no rivals.
    with :ok <- preflight(s, plan, plan, rows),
         true <- grant?(s),
         :ok <- apply_step(s, "unbound", [plan], plan) do
      :ok
    else
      _ ->
        # Lost authority, a stopped daemon or changed ownership. Do not
        # blindly restart with a stale relative lifetime.
        if drain(s, current, nil) == :ok, do: @denied, else: @recovery
    end
  end

  defp deploy(s, current, [at, rows, _] = candidate) do
    old = WanServicePlan.render(current)
    next = WanServicePlan.render(candidate)

    with true <- Enum.all?(rows, &(&1["preferred"] > at + 40)),
         :ok <- preflight(s, old, next, rows),
         :ok <- ChangeAudit.record(s.audit, :system, "wan.services", "deploy", :started),
         :ok <- save(s, current, candidate) do
      result = publish(s, old, next, candidate)
      outcome = if result == :ok, do: :ok, else: :failed
      ChangeAudit.record(s.audit, :system, "wan.services", "deploy", outcome)
      if result == :ok, do: :ok, else: rollback(s, current, candidate)
    else
      _ -> @denied
    end
  end

  defp publish(s, old, next, [at, rows, _] = candidate) do
    # Both independent supervisors expire before this generation loses
    # its preferred lifetime even if the entire BEAM VM disappears.
    next = Map.put(next, :deadline, WanServicePlan.deadline(candidate))

    for name <- order() do
      true =
        grant?(s) and (s.clock.() - at) in 0..WanServicePlan.budget() and
          s.clock.() < next.deadline

      :ok = apply_step(s, name, [old], next)
    end

    :ok = preflight(s, next, next, rows)

    true =
      Enum.all?(next["unbound"], fn {host, ip} ->
        WanDNS.read(WanDNS.adapter(s.profiles), host) == ip
      end)

    true =
      grant?(s) and (s.clock.() - at) in 0..WanServicePlan.budget() and s.clock.() < next.deadline

    :ok = save(s, candidate, nil)
  catch
    _, _ -> @denied
  end

  defp apply_step(s, "unbound", allowed, desired) do
    WanDNS.change(
      WanDNS.adapter(s.profiles),
      Enum.map(allowed, & &1["unbound"]),
      desired["unbound"]
    )
  end

  defp apply_step(s, name, allowed, desired) do
    IPv6Live.wan_change(
      sub(s, name),
      Enum.map(allowed, & &1[name]),
      desired[name],
      desired[:deadline]
    )
  end

  # An interrupted change or lost acknowledgement can leave either file
  # on disk. First unwind those exact bytes in reverse dependency order.
  # Rebuild the predecessor with *remaining* time, never replay old TTLs.
  defp rollback(s, current, candidate) do
    case drain(s, current, candidate) do
      :ok ->
        if current && live?(s, current) && restorable?(current, candidate) do
          [_, rows, retired] = current

          case deploy(s, nil, [s.clock.(), rows, retired]) do
            @recovery -> @recovery
            _ -> @denied
          end
        else
          @denied
        end

      _ ->
        @recovery
    end
  end

  # A renewal can shorten an installed alias before the service step.
  # Never re-advertise its predecessor with a longer lifetime.
  defp restorable?([_, old, _], [_, rows, _]) do
    Enum.all?(old, fn previous ->
      Enum.all?(rows, fn row ->
        row["address"] != previous["address"] or
          (row["preferred"] >= previous["preferred"] and row["expires"] >= previous["expires"])
      end)
    end)
  end

  defp drain(_, nil, nil), do: :ok

  defp drain(s, current, pending) do
    :ok = directories(s)
    empty = WanServicePlan.render(nil)
    allowed = [WanServicePlan.render(current), WanServicePlan.render(pending), empty]
    # Mark even a clean withdrawal as interrupted until the last check.
    :ok = save(s, current, pending || current)
    ChangeAudit.record(s.audit, :system, "wan.services", "drain", :started)

    results =
      for name <- Enum.reverse(order()) do
        try do
          apply_step(s, name, allowed, empty)
        catch
          _, _ -> @recovery
        end
      end

    if Enum.all?(results, &(&1 == :ok)) and File.rm(path(s)) == :ok and
         PrivateFiles.sync(root(s)) == :ok do
      ChangeAudit.record(s.audit, :system, "wan.services", "drain", :ok)
      :ok
    else
      ChangeAudit.record(s.audit, :system, "wan.services", "drain", :unknown)
      @recovery
    end
  end
end
