defmodule GaoSense.Configd.ProfileDeploy do
  @moduledoc """
  The gateway owns one deployment at a time. Preflight all members against
  the same XML and bind their order, live predecessors and service-specific
  context into a single review. Write an undo record before touching each
  daemon. Removal of the synced undo log commits the complete group.
  """
  alias GaoSense.Configd.{
    ChangeAudit,
    DnsmasqLive,
    DNSPolicy,
    IPv6Live,
    KeaLive,
    KeaReservations,
    LeaseView,
    PrivateFiles,
    ProfileGroups,
    ProfileStore,
    ServiceProfile,
    Services,
    UnboundLive,
    WanAddress
  }

  alias GaoSense.Configd.NetworkAdapter.IPv6

  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  @drivers %{
    "dnsmasq" => DnsmasqLive,
    "kea" => KeaLive,
    "unbound" => UnboundLive,
    "kea6" => IPv6Live,
    "radvd" => IPv6Live
  }
  @max 16_384
  @undo "transaction.json"
  @undo_limit 16 * @max

  def adapter do
    %{
      dir: "/usr/local/etc/dnsmasq.conf.d",
      parent: "/usr/local/etc/dnsmasq.conf",
      settle: fn -> Process.sleep(21_000) end,
      restart: &Services.restart_dnsmasq/0,
      health: &Services.dnsmasq_pid/0
    }
  end

  def enabled?(%{name: name, live: _} = sub) when is_map_key(@drivers, name),
    do:
      PrivateFiles.read(Path.join(sub.dir, "enable-live"), sub.uid, 32) ==
        {:ok, name <> "-v1\n"}

  def enabled?(_), do: false

  defp driver(sub), do: Map.fetch!(Map.get(sub, :drivers, @drivers), sub.name)

  defp member(store, name),
    do: Map.merge(store, %{name: name, dir: Path.join(store.dir, name)})

  def request(store, drafts, expected, audit, origin) do
    names = Enum.map(drafts, & &1.name)

    with true <- valid?(names),
         false <- pending?(store),
         {:ok, plans} <- preflight(store, drafts),
         true <- fresh?(store, plans) do
      sha = digest(["profiles-v1" | Enum.map(plans, & &1.review)])

      cond do
        is_nil(expected) ->
          {:ok, preview(plans, sha)}

        sha != expected ->
          {:error, :stale_preview}

        Enum.any?(plans, &(&1.old == &1.new)) ->
          {:error, :denied}

        true ->
          action = if length(names) == 1, do: "profile.deploy", else: "profile.batch"

          ChangeAudit.run(audit, origin, action, Enum.join(names, "."), fn ->
            commit(store, audit, plans, names, sha)
          end)
      end
    else
      true -> {:error, :recovery_required}
      false -> {:error, :stale_preview}
      {:error, _} = err -> err
    end
  catch
    _, _ -> {:error, :unconfirmed}
  end

  defp valid?([name]), do: is_map_key(@drivers, name)
  defp valid?(names), do: ProfileGroups.batch?(names)

  defp preflight(store, drafts, mode \\ nil) do
    if length(drafts) == 1 or ServiceProfile.compatible_group?(drafts) do
      check_all(store, drafts, mode)
    else
      {:error, :invalid_parameters}
    end
  end

  defp static_enabled?(sub) do
    enabled?(sub) and (sub.name == "kea" or IPv6Live.static_allowed?(sub))
  end

  defp check_all(store, drafts, mode) do
    Enum.reduce_while(drafts, {:ok, []}, fn draft, {:ok, acc} ->
      sub = member(store, draft.name)
      adapter = driver(sub)

      with true <- static_enabled?(sub),
           {:ok, old, nil} <- journal(sub),
           true <- allowed_change?(sub, old, draft, mode),
           :ok <- PrivateFiles.temporary(sub.dir, draft.content, &sub.check.(draft.name, &1)),
           {:ok, context} when is_binary(context) <-
             adapter.preflight(sub, old, draft.content, draft.xml),
           true <- leases_safe?(sub, old, draft.content) do
        plan = %{
          sub: sub,
          adapter: adapter,
          xml: draft.xml,
          old: old,
          new: draft.content,
          context: context,
          review: digest([draft.sha256, digest(old), digest(context)])
        }

        {:cont, {:ok, acc ++ [plan]}}
      else
        {:error, _} = err -> {:halt, err}
        _ -> {:halt, {:error, :denied}}
      end
    end)
  end

  defp allowed_change?(%{name: "unbound"} = sub, old, draft, mode) do
    DNSPolicy.allowed?(old, draft.content, mode) and
      (is_nil(mode) or ProfileStore.reproducible?(sub, draft.xml, old))
  end

  defp allowed_change?(%{name: name} = sub, old, draft, mode) when name in ~w(kea kea6) do
    KeaReservations.allowed?(old, draft.content, mode, name) and
      (is_nil(mode) or ProfileStore.reproducible?(sub, draft.xml, old))
  end

  defp allowed_change?(_, _, _, mode), do: is_nil(mode)

  # Do not query the control socket until the driver has verified ownership.
  # Recheck after review, immediately before activation and at confirmation.
  defp leases_safe?(%{name: name} = sub, old, new) when old != "" and name in ~w(kea kea6) do
    case KeaReservations.delta(old, new, name) do
      %{add: [], remove: []} ->
        true

      changes ->
        fetch =
          Map.get(sub, :reservation_leases, fn ->
            if name == "kea6", do: LeaseView.addresses6(), else: LeaseView.read("kea")
          end)

        case fetch.() do
          {:ok, %{leases: leases, truncated: false}} ->
            KeaReservations.compatible?(changes, leases, name)

          _ ->
            false
        end
    end
  catch
    _, _ -> false
  end

  defp leases_safe?(_, _, _), do: true

  defp fresh?(store, [first | _] = plans) do
    store.read.() == {:ok, first.xml} and
      Enum.all?(plans, fn p ->
        static_enabled?(p.sub) and p.xml == first.xml and
          PrivateFiles.read(Path.join(p.sub.dir, "current.conf"), p.sub.uid, @max) ==
            {:ok, Map.get(p, :retained_draft, p.new)} and
          journal(p.sub) == {:ok, p.old, nil}
      end)
  end

  defp preview(plans, sha) do
    rows = Enum.map(plans, &%{service: &1.sub.name, previous: &1.old, content: &1.new})

    case rows do
      [only] -> Map.put(only, :sha256, sha)
      group -> %{profiles: group, sha256: sha}
    end
  end

  # Gateway trials hold this durable undo stack open until confirmation.
  @doc false
  def bundle_prepare(_, [], _, _), do: {:ok, []}

  def bundle_prepare(store, names, xml, candidate),
    do: prepare_group(store, names, xml, candidate, nil)

  @doc false
  def blocklist_prepare(store, xml, mode) do
    prepare_group(store, ["unbound"], xml, xml, mode)
  end

  @doc false
  def reservations_prepare(store, xml, name) when name in ~w(kea kea6) do
    prepare_group(store, [name], xml, xml, KeaReservations.group(name))
  end

  defp prepare_group(store, names, xml, candidate, mode) do
    with true <- valid?(names),
         :ok <- PrivateFiles.directory(store),
         {:ok, drafts} <- ProfileStore.candidates(store, names, xml),
         true <- ServiceProfile.compatible_group?(drafts),
         :ok <- compatible_candidate(store, names, drafts, xml, candidate),
         {:ok, plans} <- preflight(store, drafts, mode),
         true <- Enum.all?(plans, &(&1.new != &1.old)),
         true <- fresh?(store, plans) do
      {:ok, plans}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_parameters}
    end
  end

  # Removing the managed DNS include is distinct from deploying an empty
  # draft. Keep the saved candidate and its source intact for reactivation.
  @doc false
  def withdraw_unbound(store, xml) do
    sub = member(store, "unbound")
    adapter = driver(sub)

    with :ok <- PrivateFiles.directory(store),
         false <- pending?(store),
         {:ok, [draft]} <- ProfileStore.candidates(store, ["unbound"], xml),
         true <- static_enabled?(sub),
         {:ok, old, nil} when old != "" <- journal(sub),
         true <- DNSPolicy.allowed?(old, "", nil),
         true <- ProfileStore.reproducible?(sub, xml, old),
         {:ok, context} <- adapter.preflight(sub, old, "", xml),
         plan = %{
           sub: sub,
           adapter: adapter,
           xml: xml,
           old: old,
           new: "",
           retained_draft: draft.content,
           context: context,
           review: digest(["dns.reload", draft.sha256, digest(old), digest(context)])
         },
         true <- fresh?(store, [plan]) do
      {:ok, [plan]}
    else
      {:error, _} = err -> err
      _ -> {:error, :denied}
    end
  end

  @doc false
  def withdrawn?(store, refs, xml) do
    sub = member(store, "unbound")

    with {:ok, [%{"name" => "unbound", "old" => old, "new" => "", "withdraw" => true}]} <-
           stack_entries(store, refs),
         true <- static_enabled?(sub) and journal(sub) == {:ok, old, nil},
         true <- ProfileStore.reproducible?(sub, xml, old) do
      driver(sub).withdrawn?(sub, old, xml)
    else
      _ -> false
    end
  end

  # Service-only trials keep the exact XML. A network bundle must also
  # reproduce the same service files after its proposed edits.
  defp compatible_candidate(_, _, _, xml, xml), do: :ok

  defp compatible_candidate(store, names, drafts, _, candidate) do
    with {:ok, proposed} <- ProfileStore.candidates(store, names, candidate),
         true <- Enum.map(proposed, & &1.content) == Enum.map(drafts, & &1.content),
         true <- ServiceProfile.compatible_group?(proposed),
         do: :ok
  end

  @doc false
  def bundle_stage(_, [], _), do: :ok

  def bundle_stage(store, plans, valid) do
    with false <- pending?(store),
         :ok <- activate_all(store, plans, valid),
         true <- still_healthy?(plans) and fresh?(store, plans) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  # The boot-local journal contains only hashes. Never copy the raw private
  # profiles into history or infer permission from an unvalidated name.
  defp stack_entries(store, refs) do
    with {:ok, stack} <- load(store),
         entries = Enum.reverse(stack),
         true <- references(entries) == refs do
      {:ok, entries}
    else
      _ -> {:error, :storage}
    end
  end

  defp references(entries) do
    for e <- entries, do: [e["name"], digest(e["old"]), digest(e["new"])]
  end

  # With no XML rename, unlinking the persistent undo stack is the
  # service-only commit point. A crash between deployment.json writes
  # must leave the entire group reversible.
  @doc false
  def template_finalize(store, refs, valid) do
    with {:ok, entries} <- stack_entries(store, refs),
         plans =
           for(e <- entries, do: %{sub: member(store, e["name"]), old: e["old"], new: e["new"]}),
         true <- Enum.all?(plans, &static_enabled?(&1.sub)) and valid.(),
         :ok <- remember(plans),
         {:ok, ^entries} <- stack_entries(store, refs),
         true <-
           Enum.all?(plans, &(static_enabled?(&1.sub) and committed(&1.sub) == {:ok, &1.new})),
         true <- valid.() do
      finish(store)
    else
      _ -> {:error, :unconfirmed}
    end
  end

  @doc false
  def template_outcome(store, refs) do
    case load(store) do
      {:ok, []} ->
        with :ok <- PrivateFiles.sync(store.dir) do
          hashes =
            for [name, _, new] <- refs do
              # Missing records represent an initial empty deployment,
              # but cannot prove that a removal was published.
              allow_missing = new != digest("")
              {:ok, bytes, nil} = journal(member(store, name), allow_missing)
              digest(bytes)
            end

          cond do
            hashes == Enum.map(refs, &List.last/1) -> :published
            hashes == Enum.map(refs, &Enum.at(&1, 1)) -> :unpublished
            true -> :uncertain
          end
        else
          _ -> :uncertain
        end

      {:ok, stack} ->
        if references(Enum.reverse(stack)) == refs, do: :unpublished, else: :uncertain

      _ ->
        :uncertain
    end
  catch
    _, _ -> :uncertain
  end

  @doc false
  def bundle_check(store, refs, xml) do
    with {:ok, entries} <- stack_entries(store, refs) do
      Enum.all?(entries, fn %{"name" => name, "new" => new, "old" => old} ->
        sub = member(store, name)
        adapter = driver(sub)

        enabled?(sub) and journal(sub) == {:ok, old, nil} and
          PrivateFiles.read(Path.join(sub.dir, "current.conf"), sub.uid, @max) == {:ok, new} and
          match?({:ok, _}, adapter.preflight(sub, new, new, xml)) and
          leases_safe?(sub, old, new) and
          (adapter != UnboundLive or UnboundLive.blocks_active?(sub, old, new))
      end)
    else
      _ -> false
    end
  end

  @doc false
  def bundle_finalize(_, []), do: :ok

  def bundle_finalize(store, refs) do
    if File.lstat(Path.join(store.dir, @undo)) == {:error, :enoent} do
      # Already finalized before a lost acknowledgement.
      if Enum.all?(refs, fn [name, _, sha] ->
           case journal(member(store, name)) do
             {:ok, bytes, nil} -> digest(bytes) == sha
             _ -> false
           end
         end),
         do: PrivateFiles.sync(store.dir),
         else: {:error, :storage}
    else
      with {:ok, entries} <- stack_entries(store, refs),
           :ok <-
             Enum.reduce_while(entries, :ok, fn %{"name" => name, "old" => old, "new" => new},
                                                _ ->
               sub = member(store, name)

               with {:ok, active, nil} when active in [old, new] <- journal(sub),
                    :ok <- save(sub, new) do
                 {:cont, :ok}
               else
                 _ -> {:halt, {:error, :storage}}
               end
             end),
           do: finish(store)
    end
  end

  @doc false
  def bundle_undo(store, audit, refs, mode \\ :live) do
    if mode == :boot and pending?(store), do: settle(store)

    with {:ok, stack} <- load(store),
         true <- length(stack) <= length(refs),
         true <- references(Enum.reverse(stack)) == Enum.take(refs, length(stack)),
         :ok <- if(stack == [], do: :ok, else: compensate(store, audit, stack)) do
      if mode == :template and
           not Enum.all?(Enum.drop(refs, length(stack)), &untouched?(store, &1)),
         do: {:error, :unconfirmed},
         else: :ok
    else
      {:error, _} = err -> err
      _ -> {:error, :storage}
    end
  end

  # A crash may leave a prefix of the staged group. If a damaged undo
  # file silently omitted an active service, keep the recovery barrier.
  defp untouched?(store, [name, old, _]) do
    sub = member(store, name)

    with {:ok, bytes} <- committed(sub),
         true <- digest(bytes) == old do
      case driver(sub) do
        IPv6Live -> IPv6Live.matches?(sub, bytes)
        adapter -> adapter.observed(sub, bytes) == :ok
      end
    else
      _ -> false
    end
  catch
    _, _ -> false
  end

  defp commit(store, audit, plans, names, sha) do
    with :ok <- activate_all(store, plans),
         true <- still_healthy?(plans),
         true <- fresh?(store, plans),
         :ok <- remember(plans),
         :ok <- finish(store) do
      key = if length(names) == 1, do: %{service: hd(names)}, else: %{services: names}
      {:ok, Map.merge(key, %{sha256: sha, status: "running"})}
    else
      _ -> undo_failed(store, audit)
    end
  catch
    _, _ -> undo_failed(store, audit)
  end

  defp activate_all(store, plans, valid \\ fn -> true end) do
    Enum.reduce_while(plans, [], fn plan, stack ->
      entry = %{name: plan.sub.name, old: plan.old, new: plan.new}

      entry =
        if Map.has_key?(plan, :retained_draft), do: Map.put(entry, :withdraw, true), else: entry

      undo = [entry | stack]

      with true <- valid.() and dependencies_ready?(plan, plans),
           true <- leases_safe?(plan.sub, plan.old, plan.new),
           true <- valid.() and fresh?(store, plans),
           bytes when byte_size(bytes) <= @undo_limit <- JSON.encode!(undo),
           :ok <- PrivateFiles.replace(Path.join(store.dir, @undo), bytes),
           true <- valid.(),
           :ok <- plan.adapter.activate(plan.sub, plan.old, plan.new, plan.context) do
        {:cont, undo}
      else
        _ -> {:halt, :failed}
      end
    end)
    |> case do
      [_ | _] -> :ok
      :failed -> :failed
    end
  end

  # Advertising managed addresses before the DHCP and DNS checks pass
  # can leave clients depending on a failed deployment even after rollback.
  defp dependencies_ready?(%{sub: %{name: "radvd"}}, plans), do: still_healthy?(plans)
  defp dependencies_ready?(_, _), do: true

  # Each adapter checks its own postcondition. Recheck the earlier services
  # after the last activation too. A first Kea6 install changes its context
  # from "stopped" to "running", so verify its installed bytes and owner.
  defp still_healthy?(plans) do
    plans
    |> Enum.drop(-1)
    |> Enum.all?(fn
      %{adapter: IPv6Live} = p -> IPv6Live.observed(p.sub, p.new) == :ok
      p -> p.adapter.preflight(p.sub, p.new, p.new, p.xml) == {:ok, p.context}
    end)
  end

  defp remember(plans) do
    Enum.reduce_while(plans, :ok, fn p, :ok ->
      with {:ok, old, nil} when old == p.old <- journal(p.sub),
           :ok <- save(p.sub, p.new) do
        {:cont, :ok}
      else
        _ -> {:halt, :failed}
      end
    end)
  end

  defp finish(store) do
    with :ok <- File.rm(Path.join(store.dir, @undo)), do: PrivateFiles.sync(store.dir)
  end

  # Re-read the durable stack. If the final directory sync failed after
  # unlinking, the outcome is unknown and a blind second mutation is unsafe.
  defp undo_failed(store, audit) do
    with {:ok, [_ | _] = stack} <- load(store),
         :ok <- compensate(store, audit, stack) do
      {:error, :rolled_back}
    else
      _ -> {:error, :unconfirmed}
    end
  end

  defp compensate(store, audit, stack) do
    # Attempt every predecessor even if a later member has drifted. On
    # failure keep the entire stack. Drivers must tolerate already-undone work.
    results = Enum.map(stack, &rollback(store, audit, &1))
    if Enum.all?(results, &(&1 == :ok)), do: finish(store), else: {:error, :unconfirmed}
  end

  defp rollback(store, audit, %{"name" => name, "old" => old, "new" => new}) do
    sub = member(store, name)
    adapter = driver(sub)
    ChangeAudit.record(audit, :system, "profile.rollback", name, :started)

    outcome =
      try do
        with :ok <- PrivateFiles.directory(sub),
             {:ok, active, pending} when active in [old, new] and pending in [nil, new] <-
               journal(sub),
             :ok <- adapter.rollback(sub, old, new),
             :ok <- save(sub, old) do
          :ok
        else
          _ -> :unknown
        end
      catch
        _, _ -> :unknown
      end

    ChangeAudit.record(audit, :system, "profile.rollback", name, outcome)
    outcome
  end

  def recover(%{live: _} = store, audit) do
    with :ok <- PrivateFiles.directory(store),
         {:ok, entries} <- load(store) do
      if entries != [] do
        settle(store)
        compensate(store, audit, entries)
      else
        recover_legacy(store, audit)
      end
    end
  end

  def recover(_, _), do: :ok

  # 0.10 stored the pending Dnsmasq fragment next to its predecessor.
  defp recover_legacy(store, audit) do
    sub = member(store, "dnsmasq")

    with :ok <- PrivateFiles.directory(sub),
         {:ok, old, pending} <- journal(sub) do
      if pending do
        settle(store)
        rollback(store, audit, %{"name" => "dnsmasq", "old" => old, "new" => pending})
      else
        :ok
      end
    end
  end

  defp settle(store) do
    if settle = store.live[:settle], do: settle.()
  end

  def pending?(%{live: _} = store) do
    File.lstat(Path.join(store.dir, @undo)) != {:error, :enoent} or
      not match?({:ok, _, nil}, journal(member(store, "dnsmasq")))
  end

  def pending?(_), do: false

  defp load(store) do
    case PrivateFiles.read(Path.join(store.dir, @undo), store.uid, @undo_limit) do
      :missing ->
        {:ok, []}

      {:ok, data} ->
        entries = JSON.decode!(data)
        true = is_list(entries) and length(entries) in 1..3

        names =
          for %{"name" => name, "old" => old, "new" => new} = row <- entries,
              is_binary(old) and byte_size(old) <= @max and is_binary(new) and old != new,
              (map_size(row) == 3 and byte_size(new) in 1..@max) or
                (length(entries) == 1 and name == "unbound" and new == "" and
                   map_size(row) == 4 and row["withdraw"] == true),
              do: name

        true =
          length(names) == length(entries) and ProfileGroups.recoverable?(Enum.reverse(names))

        {:ok, entries}

      _ ->
        {:error, :storage}
    end
  rescue
    _ -> {:error, :storage}
  end

  # A downstream PD pool belongs to Kea6 even before it has issued a
  # lease or the kernel contains any routes. Check the actual upstream LAN
  # /64 on every admission. A saved but undeployed draft reserves nothing.
  @doc false
  def available_prefix?(nil, _, _), do: true

  def available_prefix?(store, xml, address) do
    sub = member(store, "kea6")

    with true <- private_or_missing?(store) and private_or_missing?(sub),
         false <- pending?(store),
         {:ok, bytes} <- committed(sub),
         true <- bytes == "" or ProfileStore.reproducible?(sub, xml, bytes),
         true <- IPv6Live.matches?(sub, bytes) do
      disjoint?(pool(bytes), address)
    else
      _ -> false
    end
  rescue
    _ -> false
  end

  # Conversely, never admit a Kea6 pool over an installed or in-flight
  # WAN prefix. During renumbering both the old and new /64 are reserved.
  @doc false
  def pool_clear?(%{name: "kea6", wan_journal: path, uid: uid}, bytes) do
    case pool(bytes) do
      nil ->
        true

      range ->
        with true <- private_or_missing?(%{dir: Path.dirname(path), uid: uid}),
             {:ok, entries} <- WanAddress.entries(%{file: path, uid: uid}) do
          Enum.all?(entries, &disjoint?(range, &1["address"]))
        else
          _ -> false
        end
    end
  rescue
    _ -> false
  end

  def pool_clear?(_, _), do: true

  defp private_or_missing?(store) do
    File.lstat(store.dir) == {:error, :enoent} or PrivateFiles.directory(store) == :ok
  end

  defp pool(""), do: nil

  defp pool(bytes) do
    %{"Dhcp6" => %{"subnet6" => [%{"pd-pools" => pools}]}} = JSON.decode!(bytes)

    case pools do
      [] ->
        nil

      [%{"prefix" => ip, "prefix-len" => width}] ->
        {base, _, base, _} = IPv6.network(ip <> "/" <> Integer.to_string(width))
    end
  end

  defp disjoint?(nil, _), do: true
  defp disjoint?(pool, address), do: not IPv6.overlap?(pool, IPv6.network(address <> "/64"))

  @doc false
  def compatible_dhcp?(store, xml) do
    Enum.all?(~w(dnsmasq kea kea6 radvd), fn name ->
      sub = member(store, name)

      case journal(sub) do
        {:ok, "", nil} -> true
        {:ok, active, nil} -> ProfileStore.reproducible?(sub, xml, active)
        _ -> false
      end
    end)
  rescue
    _ -> false
  end

  # Compare only deployed profiles. A saved draft is not live intent.
  @doc false
  def observed(nil), do: []

  def observed(store) do
    for name <- ~w(unbound dnsmasq kea kea6 radvd),
        sub = member(store, name),
        observed = observe(sub),
        observed != :absent,
        do: {name, observed}
  end

  defp observe(sub) do
    case journal(sub) do
      {:ok, "", nil} -> :absent
      {:ok, bytes, nil} -> driver(sub).observed(sub, bytes)
      _ -> :unknown
    end
  catch
    _, _ -> :unknown
  end

  defp save(sub, active) do
    PrivateFiles.replace(
      Path.join(sub.dir, "deployment.json"),
      JSON.encode!(%{active: active, pending: nil})
    )
  end

  @doc false
  def committed(sub) do
    case journal(sub) do
      {:ok, bytes, nil} -> {:ok, bytes}
      _ -> {:error, :storage}
    end
  end

  defp journal(sub, allow_missing \\ true) do
    case PrivateFiles.read(Path.join(sub.dir, "deployment.json"), sub.uid, 4 * @max) do
      :missing when allow_missing ->
        {:ok, "", nil}

      {:ok, data} ->
        %{"active" => active, "pending" => pending} = JSON.decode!(data)
        true = is_binary(active) and byte_size(active) <= @max
        true = is_nil(pending) or (is_binary(pending) and byte_size(pending) in 1..@max)
        {:ok, active, pending}

      _ ->
        {:error, :storage}
    end
  rescue
    _ -> {:error, :storage}
  end
end
