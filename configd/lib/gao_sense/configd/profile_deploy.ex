defmodule GaoSense.Configd.ProfileDeploy do
  @moduledoc """
  The gateway owns one deployment at a time. Preflight all members against
  the same XML and bind their order, live predecessors and service-specific
  context into a single review. Write an undo record before touching each
  daemon. Removal of the synced undo log commits the complete group.
  """
  alias GaoSense.Configd.{ChangeAudit, DnsmasqLive, KeaLive, PrivateFiles, Services, UnboundLive}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  @drivers %{
    "dnsmasq" => DnsmasqLive,
    "kea" => KeaLive,
    "unbound" => UnboundLive,
    "kea6" => GaoSense.Configd.IPv6Live,
    "radvd" => GaoSense.Configd.IPv6Live
  }
  @max 16_384
  @undo "transaction.json"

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
  defp valid?(["unbound", dhcp]), do: dhcp in ~w(dnsmasq kea)
  defp valid?(_), do: false

  defp preflight(store, drafts) do
    Enum.reduce_while(drafts, {:ok, []}, fn draft, {:ok, acc} ->
      sub = member(store, draft.name)
      adapter = driver(sub)

      with true <- enabled?(sub),
           {:ok, old, nil} <- journal(sub),
           :ok <- PrivateFiles.temporary(sub.dir, draft.content, &sub.check.(draft.name, &1)),
           {:ok, context} when is_binary(context) <-
             adapter.preflight(sub, old, draft.content, draft.xml) do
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

  defp fresh?(store, [first | _] = plans) do
    store.read.() == {:ok, first.xml} and
      Enum.all?(plans, fn p ->
        enabled?(p.sub) and p.xml == first.xml and
          PrivateFiles.read(Path.join(p.sub.dir, "current.conf"), p.sub.uid, @max) == {:ok, p.new} and
          journal(p.sub) == {:ok, p.old, nil}
      end)
  end

  defp preview(plans, sha) do
    rows = Enum.map(plans, &%{service: &1.sub.name, previous: &1.old, content: &1.new})

    case rows do
      [only] -> Map.put(only, :sha256, sha)
      pair -> %{profiles: pair, sha256: sha}
    end
  end

  # A gateway bundle holds this same durable undo stack open for the
  # duration of the trial. Only the XML commit can release it.
  @doc false
  def bundle_prepare(_, [], _, _), do: {:ok, []}

  def bundle_prepare(store, names, xml, candidate) do
    with true <- valid?(names),
         :ok <- PrivateFiles.directory(store),
         {:ok, drafts} <- GaoSense.Configd.ProfileStore.candidates(store, names, xml),
         # The same files must still render after the planned network edits.
         {:ok, _} <- GaoSense.Configd.ProfileStore.candidates(store, names, candidate),
         {:ok, plans} <- preflight(store, drafts),
         true <- Enum.all?(plans, &(&1.new != &1.old)),
         true <- fresh?(store, plans) do
      {:ok, plans}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_parameters}
    end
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
         true <-
           Enum.map(entries, fn e ->
             [e["name"], digest(e["old"]), digest(e["new"])]
           end) == refs do
      {:ok, entries}
    else
      _ -> {:error, :storage}
    end
  end

  @doc false
  def bundle_check(store, refs, xml) do
    with {:ok, entries} <- stack_entries(store, refs) do
      Enum.all?(entries, fn %{"name" => name, "new" => new, "old" => old} ->
        sub = member(store, name)
        adapter = driver(sub)

        enabled?(sub) and journal(sub) == {:ok, old, nil} and
          PrivateFiles.read(Path.join(sub.dir, "current.conf"), sub.uid, @max) == {:ok, new} and
          match?({:ok, _}, adapter.preflight(sub, new, new, xml))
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
  def bundle_undo(store, audit, refs) do
    with {:ok, stack} <- load(store),
         true <- length(stack) <= length(refs),
         {:ok, _} <- stack_entries(store, Enum.take(refs, length(stack))) do
      if stack == [], do: :ok, else: compensate(store, audit, stack)
    else
      _ -> {:error, :storage}
    end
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
      undo = [entry | stack]

      with true <- valid.() and fresh?(store, plans),
           :ok <- PrivateFiles.replace(Path.join(store.dir, @undo), JSON.encode!(undo)),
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

  # Each adapter checks its own postcondition. Recheck the DNS result
  # after the potentially slow DHCP restart before committing the pair.
  defp still_healthy?([dns, _dhcp]) do
    dns.adapter.preflight(dns.sub, dns.new, dns.new, dns.xml) == {:ok, dns.context}
  end

  defp still_healthy?([_]), do: true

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
    case PrivateFiles.read(Path.join(store.dir, @undo), store.uid, 12 * @max) do
      :missing ->
        {:ok, []}

      {:ok, data} ->
        entries = JSON.decode!(data)
        true = is_list(entries) and length(entries) in 1..2

        names =
          for %{"name" => name, "old" => old, "new" => new} = row <- entries,
              map_size(row) == 3 and is_binary(old) and byte_size(old) <= @max and
                is_binary(new) and byte_size(new) in 1..@max and old != new,
              do: name

        true = length(names) == length(entries) and valid?(Enum.reverse(names))
        {:ok, entries}

      _ ->
        {:error, :storage}
    end
  rescue
    _ -> {:error, :storage}
  end

  @doc false
  def compatible_dhcp?(store, xml) do
    Enum.all?(~w(dnsmasq kea kea6 radvd), fn name ->
      sub = member(store, name)

      case journal(sub) do
        {:ok, "", nil} -> true
        {:ok, active, nil} -> GaoSense.Configd.ProfileStore.reproducible?(sub, xml, active)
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

  defp journal(sub) do
    case PrivateFiles.read(Path.join(sub.dir, "deployment.json"), sub.uid, 4 * @max) do
      :missing ->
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
