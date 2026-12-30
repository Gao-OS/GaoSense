defmodule GaoSense.Configd.PDControl do
  @moduledoc """
  Operator-approved downstream route reconciliation. The Web client can
  select a refresh or withdrawal, never supply a prefix, gateway or lease.
  """
  alias GaoSense.Configd.{ChangeAudit, DelegatedPrefixes, DelegatedRoutes, PrivateFiles}

  @ttl 60_000

  def overview(s, available) do
    ticket = Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)
    status = s.pd_status

    {review, routes, leases} =
      with true <- available,
           {:ok, snapshot, {_, current}, desired} <- snapshot(s) do
        {{ticket, now() + @ttl, snapshot}, current, desired}
      else
        _ -> {nil, Map.get(status, :routes, []), []}
      end

    view = %{
      status: status.status,
      checked_at: status[:checked_at],
      changes: status[:changes],
      controls: not is_nil(review),
      routes: routes,
      leases: leases,
      sha256: ticket
    }

    {:reply, {:ok, view}, %{s | pd_review: review}}
  end

  def apply_review(s, verb, ticket, available, record_result) do
    next = %{s | pd_review: nil}

    with true <- available,
         {^ticket, deadline, previous} <- s.pd_review,
         true <- now() < deadline do
      execute(next, verb, previous, deadline, record_result)
    else
      _ -> {:reply, {:error, :stale_preview}, next}
    end
  end

  defp execute(s, verb, previous, deadline, record_result) do
    action = "pd." <> verb
    operation = if verb == "drain", do: :drain, else: :refresh

    with :ok <- ChangeAudit.record(s.audit, :web, action, "kea6", :started) do
      {result, next} =
        with {:ok, ^previous, reviewed, desired} <- snapshot(s),
             true <- now() < deadline do
          {grant, source, _} = previous

          approved? = fn ->
            DelegatedPrefixes.current?(s.pd, source) and grant(s.pd) == {:ok, grant} and
              now() < deadline
          end

          store = Map.merge(s.pd, %{reviewed: reviewed, approved?: approved?})
          {mode, wanted} = if operation == :drain, do: {:paused, []}, else: {:enabled, desired}

          reply =
            with {:ok, result} <- DelegatedRoutes.sync(store, wanted),
                 do: {:ok, Map.put(result, :status, mode)}

          if reply == {:error, :stale_preview},
            do: {reply, s},
            else: record_result.(s, operation, reply)
        else
          _ -> {{:error, :stale_preview}, s}
        end

      # The reconciler can complete some mutations before it detects a
      # conflict. A failed revalidation never reaches the kernel.
      outcome =
        case result do
          {:ok, _} -> :ok
          {:error, :stale_preview} -> :failed
          _ -> :unknown
        end

      case ChangeAudit.record(s.audit, :web, action, "kea6", outcome) do
        :ok when outcome == :ok -> overview(next, false)
        :ok -> {:reply, result, next}
        _ -> {:reply, {:error, :unconfirmed}, next}
      end
    else
      error -> {:reply, error, s}
    end
  end

  defp snapshot(%{pd: pd, audit: audit} = s) when is_map(pd) and not is_nil(audit) do
    with {:ok, grant} <- grant(pd),
         {:ok, :enabled, desired, source} <- DelegatedPrefixes.preview(pd),
         {saved, current} <- DelegatedRoutes.snapshot(pd),
         {:ok, ^grant} <- grant(pd) do
      state = {s.record.revision, s.pd_status.status, s.pd_paused, saved, current, desired}
      hash = :crypto.hash(:sha256, :erlang.term_to_binary(state, [:deterministic]))
      {:ok, {grant, source, hash}, {saved, current}, desired}
    else
      _ -> :denied
    end
  catch
    _, _ -> :denied
  end

  defp snapshot(_), do: :denied

  defp grant(%{file: journal, uid: uid}) do
    dir = Path.dirname(journal)
    path = Path.join(dir, "enable-pd-web")

    with {:ok, %{type: :directory, uid: ^uid, mode: mode}} <- File.lstat(dir),
         0o700 <- Bitwise.band(mode, 0o7777),
         {:ok, "pd-web-v1\n"} <- PrivateFiles.read(path, uid, 32),
         {:ok, %{inode: id, ctime: time}} <- File.lstat(path) do
      {:ok, {id, time}}
    else
      _ -> :denied
    end
  end

  defp now, do: System.monotonic_time(:millisecond)
end
