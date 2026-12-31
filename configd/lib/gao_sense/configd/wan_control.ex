defmodule GaoSense.Configd.WanControl do
  @moduledoc """
  Step-up WAN reviews. A single use, boot-local challenge binds the operator
  to a specific configuration, journal and lease. The client never receives
  a digest derived solely from private settings.
  """
  alias GaoSense.Configd.{
    Actions,
    ChangeAudit,
    Import,
    NetworkConfig,
    PrivateFiles,
    WanDHCP6,
    WanPrefix
  }

  @ttl 60_000

  def overview(s, available) do
    {config, services} = config(s.wan)
    status = s.wan_status

    view = %{
      status: status.status,
      checked_at: status[:checked_at],
      renew_at: status[:renew_at],
      expires: status[:expires],
      services: services or status[:services] == true,
      lans: lans(s),
      deprecated: Map.get(status, :deprecated, [])
    }

    view = Map.merge(view, Map.take(status, [:upstream]))

    view =
      case GaoSense.Configd.Uplink.status(s[:uplink]) do
        %{status: :disabled} -> view
        result -> Map.put(view, :routing, result)
      end

    ticket = Base.encode16(:crypto.strong_rand_bytes(32), case: :lower)

    review =
      with true <- available and is_binary(config),
           {:ok, snapshot} <- snapshot(s, config) do
        {ticket, now() + @ttl, snapshot}
      else
        _ -> nil
      end

    reply = Map.merge(view, %{controls: not is_nil(review), sha256: ticket})
    {:reply, {:ok, reply}, %{s | wan_review: review}}
  end

  def apply_review(s, verb, ticket, available, run) do
    # Consume on every attempt, including failed revalidation or audit.
    next = %{s | wan_review: nil}

    with true <- available,
         {^ticket, deadline, previous} <- s.wan_review,
         {config, _} when is_binary(config) <- config(s.wan),
         {:ok, ^previous} <- snapshot(s, config),
         true <- now() < deadline do
      execute(next, verb, config, previous, run)
    else
      _ -> {:reply, {:error, :stale_preview}, next}
    end
  end

  defp execute(s, verb, config, {authority, xml_hash, _} = previous, run) do
    action = "wan." <> verb
    check = fn xml -> digest(xml) == xml_hash and authority(s) == {:ok, authority} end
    operation = if verb == "drain", do: :drain, else: :refresh

    with :ok <- ChangeAudit.record(s.audit, :web, action, "wan", :started) do
      {result, next} =
        if snapshot(s, config) == {:ok, previous},
          do: run.(s, operation, check),
          else: {{:error, :stale_preview}, s}

      outcome =
        case result do
          {:ok, _} -> :ok
          {:error, reason} when reason in [:unconfirmed, :recovery_required] -> :unknown
          _ -> :failed
        end

      case ChangeAudit.record(s.audit, :web, action, "wan", outcome) do
        :ok when outcome == :ok -> overview(next, true)
        :ok -> {:reply, result, next}
        _ -> {:reply, {:error, :unconfirmed}, next}
      end
    else
      error -> {:reply, error, s}
    end
  end

  defp now, do: System.monotonic_time(:millisecond)

  defp config(nil), do: {nil, false}

  defp config(wan) do
    with {:ok, bytes} <- WanPrefix.read(wan),
         {:ok, cfg} <- WanDHCP6.config(bytes) do
      {bytes, cfg.services}
    else
      _ -> {nil, false}
    end
  end

  defp lans(%{wan_status: %{lans: rows}}), do: rows

  defp lans(%{wan_status: %{status: :bound} = status, wan_lease: lease}) do
    # Original single-port reports omit the preferred deadline.

    [
      %{
        device: status.device,
        address: status.address,
        kernel_expires: status.kernel_expires,
        preferred_until: lease.installed_preferred
      }
    ]
  end

  defp lans(_), do: []

  defp snapshot(s, config) do
    with {:ok, authority} <- authority(s),
         {:ok, ^config} <- WanPrefix.read(s.wan),
         {:ok, defs} <- Import.inventory(s.directory),
         :local <- Actions.mode("interface.newipv6", defs["interface.newipv6"]),
         {:ok, xml} <- NetworkConfig.snapshot(s.source) do
      wan = s.wan
      service_file = Path.join(Path.dirname(wan.file), "wan-services.json")
      rows = PrivateFiles.read(wan.file, wan.uid, 4096)
      services = PrivateFiles.read(service_file, wan.uid, 16_384)
      true = rows != {:error, :storage} and services != {:error, :storage}
      # A timer check which did not change the lease is harmless.
      state =
        {s.record.revision, s.wan_paused, s.wan_lease, Map.delete(s.wan_status, :checked_at)}

      {:ok, {authority, digest(xml), digest({state, config, defs, rows, services})}}
    else
      _ -> :denied
    end
  catch
    _, _ -> :denied
  end

  defp authority(%{wan: %{uid: uid} = wan, audit: audit}) when not is_nil(audit) do
    dir = Path.dirname(wan.file)
    path = Path.join(dir, "enable-wan-web")

    with {:ok, %{type: :directory, uid: ^uid, mode: mode}} <- File.lstat(dir),
         0o700 <- Bitwise.band(mode, 0o7777),
         {:ok, "wan-web-v1\n"} <- PrivateFiles.read(path, uid, 32),
         {:ok, %{inode: id, ctime: time}} <- File.lstat(path),
         {:ok, data} <- WanPrefix.read(wan) do
      {:ok, digest({id, time, data})}
    else
      _ -> :denied
    end
  end

  defp authority(_), do: :denied
  defp digest(term), do: :crypto.hash(:sha256, :erlang.term_to_binary(term, [:deterministic]))
end
