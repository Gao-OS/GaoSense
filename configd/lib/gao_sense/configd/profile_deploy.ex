defmodule GaoSense.Configd.ProfileDeploy do
  @moduledoc """
  Opt-in DHCPv4 deployment. Own one Dnsmasq fragment and never regenerate the
  OPNsense parent. Journal the predecessor before a rename. Only commit after
  seeing a new process listening for DHCP. On interruption restore the previous
  fragment, without overwriting changes from outside the watchdog.
  """
  alias GaoSense.Configd.{ChangeAudit, PrivateFiles, Services}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]
  @name "gaosense.conf"
  @max 16_384
  @marker "dnsmasq-v1\n"

  def adapter do
    %{
      dir: "/usr/local/etc/dnsmasq.conf.d",
      parent: "/usr/local/etc/dnsmasq.conf",
      settle: fn -> Process.sleep(21_000) end,
      restart: &Services.restart_dnsmasq/0,
      health: &Services.dnsmasq_pid/0
    }
  end

  def enabled?(%{name: "dnsmasq", live: _} = sub),
    do: PrivateFiles.read(Path.join(sub.dir, "enable-live"), sub.uid, 32) == {:ok, @marker}

  def enabled?(_), do: false

  def request(sub, draft, expected, unchanged?) do
    with true <- enabled?(sub),
         {:ok, old, nil} <- journal(sub),
         {:ok, ^old} <- installed(sub),
         true <- is_nil(expected) or old != draft.content,
         {:ok, base} <- parent(sub, draft.content),
         sha = digest(draft.sha256 <> digest(old) <> digest(base)),
         :ok <- reviewed(sha, expected),
         {:ok, pid} <- sub.live.health.(),
         :ok <- check_combined(sub, base, draft.content),
         true <- unchanged?.() and ready?(sub, old, base, draft.content) do
      if is_nil(expected) do
        {:ok, %{service: "dnsmasq", previous: old, content: draft.content, sha256: sha}}
      else
        ChangeAudit.run(sub.audit, sub.origin, "profile.deploy", "dnsmasq", fn ->
          with :ok <- save(sub, old, draft.content) do
            activate(sub, old, base, draft.content, pid, sha, unchanged?)
          end
        end)
      end
    else
      {:error, _} = error -> error
      {:ok, _, pending} when is_binary(pending) -> {:error, :recovery_required}
      {:ok, _} -> {:error, :stale_preview}
      _ -> {:error, :denied}
    end
  end

  defp reviewed(sha, expected) when expected in [nil, sha], do: :ok
  defp reviewed(_, _), do: {:error, :stale_preview}

  defp ready?(sub, bytes, base, draft) do
    enabled?(sub) and installed(sub) == {:ok, bytes} and parent(sub, draft) == {:ok, base}
  end

  defp activate(sub, old, base, bytes, pid, sha, unchanged?) do
    with true <- unchanged?.() and ready?(sub, old, base, bytes),
         :ok <- install(sub, old, bytes),
         :ok <- sub.check.("dnsmasq", sub.live.parent),
         true <- unchanged?.() and ready?(sub, bytes, base, bytes),
         :ok <- sub.live.restart.(),
         {:ok, next} when next != pid <- sub.live.health.(),
         true <- unchanged?.() and ready?(sub, bytes, base, bytes),
         :ok <- save(sub, bytes, nil) do
      {:ok, %{service: "dnsmasq", status: "running", sha256: sha}}
    else
      _ -> rollback(sub, old, bytes)
    end
  catch
    _, _ -> rollback(sub, old, bytes)
  end

  # The sync of a commit rename may fail after publication. Do not attempt
  # another mutation if a committed record is already visible.
  defp rollback(sub, old, bytes) do
    case journal(sub) do
      {:ok, ^old, ^bytes} ->
        if compensate(sub, old, bytes) == :ok,
          do: {:error, :rolled_back},
          else: {:error, :unconfirmed}

      _ ->
        {:error, :unconfirmed}
    end
  end

  defp compensate(sub, old, bytes) do
    ChangeAudit.record(sub.audit, :system, "profile.rollback", "dnsmasq", :started)

    result =
      with {:ok, found} when found in [old, bytes] <- installed(sub),
           :ok <- install(sub, found, old),
           :ok <- sub.check.("dnsmasq", sub.live.parent),
           :ok <- sub.live.restart.(),
           {:ok, _} <- sub.live.health.(),
           {:ok, ^old} <- installed(sub),
           :ok <- save(sub, old, nil) do
        :ok
      else
        _ -> :unknown
      end

    ChangeAudit.record(sub.audit, :system, "profile.rollback", "dnsmasq", result)
    result
  catch
    _, _ -> :unknown
  end

  def recover(%{live: _} = store, audit) do
    sub = Map.merge(store, %{dir: Path.join(store.dir, "dnsmasq"), audit: audit, name: "dnsmasq"})

    with :ok <- PrivateFiles.directory(store),
         :ok <- PrivateFiles.directory(sub),
         {:ok, old, pending} <- journal(sub) do
      if pending do
        # Allow an orphaned rc.d command to reach its 18s timeout and kill grace.
        if settle = sub.live[:settle], do: settle.()
        compensate(sub, old, pending)
      else
        :ok
      end
    end
  end

  def recover(_, _), do: :ok

  def pending?(%{live: _} = store) do
    case journal(%{store | dir: Path.join(store.dir, "dnsmasq")}) do
      {:ok, _, nil} -> false
      _ -> true
    end
  end

  def pending?(_), do: false

  defp save(sub, old, pending) do
    PrivateFiles.replace(
      Path.join(sub.dir, "deployment.json"),
      JSON.encode!(%{active: old, pending: pending})
    )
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

  # Reject foreign fragments and symlinks. Scope the preflight to the stock
  # parent with a single known include directive, in the exact load order.
  defp parent(sub, body) do
    %{live: %{parent: path, dir: dir}, uid: uid} = sub

    with {:ok, %{type: :regular, size: n, links: 1, uid: ^uid, mode: m}} <- File.lstat(path),
         true <- band(m, 0o022) == 0 and n in 1..1_048_576,
         {:ok, base} when byte_size(base) == n <- File.read(path),
         true <- String.valid?(base),
         [directive] <-
           Regex.scan(~r/^[ \t]*conf-(?:file|dir|script)=.*$/m, base) |> List.flatten(),
         true <- directive == "conf-dir=#{dir},*.conf",
         [_, nic] <- Regex.run(~r/^dhcp-range=tag:([a-z0-9_.-]+),/m, body),
         true <- serves?(base, nic) do
      {:ok, base}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp serves?(base, nic) do
    interfaces = fn key ->
      for line <- String.split(base, "\n"),
          String.starts_with?(line, key),
          dev <- String.split(String.replace_prefix(line, key, ""), ","),
          do: dev
    end

    nic in interfaces.("interface=") and nic not in interfaces.("no-dhcp-interface=") and
      nic not in interfaces.("except-interface=")
  end

  defp check_combined(sub, base, content) do
    combined = String.replace(base, "conf-dir=#{sub.live.dir},*.conf", content)
    PrivateFiles.temporary(sub.dir, combined, &sub.check.("dnsmasq", &1))
  end

  defp installed(%{uid: uid, live: %{dir: dir}}) do
    with {:ok, %{type: :directory, uid: ^uid, mode: m}} when band(m, 0o022) == 0 <-
           File.lstat(dir),
         {:ok, entries} <- File.ls(dir),
         true <- Enum.all?(entries, &(&1 == @name or not String.ends_with?(&1, ".conf"))) do
      case PrivateFiles.read(Path.join(dir, @name), uid, @max) do
        :missing -> {:ok, ""}
        result -> result
      end
    else
      _ -> {:error, :storage}
    end
  end

  defp install(sub, old, bytes) do
    dir = sub.live.dir
    path = Path.join(dir, @name)

    with {:ok, ^old} <- installed(sub) do
      cond do
        old == bytes -> PrivateFiles.sync(dir)
        bytes == "" -> with :ok <- File.rm(path), do: PrivateFiles.sync(dir)
        true -> PrivateFiles.replace(path, bytes)
      end
    end
  end
end
