defmodule GaoSense.Configd.DnsmasqLive do
  @moduledoc """
  Validate the complete OPNsense parent with one managed include.
  A deployment requires a fresh listener, even when rc.d reports success.
  """
  alias GaoSense.Configd.{LiveCommand, NetworkAdapter.Probe, PrivateFiles}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]
  @name "gaosense.conf"
  @max 16_384

  def preflight(sub, old, bytes, _xml) do
    with true <- exclusive?(sub),
         {:ok, ^old} <- installed(sub),
         {:ok, base} <- parent(sub, bytes),
         {:ok, pid} <- sub.live.health.(),
         :ok <- dhcp6(sub, old, bytes, pid, :prepare),
         :ok <- check_combined(sub, base, bytes),
         {:ok, ^old} <- installed(sub) do
      {:ok, digest(base)}
    else
      {:error, _} = error -> error
      _ -> {:error, :stale_preview}
    end
  end

  def activate(sub, old, bytes, context) do
    with true <- exclusive?(sub),
         {:ok, pid} <- sub.live.health.(),
         {:ok, base} <- parent(sub, bytes),
         true <- digest(base) == context,
         :ok <- dhcp6(sub, old, bytes, pid, :prepare),
         :ok <- install(sub, old, bytes),
         :ok <- sub.check.("dnsmasq", sub.live.parent),
         {:ok, ^bytes} <- installed(sub),
         {:ok, ^base} <- parent(sub, bytes),
         :ok <- sub.live.restart.(),
         {:ok, next} when next != pid <- sub.live.health.(),
         :ok <- dhcp6(sub, bytes, old, next, :active),
         {:ok, ^bytes} <- installed(sub),
         {:ok, ^base} <- parent(sub, bytes) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  def rollback(sub, old, bytes) do
    with true <- exclusive?(sub),
         {:ok, found} when found in [old, bytes] <- installed(sub),
         :ok <- install(sub, found, old),
         :ok <- sub.check.("dnsmasq", sub.live.parent),
         :ok <- sub.live.restart.(),
         {:ok, pid} <- sub.live.health.(),
         :ok <- dhcp6(sub, old, bytes, pid, :active),
         {:ok, ^old} <- installed(sub) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  # Never rely on the IPv4 listener alone. Port 547 must be idle on
  # first enable and after removal, and owned by the same PID otherwise.
  defp dhcp6(sub, current, other, pid, step) do
    if dual?(current) or dual?(other) do
      run = Map.get(sub.live, :run, &LiveCommand.run/1)
      desired = if step == :prepare, do: other, else: current

      with {:ok, ""} <- run.(:kea6_process),
           {:ok, sockets} <- run.(:dhcp6_listeners),
           true <- own_sockets?(sockets, pid, dual?(current)),
           true <- assigned?(run, desired) do
        :ok
      else
        _ -> {:error, :unavailable}
      end
    else
      :ok
    end
  end

  defp dual?(body), do: String.contains?(body, ",set:gaosense6,")

  defp own_sockets?(data, pid, enabled) do
    case String.split(data, "\n", trim: true) do
      ["USER " <> _ | rows] ->
        enabled == not Enum.empty?(rows) and
          Enum.all?(rows, fn row ->
            case String.split(row) do
              [_, "dnsmasq", ^pid, _, "udp6", addr | _] -> String.ends_with?(addr, ":547")
              _ -> false
            end
          end)

      _ ->
        false
    end
  end

  defp assigned?(run, body) do
    if dual?(body) do
      with [_, dev, addr] <-
             Regex.run(~r/^# gaosense-dhcp6 ([a-z0-9_.-]+) ([0-9a-f:]+)\/64$/m, body),
           {:ok, all} <- Probe.interfaces(fn _, _ -> run.(:dhcp6_interfaces) end),
           %{flags: flags, lines: lines} when band(flags, 1) == 1 <- all[dev] do
        Enum.any?(lines, fn line ->
          case String.split(line) do
            ["inet6", ^addr, "prefixlen", "64" | flags] ->
              not Enum.any?(flags, &(&1 in ~w(tentative duplicated detached deprecated)))

            _ ->
              false
          end
        end)
      else
        _ -> false
      end
    else
      true
    end
  end

  # Kea may listen through BPF without exposing a UDP socket.
  defp exclusive?(sub) do
    root = Path.dirname(sub.dir)

    Enum.all?(~w(kea kea6 radvd), fn name ->
      File.lstat(Path.join([root, name, "active.conf"])) == {:error, :enoent}
    end)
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
         true <- serves?(base, nic),
         false <-
           dual?(body) and Regex.match?(~r/^[ \t]*(?:enable-ra\b|no-dhcpv6-interface=)/m, base) do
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

  @doc false
  def observed(sub, bytes) do
    case installed(sub) do
      {:ok, ^bytes} -> :ok
      {:ok, _} -> :drift
      _ -> :unknown
    end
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
