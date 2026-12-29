defmodule GaoSense.Configd.KeaLive do
  @moduledoc """
  Private, single-subnet Kea DHCPv4 instance. Refuse a second DHCP server
  and never edit the OPNsense-owned keactrl or kea-dhcp4 configuration.
  Only the separately supervised process is eligible for termination.
  """
  alias GaoSense.Configd.{Config, LeaseView, LiveCommand, NetworkConfig, PrivateFiles}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]

  @root "/usr/local/etc/gaosense-services"
  @hook "/usr/local/lib/kea/hooks/libdhcp_lease_cmds.so"
  @socket "/var/run/kea/kea4-ctrl-socket"
  @pid "/var/run/gaosense-kea-child.pid"
  @rc "/usr/local/etc/rc.d/gaosense_kea"
  @exe "/usr/local/sbin/kea-dhcp4"

  defp adapter(sub) do
    Map.get(sub, :kea, %{
      run: &LiveCommand.run/1,
      owner: &owner/0,
      health: &health/0,
      authorize: &authorize/1,
      idle: fn -> File.lstat(@socket) == {:error, :enoent} end
    })
  end

  def inactive? do
    File.lstat(Path.join(@root, "kea/active.conf")) == {:error, :enoent} and
      File.lstat(@pid) == {:error, :enoent}
  end

  def runtime(""), do: ""

  def runtime(bytes) do
    %{"Dhcp4" => dhcp} = JSON.decode!(bytes)

    server =
      dhcp
      |> put_in(["lease-database", "name"], "/var/db/kea/gaosense-leases4.csv")
      |> put_in(["interfaces-config", "service-sockets-require-all"], true)
      |> Map.put("control-socket", %{"socket-type" => "unix", "socket-name" => @socket})
      |> Map.put("hooks-libraries", [%{"library" => @hook}])

    JSON.encode!(%{"Dhcp4" => server}) <> "\n"
  end

  # Automatic startup can only consume the last committed bytes. A pending
  # write is undone by the watchdog, never adopted as the new baseline.
  def boot_safe? do
    sub = %{dir: Path.join(@root, "kea"), uid: 0}

    with :ok <- PrivateFiles.directory(%{dir: @root, uid: 0}),
         :ok <- PrivateFiles.directory(sub),
         {:error, :enoent} <- File.lstat(Path.join(@root, "transaction.json")),
         {:ok, bytes} <- PrivateFiles.read(Path.join(sub.dir, "deployment.json"), 0, 65_536),
         %{"active" => old, "pending" => nil} when byte_size(old) > 0 <- JSON.decode!(bytes),
         {:ok, xml} <- NetworkConfig.read_only(),
         :ok <- exclusive(xml),
         {:ok, _} <- authorize(old),
         {:ok, actual} <- installed(sub) do
      actual == runtime(old)
    else
      _ -> false
    end
  catch
    _, _ -> false
  end

  def preflight(sub, old, new, xml) do
    env = adapter(sub)
    previous = runtime(old)
    candidate = runtime(new)

    with :ok <- exclusive(xml),
         {:ok, fingerprint} <- env.authorize.(old),
         {:ok, ^previous} <- installed(sub),
         :ok <- ready(env, previous),
         :ok <- PrivateFiles.temporary(sub.dir, candidate, &sub.check.("kea", &1)) do
      {:ok, digest([xml, 0, fingerprint, 0, previous, 0, candidate])}
    else
      {:error, _} = error -> error
      _ -> {:error, :stale_preview}
    end
  end

  def activate(sub, old, new, context) do
    env = adapter(sub)
    previous = runtime(old)
    candidate = runtime(new)

    with {:ok, xml} <- sub.read.(),
         :ok <- exclusive(xml),
         {:ok, fingerprint} <- env.authorize.(old),
         ^context <- digest([xml, 0, fingerprint, 0, previous, 0, candidate]),
         {:ok, ^previous} <- installed(sub),
         :ok <- ready(env, previous),
         :ok <- change(sub, env, previous, candidate) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  def rollback(sub, old, new) do
    env = adapter(sub)
    previous = runtime(old)
    candidate = runtime(new)

    with {:ok, found} when found in [previous, candidate] <- installed(sub) do
      if found == previous and ready(env, previous) == :ok do
        :ok
      else
        change(sub, env, found, previous)
      end
    else
      _ -> {:error, :unconfirmed}
    end
  end

  defp change(sub, env, before, desired) do
    path = Path.join(sub.dir, "active.conf")

    with :ok <- stop_owned(env),
         {:ok, ^before} <- installed(sub),
         :ok <- switch(path, before, desired),
         {:ok, ^desired} <- installed(sub),
         :ok <- start(env, desired),
         :ok <- LiveCommand.wait(fn -> ready(env, desired) end, 12_000),
         {:ok, ^desired} <- installed(sub) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  @doc false
  def observed(sub, bytes) do
    expected = runtime(bytes)

    case installed(sub) do
      {:ok, ^expected} -> :ok
      {:ok, _} -> :drift
      _ -> :unknown
    end
  end

  defp installed(sub) do
    case PrivateFiles.read(Path.join(sub.dir, "active.conf"), sub.uid, 32_768) do
      :missing -> {:ok, ""}
      result -> result
    end
  end

  defp switch(_, same, same), do: :ok

  defp switch(path, _, "") do
    with :ok <- File.rm(path), do: PrivateFiles.sync(Path.dirname(path))
  end

  defp switch(path, _, bytes), do: PrivateFiles.replace(path, bytes)

  defp start(_, ""), do: :ok

  defp start(env, _) do
    with {:ok, _} <- env.run.({:kea, "onestart"}), do: :ok
  end

  defp stop_owned(env) do
    case env.run.(:kea_process) do
      {:ok, ""} ->
        ready(env, "")

      {:ok, pid} ->
        with {:ok, ^pid} <- env.owner.(),
             {:ok, _} <- env.run.({:kea, "onestop"}),
             do: LiveCommand.wait(fn -> ready(env, "") end, 3_000)

      _ ->
        {:error, :unconfirmed}
    end
  end

  # Kea opens a raw BPF socket on FreeBSD and may also have a UDP fallback.
  # No other UDP/67 owner or second Kea process is allowed.
  defp ready(env, profile) do
    with {:ok, pid} <- env.run.(:kea_process),
         {:ok, text} <- env.run.(:dhcp),
         true <- unshared?(text, pid) do
      if profile == "" do
        if pid == "" and env.idle.(), do: :ok, else: {:error, :denied}
      else
        with {:ok, ^pid} <- env.owner.(),
             {:ok, _} <- env.run.({:kea, "onestatus"}),
             :ok <- env.health.() do
          :ok
        else
          _ -> {:error, :unavailable}
        end
      end
    else
      _ -> {:error, :denied}
    end
  end

  defp unshared?(text, pid) do
    Enum.all?(String.split(text, "\n", trim: true), fn row ->
      case String.split(row) do
        ["USER", "COMMAND" | _] ->
          true

        [_, _, owner, _, "udp4", endpoint | _] ->
          owner == pid and String.ends_with?(endpoint, ":67")

        _ ->
          false
      end
    end)
  end

  defp owner do
    with {:ok, %{type: :regular, links: 1, uid: 0, size: size}} when size in 1..32 <-
           File.lstat(@pid),
         {:ok, text} <- File.read(@pid),
         pid = String.trim(text),
         true <- Regex.match?(~r/\A[1-9][0-9]*\z/, pid) do
      {:ok, pid}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp health do
    case LeaseView.read("kea") do
      {:ok, _} -> :ok
      _ -> {:error, :unavailable}
    end
  end

  defp authorize(old) do
    op = if old == "", do: "kea.start", else: "kea.restart"

    with :ok <- LiveCommand.authorized(op) do
      identity =
        for file <- [@exe, @rc, resolve_hook!()] do
          {:ok, %{type: :regular, uid: 0, mode: m} = stat} = File.lstat(file)
          true = band(m, 0o022) == 0
          {stat.major_device, stat.inode, stat.mtime, stat.size}
        end

      {:ok, :erlang.term_to_binary(identity)}
    end
  rescue
    _ -> {:error, :unavailable}
  end

  @doc false
  def lease_hook do
    case File.lstat(@hook) do
      {:error, :enoent} ->
        nil

      _ ->
        target = resolve_hook!()
        {:ok, %{type: :regular, uid: 0, mode: mode}} = File.lstat(target)
        true = band(mode, 0o022) == 0
        @hook
    end
  end

  defp resolve_hook! do
    directory = Path.dirname(@hook)
    {:ok, %{type: :directory, uid: 0, mode: m}} = File.lstat(directory)
    true = band(m, 0o022) == 0

    case File.lstat(@hook) do
      {:ok, %{type: :regular}} ->
        @hook

      {:ok, %{type: :symlink, uid: 0}} ->
        {:ok, target} = File.read_link(@hook)
        true = Regex.match?(~r/\Alibdhcp_lease_cmds\.so(?:\.[0-9]+)+\z/, target)
        Path.join(directory, target)
    end
  end

  defp exclusive(xml) do
    with {:ok, tree} <- Config.parse(xml),
         true <- disabled?(tree, ~w(OPNsense Kea dhcp4 general enabled)),
         true <- disabled?(tree, ~w(dnsmasq enable)),
         true <- Enum.all?(Config.select(tree, ["dhcpd"]), &legacy_disabled?/1) do
      :ok
    else
      _ -> {:error, :denied}
    end
  end

  defp disabled?(tree, path) do
    case Config.select(tree, path) do
      [] -> true
      [node] -> String.trim(Config.text(node)) == "0"
      _ -> false
    end
  end

  defp legacy_disabled?(section) do
    for %Config{} = interface <- section.content, reduce: true do
      safe -> safe and disabled?(interface, ["enable"])
    end
  end
end
