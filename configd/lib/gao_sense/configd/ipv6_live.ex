defmodule GaoSense.Configd.IPv6Live do
  @moduledoc """
  Opt-in independent Kea DHCPv6 and Router Advertisement services.

  The watchdog writes the undo journal before invoking the adapter. A
  restart outside a transaction may use only the committed runtime bytes.
  The stock rc scripts, pidfiles and configuration files stay untouched.
  """
  alias GaoSense.Configd.{
    ChangeAudit,
    Config,
    KeaLive,
    LiveCommand,
    NetworkAdapter.Probe,
    PrivateFiles,
    ProfileDeploy,
    ProfileStore,
    ResolverRead,
    WanAddress
  }

  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]

  @root "/usr/local/etc/gaosense-services"
  @socket "/var/run/kea/kea6-ctrl-socket"
  @services ~w(kea6 radvd)
  @unavailable {:error, :unavailable}
  @denied {:error, :denied}

  defp adapter(sub) do
    Map.get(sub, :ipv6, %{
      run: &LiveCommand.run/1,
      owner: &owner/1,
      authorize: &authorize/2,
      health: &health/2,
      idle: &idle?/1,
      wait: &LiveCommand.wait/2
    })
  end

  def conflict?("kea", _), do: claimed?("kea6")
  def conflict?("radvd", _), do: claimed?("radvd")

  def conflict?("dnsmasq", op) when op in ~w(start restart reload),
    do: claimed?("kea6") or claimed?("radvd")

  def conflict?(_, _), do: false

  defp claimed?(name) do
    File.lstat(Path.join([@root, name, "active.conf"])) != {:error, :enoent} or
      File.lstat("/var/run/gaosense-gateway/wan-services.json") != {:error, :enoent} or
      File.lstat(pidfile(name)) != {:error, :enoent}
  end

  def runtime(_, ""), do: ""
  def runtime("radvd", bytes), do: bytes

  def runtime("kea6", bytes) do
    %{"Dhcp6" => server} = JSON.decode!(bytes)

    server =
      server
      |> put_in(["lease-database", "name"], "/var/db/kea/gaosense-leases6.csv")
      |> Map.put("control-socket", %{"socket-type" => "unix", "socket-name" => @socket})

    server =
      case KeaLive.lease_hook() do
        nil -> server
        hook -> Map.put(server, "hooks-libraries", [%{"library" => hook}])
      end

    JSON.encode!(%{"Dhcp6" => server}) <> "\n"
  end

  # The boot path and route manager independently verify the same committed
  # profile. No pending deployment, missing typed source or private drift.
  def boot_safe?(name) when name in @services, do: match?({:ok, _}, committed(name, :stopped))

  def active(name) when name in @services, do: committed(name, :running)

  defp committed(name, state), do: committed(ProfileStore.store(), name, state)

  @doc false
  def committed(store, name, state) when name in @services and state in [:stopped, :running] do
    sub = Map.merge(store, %{dir: Path.join(store.dir, name), name: name})
    env = adapter(sub)

    with true <- static_allowed?(store),
         :ok <- private?(store.dir, store.uid),
         :ok <- private?(sub.dir, sub.uid),
         {:error, :enoent} <- File.lstat(Path.join(store.dir, "transaction.json")),
         {:ok, bytes} when bytes != "" <- ProfileDeploy.committed(sub),
         {:ok, xml} <- store.read.(),
         true <- ProfileStore.reproducible?(sub, xml, bytes),
         true <- ProfileDeploy.pool_clear?(sub, bytes),
         {:ok, _} <- context(env, name, "", bytes, xml),
         expected = runtime(name, bytes),
         {:ok, ^expected} <- installed(sub),
         :ok <- ready(env, name, state),
         {:ok, ^expected} <- installed(sub),
         {:ok, ^xml} <- store.read.(),
         {:ok, ^bytes} <- ProfileDeploy.committed(sub),
         {:error, :enoent} <- File.lstat(Path.join(store.dir, "transaction.json")) do
      {:ok, bytes}
    else
      _ -> @unavailable
    end
  catch
    _, _ -> @unavailable
  end

  defp private?(dir, uid) do
    case File.lstat(dir) do
      {:ok, %{type: :directory, uid: ^uid, mode: mode}} when band(mode, 0o7777) == 0o700 -> :ok
      _ -> @denied
    end
  end

  # A boot-local, single-use grant lets the administrator authorize recovery
  # of one known service without authorizing future deployments. Consume the
  # grant before starting anything, including when the rc response is lost.
  def recover_once(store, name, dir, audit) when name in @services do
    path = Path.join(dir, "recover-" <> name)
    env = adapter(store)

    with {:ok, grant} <- PrivateFiles.read(path, store.uid, 65),
         :ok <- private?(dir, store.uid),
         {:ok, ""} <- process(env, name),
         {:ok, bytes} <- committed(store, name, :stopped),
         true <- grant == digest(runtime(name, bytes)) <> "\n" do
      ChangeAudit.run(audit, :system, "profile.recover", name, fn ->
        with {:ok, ^grant} <- PrivateFiles.read(path, store.uid, 65),
             :ok <- File.rm(path),
             :ok <- PrivateFiles.sync(dir),
             {:ok, ^bytes} <- committed(store, name, :stopped),
             :ok <- start(env, name, bytes),
             :ok <- env.wait.(fn -> ready(env, name, :running) end, 12_000),
             {:ok, ^bytes} <- committed(store, name, :running) do
          {:ok, :recovered}
        else
          _ -> {:error, :unconfirmed}
        end
      end)
    else
      _ -> :skip
    end
  catch
    _, _ -> {:error, :unconfirmed}
  end

  # In WAN mode daemon(8) owns timeout(1). Accept only a single
  # service process parented by that exact supervisor.
  defp wan_adapter(sub) do
    env = adapter(sub)

    owner = fn name ->
      with {:ok, pid} <- env.owner.(name),
           {:ok, child} <- env.run.({:wan_child, name, pid}),
           true <- Regex.match?(~r/\A[1-9][0-9]{0,9}\z/, child) do
        {:ok, child}
      else
        _ -> @denied
      end
    end

    %{env | owner: owner}
  end

  # A WAN lease is never a boot profile. The gateway uses a separate
  # boot-local active file, but shares ownership and readiness checks.
  @doc false
  def wan_check(sub, previous, bytes, rows) do
    env = wan_adapter(sub)
    name = sub.name

    with {:ok, xml} <- sub.read.(),
         {:ok, tree} <- Config.parse(xml),
         true <- exclusive?(tree, name),
         {:ok, _} <- env.authorize.(name, previous),
         {:ok, all} <- Probe.interfaces(fn _, _ -> env.run.(:wan_interfaces) end),
         now = sub.clock.(),
         true <- Enum.all?(rows, &wan_assigned?(all, &1, now)),
         {:ok, "1"} <- env.run.(:ipv6_forwarding),
         {:ok, ^previous} <- installed(sub),
         :ok <- ready(env, name, state(previous)),
         true <-
           previous == bytes or
             PrivateFiles.temporary(sub.dir, bytes, &sub.check.(name, &1)) == :ok do
      :ok
    else
      _ -> @denied
    end
  end

  defp wan_assigned?(all, row, now) do
    with {:ok, nic} <- Probe.ethernet(all, row["dev"]),
         true <- WanAddress.active?(all, row, now) do
      Enum.any?(nic.lines, fn line ->
        String.starts_with?(line, "inet6 fe80:") and
          not String.contains?(line, ["tentative", "duplicated", "detached", "deprecated"])
      end)
    else
      _ -> false
    end
  end

  @doc false
  def wan_change(%{name: name} = sub, allowed, desired, deadline) do
    env = wan_adapter(sub)

    run = fn
      {:ipv6, ^name, "onestart"} -> env.run.({:wan_ipv6, name, deadline})
      cmd -> env.run.(cmd)
    end

    with {:ok, found} <- installed(sub), true <- found in allowed do
      cond do
        found == "" and desired == "" -> stop_owned(env, name)
        found == "" and ready(env, name, :stopped) != :ok -> @denied
        true -> change(sub, %{env | run: run}, found, desired)
      end
    else
      _ -> @denied
    end
  end

  @doc false
  def static_allowed?(%{wan_journal: file}) when is_binary(file) do
    run = Path.dirname(file)
    files = for name <- @services, do: Path.join([run, "wan-services", name, "active.conf"])

    Enum.all?(
      [Path.join(run, "wan-services.json") | files],
      &(File.lstat(&1) == {:error, :enoent})
    )
  end

  def static_allowed?(_), do: true

  def preflight(%{name: name} = sub, old, new, xml) do
    env = adapter(sub)
    previous = runtime(name, old)
    candidate = runtime(name, new)

    with true <- static_allowed?(sub),
         true <- old == "" or ProfileStore.reproducible?(sub, xml, old),
         true <- ProfileDeploy.pool_clear?(sub, new),
         {:ok, fingerprint} <- context(env, name, old, new, xml),
         {:ok, ^previous} <- installed(sub),
         :ok <- ready(env, name, state(old)),
         :ok <- PrivateFiles.temporary(sub.dir, candidate, &sub.check.(name, &1)) do
      {:ok, digest([xml, 0, fingerprint, 0, previous, 0, candidate])}
    else
      {:error, _} = e -> e
      _ -> {:error, :stale_preview}
    end
  catch
    _, _ -> @unavailable
  end

  def activate(%{name: name} = sub, old, new, approved) do
    env = adapter(sub)
    previous = runtime(name, old)
    candidate = runtime(name, new)

    with true <- static_allowed?(sub),
         {:ok, xml} <- sub.read.(),
         true <- old == "" or ProfileStore.reproducible?(sub, xml, old),
         true <- ProfileDeploy.pool_clear?(sub, new),
         {:ok, fingerprint} <- context(env, name, old, new, xml),
         ^approved <- digest([xml, 0, fingerprint, 0, previous, 0, candidate]),
         {:ok, ^previous} <- installed(sub),
         :ok <- ready(env, name, state(old)),
         :ok <- change(sub, env, previous, candidate),
         {:ok, ^xml} <- sub.read.(),
         {:ok, ^fingerprint} <- context(env, name, old, new, xml) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  def rollback(%{name: name} = sub, old, new) do
    env = adapter(sub)
    previous = runtime(name, old)
    candidate = runtime(name, new)

    with {:ok, found} when found in [previous, candidate] <- installed(sub) do
      cond do
        found == previous and ready(env, name, state(old)) == :ok ->
          :ok

        old == "" ->
          change(sub, env, found, "")

        true ->
          with {:ok, xml} <- sub.read.(),
               true <- ProfileStore.reproducible?(sub, xml, old),
               true <- ProfileDeploy.pool_clear?(sub, old),
               {:ok, _} <- context(env, name, "", old, xml),
               do: change(sub, env, found, previous)
      end
    else
      _ -> {:error, :unconfirmed}
    end
  end

  defp change(%{name: name} = sub, env, before, desired) do
    with :ok <- stop_owned(env, name),
         {:ok, ^before} <- installed(sub),
         :ok <- switch(Path.join(sub.dir, "active.conf"), before, desired),
         {:ok, ^desired} <- installed(sub),
         :ok <- start(env, name, desired),
         :ok <- env.wait.(fn -> ready(env, name, state(desired)) end, 12_000),
         {:ok, ^desired} <- installed(sub),
         do: :ok
  end

  defp switch(_, same, same), do: :ok

  defp switch(path, _, ""),
    do: with(:ok <- File.rm(path), do: PrivateFiles.sync(Path.dirname(path)))

  defp switch(path, _, bytes), do: PrivateFiles.replace(path, bytes)

  defp start(_, _, ""), do: :ok

  defp start(env, name, _) do
    with {:ok, _} <- env.run.({:ipv6, name, "onestart"}), do: :ok
  end

  defp stop_owned(env, name) do
    case process(env, name) do
      {:ok, ""} ->
        ready(env, name, :stopped)

      {:ok, pid} ->
        with {:ok, ^pid} <- env.owner.(name),
             {:ok, _} <- env.run.({:ipv6, name, "onestatus"}),
             {:ok, _} <- env.run.({:ipv6, name, "onestop"}),
             do: env.wait.(fn -> ready(env, name, :stopped) end, 3_000)

      _ ->
        @denied
    end
  end

  def observed(%{name: name} = sub, bytes) do
    expected = runtime(name, bytes)

    case installed(sub) do
      {:ok, ^expected} ->
        env = adapter(sub)

        case process(env, name) do
          {:ok, ""} -> :drift
          {:ok, _} -> if ready(env, name, :running) == :ok, do: :ok, else: :unknown
          _ -> :unknown
        end

      {:ok, _} ->
        :drift

      _ ->
        :unknown
    end
  end

  @doc false
  def matches?(sub, bytes), do: installed(sub) == {:ok, runtime(sub.name, bytes)}

  defp installed(sub) do
    case PrivateFiles.read(Path.join(sub.dir, "active.conf"), sub.uid, 32_768) do
      :missing -> {:ok, ""}
      result -> result
    end
  end

  defp context(env, name, old, bytes, xml) do
    device = device(name, bytes)

    with {:ok, tree} <- Config.parse(xml),
         true <- exclusive?(tree, name),
         {:ok, files} <- env.authorize.(name, old),
         {:ok, interfaces} <- Probe.interfaces(fn _, _ -> env.run.(:dhcp6_interfaces) end),
         {:ok, nic} <- Probe.ethernet(interfaces, device),
         true <- assigned?(tree, nic),
         true <- name == "kea6" or env.run.(:ipv6_forwarding) == {:ok, "1"} do
      {:ok, :erlang.term_to_binary({files, Probe.identity(nic)})}
    else
      _ -> @denied
    end
  end

  defp device("kea6", bytes) do
    [dev] = get_in(JSON.decode!(bytes), ["Dhcp6", "interfaces-config", "interfaces"])
    dev
  end

  defp device("radvd", bytes) do
    ["interface", device, _] = String.split(bytes, " ", parts: 3)
    device
  end

  defp exclusive?(tree, name) do
    # One administrator for each protocol. A disabled Dnsmasq may retain
    # the stock constructor but it may not be started while we own IPv6.
    disabled?(tree, ~w(dnsmasq enable)) and exclusive_protocol?(tree, name)
  end

  defp exclusive_protocol?(tree, "kea6") do
    disabled?(tree, ~w(OPNsense Kea dhcp6 general enabled)) and
      Enum.all?(Config.select(tree, ["dhcpdv6"]), fn section ->
        Enum.all?(children(section), &disabled?(&1, ["enable"]))
      end)
  end

  defp exclusive_protocol?(tree, "radvd") do
    [interfaces] = Config.select(tree, ["interfaces"])

    Enum.all?(Config.select(tree, ~w(OPNsense radvd entries)), &(field(&1, "enabled") == "0")) and
      Enum.all?(children(interfaces), fn nic ->
        field(nic, "ipaddrv6") != "track6" or Config.select(nic, ["enable"]) == [] or
          Config.select(nic, ["dhcpd6track6allowoverride"]) != []
      end)
  end

  defp children(section), do: for(%Config{} = node <- section.content, do: node)

  defp disabled?(tree, path) do
    case Config.select(tree, path) do
      [] -> true
      [node] -> String.trim(Config.text(node)) == "0"
      _ -> false
    end
  end

  defp field(node, key) do
    case Config.select(node, [key]) do
      [] -> nil
      [child] -> Config.text(child)
    end
  end

  defp assigned?(tree, nic) do
    [interfaces] = Config.select(tree, ["interfaces"])
    [row] = Enum.filter(children(interfaces), &(field(&1, "if") == nic.name))
    addr = field(row, "ipaddrv6")
    {:ok, host} = :inet.parse_ipv6strict_address(String.to_charlist(addr))
    ip = to_string(:inet.ntoa(host))

    field(row, "subnetv6") == "64" and
      not Enum.any?(nic.lines, &String.contains?(&1, ["IFDISABLED", "ACCEPT_RTADV"])) and
      Enum.any?(nic.lines, fn line ->
        case String.split(line) do
          ["inet6", ^ip, "prefixlen", "64"] -> true
          _ -> false
        end
      end) and
      Enum.any?(nic.lines, fn line ->
        String.starts_with?(line, "inet6 fe80:") and
          not String.contains?(line, ["tentative", "duplicated", "detached", "deprecated"])
      end)
  end

  defp state(""), do: :stopped
  defp state(_), do: :running
  defp process(env, "kea6"), do: env.run.(:kea6_process)

  # Some builds fork a privilege-separation helper with the same name.
  # Require a single child of the owned foreground process. Never accept
  # another top-level radvd, even with a valid pidfile for ours.
  defp process(env, "radvd") do
    case env.run.(:radvd_process) do
      {:ok, ids} = response ->
        case String.split(ids, "\n") do
          [_] ->
            response

          [_, _] = pair ->
            with {:ok, pid} <- env.owner.("radvd"),
                 true <- pid in pair,
                 [child] <- pair -- [pid],
                 {:ok, ^child} <- env.run.({:radvd_child, pid}) do
              {:ok, pid}
            else
              _ -> @denied
            end

          _ ->
            @denied
        end

      error ->
        error
    end
  end

  defp ready(env, name, :stopped) do
    with {:ok, ""} <- process(env, name),
         true <- listeners?(env, name, ""),
         true <- env.idle.(name) do
      :ok
    else
      _ -> @denied
    end
  end

  defp ready(env, name, :running) do
    with {:ok, pid} when pid != "" <- process(env, name),
         {:ok, ^pid} <- env.owner.(name),
         true <- listeners?(env, name, pid),
         {:ok, _} <- env.run.({:ipv6, name, "onestatus"}),
         :ok <- env.health.(name, pid),
         do: :ok,
         else: (_ -> @unavailable)
  end

  defp listeners?(_, "radvd", _), do: true

  defp listeners?(env, "kea6", pid) do
    with {:ok, sockets} <- env.run.(:dhcp6_listeners),
         ["USER " <> _ | rows] <- String.split(sockets, "\n", trim: true) do
      idle = pid == ""

      idle == (rows == []) and
        Enum.all?(rows, fn row ->
          case String.split(row) do
            [_, _, ^pid, _, "udp6", address | _] -> String.ends_with?(address, ":547")
            _ -> false
          end
        end)
    else
      _ -> false
    end
  end

  defp pidfile(name), do: "/var/run/gaosense-#{name}-child.pid"
  defp owner(name), do: pid(pidfile(name))

  defp pid(path) do
    with {:ok, %{type: :regular, links: 1, uid: 0, mode: mode, size: size}}
         when size in 1..32 and band(mode, 0o022) == 0 <- File.lstat(path),
         {:ok, bytes} <- File.read(path),
         id = String.trim(bytes),
         true <- Regex.match?(~r/\A[1-9][0-9]{0,9}\z/, id),
         do: {:ok, id},
         else: (_ -> @unavailable)
  end

  defp idle?("kea6"), do: File.lstat(@socket) == {:error, :enoent}
  defp idle?("radvd"), do: File.lstat("/var/run/gaosense-radvd-service.pid") == {:error, :enoent}

  defp health("radvd", id) do
    if pid("/var/run/gaosense-radvd-service.pid") == {:ok, id}, do: :ok, else: @unavailable
  end

  defp health("kea6", id) do
    with {:ok, %{type: :other, uid: 0, mode: mode}} when band(mode, 0o170000) == 0o140000 <-
           File.lstat(@socket),
         %{"result" => 0, "arguments" => %{"pid" => pid}} <- JSON.decode!(ResolverRead.status6()),
         true <- to_string(pid) == id,
         do: :ok,
         else: (_ -> @unavailable)
  catch
    _, _ -> @unavailable
  end

  defp authorize(name, old) do
    rc = "/usr/local/etc/rc.d/gaosense_" <> name
    {service, daemon} = if name == "kea6", do: {"kea", "kea-dhcp6"}, else: {"radvd", "radvd"}
    op = service <> if(old == "", do: ".start", else: ".restart")

    with :ok <- LiveCommand.authorized(op) do
      files =
        for file <- [rc, "/usr/local/libexec/gaosense-ipv6", "/usr/local/sbin/" <> daemon] do
          {:ok, %{type: :regular, uid: 0, mode: mode} = stat} = File.lstat(file)
          true = band(mode, 0o122) == 0o100
          {stat.major_device, stat.inode, stat.mtime, stat.size}
        end

      hook = if name == "kea6", do: KeaLive.lease_hook()
      hook_stat = if hook, do: Map.take(File.stat!(hook), [:major_device, :inode, :mtime, :size])
      {:ok, {files, hook_stat}}
    end
  end
end
