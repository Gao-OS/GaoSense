defmodule GaoSense.Configd.Services do
  @moduledoc """
  Service lifecycle under the local operator or authenticated watchdog.
  Verify installed definitions at execution time. Never execute a command
  from an action file or the daemon's writable snapshot.
  """
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{ActionRegistry, Actions, ChangeAudit, GatewayCLI, Import, Limited}

  alias GaoSense.Configd.{Inspection, ReconcileRegistry, MaintenanceRegistry}

  @directory "/usr/local/etc/rc.d/"
  @actions "/usr/local/opnsense/service/conf"

  @control "/usr/local/sbin/unbound-control"
  @unbound "/usr/local/sbin/unbound"
  @config "/var/unbound/unbound.conf"
  @radvd "/usr/local/sbin/radvd"
  @radvd_config "/var/etc/radvd.conf"
  @radvd_pid "/var/run/radvd.pid"
  @ipsec @directory <> "strongswan"
  @portal @directory <> "captiveportal"
  @aggregate @directory <> "flowd_aggregate"
  defp program("cron"), do: "/etc/rc.d/cron"
  defp program("unbound"), do: @control
  defp program("radvd"), do: @radvd
  defp program(rc), do: @directory <> rc

  def list do
    {:ok,
     for(
       {name, {rc, verbs}} <- Enum.sort(ActionRegistry.services()),
       installed?(program(rc)),
       do: %{name: name, operations: verbs}
     )}
  end

  defp installed?(path) do
    case File.lstat(path) do
      {:ok, %{type: :regular, uid: 0, mode: mode}} ->
        band(mode, 0o022) == 0 and band(mode, 0o100) != 0

      _ ->
        false
    end
  end

  def status(name, visibility) do
    with {:ok, program, "status"} <- resolve(name, "status") do
      case run(program, "status") do
        {:ok, 0, _} ->
          {:ok, %{name: name, status: :running}}

        {:ok, 1, output} ->
          state = if visibility == :full and output =~ "not running", do: :stopped, else: :unknown
          {:ok, %{name: name, status: state}}

        _ ->
          {:error, :unavailable}
      end
    end
  end

  defp resolve(name, verb) do
    # Operator-only verbs are deliberately absent from the web inventory.
    candidates =
      if verb == "status",
        do: ActionRegistry.services(),
        else:
          ActionRegistry.services()
          |> Map.merge(ReconcileRegistry.local_services())
          |> Map.merge(MaintenanceRegistry.local_services())

    with {rc, verbs} <- Map.get(candidates, name),
         fixed when is_binary(fixed) <- Enum.find(verbs, &(&1 == verb)),
         true <- installed?(program(rc)) do
      {:ok, program(rc), fixed}
    else
      _ -> {:error, :unavailable}
    end
  end

  # Executed directly by the root-only launcher in a fresh, non-distributed VM.
  # Resolve the original files independently of the web service and its group.
  def operator do
    name = System.get_env("GAOSENSE_SERVICE", "")
    verb = System.get_env("GAOSENSE_OPERATION", "")
    action = name <> "." <> verb

    # A running watchdog owns serialization. Never retry independently
    # after a refused request or a lost response.
    if GatewayCLI.present?() do
      GatewayCLI.send_request(["service", name, verb])
    else
      case manage(name, verb, @actions, ChangeAudit.store(), :local) do
        {:ok, _} ->
          IO.puts("Verified #{action}")

        {:error, :denied} ->
          IO.puts(:stderr, "Service or definition not approved")
          System.halt(64)

        _ ->
          IO.puts(:stderr, "Service outcome unconfirmed. Check the service before retrying.")
          System.halt(1)
      end
    end
  end

  # OpenSSH has no generic rc.d fallback. Never route it through Web approval.
  def manage("openssh", verb, directory, audit, :local) when verb in ~w(start stop restart) do
    GaoSense.Configd.OpenSSH.manage(verb, directory, audit, &invoke/4)
  end

  def manage("openssh", _, _, _, _), do: {:error, :denied}

  def manage(name, verb, directory, audit, origin) do
    stock_dhcp = name == "kea" or (name == "dnsmasq" and verb in ~w(start restart reload))

    if (stock_dhcp and not GaoSense.Configd.KeaLive.inactive?()) or
         GaoSense.Configd.IPv6Live.conflict?(name, verb) do
      {:error, :denied}
    else
      manage(name, verb, directory, audit, origin, &resolve/2, &run/2)
    end
  end

  @doc false
  def manage(
        name,
        verb,
        directory,
        audit,
        origin,
        resolver,
        runner,
        grant \\ &GaoSense.Configd.ServiceGrant.web?/1
      ) do
    with true <- is_binary(name) and verb in ~w(start restart reload stop),
         action = name <> "." <> verb,
         true <-
           origin == :local or
             (origin == :web and ActionRegistry.web_service?(name, verb) and
                (action not in ActionRegistry.web_grants() or grant.(action))),
         {:ok, program, ^verb} <- resolver.(name, verb),
         {:ok, definitions} <- Import.inventory(directory),
         true <- authorized?(action, definitions[action]) do
      ChangeAudit.run(audit, origin, "service." <> verb, name, fn ->
        # A root operator may withdraw a verb during inventory or audit I/O.
        with true <-
               origin != :web or action not in ActionRegistry.web_grants() or grant.(action),
             {:ok, 0, _} <- runner.(program, verb),
             :ok <- verify(runner.(program, "status"), verb) do
          {:ok,
           %{
             service: name,
             operation: verb,
             status: if(verb == "stop", do: :stopped, else: :running)
           }}
        else
          false -> {:error, :denied}
          _ -> {:error, :unconfirmed}
        end
      end)
    else
      _ -> {:error, :denied}
    end
  end

  @doc false
  def authorized?(action, definition) do
    match?(
      %{handler: h} when h in [:service, :operator_service, :ssh_service],
      ActionRegistry.lookup(action)
    ) and
      Actions.mode(action, definition) == :local
  end

  # A service profile changes DHCP behavior. Require the rc.d process to
  # own a DHCPv4 listener, not just a pidfile or a successful exit code.
  @doc false
  def dnsmasq_pid do
    with :ok <- approved_restart(),
         {:ok, %{status: :running}} <- status("dnsmasq", :full),
         {:ok, 0, text} <- invoke("/usr/bin/sockstat", ~w(-4 -l -P udp -p 67), "3", true),
         [pid] <- dnsmasq_listeners(text),
         {:ok, %{type: :regular, size: n}} when n in 1..32 <- File.lstat("/var/run/dnsmasq.pid"),
         {:ok, bytes} <- File.read("/var/run/dnsmasq.pid"),
         true <- String.trim(bytes) == pid do
      {:ok, pid}
    else
      _ -> {:error, :unavailable}
    end
  end

  @doc false
  def dnsmasq_listeners(text) do
    for row <- String.split(text, "\n"),
        [_, "dnsmasq", pid, _, "udp4", addr | _] <- [String.split(row)],
        Regex.match?(~r/\A[1-9][0-9]*\z/, pid),
        String.ends_with?(addr, ":67"),
        uniq: true,
        do: pid
  end

  defp approved_restart do
    with {:ok, definitions} <- Import.inventory(@actions),
         true <- authorized?("dnsmasq.restart", definitions["dnsmasq.restart"]) do
      :ok
    else
      _ -> {:error, :denied}
    end
  end

  @doc false
  def restart_dnsmasq do
    with {:ok, exe, "restart"} <- resolve("dnsmasq", "restart"),
         :ok <- approved_restart(),
         {:ok, 0, _} <- run(exe, "restart") do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  # Never retry a mutation, even when the postcondition cannot be confirmed.
  defp verify({:ok, 0, _}, verb) when verb in ~w(start restart reload), do: :ok

  defp verify({:ok, 1, output}, "stop"),
    do: if(output =~ "not running", do: :ok, else: :unconfirmed)

  defp verify(_, _), do: :unconfirmed

  # OPNsense manages Unbound outside rc.d. Operate only on its existing
  # configuration. Check it before stopping a running resolver.
  defp run(@control, "status") do
    case invoke(@control, ["-c", @config, "status"], "2", true) do
      {:ok, 3, text} ->
        # A chrooted resolver may leave a stale pidfile outside its jail.
        if text =~ "unbound is stopped" and
             match?({:ok, 1, _}, invoke("/bin/pgrep", ["-x", "unbound"], "1", true)),
           do: {:ok, 1, "not running"},
           else: :error

      {:ok, 0, _} = result ->
        result

      _ ->
        :error
    end
  end

  defp run(@control, "stop") do
    with {:ok, 0, _} = result <- invoke(@control, ["-c", @config, "stop"], "3", false),
         :ok <- wait_for(1, System.monotonic_time(:millisecond) + 2500),
         do: result
  end

  defp run(@control, verb) when verb in ["start", "restart"] do
    check = "/usr/local/sbin/unbound-checkconf"

    with true <- installed?(@unbound) and installed?(check),
         {:ok, 0, _} <- invoke(check, [@config], "3", true),
         :ok <- stop_for_restart(verb),
         {:ok, 0, _} = result <- invoke(@unbound, ["-c", @config], "4", false),
         :ok <- wait_for(0, System.monotonic_time(:millisecond) + 2500) do
      result
    else
      _ -> :error
    end
  end

  # The portal script does not provide an rc.d status command. Inspect the
  # actual dispatcher instead. OPNsense's stop verb is explicitly onestop.
  defp run(@portal, verb) when verb in ~w(stop restart),
    do: portal_change(verb, &invoke/4, &Inspection.read/1)

  defp run(@portal, "status"), do: portal_status(&invoke/4, &Inspection.read/1)

  # The stock aggregator forks before its pidfile is visible.
  defp run(@aggregate, verb) when verb in ["start", "restart"] do
    with {:ok, 0, _} = result <- invoke(@aggregate, [verb], "18", false) do
      Process.sleep(1_000)
      result
    end
  end

  defp run(@radvd, verb), do: radvd(verb, &invoke/4, &Inspection.regular(&1, true))

  defp run(@ipsec, verb), do: ipsec(verb, &invoke/4)

  defp run(program, operation) do
    status = operation == "status"
    invoke(program, [operation], if(status, do: "3", else: "18"), status)
  end

  # OPNsense starts strongSwan with rc.d one* verbs. Reuse existing
  # generated configuration and never invoke pluginctl or write key files.
  @doc false
  def ipsec("status", call), do: call.(@ipsec, ["onestatus"], "3", true)

  def ipsec("restart", call) do
    with {:ok, 0, _} <- ipsec("stop", call),
         {:ok, 1, text} <- ipsec("status", call),
         true <- text =~ "not running" do
      ipsec("start", call)
    else
      _ -> :error
    end
  end

  def ipsec(verb, call) when verb in ~w(start stop reload),
    do: call.(@ipsec, ["one" <> verb], "18", false)

  # A machine can have many unrelated lighttpd processes. Match the exact
  # controller PID on both sides of the probe and ignore other processes.
  @doc false
  def portal_status(call, read) do
    case read.(:portal_pid) do
      nil ->
        {:ok, 1, "not running"}

      bytes ->
        pid = String.trim(bytes)

        with true <- Regex.match?(~r/\A[1-9][0-9]{0,9}\z/, pid),
             {:ok, 0, output} <- call.("/bin/pgrep", ["-x", "lighttpd"], "2", true),
             true <- pid in String.split(output),
             ^bytes <- read.(:portal_pid) do
          {:ok, 0, pid}
        else
          _ -> :error
        end
    end
  catch
    _, _ -> :error
  end

  # The stock script removes the pidfile even when the signal failed.
  # Check the original process independently before accepting a stop or restart.
  @doc false
  def portal_change(verb, call, read) when verb in ~w(stop restart) do
    action = if verb == "stop", do: "onestop", else: "restart"

    with {:ok, 0, pid} <- portal_status(call, read),
         {:ok, 0, _} = result <- call.(@portal, [action], "18", false),
         :ok <-
           GaoSense.Configd.LiveCommand.wait(
             fn ->
               case call.("/bin/pgrep", ["-x", "lighttpd"], "2", true) do
                 {:ok, 1, ""} -> :ok
                 {:ok, 0, pids} -> if pid in String.split(pids), do: :error, else: :ok
                 _ -> :error
               end
             end,
             3_000
           ),
         do: result,
         else: (_ -> :error)
  end

  @doc false
  def radvd("status", call, read) do
    case call.("/bin/pgrep", ["-x", "radvd"], "2", true) do
      {:ok, 1, ""} ->
        {:ok, 1, "not running"}

      {:ok, 0, output} ->
        pid = String.trim(output)
        true = Regex.match?(~r/\A[1-9][0-9]{0,9}\z/, pid)
        true = pid == String.trim(read.(@radvd_pid))
        {:ok, 0, pid}

      _ ->
        :error
    end
  catch
    _, _ -> :error
  end

  def radvd("stop", call, read) do
    with {:ok, 0, _} <- radvd("status", call, read),
         {:ok, 0, _} = stopped <-
           call.("/bin/pkill", ["-TERM", "-x", "-F", @radvd_pid, "radvd"], "3", true),
         :ok <- wait_radvd(call, read, 1),
         do: stopped
  end

  def radvd(verb, call, read) when verb in ~w(start restart) do
    with bytes when byte_size(bytes) > 0 <- read.(@radvd_config),
         {:ok, 0, _} <- call.(@radvd, ["-c", "-C", @radvd_config], "3", true),
         ^bytes <- read.(@radvd_config),
         :ok <- if(verb == "restart", do: stop_radvd(call, read), else: :ok),
         {:ok, 1, "not running"} <- radvd("status", call, read),
         ^bytes <- read.(@radvd_config),
         {:ok, 0, _} = started <-
           call.(
             @radvd,
             ["-d1", "-p", @radvd_pid, "-C", @radvd_config, "-m", "syslog"],
             "4",
             false
           ),
         :ok <- wait_radvd(call, read, 0),
         do: started,
         else: (_ -> :error)
  catch
    _, _ -> :error
  end

  defp stop_radvd(call, read) do
    case radvd("stop", call, read) do
      {:ok, 0, _} -> :ok
      _ -> :error
    end
  end

  defp wait_radvd(call, read, expected) do
    GaoSense.Configd.LiveCommand.wait(
      fn ->
        case radvd("status", call, read) do
          {:ok, ^expected, _} -> :ok
          _ -> :error
        end
      end,
      3_000
    )
  end

  defp stop_for_restart("start") do
    with {:ok, 1, "not running"} <- run(@control, "status"), do: :ok
  end

  defp stop_for_restart("restart") do
    with {:ok, 0, _} <- run(@control, "stop"), do: :ok
  end

  defp wait_for(code, deadline) do
    case run(@control, "status") do
      {:ok, ^code, _} ->
        :ok

      _ ->
        if System.monotonic_time(:millisecond) < deadline do
          Process.sleep(150)
          wait_for(code, deadline)
        else
          :error
        end
    end
  end

  defp invoke(program, args, seconds, status) do
    env = for {key, _} <- System.get_env(), key != "PATH", do: {key, nil}
    # By default FreeBSD timeout(1) reaps and eventually kills the daemon
    # started by rc.d. For mutations only bound the foreground script.
    flags = if status, do: [], else: ["--foreground"]

    case System.cmd("/bin/timeout", flags ++ ["-k", "2", seconds, program | args],
           cd: "/",
           env: [{"PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"} | env],
           stderr_to_stdout: true,
           into: %Limited{limit: 65_536}
         ) do
      {output, rc} -> {:ok, rc, output}
    end
  catch
    _, _ -> :error
  end
end
