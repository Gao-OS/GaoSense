defmodule GaoSense.Configd.Services do
  @moduledoc """
  Service lifecycle under the local operator or authenticated watchdog.
  Verify installed definitions at execution time. Never execute a command
  from an action file or the daemon's writable snapshot.
  """
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{ActionRegistry, Actions, ChangeAudit, GatewayCLI, Import, Limited}

  @directory "/usr/local/etc/rc.d/"
  @actions "/usr/local/opnsense/service/conf"

  @control "/usr/local/sbin/unbound-control"
  @unbound "/usr/local/sbin/unbound"
  @config "/var/unbound/unbound.conf"
  defp program("unbound"), do: @control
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
    with {rc, verbs} <- Map.get(ActionRegistry.services(), name),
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

  def manage(name, verb, directory, audit, origin) do
    if (name == "kea" or (name == "dnsmasq" and verb in ~w(start restart reload))) and
         not GaoSense.Configd.KeaLive.inactive?() do
      {:error, :denied}
    else
      manage(name, verb, directory, audit, origin, &resolve/2, &run/2)
    end
  end

  @doc false
  def manage(name, verb, directory, audit, origin, resolver, runner) do
    with true <- is_binary(name) and verb in ~w(start restart reload stop),
         true <- origin == :local or (origin == :web and name != "unbound"),
         action = name <> "." <> verb,
         {:ok, program, ^verb} <- resolver.(name, verb),
         {:ok, definitions} <- Import.inventory(directory),
         true <- authorized?(action, definitions[action]) do
      ChangeAudit.run(audit, origin, "service." <> verb, name, fn ->
        with {:ok, 0, _} <- runner.(program, verb),
             :ok <- verify(runner.(program, "status"), verb) do
          {:ok,
           %{
             service: name,
             operation: verb,
             status: if(verb == "stop", do: :stopped, else: :running)
           }}
        else
          _ -> {:error, :unconfirmed}
        end
      end)
    else
      _ -> {:error, :denied}
    end
  end

  @doc false
  def authorized?(action, definition) do
    match?(%{handler: :service}, ActionRegistry.lookup(action)) and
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

  defp run(program, operation) do
    status = operation == "status"
    invoke(program, [operation], if(status, do: "3", else: "18"), status)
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
