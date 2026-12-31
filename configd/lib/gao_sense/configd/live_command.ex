defmodule GaoSense.Configd.LiveCommand do
  @moduledoc false
  # Closed vocabulary for the optional profile adapters. Do not take program
  # names or flags from the edit protocol, the action catalogue or the XML.
  alias GaoSense.Configd.{Actions, Import, Limited, Services}
  import Bitwise, only: [band: 2]

  @helper "/usr/local/libexec/gaosense-unbound"
  @kea "/usr/local/etc/rc.d/gaosense_kea"
  @defs "/usr/local/opnsense/service/conf"
  @path "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"

  def authorized(name)
      when name in ~w(unbound.restart kea.start kea.restart radvd.start radvd.restart) do
    with {:ok, all} <- Import.inventory(@defs),
         true <- authorized?(name, all) do
      :ok
    else
      _ -> {:error, :denied}
    end
  end

  # Starting a private RA service loads a complete generated configuration.
  # Require the installed configuration contract as well as the rc action.
  @doc false
  def authorized?(name, all) do
    Services.authorized?(name, all[name]) and
      (name not in ~w(radvd.start radvd.restart) or
         Actions.mode("radvd.configure", all["radvd.configure"]) == :local)
  end

  def run(:unbound_group), do: execute("/usr/bin/id", ["-g", "unbound"], "2")

  def run({:unbound, verb})
      when verb in ~w(context current check reload forwards hosts zones remove),
      do: unbound([verb])

  def run({:install, source}) do
    if Regex.match?(
         ~r/\A\/usr\/local\/etc\/unbound\.opnsense\.d\/\.stage-[a-zA-Z0-9_-]{24}\z/,
         source
       ),
       do: unbound(["install", source]),
       else: {:error, :storage}
  end

  def run({:wan_dns, host, address}) do
    if Regex.match?(~r/\Agw-[a-z][a-z0-9]{0,14}\.pd\.home\.arpa\.\z/, host) do
      cond do
        is_nil(address) -> unbound(["wan-remove", host])
        GaoSense.Configd.NetworkAdapter.IPv6.host?(address) -> unbound(["wan-add", host, address])
        true -> {:error, :denied}
      end
    else
      {:error, :denied}
    end
  end

  def run({:wan_ipv6, name, deadline}) when name in ~w(kea6 radvd) and is_integer(deadline) do
    if (deadline - System.system_time(:second)) in 1..300 do
      execute(
        "/usr/local/etc/rc.d/gaosense_" <> name,
        ["onestart", "wan", Integer.to_string(deadline)],
        "18",
        true
      )
    else
      {:error, :denied}
    end
  end

  def run({:wan_child, name, pid}) when name in ~w(kea6 radvd) do
    executable = if name == "kea6", do: "kea-dhcp6", else: "radvd"

    if Regex.match?(~r/\A[1-9][0-9]{0,9}\z/, pid),
      do: execute("/bin/pgrep", ["-P", pid, "-x", executable], "3"),
      else: {:error, :denied}
  end

  def run(:dhcp), do: execute("/usr/bin/sockstat", ~w(-4 -l -P udp -p 67), "3")
  def run(:dhcp6_listeners), do: execute("/usr/bin/sockstat", ~w(-6 -l -P udp -p 547), "3")
  def run(:wan_interfaces), do: execute("/sbin/ifconfig", ~w(-L -f inet:cidr -a), "3")
  def run(:dhcp6_interfaces), do: execute("/sbin/ifconfig", ~w(-f inet:cidr -a), "3")
  def run(:radvd_process), do: execute("/bin/pgrep", ~w(-x radvd), "3")

  def run({:radvd_child, pid}) do
    if Regex.match?(~r/\A[1-9][0-9]{0,9}\z/, pid),
      do: execute("/bin/pgrep", ["-P", pid, "-x", "radvd"], "3"),
      else: {:error, :denied}
  end

  def run(:ipv6_forwarding), do: execute("/sbin/sysctl", ~w(-n net.inet6.ip6.forwarding), "3")

  def run({:ipv6, name, op}) when name in ~w(kea6 radvd) and op in ~w(onestart onestop onestatus),
    do:
      execute(
        "/usr/local/etc/rc.d/gaosense_" <> name,
        [op],
        if(op == "onestatus", do: "3", else: "18"),
        op != "onestatus"
      )

  def run(:kea6_process), do: execute("/bin/pgrep", ~w(-x kea-dhcp6), "3")
  def run(:kea_process), do: execute("/bin/pgrep", ~w(-x kea-dhcp4), "3")

  def run({:kea, op}) when op in ~w(onestart onestop onestatus),
    do: execute(@kea, [op], if(op == "onestatus", do: "3", else: "18"), op != "onestatus")

  defp unbound(args) do
    # Unbound owns everything in /var/unbound. Drop privileges before
    # inspecting even the running configuration or its control credentials.
    with :ok <- trusted(@helper) do
      execute("/usr/sbin/chroot", ~w(-u unbound -g unbound -G unbound /) ++ [@helper | args], "6")
    end
  end

  defp trusted(path) do
    with {:ok, %{type: :regular, uid: 0, mode: m}} when band(m, 0o122) == 0o100 <-
           File.lstat(path) do
      :ok
    else
      _ -> {:error, :unavailable}
    end
  end

  defp execute(path, args, seconds, foreground \\ false) do
    with :ok <- trusted(path) do
      flags = if foreground, do: ["--foreground"], else: []
      env = for {k, _} <- System.get_env(), k != "PATH", do: {k, nil}

      case System.cmd("/bin/timeout", flags ++ ["-k", "2", seconds, path | args],
             cd: "/",
             env: [{"PATH", @path} | env],
             stderr_to_stdout: true,
             into: %Limited{limit: 65_536}
           ) do
        {data, 0} -> {:ok, String.trim(data)}
        {_, 1} when path == "/bin/pgrep" -> {:ok, ""}
        _ -> {:error, :unavailable}
      end
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  def wait(fun, milliseconds) do
    poll(fun, System.monotonic_time(:millisecond) + milliseconds)
  end

  defp poll(fun, deadline) do
    if fun.() == :ok do
      :ok
    else
      if System.monotonic_time(:millisecond) < deadline do
        Process.sleep(200)
        poll(fun, deadline)
      else
        {:error, :unconfirmed}
      end
    end
  end
end
