defmodule GaoSense.Configd.Probe do
  @moduledoc """
  Bounded FreeBSD reads. Probe ids are compile-time atoms. No arguments
  from requests, imported commands or credentials reach a child.
  """

  @commands %{
    zones: ~w(/usr/bin/find /usr/share/zoneinfo -type f -o -type l),
    zone_table: ~w(/bin/cat /usr/share/zoneinfo/zone.tab),
    openssl: ~w(/usr/local/bin/openssl version),
    openssl_base: ~w(/usr/bin/openssl version),
    ciphers: ~w(/usr/local/bin/openssl ciphers -V),
    ciphers_base: ~w(/usr/bin/openssl ciphers -V),
    curves: ~w(/usr/local/bin/openssl ecparam -list_curves),
    curves_base: ~w(/usr/bin/openssl ecparam -list_curves),
    help4: ~w(/usr/local/sbin/dnsmasq --help dhcp),
    help6: ~w(/usr/local/sbin/dnsmasq --help dhcp6),
    system_stats:
      ~w(/sbin/sysctl hw.ncpu hw.physmem hw.pagesize kern.ostype kern.osrelease kern.boottime kern.cp_time vm.stats.vm.v_free_count vm.stats.vm.v_active_count vm.stats.vm.v_inactive_count vm.stats.vm.v_wire_count),
    mounts: ~w(/sbin/mount -p),
    disk: ~w(/bin/df -abT --libxo json),
    swap: ~w(/usr/sbin/swapinfo -k),
    vmstat_mem: ~w(/usr/bin/vmstat -m -z --libxo json),
    routes: ~w(/usr/bin/netstat -rWn --libxo json),
    arp: ~w(/usr/sbin/arp -an --libxo json),
    ndp: ~w(/usr/sbin/ndp -an --libxo json),
    media: ~w(/sbin/ifconfig -am),
    wlan: ~w(/sbin/sysctl -in net.wlan.devices),
    regdomain: ~w(/bin/cat /etc/regdomain.xml),
    carp: ~w(/sbin/sysctl -i net.inet.carp.allow net.inet.carp.demotion),
    sockets: ~w(/usr/bin/netstat -a -n -W -R -x --libxo json),
    sockstat: ~w(/usr/bin/sockstat -n --libxo json),
    listen_queues: ~w(/usr/bin/netstat -anLW --libxo json),
    bpf: ~w(/usr/bin/netstat -B --libxo json),
    netisr: ~w(/usr/bin/netstat -Q --libxo json),
    ifstats: ~w(/usr/bin/netstat -i -n -W -b -d --libxo json),
    protocol: ~w(/usr/bin/netstat -s --libxo json),
    mbuf: ~w(/usr/bin/netstat -m --libxo json)
  }

  def run(:tunables), do: command(~w(/sbin/sysctl -i) ++ GaoSense.Configd.SystemInfo.tunables())

  def run(id) when id in [:descriptions, :boot_tunables, :writable] do
    flags = %{descriptions: "-id", boot_tunables: "-iNT", writable: "-iNW"}
    command(["/sbin/sysctl", Map.fetch!(flags, id) | GaoSense.Configd.SystemInfo.permitted()])
  end

  def run({:ssh, query}) when query in ~w(kex mac cipher key key-sig) do
    path = if File.regular?("/usr/local/bin/ssh"), do: "/usr/local/bin/ssh", else: "/usr/bin/ssh"
    command([path, "-Q", query])
  end

  def run(id) when is_map_key(@commands, id), do: command(Map.fetch!(@commands, id))
  def run(_), do: {:error, :unsupported}

  # Match the non-blocking shared lock on OPNsense's boot marker. Only
  # explicit contention means booting. Lack of read permission is unknown.
  def boot_status do
    with {:unix, :freebsd} <- :os.type(),
         {:ok, %{type: :regular, uid: owner}} when owner in [0, 789] <-
           File.lstat("/var/run/booting") do
      env = for {key, _} <- System.get_env(), do: {key, nil}
      args = ~w(-k 1 2 /usr/local/bin/flock -n -s /var/run/booting /usr/bin/true)

      case System.cmd("/bin/timeout", args,
             env: env,
             stderr_to_stdout: true,
             into: %GaoSense.Configd.Limited{}
           ) do
        {"", 0} -> :ok
        {"", 1} -> :warning
        _ -> :unknown
      end
    else
      _ -> :unknown
    end
  catch
    _, _ -> :unknown
  end

  defp command(argv) do
    if :os.type() == {:unix, :freebsd} do
      env = for {key, _} <- System.get_env(), do: {key, nil}

      env =
        if hd(argv) == "/usr/local/bin/openssl" and
             File.regular?("/usr/local/etc/ssl/opnsense.cnf") do
          List.keystore(
            env,
            "OPENSSL_CONF",
            0,
            {"OPENSSL_CONF", "/usr/local/etc/ssl/opnsense.cnf"}
          )
        else
          env
        end

      args = ["-k", "1", "2" | argv]

      case System.cmd("/bin/timeout", args,
             env: env,
             stderr_to_stdout: true,
             into: %GaoSense.Configd.Limited{}
           ) do
        {data, 0} -> {:ok, data}
        _ -> {:error, :unavailable}
      end
    else
      {:error, :unsupported}
    end
  catch
    :throw, :too_large -> {:error, :too_large}
    _, _ -> {:error, :unavailable}
  end
end
