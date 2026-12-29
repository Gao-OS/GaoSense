defmodule GaoSense.Configd.ApplianceInspection do
  @moduledoc """
  Fixed read-only projections for local operators. Request arguments never
  become command strings. Omit process argv, private keys and raw logs.
  """

  alias GaoSense.Configd.ResolverRead

  @pids %{
    "unbound.status" => {:unbound_pid, ~r/\Aunbound\z/},
    "captiveportal.status" => {:portal_pid, ~r/\Alighttpd\z/},
    "ipsec.status" => {:charon_pid, ~r/\Acharon\z/},
    "radvd.status" => {:radvd_pid, ~r/\Aradvd\z/},
    "netflow.aggregate.status" => {:flowd_pid, ~r/\A(?:python[0-9.]*|flowd_aggregate(?:\.py)?)\z/}
  }

  @pid_names Map.keys(@pids)

  def dispatch("kea.list.leases4", [], probe), do: ResolverRead.leases(:inet, probe.(:kea4))
  def dispatch("kea.list.leases6", [], probe), do: ResolverRead.leases(:inet6, probe.(:kea6))
  def dispatch("dns.query", [host], probe), do: ResolverRead.query(host, probe)

  def dispatch("system.list.nameservers", [], probe),
    do: ResolverRead.nameservers(probe.(:resolvers))

  def dispatch(name, [], probe) when name in @pid_names do
    {key, expected} = @pids[name]

    case probe.(key) do
      nil ->
        %{status: :stopped}

      pidfile ->
        pid = pidfile |> String.trim() |> number()
        true = pid > 0

        rows =
          for line <- lines(probe.(:processes)) do
            [value, command] = String.split(line, ~r/\s+/, parts: 2, trim: true)
            {number(value), command}
          end

        true = rows != []

        status =
          case List.keyfind(rows, pid, 0) do
            nil -> :stopped
            {_, command} -> if Regex.match?(expected, command), do: :running, else: :unknown
          end

        %{status: status}
    end
  end

  def dispatch("system.diag.activity", [], probe) do
    for line <- lines(probe.(:activity)) do
      [pid, cpu, rss, command] = String.split(line, ~r/\s+/, parts: 4, trim: true)
      true = Regex.match?(~r/\A[0-9]+(?:\.[0-9]+)?\z/, cpu)
      %{pid: number(pid), cpu_percent: cpu, rss_kib: number(rss), name: label(command)}
    end
    |> Enum.sort_by(&Float.parse(&1.cpu_percent), :desc)
    |> Enum.take(100)
  end

  def dispatch("system.sensors", [], probe) do
    for line <- lines(probe.(:formats)),
        [name, "IK" <> _] <- [String.split(line, ": ", parts: 2)],
        Regex.match?(~r/\A[A-Za-z0-9_.-]{1,128}\z/, name),
        not Regex.match?(~r/\.(?:_|ctt|[pt][m012]|tjmax)/, name) do
      name
    end
    |> Enum.sort()
  end

  def dispatch("syslog.stats", [], probe) do
    ["Source;SourceId;SourceInstance;State;Type;Number" | rows] = lines(probe.(:syslog))

    for row <- rows do
      [source, _, _, state, type, count] = String.split(row, ";")
      %{source: label(source), state: label(state), type: label(type), count: number(count)}
    end
  end

  def dispatch("zfs.snapshot.supported", [], probe) do
    [_, fs | _] = lines(probe.(:rootfs))
    [_, type | _] = String.split(fs)
    %{supported: type == "zfs"}
  end

  def dispatch("zfs.snapshot.list", [], probe) do
    for row <- lines(probe.(:boot_environments)) do
      [name, active, mount, size, created] = String.split(row, "\t")

      %{
        name: label(name),
        active: label(active),
        mountpoint: label(mount),
        size: label(size),
        created: label(created)
      }
    end
  end

  def dispatch("wireguard.show", [], probe) do
    # Read counters separately. The dump command would include secret keys.
    records =
      for row <- lines(probe.(:transfers)) do
        [device, peer, rx, tx] = String.split(row)
        %{interface: label(device), peer: peer_key(peer), rx: number(rx), tx: number(tx)}
      end

    %{records: records}
  end

  def dispatch("wireguard.showhandshake", [], probe) do
    for row <- lines(probe.(:handshakes)) do
      [device, peer, seconds] = String.split(row)
      %{interface: label(device), peer: peer_key(peer), latest_handshake: number(seconds)}
    end
  end

  def dispatch("ntpd.status", [], probe) do
    [header, "===" <> _ | rows] = lines(probe.(:ntpd))
    true = String.contains?(header, "remote")

    peers =
      for row <- rows do
        <<status, rest::binary>> = row
        true = status in ~c" x.-+#*o"
        [host, ref, stratum, type, last, poll, reach, delay, offset, jitter] = String.split(rest)

        %{
          status: <<status>>,
          server: label(host),
          refid: label(ref),
          stratum: number(stratum),
          type: label(type),
          when: label(last),
          poll: label(poll),
          reach: label(reach),
          delay: label(delay),
          offset: label(offset),
          jitter: label(jitter)
        }
      end

    %{ntpq_servers: peers}
  end

  def dispatch("firmware.local", [], probe) do
    for line <- lines(probe.(:packages)) do
      [name, version, origin, locked, automatic] = String.split(line)
      true = locked in ["0", "1"] and automatic in ["0", "1"]

      %{
        name: label(name),
        version: label(version),
        origin: label(origin),
        locked: locked == "1",
        automatic: automatic == "1"
      }
    end
  end

  def dispatch("firmware." <> _ = name, args, probe),
    do: GaoSense.Configd.FirmwareRead.dispatch(name, args, probe)

  def dispatch(name, args, probe)
      when name in ~w(auth.list.groups interface.gateways.status ipsec.list.legacy_vti ipsec.list.leases
        ipsec.list.pools ipsec.list.status ipsec.list.spd wireguard.showconf monit.check shaper.stats netflow.cache.stats),
      do: GaoSense.Configd.NetworkRead.dispatch(name, args, probe)

  def dispatch(name, args, probe),
    do: GaoSense.Configd.EventRead.dispatch(name, args, probe)

  defp peer_key(key) do
    {:ok, <<_::256>>} = Base.decode64(key)
    key
  end

  defp lines(bytes), do: String.split(bytes, "\n", trim: true)

  defp label(value) do
    true = byte_size(value) in 1..256 and String.printable?(value)
    value
  end

  defp number(value) do
    true = Regex.match?(~r/\A[0-9]{1,20}\z/, value)
    String.to_integer(value)
  end
end
