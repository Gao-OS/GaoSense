defmodule GaoSense.Configd.SystemInfo do
  @moduledoc """
  Read-only FreeBSD system actions. CPU percentages use deltas across two
  observations of kern.cp_time. Each stream read measures one requested interval.
  Sysctl names supplied by a caller only select fields from the fixed probe.
  """
  alias GaoSense.Configd.{Probe, SystemStatus}

  @oids ~w(hw.ncpu hw.physmem hw.pagesize kern.ostype kern.osrelease kern.boottime
           kern.cp_time vm.stats.vm.v_free_count vm.stats.vm.v_active_count
           vm.stats.vm.v_inactive_count vm.stats.vm.v_wire_count)
  @filesystems ~w(cd9660 msdosfs tmpfs ufs zfs)
  # Literal numeric defaults shared by both pinned versions of system.inc.
  # Configuration-derived defaults are added from the validated import below.
  @defaults %{
    "debug.kassert.warn_only" => "1",
    "hw.ixl.enable_head_writeback" => "0",
    "hw.syscons.kbd_reboot" => "0",
    "hw.vtnet.csum_disable" => "1",
    "kern.coredump" => "0",
    "kern.ipc.maxsockbuf" => "4262144",
    "kern.msgbuf_show_timestamp" => "1",
    "kern.randompid" => "1",
    "net.enc.in.ipsec_bpf_mask" => "2",
    "net.enc.in.ipsec_filter_mask" => "2",
    "net.enc.out.ipsec_bpf_mask" => "1",
    "net.enc.out.ipsec_filter_mask" => "1",
    "net.inet.carp.senderr_demotion_factor" => "0",
    "net.inet.icmp.drop_redirect" => "1",
    "net.inet.icmp.icmplim" => "0",
    "net.inet.icmp.log_redirect" => "0",
    "net.inet.icmp.reply_from_interface" => "1",
    "net.inet.ip.accept_sourceroute" => "0",
    "net.inet.ip.forwarding" => "1",
    "net.inet.ip.intr_queue_maxlen" => "1000",
    "net.inet.ip.portrange.first" => "1024",
    "net.inet.ip.random_id" => "1",
    "net.inet.ip.redirect" => "0",
    "net.inet.ip.sourceroute" => "0",
    "net.inet.tcp.blackhole" => "2",
    "net.inet.tcp.delayed_ack" => "0",
    "net.inet.tcp.drop_synfin" => "1",
    "net.inet.tcp.log_debug" => "0",
    "net.inet.tcp.recvspace" => "65228",
    "net.inet.tcp.sendspace" => "65228",
    "net.inet.tcp.syncookies" => "1",
    "net.inet.tcp.tso" => "1",
    "net.inet.udp.blackhole" => "1",
    "net.inet.udp.checksum" => "1",
    "net.inet.udp.maxdgram" => "57344",
    "net.inet6.ip6.forwarding" => "1",
    "net.inet6.ip6.intr_queue_maxlen" => "1000",
    "net.inet6.ip6.log_cannot_forward" => "0",
    "net.inet6.ip6.prefer_tempaddr" => "0",
    "net.inet6.ip6.redirect" => "0",
    "net.inet6.ip6.use_tempaddr" => "0",
    "net.link.bridge.pfil_bridge" => "0",
    "net.link.bridge.pfil_local_phys" => "0",
    "net.link.bridge.pfil_member" => "1",
    "net.link.bridge.pfil_onlyip" => "0",
    "net.link.tap.user_open" => "1",
    "net.link.vlan.mtag_pcp" => "1",
    "net.local.dgram.maxdgram" => "8192",
    "net.route.multipath" => "0",
    "security.bsd.see_other_gids" => "0",
    "security.bsd.see_other_uids" => "0",
    "vfs.read_max" => "32",
    "vfs.zfs.dirty_data_sync_percent" => "5",
    "vfs.zfs.txg.timeout" => "90",
    "vm.numa.disabled" => "1"
  }
  @policy_oids ~w(net.inet6.ip6.rfc6204w3 net.pf.share_forward net.pf.share_forward6)
  @tunables Enum.sort(Map.keys(@defaults) ++ @policy_oids)
  @permitted @oids ++ @tunables

  @doc false
  def tunables, do: @tunables
  @doc false
  def permitted, do: @permitted

  @jobs %{
    "system.diag.disk" => :disk,
    "system.show.swapinfo" => :swap,
    "system.show.vmstat_mem" => :vmstat_mem
  }

  def overview, do: overview(&Probe.run/1, &Process.sleep/1)

  @doc false
  def overview(probe, wait) do
    with {:ok, cpu, stats} <- sample_cpu(probe, wait, 200) do
      pagesize = positive(stats["hw.pagesize"])
      boot = boot_time(stats["kern.boottime"])
      uptime = System.system_time(:second) - boot
      true = uptime >= 0

      {:ok,
       %{
         os: label(stats["kern.ostype"]),
         release: label(stats["kern.osrelease"]),
         cpu_count: positive(stats["hw.ncpu"]),
         cpu_percent: cpu.total,
         memory_bytes: positive(stats["hw.physmem"]),
         free_bytes: pagesize * uint(stats["vm.stats.vm.v_free_count"]),
         active_bytes: pagesize * uint(stats["vm.stats.vm.v_active_count"]),
         inactive_bytes: pagesize * uint(stats["vm.stats.vm.v_inactive_count"]),
         wired_bytes: pagesize * uint(stats["vm.stats.vm.v_wire_count"]),
         uptime_seconds: uptime
       }}
    end
  rescue
    _ -> {:error, :invalid_response}
  end

  def invoke("system.sysctl.defaults", [], _, %{read_options: opts}) do
    [v6, pf4, pf6] = @policy_oids
    share = if opts.share_forward, do: "1", else: "0"

    @defaults
    |> Map.merge(%{v6 => if(opts.ipv6, do: "1", else: "0"), pf4 => share, pf6 => share})
    |> defaults()
  end

  def invoke("system.sysctl.defaults", [], _, _), do: {:error, :unavailable}

  def invoke("system.status", args, _sample, config) do
    with true <- SystemStatus.valid?(args),
         %{read_options: opts} <- config,
         {:ok, disk} <- read("system.status", [], &Probe.run/1, opts.stock_system_267) do
      {:ok, SystemStatus.report(disk, args, opts)}
    else
      false -> {:error, :invalid_parameters}
      {:error, _} = error -> error
      _ -> {:error, :unavailable}
    end
  end

  def invoke(name, args, _sample, _config), do: read(name, args, &Probe.run/1, &Process.sleep/1)

  @doc false
  def read(name, [], probe, _) when is_map_key(@jobs, name) do
    key = Map.fetch!(@jobs, name)

    with {:ok, bytes} <- probe.(key) do
      {:ok, decode(key, bytes)}
    end
  rescue
    _ -> {:error, :invalid_response}
  end

  # Match the disk space thresholds in OPNsense DiskSpaceStatus. Explicitly
  # report the checked scope so an empty alert list cannot imply system health.
  def read("system.status", [], probe, stock_267) do
    with {:ok, %{devices: devices}} <- read("system.diag.disk", [], probe, nil),
         [%{available_bytes: free, total_bytes: total, used_bytes: used}] when total > 0 <-
           Enum.filter(devices, &(&1.mountpoint == "/")) do
      # The 26.7 action excludes reserved blocks from the denominator.
      total = if stock_267 == true, do: used + free, else: total

      severity =
        cond do
          free <= min(5 * 1_073_741_824, total / 10) -> :error
          free <= min(10 * 1_073_741_824, total / 5) -> :warning
          true -> :ok
        end

      {:ok, %{scope: "diskspace", mountpoint: "/", severity: severity, available_bytes: free}}
    else
      {:error, _} = error -> error
      _ -> {:error, :invalid_response}
    end
  end

  # Only return the existing allowlist. A whole-kernel dump can contain
  # environment strings, process arguments or device identifiers.
  def read("system.sysctl.gather", [], probe, _) do
    with {:ok, data} when map_size(data) > 0 <- stats(probe),
         {:ok, knobs} <- fields(probe, :tunables, @tunables),
         {:ok, descriptions} <- fields(probe, :descriptions, @permitted),
         {:ok, boot} <- names(probe, :boot_tunables),
         {:ok, writable} <- names(probe, :writable) do
      values = Map.merge(data, knobs)

      result =
        Map.new(values, fn {key, value} ->
          type =
            cond do
              key in writable -> "w"
              key in boot -> "t"
              true -> "r"
            end

          {key,
           %{name: key, value: value, type: type, description: Map.get(descriptions, key, "")}}
        end)

      {:ok, result}
    else
      {:ok, _} -> {:error, :invalid_response}
      error -> error
    end
  end

  def read("system.sysctl.values", [csv], probe, _)
      when is_binary(csv) and byte_size(csv) in 1..256 do
    keys = String.split(csv, ",")

    if Enum.all?(keys, &(&1 in @permitted)) and keys == Enum.uniq(keys) do
      with {:ok, data} <- selected(probe, keys, :system_stats, @oids),
           {:ok, knobs} <- selected(probe, keys, :tunables, @tunables) do
        values = Map.merge(data, knobs)

        if Enum.all?(keys, &is_map_key(values, &1)),
          do: {:ok, Map.take(values, keys)},
          else: {:error, :invalid_response}
      end
    else
      {:error, :invalid_parameters}
    end
  end

  def read("system.cpu.stream", args, probe, wait) when args in [[], ["1"], ["2"], ["3"]] do
    ms = String.to_integer(List.first(args, "1")) * 1_000
    with {:ok, cpu, _} <- sample_cpu(probe, wait, ms), do: {:ok, cpu}
  end

  def read(_, _, _, _), do: {:error, :invalid_parameters}

  defp defaults(values),
    do: {:ok, Map.new(values, fn {key, value} -> {key, %{default: value}} end)}

  defp stats(probe), do: fields(probe, :system_stats, @oids)

  defp selected(probe, keys, source, allowed) do
    if Enum.any?(keys, &(&1 in allowed)), do: fields(probe, source, allowed), else: {:ok, %{}}
  end

  defp names(probe, key) do
    with {:ok, bytes} <- probe.(key) do
      names = String.split(bytes, "\n", trim: true)

      if Enum.all?(names, &(&1 in @permitted)),
        do: {:ok, names},
        else: {:error, :invalid_response}
    end
  end

  defp fields(probe, source, allowed) do
    with {:ok, bytes} <- probe.(source) do
      fields =
        bytes
        |> String.split("\n", trim: true)
        |> Enum.reduce(%{}, fn line, acc ->
          [key, value] = String.split(line, ": ", parts: 2)
          true = key in allowed and not Map.has_key?(acc, key)
          value = String.trim(value)
          if source == :tunables, do: true = Regex.match?(~r/\A-?[0-9]{1,20}\z/, value)

          Map.put(
            acc,
            key,
            if(source == :descriptions and value == "", do: "", else: label(value))
          )
        end)

      {:ok, fields}
    end
  rescue
    _ -> {:error, :invalid_response}
  end

  defp sample_cpu(probe, wait, milliseconds) do
    with {:ok, before} <- stats(probe),
         first = counters(before),
         :ok <- wait.(milliseconds),
         {:ok, current} <- stats(probe) do
      deltas = Enum.zip_with(counters(current), first, &-/2)
      ticks = Enum.sum(deltas)
      true = ticks > 0 and Enum.all?(deltas, &(&1 >= 0))
      [user, nice, sys, intr, idle] = Enum.map(deltas, &Float.round(&1 * 100 / ticks, 2))

      {:ok,
       %{
         user: user,
         nice: nice,
         sys: sys,
         intr: intr,
         idle: idle,
         total: Float.round(100 - idle, 2)
       }, current}
    end
  rescue
    _ -> {:error, :invalid_response}
  end

  defp counters(stats) do
    [_, _, _, _, _] = stats["kern.cp_time"] |> String.split() |> Enum.map(&uint/1)
  end

  defp boot_time(raw) do
    [_, sec] = Regex.run(~r/\A\{ sec = ([0-9]+), usec = [0-9]+ \}/, raw)
    positive(sec)
  end

  defp decode(:disk, bytes) do
    %{"storage-system-information" => %{"filesystem" => rows}} = JSON.decode!(bytes)

    # FreeBSD df -b reports 512-byte blocks. Available space may be negative
    # when a filesystem is using its reserved blocks.
    devices =
      for row <- rows,
          type = String.trim(row["type"]),
          type in @filesystems do
        %{
          device: label(row["name"]),
          type: type,
          mountpoint: label(row["mounted-on"]),
          total_bytes: uint(row["total-blocks"]) * 512,
          used_bytes: uint(row["used-blocks"]) * 512,
          available_bytes: signed(row["available-blocks"]) * 512,
          used_pct: uint(row["used-percent"])
        }
      end

    %{devices: devices}
  end

  defp decode(:swap, bytes) do
    [header | lines] = String.split(bytes, "\n", trim: true)
    ["Device", "1K-blocks", "Used", "Avail", "Capacity"] = String.split(header)

    devices =
      for line <- lines,
          [device, total, used, _available, _percent] = String.split(line),
          String.starts_with?(device, "/dev/") do
        %{device: label(device), total_bytes: uint(total) * 1024, used_bytes: uint(used) * 1024}
      end

    %{swap: devices}
  end

  defp decode(:vmstat_mem, bytes) do
    %{
      "vmstat" => %{
        "malloc-statistics" => %{"memory" => [_ | _] = malloc},
        "memory-zone-statistics" => %{"zone" => [_ | _] = zones}
      }
    } = JSON.decode!(bytes)

    %{
      malloc:
        Enum.map(malloc, fn row ->
          %{
            type: label(row["type"]),
            in_use: uint(row["in-use"]),
            memory_bytes: uint(row["memory-use"]),
            requests: uint(row["requests"])
          }
        end),
      zones:
        Enum.map(zones, fn row ->
          %{
            name: label(row["name"]),
            size: uint(row["size"]),
            used: uint(row["used"]),
            free: uint(row["free"]),
            requests: uint(row["requests"]),
            fail: uint(row["fail"])
          }
        end)
    }
  end

  defp label(value) when is_binary(value) and byte_size(value) in 1..1024 do
    true = String.valid?(value) and not Regex.match?(~r/[\x00-\x1F\x7F]/, value)
    value
  end

  defp signed(value) when is_integer(value), do: value

  defp signed(value) when is_binary(value) and byte_size(value) in 1..20,
    do: String.to_integer(value)

  defp uint(value) do
    number = signed(value)
    true = number >= 0
    number
  end

  defp positive(value) do
    number = uint(value)
    true = number > 0
    number
  end
end
