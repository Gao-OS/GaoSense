defmodule GaoSense.Configd.SystemInfo do
  @moduledoc """
  Read-only FreeBSD system actions. CPU percentages use deltas across two
  observations of kern.cp_time. The stream action returns a single interval.
  Sysctl names supplied by a caller only select fields from the fixed probe.
  """
  alias GaoSense.Configd.Probe

  @oids ~w(hw.ncpu hw.physmem hw.pagesize kern.ostype kern.osrelease kern.boottime
           kern.cp_time vm.stats.vm.v_free_count vm.stats.vm.v_active_count
           vm.stats.vm.v_inactive_count vm.stats.vm.v_wire_count)
  @filesystems ~w(cd9660 msdosfs tmpfs ufs zfs)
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

  # Only return the existing allowlist. A whole-kernel dump can contain
  # environment strings, process arguments or device identifiers.
  def read("system.sysctl.gather", [], probe, _) do
    with {:ok, fields} when map_size(fields) > 0 <- stats(probe) do
      {:ok, Map.new(fields, fn {key, value} -> {key, %{name: key, value: value}} end)}
    else
      {:ok, _} -> {:error, :invalid_response}
      error -> error
    end
  end

  def read("system.sysctl.values", [csv], probe, _)
      when is_binary(csv) and byte_size(csv) in 1..256 do
    keys = String.split(csv, ",")

    if Enum.all?(keys, &(&1 in @oids)) and keys == Enum.uniq(keys) do
      with {:ok, fields} <- stats(probe) do
        if Enum.all?(keys, &is_map_key(fields, &1)),
          do: {:ok, Map.take(fields, keys)},
          else: {:error, :invalid_response}
      end
    else
      {:error, :invalid_parameters}
    end
  end

  def read("system.cpu.stream", args, probe, wait) when args in [[], ["1"]] do
    with {:ok, cpu, _} <- sample_cpu(probe, wait, 1_000), do: {:ok, cpu}
  end

  def read(_, _, _, _), do: {:error, :invalid_parameters}

  defp stats(probe) do
    with {:ok, bytes} <- probe.(:system_stats) do
      fields =
        bytes
        |> String.split("\n", trim: true)
        |> Enum.reduce(%{}, fn line, acc ->
          [key, value] = String.split(line, ": ", parts: 2)
          true = key in @oids and not Map.has_key?(acc, key)
          Map.put(acc, key, label(String.trim(value)))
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
