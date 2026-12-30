defmodule GaoSense.Configd.SystemInfoTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.SystemInfo

  @swap_header "Device            1K-blocks     Used    Avail Capacity\n"

  defp stats(cpu) do
    """
    hw.ncpu: 4
    hw.physmem: 4294967296
    hw.pagesize: 4096
    kern.ostype: FreeBSD
    kern.osrelease: 15.1-RELEASE-p1
    kern.boottime: { sec = #{System.system_time(:second) - 100}, usec = 12345 } Thu Dec  3 03:04:05 2026
    kern.cp_time: #{cpu}
    vm.stats.vm.v_free_count: 12345
    vm.stats.vm.v_active_count: 456
    vm.stats.vm.v_inactive_count: 789
    vm.stats.vm.v_wire_count: 12
    """
  end

  defp readings(first, second) do
    send(self(), {:stats, stats(first)})
    send(self(), {:stats, stats(second)})

    fn :system_stats ->
      receive do
        {:stats, raw} -> {:ok, raw}
      after
        0 -> {:error, :unavailable}
      end
    end
  end

  defp from_bytes(action, key, data) do
    SystemInfo.read(action, [], fn ^key -> {:ok, data} end, nil)
  end

  test "overview computes interval CPU usage, uptime and memory bytes without page-size assumptions" do
    probe = readings("1000 500 50 70 30", "1010 505 51 74 110")
    assert {:ok, overview} = SystemInfo.overview(probe, fn 200 -> :ok end)
    assert overview.os == "FreeBSD"
    assert overview.release == "15.1-RELEASE-p1"
    assert overview.cpu_count == 4
    assert overview.cpu_percent == 20.0
    assert overview.memory_bytes == 4_294_967_296
    assert overview.free_bytes == 12_345 * 4096
    assert overview.active_bytes == 456 * 4096
    assert overview.inactive_bytes == 789 * 4096
    assert overview.wired_bytes == 12 * 4096
    assert overview.uptime_seconds in 100..102
  end

  test "CPU action returns one interval and refuses stalled, reset and malformed counters" do
    probe = readings("10 10 10 10 10", "30 11 25 14 70")

    assert {:ok, %{user: 20.0, nice: 1.0, sys: 15.0, intr: 4.0, idle: 60.0, total: 40.0}} =
             SystemInfo.read("system.cpu.stream", ["1"], probe, fn 1_000 -> :ok end)

    for bad <- ["10 10 10 10 10", "9 20 40 10 10", "10 20 30", "10 10 20 xx 40"] do
      probe = readings("10 10 10 10 10", bad)

      assert {:error, :invalid_response} =
               SystemInfo.read("system.cpu.stream", [], probe, fn _ -> :ok end)
    end
  end

  test "selected CPU intervals stay bounded" do
    for seconds <- 2..3 do
      probe = readings("10 10 10 10 10", "30 11 25 14 70")

      wait = fn ms ->
        assert ms == seconds * 1000
        :ok
      end

      assert {:ok, %{total: 40.0}} =
               SystemInfo.read("system.cpu.stream", [to_string(seconds)], probe, wait)
    end
  end

  test "alert indicators distinguish missing data from unsafe or unreadable sources" do
    stat = fn
      "/tmp/rules.error" -> {:ok, %{type: :regular, uid: 0}}
      "/var/lib/php/tmp/PHP_errors.log" -> {:error, :eacces}
      "/etc/resolv.conf.local" -> {:ok, %{type: :symlink}}
      "/var/unbound/data/dnsbl_format_warning" -> {:error, :enoent}
      _ -> {:ok, %{type: :directory, uid: 0, mode: 0o755}}
    end

    ls = fn
      "/var/crash" -> {:ok, ["vmcore.0"]}
      "/usr/local/etc/dnsmasq.conf.d" -> {:ok, [".hidden.conf", "other"]}
      "/usr/local/etc/suricata/conf.d" -> {:ok, ["private.yaml"]}
      "/usr/local/etc/monit.opnsense.d" -> {:ok, List.duplicate("private", 513)}
      _ -> {:error, :eacces}
    end

    checks = GaoSense.Configd.SystemAlerts.collect(stat, ls)

    assert %{
             firewall: :error,
             php_errors: :unknown,
             resolver_override: :unknown,
             crash: :warning,
             unbound_blocklist: :ok,
             dnsmasq_override: :ok,
             ids_override: :notice,
             monit_override: :unknown,
             openssh_override: :unknown
           } = checks

    refute JSON.encode!(checks) =~ "private"
  end

  test "a fixed probe only selects explicitly requested sysctls and rejects ambiguous names" do
    probe = fn :system_stats -> {:ok, stats("1 2 3 4 5")} end
    keys = ["hw.ncpu,kern.ostype"]

    assert SystemInfo.read("system.sysctl.values", keys, probe, nil) ==
             {:ok, %{"hw.ncpu" => "4", "kern.ostype" => "FreeBSD"}}

    for output <- ["hw.ncpu: 1", "hw.ncpu: 1\nhw.ncpu: 2\nkern.ostype: FreeBSD"] do
      assert {:error, :invalid_response} =
               SystemInfo.read("system.sysctl.values", keys, fn _ -> {:ok, output} end, nil)
    end
  end

  test "unsupported input does not reach a probe" do
    for {name, args} <- [
          {"system.sysctl.values", ["hw.ncpu,"]},
          {"system.sysctl.values", ["kern.ostype,hw.ncpu=10"]},
          {"system.sysctl.values", ["hw.ncpu,hw.ncpu"]},
          {"system.sysctl.values", ["-a"]},
          {"system.sysctl.values", ["unregistered"]},
          {"system.sysctl.values", [nil]},
          {"system.cpu.stream", ["10"]},
          {"system.show.vmstat_mem", ["-z"]},
          {"system.diag.disk", ["extra"]},
          {"system.show.swapinfo", ["extra"]},
          {"system.status", ["dismiss"]},
          {"system.sysctl.defaults", ["hw.ncpu"]}
        ] do
      assert {:error, :invalid_parameters} = SystemInfo.invoke(name, args, %{}, %{})
    end
  end

  test "disk projects selected local filesystems, including negative reserved space" do
    fields = %{
      "name" => "zroot/example",
      "type" => "zfs  ",
      "mounted-on" => "/data",
      "total-blocks" => 32,
      "used-blocks" => 31,
      "available-blocks" => -1,
      "used-percent" => 103,
      "ignored" => "extra"
    }

    bytes =
      JSON.encode!(%{
        "storage-system-information" => %{"filesystem" => [fields, %{"type" => "devfs"}]}
      })

    assert {:ok, %{devices: [row]}} = from_bytes("system.diag.disk", :disk, bytes)

    assert row == %{
             device: "zroot/example",
             type: "zfs",
             mountpoint: "/data",
             total_bytes: 16384,
             used_bytes: 15872,
             available_bytes: -512,
             used_pct: 103
           }
  end

  test "swap uses KiB, does not double count totals and supports hosts without swap" do
    assert {:ok, %{swap: []}} = from_bytes("system.show.swapinfo", :swap, @swap_header)

    bytes =
      @swap_header <>
        "/dev/gpt/swap0 1024 8 1016 1%\n/dev/ada0 256 0 256 0%\nTotal 1280 8 1272 1%\n"

    assert {:ok,
            %{
              swap: [
                %{device: "/dev/gpt/swap0", total_bytes: 1_048_576, used_bytes: 8192},
                %{device: "/dev/ada0", used_bytes: 0}
              ]
            }} =
             from_bytes("system.show.swapinfo", :swap, bytes)
  end

  test "vmstat separates allocated memory from zone item counts" do
    bytes = """
    {"vmstat":{"malloc-statistics":{"memory":[{"type":"net","in-use":18,"memory-use":2500,"requests":32}]},
               "memory-zone-statistics":{"zone":[{"name":"mbuf","size":256,"used":5,"free":6,"requests":55,"fail":0}]}}}
    """

    assert {:ok,
            %{
              malloc: [%{type: "net", memory_bytes: 2500}],
              zones: [%{name: "mbuf", used: 5, size: 256}]
            }} =
             from_bytes("system.show.vmstat_mem", :vmstat_mem, bytes)
  end

  test "a malformed or failed measurement never becomes fabricated zero usage" do
    for {name, key, data} <- [
          {"system.diag.disk", :disk, "{}"},
          {"system.diag.disk", :disk,
           ~s({"storage-system-information":{"filesystem":[{"type":"zfs"}]}})},
          {"system.show.swapinfo", :swap, @swap_header <> "/dev/malformed 10"},
          {"system.show.swapinfo", :swap, "not a header"},
          {"system.show.vmstat_mem", :vmstat_mem, ~s({"vmstat":{}})}
        ] do
      assert {:error, :invalid_response} = from_bytes(name, key, data)

      assert {:error, :too_large} =
               SystemInfo.read(name, [], fn _ -> {:error, :too_large} end, nil)
    end
  end
end
