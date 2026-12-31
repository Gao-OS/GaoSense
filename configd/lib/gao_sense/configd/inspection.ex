defmodule GaoSense.Configd.Inspection do
  @moduledoc """
  Local read-only operator projections. Every source is chosen at build
  time. Neither the daemon nor a caller can provide a path or control verb.
  """
  alias GaoSense.Configd.{Config, FilterData, Limited, NetworkConfig}

  @unbound %{
    "unbound.status" => "status",
    "unbound.stats" => "stats_noreset",
    "unbound.dumpinfra" => "dump_infra",
    "unbound.dumpcache" => "dump_cache",
    "unbound.listlocaldata" => "list_local_data",
    "unbound.listlocalzones" => "list_local_zones",
    "unbound.listinsecure" => "list_insecure"
  }

  @generated %{
    "filter.list.automatic_source_nat" => "source_nat",
    "filter.list.automatic_destination_nat" => "destination_nat",
    "filter.list.non_mvc_rules" => "filter"
  }

  @xml %{
    "interface.gateways.list" => ~w(OPNsense Gateways gateway_item),
    "filter.list.legacy_rules" => ~w(filter rule),
    "filter.list.legacy_outbound_nat" => ~w(nat outbound rule)
  }

  def dispatch(name, [], probe) when is_map_key(@unbound, name) do
    verb = Map.fetch!(@unbound, name)
    lines = probe.({:unbound, verb}) |> String.split("\n", trim: true)
    dns(verb, lines)
  end

  def dispatch("unbound.check", [], probe) do
    :ok = probe.(:checkconf)
    %{valid: true}
  end

  def dispatch("dnsmasq.list.leases", [], probe) do
    # Keep only numeric lease metadata. DUID/client IDs and hostnames
    # must never be copied verbatim from wire-controlled lease fields.
    records =
      for line <- String.split(probe.(:leases), "\n", trim: true),
          not String.starts_with?(line, "duid ") do
        [expires, id, address, _, _] = String.split(line)
        true = Regex.match?(~r/\A[0-9]{1,20}\z/, expires)
        {:ok, parsed} = FilterData.ip(address)

        mac =
          if tuple_size(parsed) == 4 and
               Regex.match?(~r/\A(?:[a-f0-9]{2}:){5}[a-f0-9]{2}\z/i, id),
             do: String.downcase(id)

        %{address: to_string(:inet.ntoa(parsed)), expire: String.to_integer(expires), hwaddr: mac}
      end

    %{records: records}
  end

  def dispatch("filter.list.osfp", args, probe) when args in [[], ["json"]] do
    probe.(~w(-s osfp))
    |> FilterData.verbose()
    |> String.split("\n")
    |> Enum.drop(2)
    |> Enum.map(&(String.replace(&1, "\t", " ") |> String.trim()))
    |> Enum.reject(&(&1 == ""))
  end

  def dispatch(name, [], probe) when is_map_key(@generated, name) do
    # OPNsense stores internal rules separately from config.xml. Only
    # expose selected fields. Future plugin payloads must stay private.
    section = Map.fetch!(@generated, name)
    rulebook = JSON.decode!(probe.(:internal))
    rows = Map.get(rulebook, section, [])
    rows = if is_map(rows), do: Map.values(rows), else: rows
    true = is_list(rows)

    for row <- rows do
      true = is_map(row)

      row
      |> Map.take(~w(interface direction type action ipprotocol protocol from from_port to to_port
        target targetip source_net destination_net disabled prio))
      |> Map.filter(fn {_, x} ->
        is_boolean(x) or is_number(x) or (is_binary(x) and byte_size(x) <= 256)
      end)
    end
  end

  def dispatch(name, [], probe) when is_map_key(@xml, name) do
    {:ok, tree} = Config.parse(probe.(:xml))

    for row <- Config.select(tree, Map.fetch!(@xml, name)) do
      if name == "interface.gateways.list" do
        %{
          name: field(row, ["name"]),
          interface: field(row, ["interface"]),
          address: field(row, ["gateway"]),
          family: field(row, ["ipprotocol"]),
          disabled: field(row, ["disabled"]) == "1"
        }
      else
        %{
          action: field(row, ["type"]),
          direction: field(row, ["direction"]),
          interface: field(row, ["interface"]),
          protocol: field(row, ["protocol"]),
          family: field(row, ["ipprotocol"]),
          target: field(row, ["target"]),
          disabled: field(row, ["disabled"]) not in [nil, "0"],
          source: endpoint(row, "source"),
          destination: endpoint(row, "destination")
        }
      end
    end
  end

  def dispatch(name, args, probe),
    do: GaoSense.Configd.ApplianceInspection.dispatch(name, args, probe)

  defp endpoint(row, role) do
    %{
      network: field(row, [role, "network"]),
      address: field(row, [role, "address"]),
      port: field(row, [role, "port"]),
      any: field(row, [role, "any"]) != nil,
      negated: field(row, [role, "not"]) != nil
    }
  end

  defp field(row, path) do
    case Config.select(row, path) do
      [] ->
        nil

      [node] ->
        value = Config.text(node)
        true = is_binary(value) and byte_size(value) <= 256
        value
    end
  end

  defp dns("status", lines) do
    true = Enum.any?(lines, &String.starts_with?(&1, "unbound (pid "))
    %{status: :running}
  end

  defp dns("stats_noreset", [_ | _] = lines) do
    Map.new(lines, fn line ->
      [key, value] = String.split(line, "=", parts: 2)
      true = Regex.match?(~r/\A[0-9A-Za-z_.-]{1,192}\z/, key)
      true = Regex.match?(~r/\A-?[0-9]{1,30}(?:\.[0-9]{1,30})?\z/, value)
      {key, value}
    end)
  end

  defp dns("list_insecure", lines), do: Enum.map(lines, &domain/1)

  defp dns("list_local_zones", lines) do
    for line <- lines do
      [zone, type] = String.split(line)
      true = Regex.match?(~r/\A[a-zA-Z0-9_-]{1,64}\z/, type)
      %{zone: domain(zone), type: type}
    end
  end

  defp dns("dump_infra", lines) do
    for line <- lines do
      [ip, host | fields] = String.split(line)
      {:ok, _} = FilterData.ip(ip)

      values =
        for [key, value] <- Enum.chunk_every(fields, 2, 1),
            key in ~w(ttl rtt rto srtt var),
            Regex.match?(~r/\A-?[0-9]{1,20}\z/, value),
            into: %{},
            do: {key, String.to_integer(value)}

      %{ip: ip, host: domain(host), counters: values, lame: "lame" in fields}
    end
  end

  # The cache also contains message metadata. Ignore everything except
  # resource record headers. Omit record content, including TXT secrets.
  defp dns(verb, lines) when verb in ["dump_cache", "list_local_data"] do
    for line <- lines,
        [_, name, ttl, type] <-
          Regex.scan(~r/\A(\S+)\s+(?:([0-9]{1,10})\s+)?IN\s+([A-Za-z0-9-]{1,32})\s+/, line) do
      %{name: domain(name), ttl: if(ttl != "", do: String.to_integer(ttl)), rrtype: type}
    end
  end

  defp domain(value) do
    true = Regex.match?(~r/\A[^\s\x00-\x1F\x7f]{1,255}\z/, value)
    value
  end

  @commands %{
    carp_counters: ~w(/sbin/sysctl -i net.inet.carp.allow net.inet.carp.demotion),
    connections: ~w(/usr/local/sbin/swanctl --list-conns),
    processes: ~w(/bin/ps -ax -o pid=,ucomm=),
    activity: ~w(/bin/ps -ax -o pid=,pcpu=,rss=,ucomm=),
    formats: ~w(/sbin/sysctl -aF),
    syslog: ~w(/usr/local/sbin/syslog-ng-ctl stats),
    rootfs: ~w(/bin/df -T /),
    pools_zfs: ~w(/sbin/zpool list -H -p -o name,health,size,free),
    arp_cache: ~w(/usr/sbin/arp -an --libxo json),
    boot_environments: ~w(/sbin/bectl list -H),
    transfers: ~w(/usr/bin/wg show all transfer),
    handshakes: ~w(/usr/bin/wg show all latest-handshakes),
    ntpd: ~w(/usr/local/sbin/ntpq -pn),
    packages: ["/usr/local/sbin/pkg", "query", "%n %v %o %k %a"]
  }
  @pids %{
    unbound_pid: "/var/run/unbound.pid",
    portal_pid: "/var/run/lighttpd-api-dispatcher.pid",
    charon_pid: "/var/run/charon.pid",
    radvd_pid: "/var/run/radvd.pid",
    flowd_pid: "/var/run/flowd_aggregate.pid"
  }

  def read(id) when is_map_key(@commands, id), do: command(Map.fetch!(@commands, id))

  def read(id) when is_map_key(@pids, id) do
    path = Map.fetch!(@pids, id)

    case File.lstat(path) do
      {:error, :enoent} -> nil
      {:ok, %{size: size}} when size in 1..32 -> regular(path, false)
      _ -> throw(:unavailable)
    end
  end

  def read(:rulesets), do: GaoSense.Configd.CatalogRead.read_rulesets()
  def read(:passwd), do: regular("/etc/passwd", true)
  def read(:groups), do: regular("/etc/group", true)

  # An audit summary must describe a complete job. A log tail could
  # discard a prefix or a partial last line belonging to the next job.
  def read(:audit_progress) do
    bytes = regular("/tmp/pkg_upgrade.progress", true)
    true = String.ends_with?(bytes, "\n")
    String.replace_suffix(bytes, "\n", "")
  end

  def read(:upgrade_plan), do: regular("/tmp/pkg_upgrade.json", true)
  def read(:resolvers), do: regular("/etc/resolv.conf", false)
  def read({:memfile, family}), do: GaoSense.Configd.KeaMemfile.read(family)

  def read(:pending_interfaces) do
    case File.lstat("/tmp/.interfaces.todo") do
      {:error, :enoent} -> "{}"
      _ -> regular("/tmp/.interfaces.todo", true)
    end
  end

  def read(:kea4), do: GaoSense.Configd.ResolverRead.request(:inet)
  def read(:kea6), do: GaoSense.Configd.ResolverRead.request(:inet6)
  def read({:dns, host, type}), do: GaoSense.Configd.ResolverRead.resolve(host, type)

  def read(:xml) do
    case NetworkConfig.read_only() do
      {:ok, data} -> data
      _ -> throw(:unavailable)
    end
  end

  # Read daemon-controlled paths only as Unbound. One extra byte makes
  # oversized files fail the Limited collector rather than parse a prefix.
  def read(:dnsbl),
    do:
      command(
        ~w(/usr/sbin/chroot -u unbound -g unbound -G unbound / /usr/bin/head -c 2097153 /var/unbound/data/dnsbl.json)
      )

  def read(:devices) do
    with {:unix, :freebsd} <- :os.type(),
         {:ok, [_ | _] = rows} <- :inet.getifaddrs() do
      Map.new(rows, fn {name, attrs} ->
        addresses = for {:addr, ip} <- attrs, is_tuple(ip), do: to_string(:inet.ntoa(ip))
        {to_string(name), addresses}
      end)
    else
      _ -> throw(:unavailable)
    end
  end

  def read(:internal), do: regular("/tmp/rules_internal.json", true)
  def read(:leases), do: regular("/var/db/dnsmasq.leases", false)

  def read(:sample_checkconf) do
    command(
      ~w(/usr/sbin/chroot -u unbound -g unbound -G unbound / /usr/local/sbin/unbound-checkconf /var/unbound/unbound.conf)
    )

    :ok
  end

  def read({:sample_unbound, verb}) do
    true = verb in Map.values(@unbound)

    command(
      ~w(/usr/sbin/chroot -u unbound -g unbound -G unbound / /usr/local/sbin/unbound-control -c /var/unbound/unbound.conf -s 127.0.0.1@953) ++
        [verb]
    )
  end

  def read(:checkconf) do
    command(~w(/usr/local/sbin/unbound-checkconf /var/unbound/unbound.conf))
    :ok
  end

  def read({:unbound, verb}) do
    true = verb in Map.values(@unbound)
    command(["/usr/local/sbin/unbound-control", "-c", "/var/unbound/unbound.conf", verb])
  end

  def read({:review, id}), do: GaoSense.Configd.ImpactReview.read(id)
  def read({:transition, id}), do: GaoSense.Configd.TransitionReview.read(id)
  def read({:retention, id}), do: GaoSense.Configd.RetentionPlan.metadata(id)
  def read({:reporting, id}), do: GaoSense.Configd.ReportProbe.read(id, &command/1)
  def read(id), do: GaoSense.Configd.OperatorProbe.read(id, &command/1, &regular/2)

  defp command(args) do
    env = for {key, _} <- System.get_env(), do: {key, nil}

    case System.cmd("/bin/timeout", ~w(-k 1 3) ++ args,
           env: env,
           cd: "/",
           stderr_to_stdout: true,
           into: %Limited{}
         ) do
      {out, 0} -> out
      _ -> throw(:unavailable)
    end
  end

  # A root-owned regular file is required in sticky /tmp. The lease
  # file is in a system directory and may be owned by the DHCP daemon.
  @doc false
  def regular(path, require_root) do
    with {:ok, %{type: :regular, links: 1, size: n} = info} <- File.lstat(path),
         true <- (not require_root or info.uid == 0) and Bitwise.band(info.mode, 0o022) == 0,
         true <- n <= 2_097_152,
         {:ok, {:ok, bytes}} <-
           File.open(path, [:read, :binary, :raw], fn fd ->
             with {:ok, record} <- :file.read_file_info(fd),
                  true <- same?(info, File.Stat.from_record(record)) do
               if n == 0, do: {:ok, ""}, else: :file.read(fd, n + 1)
             end
           end),
         true <- byte_size(bytes) == n,
         {:ok, current} <- File.lstat(path),
         true <- same?(info, current) do
      bytes
    else
      _ -> throw(:unavailable)
    end
  end

  defp same?(a, b), do: %{a | atime: nil} == %{b | atime: nil}
end
