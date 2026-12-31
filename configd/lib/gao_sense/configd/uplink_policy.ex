defmodule GaoSense.Configd.UplinkPolicy do
  @moduledoc """
  A boot-local two-path policy for one IPv4 flow class. The root grant is
  also the complete allow rule. No default routes, arbitrary PF fragments,
  DNS names or user-selected probe targets are accepted.
  """
  alias GaoSense.Configd.{NetworkAdapter, PFPlan}
  alias GaoSense.Configd.NetworkAdapter.Probe

  @roles [:primary, :backup]
  @device ~r/\A[a-z][a-z0-9]{0,14}\z/
  @monitor ~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z/

  def parse(bytes) do
    {:ok,
     %{
       "version" => 1,
       "lan" => lan,
       "source" => src,
       "destination" => dst,
       "protocol" => proto,
       "port" => port,
       "primary" => a,
       "backup" => b
     } = cfg} =
      PFPlan.decode(bytes)

    true = map_size(cfg) == 8 and valid_dev?(lan)
    true = proto in ["tcp", "udp"] and port in 1..65535
    true = host(src) != host(dst)
    primary = link(a)
    backup = link(b)
    true = length(Enum.uniq([lan, primary.device, backup.device])) == 3
    true = primary.monitor != backup.monitor and primary.gateway != backup.gateway

    true =
      src not in [primary.gateway, backup.gateway] and
        dst not in [primary.gateway, backup.gateway]

    {:ok,
     %{
       lan: lan,
       src: src,
       dst: dst,
       protocol: proto,
       port: port,
       primary: primary,
       backup: backup
     }}
  rescue
    _ -> {:error, :invalid_policy}
  end

  defp link(%{"device" => dev, "monitor" => mon, "gateway" => ip} = link) do
    true = map_size(link) == 3 and valid_dev?(dev) and Regex.match?(@monitor, mon)
    host(ip)
    %{device: dev, monitor: mon, gateway: ip}
  end

  defp valid_dev?(dev),
    do:
      Regex.match?(@device, dev) and not String.starts_with?(dev, "lo") and
        dev not in ~w(all any self)

  defp host(ip) do
    {_, _, n, 32} = NetworkAdapter.network(ip <> "/32")
    <<a, b, _, _>> = <<n::32>>
    true = a in 1..223 and a != 127 and {a, b} != {169, 254}
    n
  end

  # Only directly connected next hops on different Ethernet networks.
  # A changed link identity or subnet resets all health counters.
  def context(cfg, run) do
    {:ok, all} = Probe.interfaces(run)

    links = [
      {cfg.lan, cfg.src},
      {cfg.primary.device, cfg.primary.gateway},
      {cfg.backup.device, cfg.backup.gateway}
    ]

    rows =
      for {dev, peer} <- links do
        {:ok, nic} = Probe.ethernet(all, dev)
        [cidr] = nic.addresses
        {lo, hi, local, bits} = NetworkAdapter.network(cidr)
        n = host(peer)
        true = bits in 1..30 and n > lo and n < hi and local != n and local > lo and local < hi

        %{
          mac: nic.mac,
          cidr: cidr,
          network: lo..hi,
          down: Enum.any?(nic.lines, &(&1 in ["status: no carrier", "status: inactive"]))
        }
      end

    true = length(Enum.uniq_by(rows, & &1.mac)) == 3

    true =
      for(x <- rows, y <- rows, x != y, do: Range.disjoint?(x.network, y.network)) |> Enum.all?()

    false = Enum.any?(rows, &(host(cfg.dst) in &1.network))

    for {_dev, nic} <- all, cidr <- nic.addresses do
      {_, _, ip, _} = NetworkAdapter.network(cidr)
      false = ip in Enum.map([cfg.src, cfg.dst, cfg.primary.gateway, cfg.backup.gateway], &host/1)
    end

    [_, p, b] = rows
    {:ok, {Enum.map(rows, &{&1.mac, &1.cidr}), %{primary: p.down, backup: b.down}}}
  rescue
    _ -> {:error, :link_conflict}
  end

  def sample(cfg, down, read) do
    Map.new(@roles, fn role ->
      name = cfg[role].monitor
      {role, if(down[role], do: :down, else: read_monitor(name, read))}
    end)
  end

  defp read_monitor(name, read) do
    data = read.(name)
    true = is_binary(data) and byte_size(data) <= 512
    [^name, delay, jitter, loss] = String.split(data)

    [us, _, pct] =
      for item <- [delay, jitter, loss] do
        true = Regex.match?(~r/\A[0-9]{1,10}\z/, item)
        String.to_integer(item)
      end

    true = pct <= 100

    cond do
      pct >= 50 -> :down
      us == 0 -> :unknown
      pct > 10 or us > 1_000_000 -> :degraded
      true -> :up
    end
  catch
    _, _ -> :unknown
  end

  # Count consecutive observations, never individual ICMP packets.
  # Keep the selected path through isolated losses. Fail back only after
  # sustained primary recovery. Never select an unproven fallback.
  def advance(previous, sample) do
    good = counters(previous, :good, sample, &(&1 == :up))
    bad = counters(previous, :bad, sample, &(&1 in [:unknown, :down]))
    current = previous[:selected] || :blocked

    selected =
      cond do
        current == :primary and bad.primary < 3 -> :primary
        current == :backup and good.primary >= 6 -> :primary
        current == :backup and bad.backup < 3 -> :backup
        good.primary >= 2 -> :primary
        good.backup >= 2 -> :backup
        true -> :blocked
      end

    %{selected: selected, health: sample, good: good, bad: bad}
  end

  defp counters(previous, key, sample, test) do
    Map.new(@roles, fn role ->
      count = previous[key][role] || 0
      {role, if(test.(sample[role]), do: min(6, count + 1), else: 0)}
    end)
  end

  def render(cfg, role) do
    match = "inet proto #{cfg.protocol} from #{cfg.src} to #{cfg.dst} port #{cfg.port}"

    if role == :blocked do
      "block drop in quick on #{cfg.lan} #{match}\n"
    else
      %{device: dev, gateway: ip} = cfg[role]
      "pass in quick on #{cfg.lan} route-to (#{dev} #{ip}) #{match} keep state\n"
    end
  end
end
