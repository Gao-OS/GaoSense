defmodule GaoSense.Configd.UplinkPolicy do
  @moduledoc """
  Boot-local IPv4 policies with tiered, weighted gateway groups. The root grant is
  also the complete allow rule. No default routes, arbitrary PF fragments,
  DNS names or user-selected probe targets are accepted.
  """
  alias GaoSense.Configd.{NetworkAdapter, PFPlan, UplinkStatus}
  alias GaoSense.Configd.NetworkAdapter.Probe

  @device ~r/\A[a-z][a-z0-9]{0,14}\z/
  @monitor ~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z/
  @legacy [[%{link: :primary, tier: 1, weight: 1}, %{link: :backup, tier: 2, weight: 1}]]

  def parse(bytes) when byte_size(bytes) in 1..16_384 do
    {:ok, raw} = PFPlan.decode(bytes)
    %{lan: lan, links: links, groups: groups, rules: rules} = cfg = decode(raw)
    true = valid_dev?(lan)
    gateways = Enum.map(links, fn {_, x} -> x.gateway end)
    unique!(gateways)
    unique!([lan | Enum.map(links, fn {_, x} -> x.device end)])
    unique!(Enum.map(links, fn {_, x} -> x.monitor end))
    unique!(Enum.map(rules, &Map.delete(&1, :group)))

    for r <- rules do
      true = r.protocol in ["tcp", "udp"] and r.port in 1..65535
      true = host(r.src) != host(r.dst) and r.src not in gateways and r.dst not in gateways
      true = r.group in 1..length(groups)
    end

    true = Enum.sort(Enum.uniq(Enum.map(rules, & &1.group))) == Enum.to_list(1..length(groups))
    true = MapSet.new(List.flatten(groups), & &1.link) == MapSet.new(links, &elem(&1, 0))
    {:ok, cfg}
  rescue
    _ -> {:error, :invalid_policy}
  end

  def parse(_), do: {:error, :invalid_policy}

  defp unique!(xs), do: true = Enum.uniq(xs) == xs

  defp decode(%{"version" => 1, "lan" => lan, "primary" => a, "backup" => b} = raw)
       when map_size(raw) == 8 do
    rule = raw |> Map.drop(~w(version lan primary backup)) |> Map.put("group", 1) |> rule()

    %{
      version: 1,
      lan: lan,
      links: [primary: link(a), backup: link(b)],
      groups: @legacy,
      rules: [rule]
    }
  end

  # References are one-based positions within this grant, never labels
  # supplied to pfctl or identifiers converted to atoms.
  defp decode(
         %{"version" => 2, "lan" => lan, "links" => links, "groups" => groups, "rules" => rules} =
           raw
       )
       when map_size(raw) == 5 and length(links) in 2..4 and length(groups) in 1..8 and
              length(rules) in 1..16 do
    paths = for {l, i} <- Enum.with_index(links, 1), do: {i, link(l)}

    %{
      version: 2,
      lan: lan,
      links: paths,
      groups: Enum.map(groups, &group(&1, length(links))),
      rules: Enum.map(rules, &rule/1)
    }
  end

  defp rule(
         %{
           "source" => src,
           "destination" => dst,
           "protocol" => proto,
           "port" => port,
           "group" => group
         } = row
       )
       when map_size(row) == 5 do
    %{src: src, dst: dst, protocol: proto, port: port, group: group}
  end

  defp group(members, n) when length(members) in 1..n//1 do
    pool =
      Enum.map(members, fn %{"link" => i, "tier" => t, "weight" => w} = m ->
        true = map_size(m) == 3 and i in 1..n and t in 1..4 and w in 1..8
        %{link: i, tier: t, weight: w}
      end)

    unique!(Enum.map(pool, & &1.link))

    for {_, tier} <- Enum.group_by(pool, & &1.tier) do
      true = Enum.sum_by(tier, & &1.weight) <= 16
    end

    pool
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

    sources = Enum.uniq(Enum.map(cfg.rules, & &1.src))
    destinations = Enum.uniq(Enum.map(cfg.rules, & &1.dst))
    uplinks = for {_, link} <- cfg.links, do: {link.device, [link.gateway]}

    rows =
      for {dev, peers} <- [{cfg.lan, sources} | uplinks] do
        {:ok, nic} = Probe.ethernet(all, dev)
        [cidr] = nic.addresses
        {lo, hi, local, bits} = NetworkAdapter.network(cidr)
        true = bits in 1..30 and local > lo and local < hi

        for peer <- peers do
          n = host(peer)
          true = n > lo and n < hi and local != n
        end

        %{
          mac: nic.mac,
          cidr: cidr,
          network: lo..hi,
          down: Enum.any?(nic.lines, &(&1 in ["status: no carrier", "status: inactive"]))
        }
      end

    unique!(Enum.map(rows, & &1.mac))

    true =
      for(x <- rows, y <- rows, x != y, do: Range.disjoint?(x.network, y.network)) |> Enum.all?()

    for dst <- destinations do
      false = Enum.any?(rows, &(host(dst) in &1.network))
    end

    reserved =
      MapSet.new(sources ++ destinations ++ Enum.flat_map(uplinks, &elem(&1, 1)), &host/1)

    for {_dev, nic} <- all, cidr <- nic.addresses do
      {_, _, ip, _} = NetworkAdapter.network(cidr)
      false = ip in reserved
    end

    down = Map.new(Enum.zip(cfg.links, tl(rows)), fn {{key, _}, row} -> {key, row.down} end)
    {:ok, {Enum.map(rows, &{&1.mac, &1.cidr}), down}}
  rescue
    _ -> {:error, :link_conflict}
  end

  def sample(cfg, down, read) do
    Map.new(cfg.links, fn {key, link} ->
      {key, if(down[key], do: :down, else: read_monitor(link.monitor, read))}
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

  # Sample and count each physical path once, even if several policies
  # give it different priorities. Hold-down is independent per group.
  def advance(previous, sample, cfg) do
    good = counters(previous, :good, sample, &(&1 == :up))
    bad = counters(previous, :bad, sample, &(&1 in [:unknown, :down]))

    selected =
      Enum.with_index(cfg.groups, fn members, i ->
        current = Enum.at(previous[:selected] || [], i, [])
        select(members, current, good, bad)
      end)

    %{selected: selected, health: sample, good: good, bad: bad}
  end

  defp select(members, current, good, bad) do
    active = Enum.filter(current, &(bad[&1.link] < 3))
    threshold = if active == [], do: 2, else: 6
    ready = Enum.filter(members, &(&1 in active or good[&1.link] >= threshold))

    case ready do
      [] ->
        []

      _ ->
        tier = Enum.min_by(ready, & &1.tier).tier
        Enum.filter(ready, &(&1.tier == tier))
    end
  end

  defp counters(previous, key, sample, test) do
    Map.new(sample, fn {role, signal} ->
      count = previous[key][role] || 0
      {role, if(test.(signal), do: min(6, count + 1), else: 0)}
    end)
  end

  def report(%{version: 1}, %{selected: [pool], health: health}) do
    Map.put(health, :status, if(pool == [], do: :blocked, else: hd(pool).link))
  end

  def report(cfg, %{selected: pools, health: health}) do
    groups =
      Enum.with_index(pools, fn pool, i ->
        rules = for {r, n} <- Enum.with_index(cfg.rules, 1), r.group == i + 1, do: n
        %{active: pool, rules: rules}
      end)

    status =
      cond do
        Enum.all?(pools, &(&1 == [])) -> :blocked
        Enum.any?(pools, &(&1 == [])) -> :partial
        true -> :ready
      end

    %{status: status, links: Enum.map(cfg.links, fn {k, _} -> health[k] end), groups: groups}
  end

  # Keep just the previous selection and a saturating counter per group.
  # Use positions for both grant versions, including primary (1) and backup (2).
  def decisions(cfg, next, last, checked) do
    keys = Enum.map(cfg.links, &elem(&1, 0))
    health = Enum.map(keys, &next.health[&1])
    positions = Map.new(Enum.with_index(keys, 1))

    Enum.with_index(cfg.groups, fn group, i ->
      members = Map.new(group, &{&1.link, &1.tier})
      tiers = Enum.map(keys, &members[&1])
      current = Enum.fetch!(next.selected, i)
      previous = Enum.at(last[:selected] || [], i)
      record = Enum.at(last[:decisions] || [], i)
      reason = UplinkStatus.reason(health, tiers, Enum.map(current, &positions[&1.link]))

      transition =
        cond do
          is_nil(record) or (record.changed_at != nil and record.changed_at > checked) ->
            %{changes: 0, changed_at: nil, previous: nil}

          previous == current ->
            record

          true ->
            %{
              changes: min(2_147_483_647, record.changes + 1),
              changed_at: checked,
              previous: Enum.map(previous, &positions[&1.link])
            }
        end

      Map.merge(transition, %{tiers: tiers, reason: reason})
    end)
  end

  def render(cfg, pools) do
    paths = Map.new(cfg.links)

    Enum.map_join(cfg.rules, "", fn rule ->
      match = "inet proto #{rule.protocol} from #{rule.src} to #{rule.dst} port #{rule.port}"

      case Enum.fetch!(pools, rule.group - 1) do
        [] ->
          "block drop in quick on #{cfg.lan} #{match}\n"

        pool ->
          target = route(pool, paths)
          "pass in quick on #{cfg.lan} route-to #{target} #{match} keep state\n"
      end
    end)
  end

  defp route([member], paths), do: hop(paths[member.link])

  defp route(pool, paths) do
    slots = Enum.flat_map(pool, fn m -> List.duplicate(hop(paths[m.link]), m.weight) end)
    "{ " <> Enum.join(slots, ", ") <> " } round-robin"
  end

  defp hop(link), do: "(#{link.device} #{link.gateway})"
end
