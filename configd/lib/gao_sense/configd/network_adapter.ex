defmodule GaoSense.Configd.NetworkAdapter do
  @moduledoc """
  Narrow, reversible FreeBSD edits. The gateway owns the transaction and
  reserves the interface names for its duration. Neither the journal nor
  the caller can supply commands. Re-probe before and after each write.

  A primary address swap first installs its replacement on the same
  subnet. At no point does it delete an unspecified primary address.
  A VLAN is cloned as parent.tag and renamed for OPNsense. Both intermediate
  states can be rolled back after a lost acknowledgement or VM restart.
  """

  alias GaoSense.Configd.NetworkAdapter.{IPv6, Link, Probe}
  import Bitwise, only: [bsl: 2]

  @addresses6 ~w(address6-add address6-set address6-delete)
  @routes6 ~w(route6-add route6-delete)
  @vlans ~w(vlan-add vlan-delete)
  @routes ~w(route-add route-delete)
  @links ~w(bridge-add bridge-delete lagg-add lagg-delete)
  @vips ~w(vip-add vip-delete)
  @add ~w(route6-add address6-add vlan-add route-add bridge-add lagg-add vip-add)
  @ifconfig "/sbin/ifconfig"
  @route "/sbin/route"
  @invalid {:error, :invalid_parameters}
  @drift {:error, :drift}

  def prepare(args), do: prepare(args, &run/2)

  # One batch may own several disjoint prefixes. Each prefix has its own
  # precondition and postcondition. Keep all unrelated FIB entries in the
  # baseline, so a sibling activation alone does not register as drift.
  @doc false
  def for_batch(ops, runner \\ &run/2) do
    prefixes = for %{"action" => action, "target" => net} <- ops, action in @routes, do: net
    vips = for %{"action" => action, "address" => addr} <- ops, action in @vips, do: addr
    ctx = %{run: runner, prefixes: prefixes, vips: vips}

    %{
      prepare: &prepare(&1, ctx),
      state: &state(&1, ctx),
      apply: &change(&1, :after, ctx),
      rollback: &change(&1, :before, ctx)
    }
  end

  defp command(%{run: runner}), do: runner
  defp command(runner), do: runner

  defp unaffected(rows, %{prefixes: prefixes, vips: vips}) do
    Enum.reject(rows, fn row ->
      row.destination in prefixes or
        (row.destination in vips and row.flags == "UHS" and row.netif == "lo0" and
           String.starts_with?(row.gateway, "link#") and not row.special)
    end)
  end

  defp unaffected(rows, _), do: rows

  defp stable_addresses(rows, %{vips: vips}), do: Enum.reject(rows, &(&1 in vips))
  defp stable_addresses(rows, _), do: rows

  @doc false
  def valid_gateway?(%{"action" => action, "target" => name, "address" => ip} = op)
      when map_size(op) == 3 and action in ~w(gateway-add gateway-delete) and
             is_binary(name) and byte_size(name) in 4..32 and is_binary(ip) and
             byte_size(ip) <= 15,
      do: Regex.match?(~r/\AGS_[A-Z0-9_]{1,29}\z/, name) and host?(ip)

  def valid_gateway?(%{"action" => action, "target" => name, "address" => ip} = op)
      when map_size(op) == 3 and action in ~w(gateway6-add gateway6-delete) and is_binary(name),
      do:
        byte_size(name) in 4..32 and Regex.match?(~r/\AGS_[A-Z0-9_]{1,29}\z/, name) and
          IPv6.host?(ip)

  def valid_gateway?(_), do: false

  @doc false
  def valid_member?(%{"action" => action} = op)
      when map_size(op) == 3 and
             (action in @routes or action in @routes6 or action in @vlans or action in @links or
                action in @vips),
      do: check(op) == :ok

  def valid_member?(op), do: valid_gateway?(op)

  @doc false
  def prepare([action, target, address], runner) do
    op = %{"action" => action, "target" => target, "address" => address}

    with :ok <- check(op),
         {:ok, op, status, context} <- snapshot(op, runner) do
      case status do
        :before -> {:ok, Map.put(op, "baseline", fingerprint(op, context))}
        :after -> {:error, :unchanged}
        _ -> @drift
      end
    end
  end

  def prepare(_, _), do: @invalid

  def validate(%{"baseline" => digest} = op)
      when map_size(op) == 5 and is_binary(digest) and byte_size(digest) == 64 do
    with :ok <- check(op),
         true <- Regex.match?(~r/\A[a-f0-9]{64}\z/, digest),
         true <- valid_context?(op) do
      :ok
    else
      _ -> @invalid
    end
  end

  def validate(_), do: @invalid

  defp check(%{"action" => "loopback-add", "target" => name, "address" => "unassigned"})
       when is_binary(name) and byte_size(name) in 3..5 do
    if Regex.match?(~r/\Alo[1-9][0-9]{0,2}\z/, name), do: :ok, else: @invalid
  end

  defp check(%{"action" => action, "target" => target, "address" => address})
       when action in @addresses6,
       do: if(nic?(target) and IPv6.static?(address), do: :ok, else: @invalid)

  defp check(%{"action" => action, "target" => target, "address" => address})
       when action in @routes6,
       do: if(IPv6.route?(target, address), do: :ok, else: @invalid)

  defp check(%{"action" => action, "target" => target, "address" => ports})
       when action in @links and is_binary(target) and byte_size(target) <= 9 and
              is_binary(ports) and byte_size(ports) <= 31 do
    pattern =
      if action in ~w(bridge-add bridge-delete),
        do: ~r/\Abridge(?:0|[1-9][0-9]{0,2})\z/,
        else: ~r/\Alagg(?:0|[1-9][0-9]{0,2})\z/

    with true <- Regex.match?(pattern, target),
         [a, b] <- String.split(ports, ","),
         true <- a != b and nic?(a) and nic?(b),
         do: :ok,
         else: (_ -> @invalid)
  end

  defp check(%{"action" => action, "target" => target, "address" => address})
       when is_binary(target) and is_binary(address) and byte_size(target) <= 18 and
              byte_size(address) <= 18 do
    valid =
      cond do
        action == "address-set" ->
          nic?(target) and usable?(address)

        action in @vips ->
          nic?(target) and String.ends_with?(address, "/32") and host?(ip(address)) and
            network(address) != nil

        action in @vlans ->
          nic?(target) and byte_size(target) + byte_size(address) < 15 and
            Regex.match?(~r/\A[1-9][0-9]{0,3}\z/, address) and String.to_integer(address) <= 4094

        action in @routes ->
          with {first, _, first, bits} when bits in 8..30 <- network(target),
               true <- host?(ip(target)) and host?(address) do
            not contains?(target, address)
          else
            _ -> false
          end

        true ->
          false
      end

    if valid, do: :ok, else: @invalid
  end

  defp check(_), do: @invalid

  defp valid_context?(%{"action" => "loopback-add", "owner" => token}) when is_binary(token),
    do: Regex.match?(~r/\A[0-9a-f]{32}\z/, token)

  defp valid_context?(%{"action" => "address6-add", "previous" => ""}), do: true

  defp valid_context?(%{"action" => "address6-delete", "address" => old, "previous" => old}),
    do: true

  defp valid_context?(%{"action" => "address6-set", "previous" => old, "address" => addr}),
    do: old != addr and IPv6.static?(old) and IPv6.same?(old, addr)

  defp valid_context?(%{"action" => "address-set", "previous" => old, "address" => new}) do
    usable?(old) and old != new and subnet(old) == subnet(new)
  end

  defp valid_context?(%{"action" => action, "previous" => primary, "address" => addr})
       when action in @vips do
    usable?(primary) and ip(primary) != ip(addr) and contains?(primary, ip(addr)) and
      usable?(ip(addr) <> "/" <> prefix(primary))
  end

  defp valid_context?(%{"action" => action, "device" => device, "target" => device})
       when action in @links,
       do: true

  defp valid_context?(%{"action" => action, "device" => device, "address" => tag})
       when action in @vlans,
       do: device == "vlan0." <> tag

  defp valid_context?(%{"action" => action, "device" => device})
       when action in @routes or action in @routes6,
       do: nic?(device)

  defp valid_context?(_), do: false

  def state(op), do: state(op, &run/2)

  @doc false
  def state(op, runner) do
    case phase(op, runner) do
      status when status in [:both, :partial] -> @drift
      status -> status
    end
  end

  defp phase(op, runner) do
    with :ok <- validate(op),
         {:ok, observed, status, context} <- snapshot(op, runner) do
      if observed == Map.delete(op, "baseline") and
           fingerprint(observed, context) == op["baseline"],
         do: status,
         else: @drift
    end
  end

  def apply(op), do: change(op, :after, &run/2)
  def rollback(op), do: change(op, :before, &run/2)

  @doc false
  def change(op, goal, runner) when goal in [:before, :after] do
    case phase(op, runner) do
      :before when goal == :before -> :ok
      status when goal == :after and status in [:after, :partial, :both] -> @drift
      {:error, _} = error -> error
      status -> write(op, status, goal, runner)
    end
  end

  defp write(%{"action" => "loopback-add"} = op, _, :after, runner),
    do: configure(op, :after, Link.create(op), runner)

  defp write(%{"action" => "loopback-add", "target" => dev} = op, _, :before, runner),
    do: configure(op, :before, [dev, "destroy"], runner)

  defp write(%{"action" => "address6-set", "target" => dev} = op, status, goal, runner) do
    {add, remove} =
      if goal == :after,
        do: {op["address"], op["previous"]},
        else: {op["previous"], op["address"]}

    with :ok <-
           if(status in [:both, :partial], do: :ok, else: install6(op, dev, add, :both, runner)),
         now = phase(op, runner),
         true <- now == :both or (goal == :before and now == :partial) do
      configure(op, goal, [dev, "inet6", ip(remove), "-alias"], runner)
    else
      _ -> {:error, :unconfirmed}
    end
  end

  defp write(%{"action" => action, "target" => dev, "address" => addr} = op, _, goal, runner)
       when action in @addresses6 do
    if adding?(action, goal),
      do: install6(op, dev, addr, goal, runner),
      else: configure(op, goal, [dev, "inet6", ip(addr), "-alias"], runner)
  end

  defp write(%{"action" => action} = op, _, goal, runner) when action in @routes6 do
    verb = if adding?(action, goal), do: "add", else: "delete"
    verify(op, goal, @route, ["-n", verb, "-inet6", op["target"], op["address"]], runner)
  end

  defp write(%{"action" => "address-set"} = op, status, goal, runner) do
    {add, remove} =
      if goal == :after,
        do: {op["address"], op["previous"]},
        else: {op["previous"], op["address"]}

    dev = op["target"]

    with :ok <- install_alias(op, dev, add, status, runner) do
      configure(op, goal, [dev, "inet", ip(remove), "-alias"], runner)
    end
  end

  defp write(%{"action" => action, "device" => name} = op, status, goal, runner)
       when action in @vlans do
    tmp = temporary(op)

    argv =
      case {status, adding?(action, goal)} do
        {:partial, true} -> [tmp, "name", name]
        {:partial, false} -> [tmp, "destroy"]
        {_, true} -> [tmp, "create", "name", name]
        {_, false} -> [name, "destroy"]
      end

    configure(op, goal, argv, runner)
  end

  defp write(%{"action" => action, "target" => dev, "address" => addr} = op, _, goal, runner)
       when action in @vips do
    args = if adding?(action, goal), do: [addr, "alias"], else: [ip(addr), "-alias"]
    configure(op, goal, [dev, "inet" | args], runner)
  end

  defp write(%{"action" => action} = op, status, goal, runner) when action in @links do
    # An interrupted re-creation during compensation can leave our marked
    # clone with only its first member. Start from a verified absence.
    case {status, adding?(action, goal)} do
      {:partial, true} ->
        with :ok <- configure(op, :after, [op["device"], "destroy"], runner),
             do: change(op, goal, runner)

      {_, true} ->
        configure(op, goal, Link.create(op), runner)

      {_, false} ->
        configure(op, goal, [op["device"], "destroy"], runner)
    end
  end

  defp write(op, _, goal, runner) do
    verb = if adding?(op["action"], goal), do: "add", else: "delete"
    verify(op, goal, @route, ["-n", verb, "-net", op["target"], op["address"]], runner)
  end

  # Never bypass FreeBSD duplicate address detection. Wait for the address
  # to become usable before retiring a prior address or issuing the ticket.
  defp install6(op, dev, cidr, expected, runner) do
    args = ["-n", dev, "inet6", ip(cidr), "prefixlen", "64", "alias"]

    adding =
      op["action"] == "address6-add" or (op["action"] == "address6-set" and op["address"] == cidr)

    with true <- not adding or IPv6.dad?(dev, command(runner)),
         {:ok, _} <- command(runner).(@ifconfig, args) do
      await6(op, expected, runner, System.monotonic_time(:millisecond) + 6000)
    else
      _ -> {:error, :unconfirmed}
    end
  end

  defp await6(op, expected, runner, deadline) do
    cond do
      phase(op, runner) == expected ->
        :ok

      System.monotonic_time(:millisecond) >= deadline ->
        {:error, :unconfirmed}

      true ->
        Process.sleep(150)
        await6(op, expected, runner, deadline)
    end
  end

  defp install_alias(_, _, _, :partial, _), do: :ok

  defp install_alias(op, dev, add, _, runner),
    do: configure(op, :partial, [dev, "inet", add, "alias"], runner)

  # Never let ifconfig guess a kernel module to load from a device name.
  defp configure(op, expected, argv, runner),
    do: verify(op, expected, @ifconfig, ["-n" | argv], runner)

  defp verify(op, expected, path, argv, runner) do
    with {:ok, _} <- command(runner).(path, argv),
         ^expected <- phase(op, runner) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  defp adding?(action, goal), do: action in @add == (goal == :after)
  defp membership(action, present), do: if(present == action in @add, do: :after, else: :before)
  defp temporary(op), do: op["target"] <> "." <> op["address"]

  defp fingerprint(op, context) do
    data = [op["action"], op["target"], op["address"], op["device"] || op["previous"], context]
    :crypto.hash(:sha256, JSON.encode!(data)) |> Base.encode16(case: :lower)
  end

  defp snapshot(op, runner) do
    with {:ok, interfaces} <- Probe.interfaces(command(runner)) do
      observe(Map.delete(op, "baseline"), interfaces, runner)
    end
  end

  defp observe(%{"action" => "loopback-add"} = op, nics, _) do
    Link.loopback(op, nics)
  end

  defp observe(%{"action" => action} = op, nics, runner)
       when action in @addresses6 or action in @routes6 do
    with {:ok, observed, _, _} = result <- IPv6.observe(op, nics, command(runner)) do
      if action in @addresses6 or nic?(observed["device"]), do: result, else: @drift
    end
  end

  defp observe(
         %{"action" => "address-set", "target" => dev, "address" => new} = op,
         interfaces,
         _
       ) do
    with {:ok, nic} <- Probe.ethernet(interfaces, dev),
         [first | _] = rows <- Probe.plain_addresses(nic),
         old = Map.get(op, "previous", first),
         true <- Map.has_key?(op, "previous") or length(rows) == 1,
         true <- usable?(old) and subnet(old) == subnet(new),
         true <- Enum.all?(rows, &usable?/1),
         false <- other_subnet_owner?(interfaces, dev, new) do
      status =
        case rows do
          [^new] -> :after
          [^old] -> :before
          [^new, ^old] -> :partial
          [^old, ^new] -> :partial
          _ -> nil
        end

      if status,
        do: {:ok, Map.put(op, "previous", old), status, Probe.identity(nic)},
        else: @drift
    else
      _ -> @drift
    end
  end

  defp observe(%{"action" => action, "target" => dev, "address" => addr} = op, interfaces, _)
       when action in @vips do
    with {:ok, nic} <- Probe.ethernet(interfaces, dev),
         [primary | aliases] <- Probe.plain_addresses(nic) |> Enum.reverse(),
         true <- Enum.all?(aliases, &(is_binary(&1) and String.ends_with?(&1, "/32"))),
         true <- Enum.uniq(aliases) == aliases,
         true <- addr not in aliases or List.last(aliases) == addr,
         false <- other_subnet_owner?(interfaces, dev, addr),
         observed = Map.put(op, "previous", primary),
         true <- valid_context?(observed) do
      status = membership(action, addr in aliases)
      {:ok, observed, status, [Probe.identity(nic), List.delete(aliases, addr)]}
    else
      _ -> @drift
    end
  end

  defp observe(%{"action" => action, "target" => dev} = op, interfaces, _)
       when action in @links do
    with {:ok, where, context} <- Link.observe(op, interfaces) do
      status = if where == :partial, do: :partial, else: membership(action, where == :present)
      {:ok, Map.put(op, "device", dev), status, context}
    end
  end

  defp observe(%{"action" => action, "target" => dev, "address" => tag} = op, interfaces, runner)
       when action in @vlans do
    name = "vlan0." <> tag

    with {:ok, nic} <- Probe.ethernet(interfaces, dev),
         {:ok, where} <- Probe.vlan(interfaces, nic, tag, name, temporary(op)) do
      status = if where == :partial, do: :partial, else: membership(action, where == :present)

      {:ok, Map.put(op, "device", name), status,
       [Probe.identity(nic), stable_addresses(nic.addresses, runner)]}
    end
  end

  defp observe(%{"action" => action, "target" => net, "address" => gw} = op, interfaces, runner)
       when action in @routes do
    addresses = for {dev, nic} <- interfaces, cidr <- nic.addresses, do: {dev, cidr}

    with [{dev, cidr}] <- Enum.filter(addresses, fn {_, addr} -> contains?(addr, gw) end),
         true <- nic?(dev) and usable?(cidr) and ip(cidr) != gw,
         true <- usable?(gw <> "/" <> prefix(cidr)),
         false <- Enum.any?(addresses, fn {_, addr} -> overlaps?(addr, net) end),
         {:ok, nic} <- Probe.ethernet(interfaces, dev),
         [^cidr] <- stable_addresses(Probe.plain_addresses(nic), runner),
         {:ok, rows} <- Probe.routes(command(runner)),
         {target, others} = Enum.split_with(rows, &(&1.destination == net)),
         true <- valid_target?(target, gw, nic),
         true <- directly_connected?(others, gw, cidr, nic) do
      context = [Probe.identity(nic), cidr, Enum.sort(unaffected(others, runner))]
      {:ok, Map.put(op, "device", dev), membership(action, target != []), context}
    else
      {:error, _} = error -> error
      _ -> @drift
    end
  end

  defp valid_target?([], _, _), do: true

  defp valid_target?([row], gateway, nic) do
    row.flags == "UGS" and row.gateway == gateway and row.netif == nic.name and
      row.weight == 1 and row.mtu == nic.mtu and not row.special
  end

  defp valid_target?(_, _, _), do: false

  defp directly_connected?(rows, gw, cidr, nic) do
    via =
      Enum.filter(rows, fn row ->
        dest = row.destination

        dest != "default" and contains?(dest, gw) and
          String.to_integer(prefix(dest)) >= String.to_integer(prefix(cidr))
      end)

    case via do
      [%{flags: "U", gateway: "link#" <> idx, netif: dev, destination: dest, special: false}] ->
        dev == nic.name and subnet(dest) == subnet(cidr) and
          Regex.match?(~r/\A[1-9][0-9]*\z/, idx)

      _ ->
        false
    end
  end

  defp other_subnet_owner?(interfaces, dev, new) do
    Enum.any?(interfaces, fn {name, nic} ->
      name != dev and Enum.any?(nic.addresses, &overlaps?(&1, new))
    end)
  end

  defp nic?(name) do
    is_binary(name) and byte_size(name) <= 15 and
      Regex.match?(~r/\A[a-z][a-z0-9]*[0-9][ab]?\z/, name) and
      not String.starts_with?(
        name,
        ~w(lo vlan bridge lagg tap tun gif gre wg pflog pfsync enc carp)
      )
  end

  defp host?(value) do
    case number(value) do
      n when is_integer(n) ->
        n >= 0x01000000 and n < 0xE0000000 and div(n, 0x1000000) != 127 and
          div(n, 65536) != 0xA9FE

      _ ->
        false
    end
  end

  defp usable?(cidr) do
    case network(cidr) do
      {first, last, n, bits} when bits in 8..30 and n > first and n < last -> host?(ip(cidr))
      _ -> false
    end
  end

  defp overlaps?(left, right) do
    {a, b, _, _} = network(left)
    {c, d, _, _} = network(right)
    a <= d and c <= b
  end

  defp contains?(cidr, host) do
    {lo, hi, _, _} = network(cidr)
    number(host) in lo..hi
  end

  defp ip(cidr), do: hd(String.split(cidr, "/"))
  defp prefix(cidr), do: List.last(String.split(cidr, "/"))

  defp subnet(cidr) do
    {lo, hi, _, _} = network(cidr)
    {lo, hi}
  end

  @doc false
  def network(cidr) when is_binary(cidr) and byte_size(cidr) <= 18 do
    with [ip, width] <- String.split(cidr, "/"),
         true <- Regex.match?(~r/\A(?:[0-9]|[12][0-9]|3[012])\z/, width),
         n when is_integer(n) <- number(ip) do
      bits = String.to_integer(width)
      size = bsl(1, 32 - bits)
      first = div(n, size) * size
      {first, first + size - 1, n, bits}
    else
      _ -> nil
    end
  end

  def network(_), do: nil

  defp number(ip) do
    case :inet.parse_ipv4strict_address(:binary.bin_to_list(ip)) do
      {:ok, {a, b, c, d}} ->
        <<n::32>> = <<a, b, c, d>>
        n

      _ ->
        nil
    end
  end

  defp run(path, args), do: GaoSense.Configd.GatewayAdapter.run(path, args)
end
