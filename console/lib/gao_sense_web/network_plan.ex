defmodule GaoSenseWeb.NetworkPlan do
  @moduledoc """
  Session-local drafts. Only the fixed gateway verbs below can appear in
  command output. No process, privileged socket or file access is needed.
  """
  alias GaoSense.FirewallPlan

  @actions %{
    "address-set" => "interface.reconfigure",
    "address6-add" => "interface.reconfigure",
    "address6-set" => "interface.reconfigure",
    "address6-delete" => "interface.reconfigure",
    "vlan-add" => "interface.vlan.configure",
    "vlan-delete" => "interface.vlan.configure",
    "route-add" => "interface.routes.configure",
    "route-delete" => "interface.route.del"
  }
  @links ~w(interface.bridge.configure interface.lagg.configure interface.vip.configure)
  @definitions Enum.uniq(Map.values(@actions) ++ @links)
  @fields %{
    "aliases" => ~w(name type values),
    "rules" => ~w(action interface family protocol source source_port destination port),
    "nat" => ~w(interface protocol source source_port destination port target port_mode),
    "forwards" => ~w(interface protocol source source_port port target target_port)
  }
  @plan %{"version" => 1, "aliases" => [], "rules" => [], "nat" => [], "forwards" => []}

  def empty, do: @plan
  def fields(kind), do: Map.fetch!(@fields, kind)

  def context(:demo, %{interfaces: interfaces}) do
    local = [
      %{id: "lan", device: "igb0", enabled: true},
      %{id: "wan", device: "igb1", enabled: true},
      %{id: "opt1", device: "igb2", enabled: true},
      %{id: "opt2", device: "igb3", enabled: true}
    ]

    context_for(local, interfaces, @definitions, :demo)
  end

  def context(:local, %{
        interfaces: interfaces,
        compat: %{config: config, actions: actions, imported_at: at}
      }) do
    allowed =
      for %{support: "local", name: name} <- actions, name in @definitions, do: name

    context_for(config.interfaces, interfaces, allowed, at)
  end

  def context(_, _), do: context_for([], [], [], nil)

  defp context_for(config, interfaces, actions, imported) do
    %{
      assignments: mapped(config, interfaces),
      members: members(config, interfaces),
      actions: actions,
      imported: imported
    }
  end

  # This is a shortlist only. The watchdog verifies MTU, VLAN children,
  # existing membership, XML ownership and the live kernel before any write.
  defp members(config, interfaces) do
    assigned = Enum.group_by(config, & &1.device)
    ids = Enum.frequencies_by(config, & &1.id)
    counts = Enum.frequencies_by(interfaces, & &1.name)

    for %{name: dev, description: "No addresses", status: status} <- interfaces,
        status in [:running, :stopped],
        counts[dev] == 1 and physical?(dev),
        reduce: %{"bridge" => [], "lagg" => []} do
      groups ->
        case assigned[dev] do
          [%{enabled: true, id: id}] when is_binary(id) ->
            if ids[id] == 1 and Regex.match?(~r/\Aopt[1-9][0-9]*\z/, id),
              do: Map.update!(groups, "bridge", &[{dev, String.upcase(id) <> " · " <> dev} | &1]),
              else: groups

          nil ->
            Map.update!(groups, "lagg", &[{dev, dev} | &1])

          _ ->
            groups
        end
    end
    |> Map.new(fn {kind, ports} -> {kind, Enum.sort(ports)} end)
  end

  defp mapped(config, interfaces) do
    devices = Enum.frequencies_by(config, & &1.device)
    ids = Enum.frequencies_by(config, & &1.id)
    actual = Enum.group_by(interfaces, & &1.name)

    for %{id: id, device: dev, enabled: true} <- config,
        is_binary(dev) and byte_size(dev) in 1..15,
        Regex.match?(~r/\A(?:lan|wan|opt[1-9][0-9]*)\z/, id),
        Regex.match?(~r/\A[a-z][a-z0-9]*[0-9](?:[ab]|\.[0-9]+)?\z/, dev),
        ids[id] == 1 and devices[dev] == 1,
        [%{status: :running, description: description}] <- [actual[dev]] do
      %{id: id, device: dev, addresses: description}
    end
  end

  def physical(assignments), do: Enum.filter(assignments, &physical?(&1.device))

  def physical?(name) do
    byte_size(name) in 2..15 and Regex.match?(~r/\A[a-z][a-z0-9]*[0-9][ab]?\z/, name) and
      not String.starts_with?(
        name,
        ~w(lo vlan bridge lagg tap tun gif gre wg pflog pfsync enc carp)
      )
  end

  def link(ctx, kind, fields) when kind in ~w(bridge lagg) do
    name = fields["link"]
    primary = fields["first"]
    secondary = fields["second"]
    candidates = ctx.members[kind]

    with true <- "interface.#{kind}.configure" in ctx.actions,
         true <- is_binary(name) and String.starts_with?(name, kind),
         true <- unsigned?(String.replace_prefix(name, kind, ""), 0..999),
         true <- primary != secondary and List.keymember?(candidates, primary, 0),
         true <- List.keymember?(candidates, secondary, 0) do
      {:ok, name, primary <> "," <> secondary}
    else
      _ ->
        {:error,
         "Use #{kind}0–#{kind}999 and two distinct eligible ports. Import the local #{kind} action first."}
    end
  end

  def vip(ctx, op, %{"device" => device, "alias" => address}) when is_binary(address) do
    with true <- "interface.vip.configure" in ctx.actions,
         %{addresses: addresses} <- Enum.find(physical(ctx.assignments), &(&1.device == device)),
         [ip, "32"] <- String.split(address, "/"),
         {:ok, _} <- ipv4(ip),
         current = String.split(addresses, ", ", trim: true),
         true <- Enum.any?(current, &(&1 != ip and match?({:ok, _}, ipv4(&1)))),
         true <- if(op == "vip-add", do: ip not in current, else: ip in current) do
      {:ok, device, address}
    else
      _ ->
        {:error,
         "Use a /32 alias on an active static IPv4 interface. Add an unused IP or remove a present alias. Import the local VIP action first."}
    end
  end

  def vip(_, _, _), do: {:error, "Choose an interface and enter an IPv4 alias with /32."}

  def network(ctx, op, fields) do
    with {:ok, args} <- network_args(ctx, op, fields),
         do: {:ok, Enum.join(["gaosense-gateway" | args], " ")}
  end

  def network_args(ctx, op, fields) when is_map_key(@actions, op) do
    with true <- @actions[op] in ctx.actions,
         {:ok, rev} <- revision(fields["revision"]),
         {:ok, target, value} <- operands(physical(ctx.assignments), op, fields) do
      {:ok, ["persist", rev, op, target, value]}
    else
      false ->
        {:error, "Reimport the matching local action definition before planning this change."}

      error ->
        error
    end
  end

  def gateway(ctx, fields, ipv6 \\ false) do
    name = fields["name"]
    ip = fields["gateway"]

    with true <- "interface.routes.configure" in ctx.actions,
         true <- is_binary(name) and Regex.match?(~r/\AGS_[A-Z0-9_]{1,29}\z/, name),
         {:ok, _} <- if(ipv6, do: GaoSenseWeb.NetworkIPv6.next_hop(ctx, ip), else: ipv4(ip)),
         false <-
           Enum.any?(ctx.assignments, &(ip in String.split(&1.addresses, ", ", trim: true))) do
      {:ok, name, ip}
    else
      _ ->
        {:error,
         "Use an on-link #{if ipv6, do: "IPv6", else: "IPv4"} gateway and a GS_ name with 1–29 uppercase letters, digits or underscores. Import the local route action first."}
    end
  end

  defp operands(interfaces, "address6-" <> _ = op, fields),
    do: GaoSenseWeb.NetworkIPv6.address(interfaces, op, fields)

  defp operands(interfaces, op, fields) when op in ["route-add", "route-delete"] do
    with {:ok, ip, width, size} <- cidr(fields["prefix"]),
         true <- rem(ip, size) == 0,
         {:ok, gateway} <- ipv4(fields["gateway"]),
         false <- gateway in ip..(ip + size - 1),
         true <- interfaces != [] and width in 8..30 do
      {:ok, fields["prefix"], fields["gateway"]}
    else
      _ -> {:error, "Use a canonical IPv4 network (/8–/30) and a named gateway IP outside it."}
    end
  end

  defp operands(interfaces, op, fields) do
    case Enum.find(interfaces, &(&1.device == fields["device"])) do
      nil ->
        {:error, "Choose an active physical interface from the current snapshot."}

      nic when op == "address-set" ->
        previous =
          String.split(nic.addresses, ", ", trim: true) |> Enum.reject(&String.contains?(&1, ":"))

        with [old] <- previous,
             {:ok, current} <- ipv4(old),
             {:ok, ip, _, size} <- cidr(fields["address"]),
             true <- div(ip, size) == div(current, size) and ip != current,
             true <- rem(ip, size) in 1..(size - 2) do
          {:ok, nic.device, fields["address"]}
        else
          _ ->
            {:error,
             "Use a different host in the current IPv4 subnet (/8–/30) on a NIC with one IPv4 address."}
        end

      nic ->
        tag = fields["tag"]

        if unsigned?(tag, 1..4094) and byte_size(nic.device) + byte_size(tag) < 15,
          do: {:ok, nic.device, tag},
          else:
            {:error,
             "Use a tag from 1 to 4094. The parent and tag must fit in 15 characters including the dot."}
    end
  end

  def range(prefix) do
    {:ok, ip, _, size} = cidr(prefix)
    ip..(ip + size - 1)
  end

  defp cidr(text) when is_binary(text) and byte_size(text) <= 18 do
    with [ip, bits] <- String.split(text, "/"),
         {:ok, address} <- ipv4(ip),
         true <- unsigned?(bits, 8..30) do
      prefix = String.to_integer(bits)
      {:ok, address, prefix, Integer.pow(2, 32 - prefix)}
    else
      _ -> :error
    end
  end

  defp cidr(_), do: :error

  defp ipv4(ip) when is_binary(ip) and byte_size(ip) <= 15 do
    with {:ok, {a, b, c, d} = parts} when a in 1..223 and a != 127 and {a, b} != {169, 254} <-
           :inet.parse_ipv4strict_address(:binary.bin_to_list(ip)),
         ^ip <- to_string(:inet.ntoa(parts)) do
      <<value::32>> = <<a, b, c, d>>
      {:ok, value}
    else
      _ -> :error
    end
  end

  defp ipv4(_), do: :error

  defp unsigned?(s, range) when is_binary(s) and byte_size(s) in 1..19 do
    Regex.match?(~r/\A(?:0|[1-9][0-9]*)\z/, s) and String.to_integer(s) in range
  end

  defp unsigned?(_, _), do: false

  def revision(text) do
    if unsigned?(text, 0..9_223_372_036_854_775_806),
      do: {:ok, text},
      else: {:error, "Enter the current revision from gaosense-gateway status."}
  end

  def trial("restore", fields) do
    with {:ok, rev} <- revision(fields["revision"]), do: {:ok, "gaosense-gateway restore #{rev}"}
  end

  def trial("firewall", fields) do
    with {:ok, rev} <- revision(fields["revision"]),
         digest when is_binary(digest) and byte_size(digest) == 64 <- fields["digest"],
         true <- Regex.match?(~r/\A[a-f0-9]{64}\z/, digest) do
      {:ok, "gaosense-gateway firewall #{rev} #{digest}"}
    else
      {:error, _} = error ->
        error

      _ ->
        {:error,
         "Enter the 64 lowercase hexadecimal characters returned by the local PF compiler."}
    end
  end

  def defaults("nat"),
    do: %{"protocol" => "any", "source_port" => "any", "port" => "any", "port_mode" => "auto"}

  def defaults(kind) when kind in ~w(rules forwards), do: %{"source_port" => "any"}
  def defaults("aliases"), do: %{}

  def draft(plan, kind, fields, index, interfaces) do
    # Keep the legacy shape for edits that do not use optional match fields.
    defaults = defaults(kind)

    item =
      Map.take(fields, fields(kind))
      |> Map.reject(fn {k, v} -> Map.fetch(defaults, k) == {:ok, v} end)

    item =
      if kind == "aliases" do
        Map.update(item, "values", [], &String.split(&1, ~r/[\s,]+/, trim: true))
      else
        item
      end

    plan = GaoSenseWeb.PolicyDraft.rename(plan, kind, index, item)

    updated =
      Map.update!(plan, kind, fn rows ->
        if is_nil(index), do: rows ++ [item], else: List.replace_at(rows, index, item)
      end)

    with true <- kind == "aliases" or Enum.any?(interfaces, &(&1.id == item["interface"])),
         :ok <- FirewallPlan.validate_draft(updated) do
      {:ok, updated}
    else
      false -> {:error, :interface}
      error -> error
    end
  end

  def export(plan, interfaces) do
    with :ok <- FirewallPlan.validate(plan),
         known = Enum.flat_map(interfaces, &[&1.id, &1.id <> "ip"]),
         endpoints =
           for(
             kind <- ~w(rules nat forwards),
             item <- plan[kind],
             key <- ~w(interface source destination target),
             is_binary(item[key]),
             do: item[key]
           ),
         true <-
           Enum.all?(
             endpoints,
             &(not Regex.match?(~r/\A(?:lan|wan|opt[1-9][0-9]*)(?:ip)?\z/, &1) or &1 in known)
           ),
         bytes = Jason.encode!(plan, pretty: true) <> "\n",
         :ok <- if(byte_size(bytes) <= 65536, do: :ok, else: {:error, :too_large}) do
      {:ok, bytes}
    else
      false -> {:error, :interface}
      error -> error
    end
  end
end
