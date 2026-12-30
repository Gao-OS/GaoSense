defmodule GaoSense.Configd.ImpactReview do
  @moduledoc """
  Root CLI impact reports for legacy interface changes, plugin dispatch and
  session management. Identifiers select rows after a bounded local read.
  No LDAP, remote backup, XML-RPC, session termination or PHP invocation.
  """
  alias GaoSense.Configd.{ChangeImpact, Config, FilterData, NetworkRead, ReportRead}

  def dispatch(action, args, read) do
    review(action, args, read) |> Map.merge(%{action: action, preview: true})
  end

  defp review("auth.ldap.cleanup", [], read) do
    config = xml(read)
    users = Config.select(config, ~w(system user))
    servers = Config.select(config, ~w(system authserver))

    %{
      automation_accounts: Enum.count(users, &(field(&1, ["scope"]) == "automation")),
      sync_sources:
        Enum.count(
          servers,
          &(field(&1, ["type"]) in ~w(ldap ldap-totp) and
              field(&1, ["ldap_sync_create_local_users"]) not in ["", "0"])
        ),
      deletions: :unknown,
      blocker: :provider_verification_required
    }
  end

  defp review("plugins.configure.dns", [], read) do
    ChangeImpact.dispatch("dns.reload", [], read) |> Map.put(:scope, :core_providers)
  end

  defp review("plugins.configure.dhcp", [], read) do
    config = xml(read)

    providers =
      for family <- ~w(dhcp4 dhcp6), into: %{} do
        base = ["OPNsense", "Kea", family]

        subnets =
          Config.select(config, base ++ ["subnets", String.replace(family, "dhcp", "subnet")])

        {family,
         %{enabled: field(config, base ++ ~w(general enabled)) == "1", subnets: length(subnets)}}
      end

    %{
      kea: providers,
      dnsmasq: field(config, ~w(dnsmasq enable)) == "1",
      ranges: length(Config.select(config, ~w(dnsmasq dhcp_ranges))),
      scope: :core_providers
    }
  end

  defp review("interface.ppp.configure", [id], read) do
    unless Regex.match?(~r/\A(?:wan|lan|opt[1-9]\d{0,3})\z/, id), do: throw(:invalid_parameters)
    config = xml(read)
    device = field(config, ["interfaces", id, "if"])

    matches =
      Enum.filter(
        Config.select(config, ~w(ppps ppp)),
        &(device != "" and field(&1, ["if"]) == device)
      )

    case matches do
      [] ->
        %{bound: false, blocker: :not_bound}

      [row] ->
        links = String.split(field(row, ["ports"]), ",", trim: true)
        devices = read.(:devices)

        %{
          bound: true,
          parents: length(links),
          missing: Enum.count(links, &(not Map.has_key?(devices, &1))),
          carp_check: field(config, ~w(hasync disconnectppps)) not in ["", "0"]
        }
    end
  end

  # Inspect marker metadata only. Never deserialize a PHP object or
  # return the contents of a failed ruleset.
  defp review("interface.legacy.apply", [], read) do
    bytes = read.({:review, :legacy})

    %{
      pending: not is_nil(bytes),
      bytes: bytes,
      reload_pf: not is_nil(bytes),
      restart_webgui: not is_nil(bytes)
    }
  end

  defp review("system.dismiss.status", ["firewall"], read) do
    bytes = read.({:review, :firewall})
    %{remove_error_marker: not is_nil(bytes), bytes: bytes}
  end

  defp review("system.event.config_changed", [], read) do
    files = read.({:retention, :backups})
    candidates = Enum.filter(files, &Regex.match?(~r/\Aconfig-[0-9_]+(?:\.\d+)?\.xml\z/, &1.name))

    %{
      backup_candidates: length(candidates),
      checkpoint_present: read.({:retention, :event}) != [],
      hooks: read.({:transition, :config}),
      newest: Enum.max(Enum.map(candidates, & &1.modified), fn -> nil end)
    }
  end

  defp review("system.remote.backup", [], read), do: review("system.remote.backup", ["0"], read)

  defp review("system.remote.backup", [delay], read) do
    max_delay = number(delay, 86400)
    bytes = read.(:xml)
    {:ok, _} = Config.parse(bytes)

    %{
      config_bytes: byte_size(bytes),
      maximum_delay: max_delay,
      provider_candidates: read.({:review, :backups}),
      enabled_providers: :unknown
    }
  end

  defp review("system.ha.exec", [action], read) when action in ~w(exec_sync reload_templates) do
    config = xml(read)

    %{
      operation: action,
      target_configured: field(config, ~w(hasync synchronizetoip)) != "",
      sections:
        field(config, ~w(hasync syncitems))
        |> String.split(",", trim: true)
        |> Enum.uniq()
        |> length()
    }
  end

  defp review("ipsec.saddelete", [value], read) do
    child = number(value, 4_294_967_295)
    matches = Enum.filter(ReportRead.dispatch("ipsec.list.sad", [], read), &(&1.child == child))

    %{
      matching_children: length(matches),
      installed: Enum.count(matches, &(&1.state == "INSTALLED"))
    }
  end

  defp review("ipsec.spddelete", [direction], read) when direction in ~w(in out fwd) do
    policies = NetworkRead.dispatch("ipsec.list.spd", [], read)
    matching = Enum.filter(policies, &(&1.direction == direction))

    %{
      scope: :direction,
      policies: length(matching),
      ipsec: Enum.count(matching, &(&1.type == "ipsec"))
    }
  end

  defp review("openvpn.kill", [server], read) do
    unless Regex.match?(~r/\A(?:server\d{1,6}|instance-[a-fA-F0-9-]{36})\z/, server),
      do: throw(:invalid_parameters)

    case Enum.filter(
           ReportRead.dispatch("openvpn.connections", ["server"], read),
           &(&1.name == server)
         ) do
      [] ->
        %{blocker: :server_not_found}

      [row] ->
        %{scope: :server, connected: row.clients, blocker: if(row.clients == 0, do: :no_clients)}
    end
  end

  defp review("captiveportal." <> verb, [arg], read)
       when verb in ~w(allow disconnect set.session_restrictions) do
    [zone, addr] =
      case String.split(arg, ",", parts: 2) do
        [z, ip] -> [z, ip]
        _ -> throw(:invalid_parameters)
      end

    number(zone, 999_999)

    ip =
      case FilterData.ip(addr) do
        {:ok, parsed} -> to_string(:inet.ntoa(parsed))
        _ -> throw(:invalid_parameters)
      end

    sessions = ReportRead.dispatch("captiveportal.list_clients", [zone], read)
    count = Enum.count(sessions, &(&1["address"] == ip))

    blocker =
      cond do
        verb == "allow" and count > 0 -> :already_active
        verb != "allow" and count == 0 -> :not_active
        count > 1 -> :ambiguous
        true -> nil
      end

    %{zone_sessions: length(sessions), matching: count, blocker: blocker}
  end

  defp review(_, _, _), do: throw(:invalid_parameters)

  defp xml(read) do
    {:ok, config} = Config.parse(read.(:xml))
    config
  end

  defp number(value, max) do
    with true <- Regex.match?(~r/\A(?:0|[1-9]\d{0,9})\z/, value),
         n when n <= max <- String.to_integer(value) do
      n
    else
      _ -> throw(:invalid_parameters)
    end
  end

  defp field(tree, path) do
    case Config.select(tree, path) do
      [] -> ""
      [row] -> String.trim(Config.text(row))
    end
  end

  @markers %{firewall: "/tmp/rules.error", legacy: "/var/lib/php/tmp/.interfaces.apply"}
  @providers "/usr/local/opnsense/mvc/app/library/OPNsense/Backup"
  def read(key) when is_map_key(@markers, key) do
    case File.lstat(@markers[key]) do
      {:ok, %{type: :regular, links: 1, size: bytes}} -> bytes
      {:error, :enoent} -> nil
      _ -> throw(:unavailable)
    end
  end

  def read(:backups) do
    with {:ok, %{type: :directory, uid: 0}} <- File.lstat(@providers),
         {:ok, files} when length(files) <= 256 <- File.ls(@providers) do
      Enum.count(files, fn file ->
        file not in ~w(Base.php Local.php BackupFactory.php IBackupProvider.php) and
          String.ends_with?(file, ".php") and
          match?({:ok, %{type: :regular, uid: 0}}, File.lstat(Path.join(@providers, file)))
      end)
    else
      _ -> throw(:unavailable)
    end
  end
end
