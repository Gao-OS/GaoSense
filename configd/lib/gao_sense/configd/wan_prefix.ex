defmodule GaoSense.Configd.WanPrefix do
  @moduledoc """
  One upstream client driven by the gateway writer. Re-read local authority
  after each exchange. A network failure never extends a previous lease.
  """
  alias GaoSense.Configd.{
    ChangeAudit,
    Config,
    GatewayAdapter,
    PrivateFiles,
    ProfileDeploy,
    ProfileStore,
    WanAddress,
    WanDHCP6,
    WanServices
  }

  alias GaoSense.Configd.NetworkAdapter.Probe

  def store do
    profiles = ProfileStore.store()

    %{
      directory: "/usr/local/opnsense/service/conf",
      services: &WanServices.sync/3,
      config: "/usr/local/etc/gaosense-wan-pd.json",
      file: profiles.wan_journal,
      uid: 0,
      profiles: profiles,
      clock: fn -> System.system_time(:second) end,
      mono: fn -> System.monotonic_time(:second) end,
      run: &GatewayAdapter.run/2,
      sleep: &Process.sleep/1,
      audit: ChangeAudit.store(),
      request: &WanDHCP6.request/5
    }
  end

  def run(s, mode, previous, authorize) do
    case run_gateway(s, mode, previous, authorize) do
      {:revoked, reason} -> {:error, reason}
      result -> result
    end
  end

  # The gateway must forget a revoked binding even when removing old
  # aliases or applying a replacement failed. Retry by soliciting anew.
  @doc false
  def run_gateway(nil, _, _, _), do: {:ok, %{status: :disabled}, nil}

  def run_gateway(s, mode, previous, authorize) do
    with :ok <- if(mode == :drain, do: :ok, else: WanAddress.retry_drain(s)) do
      run_client(s, mode, previous, authorize)
    end
  end

  defp run_client(s, mode, previous, authorize) do
    case if(mode == :drain, do: :drain, else: read(s)) do
      :drain ->
        stop(s, :paused)

      :missing ->
        stop(s, :disabled)

      {:ok, data} ->
        with {:ok, cfg} <- WanDHCP6.config(data),
             {:ok, xml} <- authorize.(),
             {:ok, ctx} <- context(cfg, s, xml),
             key = :crypto.hash(:sha256, :erlang.term_to_binary({cfg, ctx})),
             now = s.mono.(),
             lease = if(previous && previous.key == key, do: previous),
             {:ok, result} <- request(s, cfg, ctx, lease, now) do
          current = fn ->
            read(s) == {:ok, data} and authorize.() == {:ok, xml} and
              context(cfg, s, xml) == {:ok, ctx}
          end

          writer = Map.merge(s, %{services_enabled: cfg.services, current?: current})

          accept(writer, result, fn ->
            next = if result == :unchanged, do: lease, else: binding(cfg, ctx, result, key, now)
            install(writer, xml, next)
          end)
        else
          # Another requesting router can acquire UDP/546 between exchanges.
          # Do not disturb it or renew an alias without a new server reply.
          {:error, :eaddrinuse} ->
            {:error, :wan_port_in_use}

          {:error, reason} when reason in [:no_binding, :invalid_parameters, :denied] ->
            {:error, reason}

          _ ->
            {:error, :wan_conflict}
        end

      _ ->
        {:error, :storage}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  @doc false
  def read(s) do
    uid = s.uid

    with {:ok, %{type: :directory, uid: ^uid, mode: mode}} <- File.lstat(Path.dirname(s.config)),
         true <- Bitwise.band(mode, 0o022) == 0 do
      PrivateFiles.read(s.config, uid, 2048)
    else
      _ -> {:error, :storage}
    end
  end

  defp stop(s, mode) do
    with :ok <- drain(s), do: {:ok, %{status: mode}, nil}
  end

  # A zero lifetime revokes the old lease even if authorization to create
  # a replacement changed during the exchange.
  defp accept(s, result, install) do
    revoked = result == :withdraw or match?(%{withdrawn: true}, result)

    outcome =
      try do
        with :ok <- if(revoked, do: drain(s), else: :ok) do
          cond do
            result == :withdraw -> {:ok, %{status: :withdrawn}, nil}
            s.current?.() -> install.()
            true -> {:error, :wan_conflict}
          end
        end
      catch
        _, _ -> {:error, :unavailable}
      end

    case outcome do
      {:error, reason} when revoked -> {:revoked, reason}
      other -> other
    end
  end

  defp drain(s) do
    with {:ok, nil} <- WanAddress.sync(s, nil), do: :ok
  end

  defp binding(cfg, ctx, offer, key, now) do
    targets =
      for %{lan: dev, subnet: subnet} <- cfg.lans do
        %{
          lan: dev,
          mac: Map.fetch!(ctx.lans, dev),
          address: WanDHCP6.address(offer.prefix, subnet)
        }
      end

    %{
      key: key,
      address: offer.address,
      targets: targets,
      grace: cfg.grace,
      version: cfg.version,
      prefix: offer.prefix,
      preferred: now + offer.preferred,
      renew: now + offer.t1,
      rebind: now + offer.t2,
      expires: now + offer.valid
    }
  end

  defp request(_, _, _, %{renew: deadline}, now) when now < deadline, do: {:ok, :unchanged}
  defp request(s, cfg, ctx, lease, now), do: s.request.(cfg.wan, ctx.link, cfg, lease, now)

  # Never reconstruct the client lease from the boot-local address journal.
  # Its wall-clock timestamps identify installed aliases only. DHCP deadlines
  # use monotonic time until the process exits, then solicit again.
  defp install(s, xml, lease) do
    offset = s.clock.() - s.mono.()
    # Wall-clock adjustments during slow probes cannot extend a lease
    # projected from monotonic DHCP timers.
    authorized = s.current?
    s = %{s | current?: fn -> authorized.() and abs(s.clock.() - s.mono.() - offset) <= 1 end}
    wanted = %{lease | preferred: lease.preferred + offset, expires: lease.expires + offset}

    with true <-
           Enum.all?(
             wanted.targets,
             &ProfileDeploy.available_prefix?(s.profiles, xml, &1.address)
           ),
         {:ok, [first | _] = installed, deprecated} <- WanAddress.sync(s, wanted) do
      summary = %{
        status: :bound,
        device: first["dev"],
        address: first["address"] <> "/64",
        renew_at: lease.renew + offset,
        expires: wanted.expires,
        kernel_expires: Enum.min(Enum.map(installed, & &1["expires"]))
      }

      report =
        if wanted.version == 2 do
          Map.merge(summary, %{
            services: s.services_enabled,
            lans: Enum.map(installed, &report/1),
            deprecated: Enum.map(deprecated, &report/1)
          })
        else
          summary
        end

      # A reused kernel alias may have a shorter preferred lifetime than
      # the new DHCP offer. Retain the actual deadline for the v1 web view.
      {:ok, report, Map.put(lease, :installed_preferred, first["preferred"])}
    else
      false -> {:error, :wan_conflict}
      error -> error
    end
  end

  defp report(row) do
    %{
      device: row["dev"],
      address: row["address"] <> "/64",
      preferred_until: row["preferred"],
      kernel_expires: row["expires"]
    }
  end

  defp context(cfg, s, xml) do
    {:ok, tree} = Config.parse(xml)
    [interfaces] = Config.select(tree, ["interfaces"])
    ports = for %Config{} = nic <- interfaces.content, do: nic
    wan = assigned(ports, cfg.wan)
    true = wan.tag == "wan"
    {:ok, all} = Probe.interfaces(s.run)
    {:ok, up} = Probe.ethernet(all, cfg.wan)

    lans =
      Map.new(cfg.lans, fn %{lan: dev} ->
        port = assigned(ports, dev)
        true = Regex.match?(~r/\A(?:lan|opt[1-9][0-9]*)\z/, port.tag)
        {:ok, down} = Probe.ethernet(all, dev)

        false =
          Enum.any?(
            down.lines,
            &(String.starts_with?(&1, "nd6 options=") and
                String.contains?(&1, ["ACCEPT_RTADV", "IFDISABLED", "NO_DAD"]))
          )

        {dev, down.mac}
      end)

    macs = [up.mac | Map.values(lans)]
    true = length(Enum.uniq(macs)) == length(macs)

    [link] =
      for "inet6 fe80:" <> rest <- up.lines,
          [scoped, "prefixlen", "64" | flags] = String.split("fe80:" <> rest),
          [ip, dev] = String.split(scoped, "%"),
          dev == cfg.wan,
          flags == [] or match?(["scopeid", _], flags),
          do: ip

    {:ok, ip} = :inet.parse_ipv6_address(String.to_charlist(link))
    {:ok, %{wan: up.mac, lans: lans, link: ip}}
  rescue
    _ -> {:error, :wan_conflict}
  end

  defp assigned(ports, dev) do
    [port] =
      Enum.filter(ports, fn nic ->
        Enum.any?(Config.select(nic, ["if"]), &(Config.text(&1) == dev))
      end)

    [_] = Config.select(port, ["if"])
    [_] = Enum.filter(ports, &(&1.tag == port.tag))
    [enabled] = Config.select(port, ["enable"])
    true = Config.text(enabled) in ["", "1"]
    true = Enum.map(Config.select(port, ["ipaddrv6"]), &Config.text/1) in [[], [""]]
    port
  end
end
