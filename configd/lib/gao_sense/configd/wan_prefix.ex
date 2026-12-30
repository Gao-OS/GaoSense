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
    WanDHCP6
  }

  alias GaoSense.Configd.NetworkAdapter.Probe

  def store do
    profiles = ProfileStore.store()

    %{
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

  def run(nil, _, _, _), do: {:ok, %{status: :disabled}, nil}

  def run(s, mode, previous, authorize) do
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
             {:ok, result} <- request(s, cfg, ctx, lease, now),
             {:ok, ^data} <- read(s),
             {:ok, ^xml} <- authorize.(),
             {:ok, ^ctx} <- context(cfg, s, xml) do
          case result do
            :withdraw ->
              stop(s, :withdrawn)

            :unchanged ->
              install(s, xml, lease)

            %{address: addr} = offer ->
              next = %{
                key: key,
                address: addr,
                lan: cfg.lan,
                mac: ctx.lan,
                prefix: offer.prefix,
                preferred: now + offer.preferred,
                renew: now + offer.t1,
                rebind: now + offer.t2,
                expires: now + offer.valid
              }

              # A zero-lifetime predecessor is no longer eligible for rollback.
              with :ok <- retire(s, lease, offer), do: install(s, xml, next)
          end
        else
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

  defp read(s) do
    uid = s.uid

    with {:ok, %{type: :directory, uid: ^uid, mode: mode}} <- File.lstat(Path.dirname(s.config)),
         true <- Bitwise.band(mode, 0o022) == 0 do
      PrivateFiles.read(s.config, uid, 2048)
    else
      _ -> {:error, :storage}
    end
  end

  defp stop(s, mode) do
    with {:ok, nil} <- WanAddress.sync(s, nil), do: {:ok, %{status: mode}, nil}
  end

  defp retire(s, %{address: ip}, %{withdrawn: true}) do
    with {:ok, nil} <- WanAddress.sync(s, {:retire, ip}), do: :ok
  end

  defp retire(_, _, _), do: :ok

  defp request(_, _, _, %{renew: deadline}, now) when now < deadline, do: {:ok, :unchanged}
  defp request(s, cfg, ctx, lease, now), do: s.request.(cfg.wan, ctx.link, cfg, lease, now)

  # Never reconstruct the client lease from the boot-local address journal.
  # Its wall-clock timestamps identify installed aliases only. DHCP deadlines
  # use monotonic time until the process exits, then solicit again.
  defp install(s, xml, lease) do
    offset = s.clock.() - s.mono.()
    wanted = %{lease | preferred: lease.preferred + offset, expires: lease.expires + offset}

    with :ok <- available(s, xml, lease.address),
         {:ok, installed} <- WanAddress.sync(s, wanted) do
      {:ok,
       %{
         status: :bound,
         device: lease.lan,
         address: lease.address <> "/64",
         renew_at: lease.renew + offset,
         expires: wanted.expires,
         kernel_expires: installed["expires"]
       }, lease}
    end
  end

  defp available(s, xml, address) do
    if ProfileDeploy.available_prefix?(s.profiles, xml, address),
      do: :ok,
      else: {:error, :wan_conflict}
  end

  defp context(cfg, s, xml) do
    {:ok, tree} = Config.parse(xml)
    [interfaces] = Config.select(tree, ["interfaces"])
    ports = for %Config{} = nic <- interfaces.content, do: nic
    wan = assigned(ports, cfg.wan)
    lan = assigned(ports, cfg.lan)
    true = wan.tag == "wan" and Regex.match?(~r/\A(?:lan|opt[1-9][0-9]*)\z/, lan.tag)

    for nic <- [wan, lan] do
      [enabled] = Config.select(nic, ["enable"])
      true = Config.text(enabled) in ["", "1"]
      true = Enum.map(Config.select(nic, ["ipaddrv6"]), &Config.text/1) in [[], [""]]
    end

    {:ok, all} = Probe.interfaces(s.run)
    {:ok, up} = Probe.ethernet(all, cfg.wan)
    {:ok, down} = Probe.ethernet(all, cfg.lan)

    false =
      Enum.any?(
        down.lines,
        &(String.starts_with?(&1, "nd6 options=") and
            String.contains?(&1, ["ACCEPT_RTADV", "IFDISABLED", "NO_DAD"]))
      )

    [link] =
      for "inet6 fe80:" <> rest <- up.lines,
          [scoped, "prefixlen", "64" | flags] = String.split("fe80:" <> rest),
          [ip, dev] = String.split(scoped, "%"),
          dev == cfg.wan,
          flags == [] or match?(["scopeid", _], flags),
          do: ip

    {:ok, ip} = :inet.parse_ipv6_address(String.to_charlist(link))
    {:ok, %{wan: up.mac, lan: down.mac, link: ip}}
  rescue
    _ -> {:error, :wan_conflict}
  end

  defp assigned(ports, dev) do
    [port] =
      Enum.filter(ports, fn nic ->
        Enum.map(Config.select(nic, ["if"]), &Config.text/1) == [dev]
      end)

    port
  end
end
