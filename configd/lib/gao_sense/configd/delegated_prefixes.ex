defmodule GaoSense.Configd.DelegatedPrefixes do
  @moduledoc """
  A committed Kea6 profile chooses the LAN and pool. The administrator
  pins downstream routers by DUID and IAID. A lease can only select an
  aligned prefix and its validity, never a device or next hop.
  """
  alias GaoSense.Configd.{DelegatedRoutes, IPv6Live, PFPlan, PrivateFiles, ResolverRead}
  alias GaoSense.Configd.NetworkAdapter.IPv6
  @config "/usr/local/etc/gaosense-pd.json"
  @max 16_384

  def store do
    Map.merge(DelegatedRoutes.store(), %{
      config: @config,
      active: fn -> IPv6Live.active("kea6") end,
      leases: &ResolverRead.delegations/1
    })
  end

  def run(nil, _), do: {:ok, %{status: :disabled, routes: [], changes: 0}}

  def run(store, operation) do
    with {:ok, mode, rows, _} <- desired(store, operation),
         {:ok, result} <- DelegatedRoutes.sync(store, rows),
         do: {:ok, Map.put(result, :status, mode)}
  rescue
    _ -> {:error, :unavailable}
  catch
    _, _ -> {:error, :unavailable}
  end

  defp bindings(%{config: path, uid: uid}) do
    with {:ok, %{type: :directory, uid: ^uid, mode: mode}} <- File.lstat(Path.dirname(path)),
         true <- Bitwise.band(mode, 0o022) == 0 do
      PrivateFiles.read(path, uid, @max)
    else
      _ -> {:error, :storage}
    end
  end

  # The Web reviewer needs the exact candidate rows and a stable identity
  # for their source. Never return DUIDs, IAIDs or the raw server profile.
  @doc false
  def preview(store), do: desired(store, :refresh)

  @doc false
  def current?(store, expected) do
    with {:ok, bytes} <- bindings(store),
         {:ok, profile} <- store.active.() do
      fingerprint(bytes, profile) == expected
    else
      _ -> false
    end
  catch
    _, _ -> false
  end

  defp fingerprint(bytes, profile), do: :crypto.hash(:sha256, [bytes, 0, profile])

  defp desired(_, :drain), do: {:ok, :paused, [], nil}

  defp desired(store, :refresh) do
    case bindings(store) do
      :missing ->
        {:ok, :disabled, [], nil}

      {:ok, bytes} ->
        with {:ok, profile} <- store.active.(),
             {:ok, rows} <- plan(bytes, profile, store.leases, store.clock.()),
             # A changed profile or lost service ownership during a series
             # of lookups must not authorize the previous server's answer.
             {:ok, ^profile} <- store.active.(),
             {:ok, ^bytes} <- bindings(store) do
          {:ok, :enabled, rows, fingerprint(bytes, profile)}
        else
          {:error, :invalid_parameters} = error -> error
          _ -> {:error, :unavailable}
        end

      _ ->
        {:error, :storage}
    end
  end

  @doc false
  def plan(bytes, profile, lookup, now)
      when byte_size(bytes) <= @max and is_function(lookup, 1) do
    {:ok, %{"version" => 1, "device" => device, "routers" => pins} = cfg} = PFPlan.decode(bytes)
    true = map_size(cfg) == 3 and length(pins) in 1..DelegatedRoutes.limit()
    true = Regex.match?(~r/\A[a-z][a-z0-9]{0,14}\z/, device)
    %{"Dhcp6" => %{"subnet6" => [sub]}} = JSON.decode!(profile)

    %{
      "id" => 1,
      "interface" => ^device,
      "subnet" => lan,
      "pd-pools" => [pool],
      "pools" => [%{"pool" => range}]
    } = sub

    %{"prefix" => aggregate, "prefix-len" => bits, "delegated-len" => width} = pool
    true = bits in 48..63 and width in (bits + 1)..64//1
    {lo, hi, lo, ^bits} = network = IPv6.network(aggregate <> "/" <> Integer.to_string(bits))
    {_, _, _, 64} = link = IPv6.network(lan)
    false = IPv6.overlap?(link, network)
    [first, last] = String.split(range, " - ") |> Enum.map(&IPv6.number/1)
    true = is_integer(first) and is_integer(last) and first <= last

    pinned =
      Map.new(pins, fn %{"duid" => duid, "iaid" => iaid, "via" => via} = pin ->
        true = map_size(pin) == 3 and IPv6.host?(via) and IPv6.same?(lan, via <> "/64")
        false = IPv6.number(via) in first..last
        {identity(duid, iaid), via}
      end)

    true = map_size(pinned) == length(pins)

    clients = Enum.uniq_by(Map.keys(pinned), &elem(&1, 0))
    deadline = System.monotonic_time(:millisecond) + 4_000

    routes =
      for {duid, _} <- clients,
          lease <- fetch(lookup, duid, deadline),
          active?(lease, now),
          via = Map.get(pinned, identity(duid, lease["iaid"])) do
        ^width = lease["prefix-len"]
        cidr = lease["ip-address"] <> "/" <> Integer.to_string(width)
        {start, stop, start, ^width} = IPv6.network(cidr)
        true = start >= lo and stop <= hi

        %{
          "prefix" => cidr,
          "via" => via,
          "device" => device,
          "expires" => lease["cltt"] + lease["valid-lft"]
        }
      end

    true = length(routes) <= DelegatedRoutes.limit()
    true = Enum.uniq_by(routes, & &1["prefix"]) == routes
    {:ok, Enum.sort_by(routes, & &1["prefix"])}
  rescue
    _ -> {:error, :invalid_parameters}
  catch
    _, _ -> {:error, :unavailable}
  end

  def plan(_, _, _, _), do: {:error, :invalid_parameters}

  defp fetch(lookup, duid, deadline) do
    if System.monotonic_time(:millisecond) >= deadline, do: throw(:unavailable)
    bytes = lookup.(duid)

    if not is_binary(bytes) or byte_size(bytes) > 131_072 or
         System.monotonic_time(:millisecond) >= deadline,
       do: throw(:unavailable)

    case PFPlan.decode(bytes) do
      {:ok, %{"result" => 0, "arguments" => %{"leases" => rows}}}
      when is_list(rows) and length(rows) <= 256 ->
        # A partial or unrelated PD record cannot prove a lease was released.
        Enum.each(rows, fn
          %{"type" => type} when type in ~w(IA_NA IA_TA) ->
            :ok

          %{"type" => "IA_PD", "duid" => ^duid, "iaid" => iaid}
          when is_integer(iaid) and iaid in 0..4_294_967_295 ->
            :ok

          _ ->
            throw(:unavailable)
        end)

        rows

      {:ok, %{"result" => 3} = response} ->
        case Map.get(response, "arguments", %{}) do
          %{"leases" => []} -> []
          args when is_map(args) and map_size(args) == 0 -> []
          _ -> throw(:unavailable)
        end

      _ ->
        throw(:unavailable)
    end
  end

  defp identity(duid, iaid) do
    true = Regex.match?(~r/\A[0-9a-f]{2}(?::[0-9a-f]{2}){3,127}\z/, duid)
    true = is_integer(iaid) and iaid in 0..4_294_967_295
    {duid, iaid}
  end

  defp active?(%{"type" => type}, _) when type in ~w(IA_NA IA_TA), do: false

  defp active?(
         %{
           "type" => "IA_PD",
           "subnet-id" => id,
           "valid-lft" => duration,
           "cltt" => start,
           "state" => state
         },
         now
       ) do
    true = is_integer(duration) and duration in 0..604_800
    true = is_integer(start) and start in 0..now
    true = is_integer(id) and id > 0 and state in 0..4
    id == 1 and state == 0 and start + duration > now
  end
end
