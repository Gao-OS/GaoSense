defmodule GaoSense.Configd.WanDNS do
  @moduledoc false
  alias GaoSense.Configd.LiveCommand

  def adapter(store) do
    Map.get(store, :wan_dns, %{
      run: &LiveCommand.run/1,
      query: &query/2,
      authorize: fn -> LiveCommand.authorized("unbound.restart") end
    })
  end

  # local_data_remove deletes every record for the owner. Never remove an
  # unexpected TTL, second RR, CNAME or an existing unmanaged mapping.
  def read(env, name) do
    {:ok, hosts} = env.run.({:unbound, "hosts"})

    records =
      for line <- String.split(hosts, "\n", trim: true),
          [owner | fields] <- [String.split(line)],
          String.downcase(String.trim_trailing(owner, ".")) <> "." == name,
          do: fields

    case records do
      [] -> nil
      [["20", "IN", "AAAA", ip]] -> ip
      _ -> :conflict
    end
  end

  def check(env, old, next) do
    :ok = env.authorize.()
    {:ok, context} = env.run.({:unbound, "context"})
    true = context != ""

    Enum.all?(names([old, next]), fn host ->
      read(env, host) in [nil, old[host]]
    end)
  end

  def change(env, allowed, desired) do
    # Attempt each owned record even if another name is now in conflict.
    results =
      for name <- names([desired | allowed]) do
        update(env, name, Enum.map(allowed, & &1[name]), desired[name])
      end

    if Enum.all?(results), do: :ok, else: {:error, :wan_conflict}
  end

  defp names(maps), do: maps |> Enum.flat_map(&Map.keys/1) |> Enum.uniq() |> Enum.sort()

  defp update(env, name, allowed, desired) do
    found = read(env, name)
    true = is_nil(found) or found in allowed

    if found != desired do
      if found do
        {:ok, _} = env.run.({:wan_dns, name, nil})
        nil = read(env, name)
      end

      if desired, do: {:ok, _} = env.run.({:wan_dns, name, desired})
    end

    read(env, name) == desired and (is_nil(desired) or env.query.(name, desired))
  catch
    _, _ -> false
  end

  defp query(host, ip) do
    {:ok, addr} = :inet.parse_ipv6strict_address(String.to_charlist(ip))
    opts = [nameservers: [{addr, 53}], retry: 1, timeout: 600]
    :inet_res.lookup(String.to_charlist(host), :in, :aaaa, opts, 800) == [addr]
  end
end
