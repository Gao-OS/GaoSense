defmodule GaoSense.Configd.UnboundLive do
  @moduledoc """
  Persist one OPNsense startup include and reload its chroot copy without
  giving the root writer access to daemon-controlled configuration. Both
  copies must match the reviewed predecessor. A rollback may encounter a
  partially installed pair and only accepts either side of the transaction.
  """
  alias GaoSense.Configd.{DNSPolicy, LiveCommand, PrivateFiles}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]

  @dir "/usr/local/etc/unbound.opnsense.d"
  @fragment "gaosense.conf"
  @limit 16_384

  defp adapter(sub) do
    Map.get(sub, :unbound, %{
      dir: @dir,
      run: &LiveCommand.run/1,
      query: &query/2,
      authorize: fn -> LiveCommand.authorized("unbound.restart") end
    })
  end

  def preflight(sub, old, new, xml) do
    env = adapter(sub)

    with :ok <- env.authorize.(),
         {:ok, ^old} <- persistent(env.dir, sub.uid),
         :ok <- current(env, [old]),
         {:ok, hashes} <- env.run.({:unbound, "context"}),
         true <- hashes != "",
         :ok <- healthy(env, old),
         true <- old == new or zones_match?(env, old, [new]) do
      {:ok, digest([xml, 0, hashes, 0, new])}
    else
      {:error, _} = err -> err
      _ -> {:error, :stale_preview}
    end
  end

  def activate(sub, old, new, context) do
    with {:ok, xml} <- sub.read.(),
         {:ok, ^context} <- preflight(sub, old, new, xml),
         :ok <- reconcile(sub, [old], new),
         {:ok, ^context} <- preflight(sub, new, new, xml) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  @doc false
  def withdrawn?(sub, old, xml) do
    match?({:ok, _}, preflight(sub, "", "", xml)) and
      healthy(adapter(sub), "", [old]) == :ok
  end

  def rollback(sub, old, new) do
    env = adapter(sub)

    with :ok <- env.authorize.(),
         :ok <- reconcile(sub, [old, new], old) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  defp reconcile(sub, allowed, desired) do
    env = adapter(sub)

    with :ok <- current(env, allowed),
         {:ok, found} <- persistent(env.dir, sub.uid),
         true <- found in allowed,
         :ok <- write(env.dir, found, desired),
         :ok <- current(env, allowed),
         :ok <- mirror(env, desired),
         :ok <- current(env, [desired]),
         {:ok, _} <- env.run.({:unbound, "check"}),
         {:ok, _} <- env.run.({:unbound, "reload"}),
         :ok <- LiveCommand.wait(fn -> healthy(env, desired, allowed) end, 6_000),
         {:ok, ^desired} <- persistent(env.dir, sub.uid) do
      :ok
    else
      _ -> {:error, :unconfirmed}
    end
  end

  @doc false
  def observed(sub, bytes) do
    env = adapter(sub)

    case persistent(env.dir, sub.uid) do
      {:ok, ^bytes} ->
        case env.run.({:unbound, "current"}) do
          {:ok, "absent"} when bytes == "" -> :ok
          {:ok, hash} -> if bytes != "" and hash == digest(bytes), do: :ok, else: :drift
          _ -> :unknown
        end

      {:ok, _} ->
        :drift

      _ ->
        :unknown
    end
  end

  defp persistent(dir, uid) do
    with {:ok, %{type: :directory, uid: ^uid, mode: mode}} when band(mode, 0o022) == 0 <-
           File.lstat(dir) do
      case PrivateFiles.read(Path.join(dir, @fragment), uid, @limit) do
        :missing -> {:ok, ""}
        value -> value
      end
    else
      _ -> {:error, :storage}
    end
  end

  defp write(_, bytes, bytes), do: :ok

  defp write(dir, _, "") do
    with :ok <- File.rm(Path.join(dir, @fragment)), do: PrivateFiles.sync(dir)
  end

  defp write(dir, _, bytes), do: PrivateFiles.replace(Path.join(dir, @fragment), bytes)

  defp current(env, allowed) do
    with {:ok, hash} <- env.run.({:unbound, "current"}),
         true <- Enum.any?(allowed, &if(&1 == "", do: hash == "absent", else: hash == digest(&1))) do
      :ok
    else
      _ -> {:error, :stale_preview}
    end
  end

  defp mirror(env, "") do
    with {:ok, _} <- env.run.({:unbound, "remove"}), do: :ok
  end

  defp mirror(env, bytes) do
    # Share a temporary file with only the Unbound group. The helper receives
    # its path, never the profile contents, in its argument vector.
    with {:ok, gid} <- env.run.(:unbound_group),
         {group, ""} when group >= 0 <- Integer.parse(gid) do
      PrivateFiles.temporary(env.dir, bytes, fn temp ->
        with :ok <- File.chgrp(temp, group),
             :ok <- File.chmod(temp, 0o640),
             {:ok, _} <- env.run.({:install, temp}),
             do: :ok
      end)
    end
  end

  defp healthy(env, bytes, replaced \\ []) do
    hosts = records(bytes)
    zones = zones(bytes)
    removed_hosts = Enum.flat_map(replaced, &records/1) |> Enum.uniq() |> Kernel.--(hosts)
    removed_zones = Enum.flat_map(replaced, &zones/1) |> Enum.uniq() |> Kernel.--(zones)

    with true <- env.query.("localhost.", :a) == ["127.0.0.1"],
         true <- Enum.all?(hosts, fn {name, type, ip} -> env.query.(name, type) == [ip] end),
         {:ok, data} <- env.run.({:unbound, "forwards"}),
         lines = String.split(data, "\n") |> Enum.map(&String.split/1),
         true <- Enum.all?(zones, &forward?(lines, &1)),
         false <- Enum.any?(removed_zones, &forward?(lines, &1)),
         true <- absent?(env, removed_hosts),
         true <- zones_match?(env, bytes, replaced) do
      :ok
    else
      _ -> {:error, :unavailable}
    end
  end

  @doc false
  def blocks_active?(sub, old, new), do: zones_match?(adapter(sub), new, [old])

  # Verify the live answer policy, including the absence of withdrawn zones.
  # Never send a test lookup for a blocked or newly unblocked name upstream.
  defp zones_match?(env, desired, replaced) do
    expected = DNSPolicy.names(desired)
    checked = Enum.uniq(expected ++ Enum.flat_map(replaced, &DNSPolicy.names/1))

    if checked == [] do
      true
    else
      with {:ok, text} when text != "" <- env.run.({:unbound, "zones"}) do
        live =
          for line <- String.split(text, "\n", trim: true) do
            [name, type] = String.split(line)
            {name |> String.downcase(:ascii) |> String.replace_suffix(".", ""), type}
          end

        # Include any more specific zones. A foreign entry would override
        # a subtree block. Replacing a managed parent with a child is valid.
        observed =
          Enum.filter(live, fn {zone, _} ->
            Enum.any?(checked, &(zone == &1 or String.ends_with?(zone, "." <> &1)))
          end)

        Enum.sort(observed) == Enum.sort(Enum.map(expected, &{&1, "always_nxdomain"}))
      else
        _ -> false
      end
    end
  rescue
    _ -> false
  end

  defp records(data) do
    for [_, host, type, ip] <-
          Regex.scan(~r/^    local-data: "([^ ]+) [0-9]+ IN (A|AAAA) ([0-9a-f.:]+)"$/m, data),
        do: {host, family(type), ip}
  end

  defp family("A"), do: :a
  defp family("AAAA"), do: :aaaa

  defp zones(data) do
    for [_, name, ip] <-
          Regex.scan(~r/^    name: "([^"]+)"\n    forward-addr: ([0-9a-f.:]+)$/m, data),
        do: {name, ip}
  end

  defp forward?(lines, {name, ip}),
    do: [name, "IN", "forward", ip] in lines or [name, "IN", "forward", "+i", ip] in lines

  defp absent?(_, []), do: true

  defp absent?(env, removed) do
    case env.run.({:unbound, "hosts"}) do
      {:ok, data} ->
        Enum.all?(String.split(data, "\n"), fn line ->
          case String.split(line) do
            [name, _, "IN", type, ip] when type in ["A", "AAAA"] ->
              case :inet.parse_strict_address(String.to_charlist(ip)) do
                {:ok, addr} ->
                  {String.downcase(name, :ascii), family(type), to_string(:inet.ntoa(addr))} not in removed

                _ ->
                  false
              end

            _ ->
              true
          end
        end)

      _ ->
        false
    end
  end

  defp query(host, type) do
    opts = [nameservers: [{{127, 0, 0, 1}, 53}], retry: 1, timeout: 600]

    for addr <- :inet_res.lookup(String.to_charlist(host), :in, type, opts, 800),
        uniq: true,
        do: to_string(:inet.ntoa(addr))
  catch
    _, _ -> []
  end
end
