defmodule GaoSense.Configd.GatewayAdapter do
  @moduledoc """
  Reversible, runtime-only edits to a secondary IPv4 address or one host in
  a dedicated PF table. The journal stores a digest of the other entries,
  never a command line, user-defined executable, or complete table.

  The caller serializes writers. FreeBSD exposes separate reads and writes,
  so external configuration tools must not run during a trial.
  """

  alias GaoSense.Configd.Limited
  import Bitwise, only: [band: 2, bsl: 2]

  @aliases ~w(alias-add alias-remove)
  @tables ~w(table-add table-delete)
  @adds ~w(alias-add table-add)
  @ifconfig "/sbin/ifconfig"
  @pfctl "/sbin/pfctl"

  def prepare(args), do: prepare(args, &run/2)

  @doc false
  def prepare([action, target, address], runner) do
    op = %{"action" => action, "target" => target, "address" => address}

    with :ok <- check(op),
         {:ok, present, baseline} <- snapshot(op, runner) do
      if present == action in @adds,
        do: {:error, :unchanged},
        else: {:ok, Map.put(op, "baseline", baseline)}
    end
  end

  def prepare(_, _), do: {:error, :invalid_parameters}

  def validate(%{"baseline" => digest} = op)
      when map_size(op) == 4 and is_binary(digest) and byte_size(digest) == 64 do
    if Regex.match?(~r/\A[a-f0-9]{64}\z/, digest),
      do: check(op),
      else: {:error, :invalid_parameters}
  end

  def validate(_), do: {:error, :invalid_parameters}

  defp check(%{"action" => action, "target" => target, "address" => address})
       when is_binary(target) and is_binary(address) and byte_size(address) <= 18 do
    valid =
      cond do
        action in @aliases ->
          Regex.match?(~r/\A[A-Za-z][A-Za-z0-9_.-]{0,14}\z/, target) and
            String.ends_with?(address, "/32") and host?(ip(address))

        action in @tables ->
          Regex.match?(~r/\Agaosense_[a-zA-Z0-9_]{1,22}\z/, target) and host?(address)

        true ->
          false
      end

    if valid, do: :ok, else: {:error, :invalid_parameters}
  end

  defp check(_), do: {:error, :invalid_parameters}

  defp ip(cidr), do: String.replace_suffix(cidr, "/32", "")

  defp host?(value) do
    case :inet.parse_ipv4strict_address(:binary.bin_to_list(value)) do
      {:ok, {a, b, _, _}} when a in 1..223 and a != 127 and {a, b} != {169, 254} -> true
      _ -> false
    end
  end

  def state(op), do: state(op, &run/2)

  @doc false
  def state(op, runner) do
    with :ok <- validate(op),
         {:ok, present, baseline} <- snapshot(op, runner) do
      cond do
        op["baseline"] != baseline -> {:error, :drift}
        present == op["action"] in @adds -> :after
        true -> :before
      end
    end
  end

  def apply(op), do: change(op, :after, &run/2)
  def rollback(op), do: change(op, :before, &run/2)

  @doc false
  def change(op, goal, runner) when goal in [:before, :after] do
    case state(op, runner) do
      :before when goal == :before ->
        :ok

      :after when goal == :after ->
        {:error, :drift}

      {:error, _} = error ->
        error

      _ ->
        add = op["action"] in @adds == (goal == :after)
        {path, args} = command(op, add)

        # A lost acknowledgment never causes the mutation to be replayed.
        with {:ok, _} <- runner.(path, args), ^goal <- state(op, runner) do
          :ok
        else
          _ -> {:error, :unconfirmed}
        end
    end
  end

  defp command(%{"action" => action, "target" => dev, "address" => addr}, add)
       when action in @aliases do
    if add,
      do: {@ifconfig, [dev, "inet", addr, "alias"]},
      else: {@ifconfig, [dev, "inet", ip(addr), "-alias"]}
  end

  defp command(%{"target" => table, "address" => host}, add) do
    {@pfctl, ["-t", table, "-T", if(add, do: "add", else: "delete"), host]}
  end

  defp snapshot(%{"action" => action, "target" => table, "address" => host} = op, runner)
       when action in @tables do
    # -T show fails for an absent table. Never interpret that as empty.
    with {:ok, data} <- runner.(@pfctl, ["-t", table, "-T", "show"]) do
      rows = data |> String.split("\n", trim: true) |> Enum.map(&String.trim/1)

      if Enum.all?(rows, &(byte_size(&1) <= 15 and host?(&1))) and
           length(rows) == MapSet.size(MapSet.new(rows)) do
        fingerprint(op, host in rows, Enum.sort(List.delete(rows, host)))
      else
        {:error, :drift}
      end
    end
  end

  defp snapshot(%{"target" => dev, "address" => addr} = op, runner) do
    with {:ok, data} <- runner.(@ifconfig, ~w(-f inet:cidr -a inet)) do
      # Check all interfaces for collisions, then inspect the selected NIC.
      lines = String.split(data, "\n", trim: true)
      target = dev <> ": flags="
      matches = Enum.filter(lines, &String.starts_with?(&1, target))

      with [header] <- matches,
           [_, bits] <- Regex.run(~r/: flags=([a-f0-9A-F]{1,8})</, header),
           # Require UP and BROADCAST, reject LOOPBACK and POINTOPOINT.
           3 <- band(String.to_integer(bits, 16), 0x1B),
           [_ | body] <- Enum.drop_while(lines, &(&1 != header)),
           rows = body |> Enum.take_while(&String.starts_with?(&1, "\t")) |> addresses(),
           [primary | aliases] <- rows,
           true <- usable?(primary, ip(addr)),
           true <- Enum.all?(aliases, &plain_alias?/1),
           true <- Enum.uniq(aliases) == aliases,
           present = addr in aliases,
           true <- not present or List.last(aliases) == addr,
           true <-
             Enum.count(lines, &String.starts_with?(&1, "\tinet " <> ip(addr) <> "/")) ==
               if(present, do: 1, else: 0) do
        fingerprint(op, present, List.delete(rows, addr))
      else
        _ -> {:error, :drift}
      end
    end
  end

  # Do not remove a primary address, a CARP address, a custom broadcast
  # assignment or an earlier secondary whose removal would change ordering.
  defp addresses(lines) do
    for "\tinet " <> row <- lines do
      case String.split(row, " ") do
        [cidr] -> cidr
        [cidr, "broadcast", brd] -> if ip(cidr) == brd, do: cidr, else: row
        _ -> row
      end
    end
  end

  defp usable?(primary, requested) do
    with [_, ip, prefix, brd] <-
           Regex.run(~r/\A([0-9.]+)\/([1-9][0-9]?) broadcast ([0-9.]+)\z/, primary),
         true <- host?(ip) and host?(brd) and ip != requested,
         bits when bits <= 30 <- String.to_integer(prefix),
         size = bsl(1, 32 - bits),
         first = div(number(ip), size) * size,
         last = first + size - 1 do
      number(brd) == last and number(requested) in (first + 1)..(last - 1)
    else
      _ -> false
    end
  end

  defp number(value) do
    {:ok, {a, b, c, d}} = :inet.parse_ipv4strict_address(:binary.bin_to_list(value))
    <<n::32>> = <<a, b, c, d>>
    n
  end

  defp plain_alias?(cidr), do: String.ends_with?(cidr, "/32") and host?(ip(cidr))

  defp fingerprint(op, present, rows) do
    value = [op["action"], op["target"], op["address"], rows]
    hash = :crypto.hash(:sha256, JSON.encode!(value)) |> Base.encode16(case: :lower)
    {:ok, present, hash}
  end

  @doc false
  def run(path, args) do
    if :os.type() == {:unix, :freebsd} do
      env = for {key, _} <- System.get_env(), do: {key, nil}

      # The lock is held by lockf(1), independent of the requesting BEAM.
      # A recovery read must never race a previous VM's in-flight write.
      lock = "/var/run/gaosense-gateway/device.lock"
      argv = ["-k", "-T", "-t", "0", lock, "/bin/timeout", "-k", "1", "2", path | args]

      case System.cmd("/usr/bin/lockf", argv,
             cd: "/",
             env: env,
             stderr_to_stdout: true,
             into: %Limited{limit: 262_144}
           ) do
        {data, 0} -> {:ok, data}
        _ -> {:error, :unavailable}
      end
    else
      {:error, :unsupported}
    end
  catch
    :throw, :too_large -> {:error, :too_large}
    _, _ -> {:error, :unavailable}
  end
end
