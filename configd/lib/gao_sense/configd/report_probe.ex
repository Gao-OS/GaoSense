defmodule GaoSense.Configd.ReportProbe do
  @moduledoc false
  alias GaoSense.Configd.{Inspection, OperatorProbe, ReportTables}
  import Bitwise, only: [band: 2]

  @portal "/usr/local/opnsense/scripts/captiveportal/htdocs_default"
  @vpn "/var/etc/openvpn"
  @captures "/tmp/captures"
  @progress "/tmp/pkg_upgrade.progress"

  def read({:table, key}, command), do: ReportTables.read(key, command)

  def read(:vpn, _) do
    names =
      for file <- files(@vpn),
          Regex.match?(
            ~r/\A(?:instance-[a-zA-Z0-9-]{1,64}|(?:client|server)\d{1,6})\.sock\z/,
            file
          ),
          do: file

    if length(names) > 16, do: throw(:too_large)

    for name <- names do
      path = Path.join(@vpn, name)

      with {:ok, %{type: :other, uid: 0, mode: m}} when band(m, 0o170000) == 0o140000 <-
             File.lstat(path),
           {:ok, sock} <-
             :gen_tcp.connect({:local, path}, 0, [:binary, active: false, send_timeout: 200], 200) do
        try do
          :ok = :gen_tcp.send(sock, "status 3\n")

          {Path.rootname(name),
           receive_status(sock, System.monotonic_time(:millisecond) + 500, "")}
        after
          :gen_tcp.close(sock)
        end
      else
        _ -> throw(:unavailable)
      end
    end
  end

  def read(:portal, _) do
    {entries, _} = assets(@portal, "", [], 2_097_152)
    true = List.keymember?(entries, ~c"index.html", 0)
    entries
  end

  def read(:queries, _) do
    # DuckDB creates this periodic CSV under the Unbound account.
    dir = "/var/cache/unbound.duckdb"
    {:ok, %{type: :directory}} = File.lstat(dir)
    Inspection.regular(Path.join(dir, "query.csv"), false)
  end

  def read({:capture, id}, _) do
    true = OperatorProbe.valid_job?(id)

    names =
      for file <- files(@captures),
          String.starts_with?(file, id <> "_"),
          Regex.match?(~r/\A[0-9a-f-]{36}_[a-zA-Z0-9_.-]{1,32}\.pcap\z/i, file),
          do: file

    if length(names) not in 1..8, do: throw(:unavailable)

    for name <- names do
      {binary_part(name, 37, byte_size(name) - 42),
       Inspection.regular(Path.join(@captures, name), true)}
    end
  end

  def read(:swan, _), do: Inspection.regular("/usr/local/etc/swanctl/swanctl.conf", true)

  def read(:monit, command),
    do: command.(~w(/usr/local/bin/monit -B -c /usr/local/etc/monitrc status))

  def read(:progress_users, command) do
    case File.lstat(@progress) do
      {:error, :enoent} ->
        :absent

      {:ok, %{type: :regular, uid: 0, links: 1}} ->
        command.(["/usr/bin/fstat", @progress])

      _ ->
        throw(:unavailable)
    end
  end

  defp files(dir) do
    with {:ok, %{type: :directory, uid: 0, mode: m}} when band(m, 0o022) == 0 <- File.lstat(dir),
         {:ok, files} when length(files) <= 4096 <- File.ls(dir) do
      Enum.sort(files)
    else
      _ -> throw(:unavailable)
    end
  end

  defp assets(root, dir, acc, left) do
    if byte_size(dir) > 128, do: throw(:too_large)

    for name <- files(Path.join(root, dir)), reduce: {acc, left} do
      {items, budget} ->
        true = Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9._-]{0,119}\z/, name)
        relative = Path.join(dir, name)
        path = Path.join(root, relative)

        case File.lstat(path) do
          {:ok, %{type: :directory}} ->
            assets(root, relative, items, budget)

          {:ok, %{type: :regular, size: n}} when n <= budget and length(items) < 128 ->
            bytes = Inspection.regular(path, true)
            true = byte_size(bytes) == n
            {[{String.to_charlist(relative), bytes} | items], budget - n}

          _ ->
            throw(:unavailable)
        end
    end
  end

  defp receive_status(socket, deadline, data) do
    left = deadline - System.monotonic_time(:millisecond)

    cond do
      byte_size(data) > 262_144 ->
        throw(:too_large)

      Regex.match?(~r/^END\r?$/m, data) ->
        data

      left <= 0 ->
        throw(:unavailable)

      true ->
        case :gen_tcp.recv(socket, 0, left) do
          {:ok, more} -> receive_status(socket, deadline, data <> more)
          _ -> throw(:unavailable)
        end
    end
  end
end
