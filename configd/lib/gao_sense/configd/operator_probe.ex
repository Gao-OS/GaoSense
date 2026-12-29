defmodule GaoSense.Configd.OperatorProbe do
  @moduledoc """
  Fixed local data sources. Parameters may select a single validated name
  within a known namespace, never a program, flag or directory.
  """
  import Bitwise, only: [band: 2]

  @version_dir "/usr/local/opnsense/version"
  @changelog "/usr/local/opnsense/changelog"
  @rrd "/var/db/rrd"
  @alerts "/var/log/suricata"
  @job_dirs %{ping: "/tmp/ping", capture: "/tmp/captures"}
  @job ~r/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/i
  @report ~r/\A[A-Za-z0-9][A-Za-z0-9_-]{0,95}\z/
  @package ~r/\A[A-Za-z0-9][A-Za-z0-9_+.-]{0,127}\z/
  @upgrade %{
    upgrade_progress: "/tmp/pkg_upgrade.progress",
    upgrade_log: "/var/cache/opnsense-update/.update.log"
  }
  @commands %{
    pools: ~w(/usr/local/sbin/swanctl --list-pools),
    pool_leases: ~w(/usr/local/sbin/swanctl --list-pools --leases),
    sas: ~w(/usr/local/sbin/swanctl --list-sas),
    policies: ~w(/sbin/setkey -DP),
    wg_ports: ~w(/usr/bin/wg show all listen-port),
    wg_marks: ~w(/usr/bin/wg show all fwmark),
    netgraph: ~w(/usr/sbin/ngctl list),
    shaper: ~w(/sbin/ipfw -aT list),
    licenses: ["/usr/local/sbin/pkg", "query", "%n %v %L"],
    remote_packages: ["/usr/local/sbin/pkg", "rquery", "-U", "%n %v %o"],
    annotations: ["/usr/local/sbin/pkg", "rquery", "-U", "%n %At %Av"]
  }

  def valid_job?(id), do: Regex.match?(@job, id)
  def valid_report?(id), do: Regex.match?(@report, id)

  def read(id, command, _) when is_map_key(@commands, id), do: command.(Map.fetch!(@commands, id))

  def read(:monit_check, command, _) do
    command.(~w(/usr/local/bin/monit -t -c /usr/local/etc/monitrc))
    :ok
  end

  def read({:flowctl, node}, command, _) do
    true = Regex.match?(~r/\Anetflow_[A-Za-z0-9_.-]{1,32}\z/, node)
    command.(["/usr/sbin/flowctl", node <> ":", "show"])
  end

  def read({key, name}, command, _) when key in [:remote_packages, :annotations] do
    true = Regex.match?(@package, name)
    command.(Map.fetch!(@commands, key) ++ [name])
  end

  def read({:pkg_info, name}, command, _) do
    true = Regex.match?(@package, name)
    command.(["/usr/local/sbin/pkg", "rquery", "-U", "%n %v %c", name])
  end

  def read(:product, _, regular), do: regular.(@version_dir <> "/core", true)
  def read(:changelog_index, _, regular), do: regular.(@changelog <> "/index.json", true)

  def read({:changelog, version, ext}, _, regular) when ext in ["htm", "txt"] do
    true = Regex.match?(~r/\A[0-9][0-9.r]{1,63}\z/, version)
    regular.(Path.join(@changelog, version <> "." <> ext), true)
  end

  def read(:versions, _, _) do
    for file <- entries(@version_dir),
        Regex.match?(@package, file),
        trusted_file?(Path.join(@version_dir, file)),
        do: file
  end

  def read({:license, dir, id}, _, regular) do
    true = Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9_.+,-]{0,254}\z/, dir)
    true = Regex.match?(@package, id)
    path = Path.join("/usr/local/share/licenses", dir)
    trusted_directory!(path)
    regular.(Path.join(path, id), true)
  end

  def read(id, _, _) when is_map_key(@upgrade, id), do: tail(Map.fetch!(@upgrade, id), true)

  def read(:reports, _, _) do
    for file <- entries(@rrd),
        String.ends_with?(file, ".rrd"),
        id = String.replace_suffix(file, ".rrd", ""),
        valid_report?(id),
        trusted_file?(Path.join(@rrd, file)),
        do: id
  end

  def read({:report, id}, command, _) do
    true = valid_report?(id)
    path = Path.join(@rrd, id <> ".rrd")
    trusted_directory!(@rrd)
    unless trusted_file?(path), do: throw(:unavailable)

    command.([
      "/usr/local/bin/rrdtool",
      "fetch",
      path,
      "AVERAGE",
      "--start",
      "end-1h",
      "--end",
      "now"
    ])
  end

  def read(:dpingers, _, _) do
    names =
      for file <- entries("/var/run"),
          [_, name] <- Regex.scan(~r/\Adpinger_([A-Za-z0-9_.-]{1,64})\.sock\z/, file),
          do: name

    if length(names) > 32, do: throw(:too_large)
    names
  end

  def read({:dpinger, name}, _, _) do
    true = Regex.match?(~r/\A[A-Za-z0-9_.-]{1,64}\z/, name)
    path = "/var/run/dpinger_#{name}.sock"

    with {:ok, %{type: :other, uid: 0}} <- File.lstat(path),
         {:ok, sock} <-
           :gen_tcp.connect(
             {:local, path},
             0,
             [:binary, active: false, packet: :line, packet_size: 512],
             150
           ) do
      try do
        case :gen_tcp.recv(sock, 0, 150) do
          {:ok, data} -> data
          _ -> :unavailable
        end
      after
        :gen_tcp.close(sock)
      end
    else
      _ -> :unavailable
    end
  end

  def read({:jobs, kind}, _, _) do
    dir = Map.fetch!(@job_dirs, kind)
    trusted_directory!(dir)

    for file <- entries(dir),
        String.ends_with?(file, ".json"),
        id = String.replace_suffix(file, ".json", ""),
        valid_job?(id),
        {:ok, %{type: :regular, links: 1, size: bytes, mtime: modified}} <-
          [File.lstat(Path.join(dir, file), time: :posix)] do
      %{id: id, modified: modified, bytes: bytes}
    end
  end

  def read({:ping_result, id}, _, _) do
    true = valid_job?(id)
    dir = Map.fetch!(@job_dirs, :ping)
    trusted_directory!(dir)
    tail(Path.join(dir, id <> ".log"), true)
  end

  def read(:alert_files, _, _) do
    for file <- entries(@alerts),
        Regex.match?(~r/\Aeve\.json(?:\.[0-9]+)?\z/, file),
        {:ok, %{type: :regular, links: 1, size: bytes, mtime: modified}} <-
          [File.lstat(Path.join(@alerts, file), time: :posix)] do
      %{filename: file, modified: modified, bytes: bytes}
    end
  end

  def read(:alerts, _, _), do: tail(@alerts <> "/eve.json", false)

  def read({:log, kind, mode}, _, _) when kind in [:filter, :system] and mode in [:live, :last] do
    name = Atom.to_string(kind)
    dir = Path.join("/var/log", name)
    trusted_directory!(dir)

    file =
      entries(dir)
      |> Enum.filter(&(String.starts_with?(&1, name <> "_") and String.ends_with?(&1, ".log")))
      |> List.last() || throw(:unavailable)

    path = Path.join(dir, file)
    tail(path, true, mode)
  end

  defp entries(dir) do
    # Never enumerate a symlink, especially where stock jobs create their own directory in /tmp.
    case File.lstat(dir) do
      {:ok, %{type: :directory}} -> :ok
      _ -> throw(:unavailable)
    end

    case File.ls(dir) do
      {:ok, files} when length(files) <= 8192 -> Enum.sort(files)
      {:ok, _} -> throw(:too_large)
      _ -> throw(:unavailable)
    end
  end

  defp trusted_directory!(path) do
    case File.lstat(path) do
      {:ok, %{type: :directory, uid: 0, mode: mode}} when band(mode, 0o022) == 0 -> :ok
      _ -> throw(:unavailable)
    end
  end

  defp trusted_file?(path) do
    case File.lstat(path) do
      {:ok, %{type: :regular, links: 1, uid: 0, mode: mode}} when band(mode, 0o022) == 0 -> true
      _ -> false
    end
  end

  # Pin the original file and ignore partial first/last records. Live views
  # sample one interval on the same descriptor, without shelling out to tail.
  defp tail(path, root, mode \\ :last) do
    with {:ok, %{type: :regular, links: 1, uid: uid, mode: perms} = info} <- File.lstat(path),
         true <- (not root or uid == 0) and band(perms, 0o022) == 0,
         {:ok, data} <-
           File.open(path, [:read, :binary, :raw], fn fd ->
             true = same_file?(fd, info)
             if mode == :live, do: Process.sleep(1_000)
             {:ok, current} = :file.read_file_info(fd)
             size = File.Stat.from_record(current).size
             offset = max(0, size - 524_288)
             offset = if mode == :live, do: max(offset, info.size), else: offset

             if size > offset do
               start = max(0, offset - 1)
               {:ok, bytes} = :file.pread(fd, start, size - start)
               records = :binary.split(bytes, "\n", [:global])
               records = if start < offset, do: tl(records), else: records
               records |> Enum.drop(-1) |> Enum.join("\n")
             else
               ""
             end
           end) do
      data
    else
      _ -> throw(:unavailable)
    end
  end

  defp same_file?(fd, before) do
    {:ok, record} = :file.read_file_info(fd)
    after_open = File.Stat.from_record(record)
    keys = [:uid, :type, :mode, :inode, :major_device, :minor_device, :links]
    Map.take(before, keys) == Map.take(after_open, keys)
  end
end
