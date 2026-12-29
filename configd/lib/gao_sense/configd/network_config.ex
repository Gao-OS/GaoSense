defmodule GaoSense.Configd.NetworkConfig do
  @moduledoc """
  Compare-and-swap for the appliance XML. A trial holds only two digests.
  Confirmation regenerates the same edit under the native config lock and
  saves a private preimage before recording the intent to publish.
  """
  alias GaoSense.Configd.{Config, NetworkBatch, NetworkXML}
  import Bitwise, only: [band: 2]

  @path "/conf/config.xml"
  @history 16
  # OPNsense 26.7 rc.subr.d/php assigns both files to wwwonly:wheel.
  # Require the pinned identity and installed product metadata together.
  def source do
    defaults = %{path: @path, uid: 0, lock: &lock/2}

    with {:ok, %{type: :directory, uid: 789, gid: 0}} <- File.lstat("/conf"),
         {:ok, meta} <- File.read("/usr/local/opnsense/version/core"),
         %{"CORE_USER" => "wwwonly", "CORE_UID" => "789"} <- JSON.decode!(meta),
         {"789\n", 0} <- System.cmd("/usr/bin/id", ["-u", "wwwonly"]) do
      Map.merge(defaults, %{
        uid: 789,
        gid: 0,
        backup: "/var/db/gaosense-backups",
        stage: "/.gaosense-stage"
      })
    else
      _ -> defaults
    end
  rescue
    _ -> %{path: @path, uid: 0, lock: &lock/2}
  end

  def read_only do
    with {:ok, bytes, _} <- read(source(), [0o400, 0o440, 0o600, 0o640]), do: {:ok, bytes}
  end

  def snapshot(source) do
    with {:ok, xml, _} <- read(source), do: {:ok, xml}
  end

  # A runtime-only confirmation holds the same native lock as a persistent
  # edit but never stages a replacement, backup or intent to publish.
  def while_current(source, expected, commit) do
    locked(source, fn xml, stat, held ->
      # A competing rename can leave the native lock on a detached inode,
      # even if the replacement file has the same content.
      valid = fn -> held.() and read(source) == {:ok, xml, stat} end
      if digest(xml) == expected and held.(), do: commit.(valid), else: {:error, :config_changed}
    end)
  end

  defp project(xml, ops) when is_list(ops), do: NetworkBatch.edit(xml, ops)
  defp project(xml, op), do: NetworkXML.edit(xml, op)

  def prepare(source, op) do
    with {:ok, xml, _} <- read(source),
         {:ok, next} <- project(xml, op),
         false <- xml == next do
      {:ok,
       %{"network" => op, "before" => digest(xml), "after" => digest(next), "publishing" => false}}
    else
      true -> {:error, :network_config_conflict}
      error -> error
    end
  end

  # prepare_commit persists the intent in the watchdog journal after all
  # expensive work. Once intent is durable, a crash can be resolved by
  # comparing the live bytes to the two hashes, without replaying a write.
  def publish(source, trial, prepare_commit, valid) do
    locked(source, fn xml, stat, held ->
      with true <- valid.() and digest(xml) == trial["before"],
           {:ok, next} <- project(xml, trial["network"]),
           true <- valid.() and digest(next) == trial["after"],
           {:ok, destination} <- staging(source, stat),
           :ok <- save_preimage(source, xml),
           :ok <- sync_dir(Path.dirname(source.path)) do
        temporary(
          destination,
          next,
          {source[:stage] && stat.uid, stat.gid},
          band(stat.mode, 0o777),
          fn tmp ->
            with {:ok, checked} <- check_source(source, xml, stat),
                 true <- valid.() and held.(),
                 :ok <- prepare_commit.() do
              cond do
                read(source) != {:ok, xml, checked} ->
                  :unpublished

                not held.() or not valid.() ->
                  :unpublished

                File.rename(tmp, source.path) != :ok ->
                  :unpublished

                sync_dir(Path.dirname(source.path)) == :ok and sync_dir(Path.dirname(tmp)) == :ok ->
                  :published

                true ->
                  :uncertain
              end
            else
              {:error, reason}
              when reason in [:unsafe_config, :identity_changed, :metadata_changed] ->
                {:error, reason}

              _ ->
                {:error, :config_changed}
            end
          end
        )
      else
        {:error, reason} when reason in [:storage, :unsafe_backup, :backup] -> {:error, reason}
        _ -> {:error, :config_changed}
      end
    end)
  end

  # Preserve the failure stage without returning private paths or bytes.
  # Even a byte-identical replacement may have detached the locked inode.
  defp check_source(source, xml, stat) do
    case read(source) do
      {:ok, ^xml, ^stat} ->
        {:ok, stat}

      {:ok, ^xml, current}
      when current.inode != stat.inode or current.major_device != stat.major_device ->
        {:error, :identity_changed}

      {:ok, ^xml, current} ->
        # On FreeBSD UFS, the deferred unlink of a renamed file can
        # advance ctime when soft updates finish the link count change.
        # Re-observe once, only before intent. The post-intent check
        # still requires exact equality with the verified snapshot.
        if delayed_ctime?(stat, current) and read(source) == {:ok, xml, current},
          do: {:ok, current},
          else: {:error, :metadata_changed}

      {:ok, _, _} ->
        {:error, :config_changed}

      {:error, _} = error ->
        error
    end
  end

  def outcome(source, trial) do
    locked(source, fn xml, _, held ->
      hash = digest(xml)

      cond do
        not held.() -> :uncertain
        hash == trial["before"] -> :unpublished
        hash == trial["after"] and sync_dir(Path.dirname(source.path)) == :ok -> :published
        true -> :uncertain
      end
    end)
  end

  defp digest(bytes), do: :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)

  # The wwwonly-owned directory is never used to stage a root write.
  # The private directory must share the target filesystem for rename.
  defp staging(%{stage: dir}, stat) do
    with :ok <- private_dir(dir, 0),
         {:ok, parent} <- File.lstat(dir),
         true <- parent.major_device == stat.major_device do
      {:ok, Path.join(dir, "config.xml")}
    else
      _ -> {:error, :storage}
    end
  end

  defp staging(source, _), do: {:ok, source.path}

  defp read(%{path: path, uid: uid} = source, modes \\ [0o600, 0o640], recheck \\ true) do
    with {:ok, %{type: :directory, uid: ^uid, mode: parent} = dir} <-
           File.lstat(Path.dirname(path)),
         true <- is_nil(source[:gid]) or dir.gid == source.gid,
         0 <- band(parent, 0o022),
         {:ok, %{type: :regular, links: 1, uid: ^uid, mode: mode, size: size} = stat} <-
           File.lstat(path),
         true <- is_nil(source[:gid]) or stat.gid == source.gid,
         true <- band(mode, 0o7777) in modes and size in 1..Config.max_bytes(),
         {:ok, {:ok, xml}} <-
           File.open(path, [:read, :raw, :binary], fn fd ->
             with {:ok, info} <- :file.read_file_info(fd),
                  actual = File.Stat.from_record(info),
                  keys = [:type, :major_device, :inode, :links, :uid, :gid, :mode, :size],
                  true <- Map.take(actual, keys) == Map.take(stat, keys),
                  do: :file.read(fd, size + 1)
           end),
         true <- byte_size(xml) == size,
         {:ok, current} <- metadata(path, stat) do
      result = {:ok, xml, %{current | atime: nil}}

      cond do
        current == stat ->
          result

        recheck and delayed_ctime?(stat, current) and read(source, modes, false) == result ->
          result

        true ->
          {:error, :unsafe_config}
      end
    else
      _ -> {:error, :unsafe_config}
    end
  end

  defp delayed_ctime?(stat, current) do
    :os.type() == {:unix, :freebsd} and current.ctime > stat.ctime and
      %{stat | ctime: current.ctime} == current
  end

  # Reading can update the access time on an otherwise unchanged inode.
  defp metadata(path, stat) do
    with {:ok, current} <- File.lstat(path), do: {:ok, %{current | atime: stat.atime}}
  end

  defp locked(source, fun) do
    with {:ok, _, initial} <- read(source) do
      source.lock.(source.path, fn held ->
        with {:ok, xml, stat} <- read(source),
             true <- initial.inode == stat.inode and initial.major_device == stat.major_device do
          fun.(xml, stat, held)
        else
          _ -> {:error, :config_changed}
        end
      end)
    end
  end

  # FreeBSD lockf uses the same advisory flock as OPNsense. The helper
  # cannot create or unlink the XML. Its stdin closes if the owner dies.
  defp lock(path, fun) do
    if :os.type() == {:unix, :freebsd} do
      port =
        Port.open({:spawn_executable, ~c"/usr/bin/lockf"}, [
          :binary,
          :exit_status,
          :use_stdio,
          :stderr_to_stdout,
          args: ["-kns", "-t", "0", path, "/bin/cat"]
        ])

      try do
        held = fn -> echo(port) end
        if held.(), do: fun.(held), else: {:error, :config_busy}
      after
        if Port.info(port), do: Port.close(port)
      end
    else
      {:error, :unsupported}
    end
  end

  defp echo(port) do
    Port.command(port, "L")

    receive do
      {^port, {:data, "L"}} -> true
      {^port, _} -> false
    after
      1_000 -> false
    end
  rescue
    ArgumentError -> false
  end

  defp save_preimage(source, xml) do
    case backup(source, xml) do
      :ok -> :ok
      {:error, :unsafe_backup} = error -> error
      _ -> {:error, :backup}
    end
  end

  defp backup(%{path: path} = source, xml) do
    dir = source[:backup] || Path.join(Path.dirname(path), ".gaosense")
    uid = if source[:backup], do: 0, else: source.uid

    with :ok <- private_dir(dir, uid),
         {:ok, names} <- File.ls(dir) do
      copies =
        names |> Enum.filter(&Regex.match?(~r/\Aconfig-[0-9]{20}\.xml\z/, &1)) |> Enum.sort(:desc)

      last =
        case copies do
          [] -> 0
          ["config-" <> name | _] -> name |> binary_part(0, 20) |> String.to_integer()
        end

      serial = String.pad_leading(Integer.to_string(last + 1), 20, "0")
      dest = Path.join(dir, "config-#{serial}.xml")

      with {:ok, saved?} <- saved_preimage?(copies, dir, uid, xml),
           :ok <- store_preimage(saved?, serial, dest, xml),
           :ok <- sync_dir(dir) do
        prune(dir, Enum.drop(copies, if(saved?, do: @history, else: @history - 1)))
      else
        _ -> {:error, :backup}
      end
    end
  end

  # A durable preimage can outlive a failed journal write or a lost
  # deadline. Reuse only the newest copy after checking its identity,
  # permissions and full contents. Retries must not evict older revisions.
  defp saved_preimage?([], _, _, _), do: {:ok, false}

  defp saved_preimage?([latest | _], dir, uid, xml) do
    with {:ok, bytes, _} <- read(%{path: Path.join(dir, latest), uid: uid}, [0o600]) do
      {:ok, bytes == xml}
    end
  end

  defp store_preimage(true, _, _, _), do: :ok

  defp store_preimage(false, serial, dest, xml) when byte_size(serial) == 20,
    do: temporary(dest, xml, nil, 0o600, &File.rename(&1, dest))

  defp store_preimage(_, _, _, _), do: {:error, :backup}

  defp prune(_, []), do: :ok

  defp prune(dir, expired) do
    if Enum.all?(expired, &(File.rm(Path.join(dir, &1)) == :ok)),
      do: sync_dir(dir),
      else: {:error, :backup}
  end

  defp private_dir(dir, uid) do
    case File.mkdir(dir) do
      :ok ->
        with :ok <- File.chmod(dir, 0o700), do: sync_dir(Path.dirname(dir))

      {:error, :eexist} ->
        case File.lstat(dir) do
          {:ok, %{type: :directory, uid: ^uid, mode: mode}} when band(mode, 0o7777) == 0o700 ->
            :ok

          _ ->
            {:error, :unsafe_backup}
        end

      error ->
        error
    end
  end

  defp assign(_, nil), do: :ok
  defp assign(path, {nil, gid}), do: File.chgrp(path, gid)

  defp assign(path, {uid, gid}) do
    with :ok <- File.chgrp(path, gid), do: File.chown(path, uid)
  end

  defp temporary(path, data, ownership, mode, finish) do
    tmp = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(16))

    try do
      with {:ok, :ok} <-
             File.open(tmp, [:raw, :binary, :write, :exclusive], fn fd ->
               with :ok <- File.chmod(tmp, 0o600),
                    :ok <- :file.write(fd, data),
                    :ok <- assign(tmp, ownership),
                    :ok <- File.chmod(tmp, mode),
                    do: :file.sync(fd)
             end) do
        finish.(tmp)
      else
        _ -> {:error, :storage}
      end
    after
      File.rm(tmp)
    end
  end

  defp sync_dir(dir) do
    case File.open(dir, [:read, :raw, :directory], &:file.sync/1) do
      {:ok, :ok} -> :ok
      _ -> {:error, :storage}
    end
  end
end
