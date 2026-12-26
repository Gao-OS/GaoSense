defmodule GaoSense.Configd.NetworkConfig do
  @moduledoc """
  Compare-and-swap for the appliance XML. A trial holds only two digests.
  Confirmation regenerates the same edit under the native config lock and
  saves a private preimage before recording the intent to publish.
  """
  alias GaoSense.Configd.{Config, NetworkXML}
  import Bitwise, only: [band: 2]

  @path "/conf/config.xml"
  @history 16
  def source, do: %{path: @path, uid: 0, lock: &lock/2}

  def prepare(source, op) do
    with {:ok, xml, _} <- read(source),
         {:ok, next} <- NetworkXML.edit(xml, op),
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
           {:ok, next} <- NetworkXML.edit(xml, trial["network"]),
           true <- valid.() and digest(next) == trial["after"],
           :ok <- backup(source, xml),
           :ok <- sync_dir(Path.dirname(source.path)) do
        temporary(source.path, next, stat.gid, band(stat.mode, 0o777), fn tmp ->
          with {:ok, ^xml, ^stat} <- read(source),
               true <- valid.() and held.(),
               :ok <- prepare_commit.() do
            cond do
              read(source) != {:ok, xml, stat} -> :unpublished
              not held.() or not valid.() -> :unpublished
              File.rename(tmp, source.path) != :ok -> :unpublished
              sync_dir(Path.dirname(source.path)) == :ok -> :published
              true -> :uncertain
            end
          else
            _ -> {:error, :config_changed}
          end
        end)
      else
        _ -> {:error, :config_changed}
      end
    end)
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

  defp read(%{path: path, uid: uid}) do
    with {:ok, %{type: :directory, uid: ^uid, mode: parent}} <- File.lstat(Path.dirname(path)),
         0 <- band(parent, 0o022),
         {:ok, %{type: :regular, links: 1, uid: ^uid, mode: mode, size: size} = stat} <-
           File.lstat(path),
         true <- band(mode, 0o7777) in [0o600, 0o640] and size in 1..Config.max_bytes(),
         {:ok, {:ok, xml}} <- File.open(path, [:read, :raw, :binary], &:file.read(&1, size + 1)),
         true <- byte_size(xml) == size,
         {:ok, ^stat} <- metadata(path, stat) do
      {:ok, xml, %{stat | atime: nil}}
    else
      _ -> {:error, :unsafe_config}
    end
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

  defp backup(%{path: path, uid: uid}, xml) do
    dir = Path.join(Path.dirname(path), ".gaosense")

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

      with true <- byte_size(serial) == 20,
           :ok <- temporary(dest, xml, nil, 0o600, &File.rename(&1, dest)),
           :ok <- sync_dir(dir),
           true <-
             copies |> Enum.drop(@history - 1) |> Enum.all?(&(File.rm(Path.join(dir, &1)) == :ok)) do
        sync_dir(dir)
      else
        _ -> {:error, :backup}
      end
    end
  end

  defp private_dir(dir, uid) do
    case File.mkdir(dir) do
      :ok ->
        File.chmod(dir, 0o700)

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

  defp temporary(path, data, gid, mode, finish) do
    tmp = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(16))

    try do
      with {:ok, :ok} <-
             File.open(tmp, [:raw, :binary, :write, :exclusive], fn fd ->
               with :ok <- File.chmod(tmp, 0o600),
                    :ok <- :file.write(fd, data),
                    :ok <- if(gid, do: File.chgrp(tmp, gid), else: :ok),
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
