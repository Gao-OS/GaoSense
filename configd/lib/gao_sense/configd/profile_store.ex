defmodule GaoSense.Configd.ProfileStore do
  @moduledoc """
  Check a typed profile using the installed daemon. The review binds the draft,
  live appliance XML and previous private output. Only the watchdog publishes.
  No generated OPNsense file, include path or daemon is changed here.
  """
  alias GaoSense.Configd.{ChangeAudit, Limited, NetworkConfig, PrivateFiles, ServiceProfile}
  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]
  @keep 16
  @max 16_384

  def store do
    %{
      dir: "/usr/local/etc/gaosense-services",
      uid: 0,
      read: &NetworkConfig.read_only/0,
      check: &validate/2
    }
  end

  def request(store, args, audit, origin) do
    case args do
      ["profile_plan", name, params] ->
        prepare(store, name, params, nil, audit, origin)

      ["profile_publish", name, sha, params] when is_binary(sha) and byte_size(sha) == 64 ->
        prepare(store, name, params, sha, audit, origin)

      _ ->
        {:error, :invalid_parameters}
    end
  end

  defp prepare(store, name, params, expected, audit, origin)
       when name in ~w(unbound dnsmasq kea) and is_binary(params) and byte_size(params) in 1..4096 do
    sub = %{store | dir: Path.join(store.dir, name)}
    file = Path.join(sub.dir, "current.conf")

    with {:ok, xml} <- store.read.(),
         {:ok, draft} <- ServiceProfile.render(name, params, xml),
         :ok <- PrivateFiles.directory(store),
         :ok <- PrivateFiles.directory(sub),
         old when old == :missing or elem(old, 0) == :ok <-
           PrivateFiles.read(file, store.uid, @max),
         previous = if(old == :missing, do: "empty", else: digest(elem(old, 1))),
         sha = digest(draft.sha256 <> previous),
         true <- is_nil(expected) or expected == sha do
      PrivateFiles.temporary(sub.dir, draft.content, fn tmp ->
        with :ok <- store.check.(name, tmp),
             {:ok, body} when body == draft.content <- PrivateFiles.read(tmp, store.uid, @max),
             true <-
               store.read.() == {:ok, xml} and PrivateFiles.read(file, store.uid, @max) == old do
          if is_nil(expected) do
            {:ok, Map.merge(draft, %{validated: true, sha256: sha})}
          else
            ChangeAudit.run(audit, origin, "profile.publish", name, fn ->
              with :ok <- backup(sub, old),
                   true <-
                     store.read.() == {:ok, xml} and
                       PrivateFiles.read(file, store.uid, @max) == old,
                   :ok <- File.rename(tmp, file) do
                case PrivateFiles.sync(sub.dir) do
                  :ok -> {:ok, %{service: name, sha256: sha}}
                  _ -> {:error, :unconfirmed}
                end
              else
                false -> {:error, :stale_preview}
                _ -> {:error, :storage}
              end
            end)
          end
        else
          {:error, _} = err -> err
          _ -> {:error, :stale_preview}
        end
      end)
    else
      false -> {:error, :stale_preview}
      {:error, _} = err -> err
      _ -> {:error, :storage}
    end
  end

  defp prepare(_, _, _, _, _, _), do: {:error, :invalid_parameters}

  defp backup(_, :missing), do: :ok

  defp backup(%{dir: dir}, {:ok, content}) do
    with {:ok, files} <- File.ls(dir) do
      ids =
        for "revision-" <> name <- files,
            Regex.match?(~r/\A[1-9][0-9]{0,17}\.conf\z/, name),
            do: String.to_integer(Path.rootname(name))

      newest = Enum.max(ids, fn -> 0 end) + 1
      file = fn id -> Path.join(dir, "revision-#{id}.conf") end

      with :ok <- PrivateFiles.temporary(dir, content, &File.rename(&1, file.(newest))),
           :ok <- PrivateFiles.sync(dir) do
        stale = ids |> Enum.sort(:desc) |> Enum.drop(@keep - 1)
        if Enum.all?(stale, &(File.rm(file.(&1)) == :ok)), do: :ok, else: {:error, :storage}
      end
    end
  end

  @doc false
  def command("unbound", file), do: {"/usr/local/sbin/unbound-checkconf", [file]}

  def command("dnsmasq", file),
    do: {"/usr/local/sbin/dnsmasq", ["--test", "--conf-file=" <> file]}

  def command("kea", file), do: {"/usr/local/sbin/kea-dhcp4", ["-t", file]}

  defp validate(name, file) do
    {exe, args} = command(name, file)

    with {:ok, %{type: :regular, uid: 0, mode: mode}} when band(mode, 0o122) == 0o100 <-
           File.lstat(exe) do
      env = for {k, _} <- System.get_env(), k != "PATH", do: {k, nil}

      # Cold-starting Kea on a software-emulated Nano takes over six seconds.
      seconds = if name == "kea", do: "15", else: "6"

      case System.cmd("/bin/timeout", ["-k", "1", seconds, exe | args],
             env: env,
             cd: "/",
             stderr_to_stdout: true,
             into: %Limited{limit: 32_768}
           ) do
        {_, 0} -> :ok
        _ -> {:error, :validation_failed}
      end
    else
      _ -> {:error, :validator_unavailable}
    end
  catch
    _, _ -> {:error, :validation_failed}
  end
end
