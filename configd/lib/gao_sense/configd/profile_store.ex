defmodule GaoSense.Configd.ProfileStore do
  @moduledoc """
  Private drafts and bounded history. The watchdog serializes every request.
  Only typed input which reproduces the archived bytes under today's XML
  is eligible for restore or a separate live deployment.
  """
  alias GaoSense.Configd.{
    ChangeAudit,
    LeaseView,
    Limited,
    NetworkConfig,
    PrivateFiles,
    ProfileDeploy,
    ServiceProfile
  }

  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  import Bitwise, only: [band: 2]
  @keep 16
  @max 16_384
  @names ~w(unbound dnsmasq kea kea6 radvd)

  def store do
    %{
      dir: "/usr/local/etc/gaosense-services",
      wan_journal: "/var/run/gaosense-gateway/wan.json",
      uid: 0,
      read: &NetworkConfig.read_only/0,
      check: &validate/2,
      live: ProfileDeploy.adapter()
    }
  end

  def request(_, ["leases", name], _, _) when name in ~w(kea dnsmasq), do: LeaseView.read(name)

  def request(store, [op | _] = args, audit, origin) when op in ~w(batch_preview batch_deploy) do
    case GaoSense.Configd.ProfileGroups.parse(args) do
      {:ok, names, sha} -> deployment(store, names, sha, audit, origin)
      :error -> {:error, :invalid_parameters}
    end
  end

  def request(store, [op, name | args], audit, origin)
      when name in @names and
             ((op == "profile_preview" and args == []) or
                (op == "profile_deploy" and length(args) == 1 and byte_size(hd(args)) == 64)),
      do: deployment(store, [name], List.first(args), audit, origin)

  def request(store, [op, name | args], audit, origin) when name in @names do
    sub =
      Map.merge(store, %{
        dir: Path.join(store.dir, name),
        name: name,
        audit: audit,
        origin: origin
      })

    with :ok <- PrivateFiles.directory(store),
         :ok <- PrivateFiles.directory(sub),
         {:ok, current} <- read(sub, "current.conf"),
         {:ok, xml} <- store.read.() do
      dispatch(%{sub: sub, current: current, xml: xml}, op, args)
    end
  end

  def request(_, _, _, _), do: {:error, :invalid_parameters}

  defp dispatch(ctx, "profile_plan", [params]), do: prepare(ctx, params, nil, nil)

  defp dispatch(ctx, "profile_publish", [sha, params]) when byte_size(sha) == 64,
    do: prepare(ctx, params, sha, nil)

  defp dispatch(%{sub: sub, current: current} = ctx, "profile_history", []) do
    with {:ok, ids} <- inventory(sub),
         {:ok, rows} <- revisions(sub, Enum.take(ids, @keep)) do
      params =
        case source(ctx, current) do
          {:ok, json, _} -> JSON.decode!(json)
          _ -> nil
        end

      {:ok,
       %{
         service: sub.name,
         revisions: rows,
         current: current,
         params: params,
         deployable: not is_nil(params) and ProfileDeploy.enabled?(sub)
       }}
    end
  end

  defp dispatch(%{sub: sub, current: current} = ctx, "profile_compare", [id]) do
    with {:ok, body} <- revision(sub, id) do
      {restorable, sha} =
        case source(ctx, body) do
          {:ok, json, draft} -> {true, review(ctx, draft, json, id)}
          _ -> {false, digest(body)}
        end

      {:ok,
       %{
         service: sub.name,
         id: id,
         current: current,
         content: body,
         sha256: sha,
         restorable: restorable
       }}
    end
  end

  defp dispatch(%{sub: sub} = ctx, "profile_restore", [id, sha]) when byte_size(sha) == 64 do
    with {:ok, body} <- revision(sub, id),
         {:ok, json, _} <- source(ctx, body) do
      prepare(ctx, json, sha, id)
    end
  end

  defp dispatch(_, _, _), do: {:error, :invalid_parameters}

  defp deployment(store, names, expected, audit, origin) do
    with :ok <- PrivateFiles.directory(store),
         {:ok, xml} <- store.read.(),
         {:ok, drafts} <- candidates(store, names, xml) do
      ProfileDeploy.request(store, drafts, expected, audit, origin)
    end
  end

  # Use one XML snapshot for the whole transaction. Only stored inputs
  # that still reproduce the exact private files can reach a live driver.
  @doc false
  def candidates(store, names, xml) do
    Enum.reduce_while(names, {:ok, []}, fn name, {:ok, acc} ->
      sub = Map.merge(store, %{dir: Path.join(store.dir, name), name: name})

      with :ok <- PrivateFiles.directory(sub),
           {:ok, bytes} <- read(sub, "current.conf"),
           {:ok, params, draft} <- source(%{sub: sub, xml: xml}, bytes) do
        info = %{name: name, xml: xml, fields: JSON.decode!(params)}
        {:cont, {:ok, acc ++ [Map.merge(draft, info)]}}
      else
        error -> {:halt, error}
      end
    end)
  end

  defp read(sub, name) do
    case PrivateFiles.read(Path.join(sub.dir, name), sub.uid, @max) do
      :missing when name == "current.conf" -> {:ok, ""}
      {:ok, bytes} -> if String.valid?(bytes), do: {:ok, bytes}, else: {:error, :storage}
      _ -> {:error, :storage}
    end
  end

  defp unchanged?(ctx),
    do: ctx.sub.read.() == {:ok, ctx.xml} and read(ctx.sub, "current.conf") == {:ok, ctx.current}

  @doc false
  def reproducible?(sub, xml, content) do
    match?({:ok, _, _}, source(%{sub: sub, xml: xml}, content))
  end

  defp source_file(content), do: "source-" <> digest(content) <> ".json"

  defp source(%{sub: sub, xml: xml}, content) do
    with true <- content != "",
         {:ok, params} <-
           PrivateFiles.read(Path.join(sub.dir, source_file(content)), sub.uid, 4096),
         {:ok, %{content: ^content} = draft} <- ServiceProfile.render(sub.name, params, xml) do
      {:ok, params, draft}
    else
      _ -> {:error, :unavailable}
    end
  end

  defp review(ctx, draft, params, id) do
    digest(draft.sha256 <> digest(ctx.current) <> digest(params) <> (id || "publish"))
  end

  defp prepare(%{sub: sub, xml: xml} = ctx, params, expected, id)
       when is_binary(params) and byte_size(params) in 1..4096 do
    with {:ok, draft} <- ServiceProfile.render(sub.name, params, xml),
         sha = review(ctx, draft, params, id),
         true <- is_nil(expected) or expected == sha do
      PrivateFiles.temporary(sub.dir, draft.content, fn tmp ->
        with :ok <- sub.check.(sub.name, tmp),
             {:ok, body} when body == draft.content <- PrivateFiles.read(tmp, sub.uid, @max),
             true <- unchanged?(ctx),
             true <- is_nil(id) or revision(sub, id) == {:ok, body} do
          if is_nil(expected) do
            {:ok, Map.merge(draft, %{validated: true, sha256: sha})}
          else
            action = if id, do: "profile.restore", else: "profile.publish"

            ChangeAudit.run(sub.audit, sub.origin, action, sub.name, fn ->
              save(ctx, params, body, tmp, sha)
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

  defp prepare(_, _, _, _), do: {:error, :invalid_parameters}

  # Write the content-addressed source first. A crash cannot pair a different
  # set of parameters with current.conf or an older revision.
  defp save(%{sub: sub, current: current} = ctx, params, body, tmp, sha) do
    with {:ok, ids} <- inventory(sub),
         :ok <- PrivateFiles.replace(Path.join(sub.dir, source_file(body)), params),
         {:ok, ids} <- backup(sub, ids, current),
         true <- unchanged?(ctx),
         {:ok, ^body} <- PrivateFiles.read(tmp, sub.uid, @max),
         :ok <- File.rename(tmp, Path.join(sub.dir, "current.conf")) do
      with :ok <- PrivateFiles.sync(sub.dir),
           :ok <- prune(sub, ids, body) do
        {:ok, %{service: sub.name, sha256: sha}}
      else
        _ -> {:error, :unconfirmed}
      end
    else
      false -> {:error, :stale_preview}
      _ -> {:error, :storage}
    end
  end

  defp inventory(sub) do
    with {:ok, files} <- File.ls(sub.dir) do
      ids =
        for "revision-" <> name <- files,
            Regex.match?(~r/\A[1-9][0-9]{0,17}\.conf\z/, name),
            do: String.to_integer(Path.rootname(name))

      {:ok, Enum.sort(ids, :desc)}
    else
      _ -> {:error, :storage}
    end
  end

  defp revision(sub, id) when is_binary(id) do
    if Regex.match?(~r/\A[1-9][0-9]{0,17}\z/, id),
      do: read(sub, "revision-#{id}.conf"),
      else: {:error, :invalid_parameters}
  end

  defp revision(_, _), do: {:error, :invalid_parameters}

  defp revisions(sub, ids) do
    Enum.reduce_while(Enum.reverse(ids), {:ok, []}, fn n, {:ok, rows} ->
      id = Integer.to_string(n)

      case revision(sub, id) do
        {:ok, body} -> {:cont, {:ok, [%{id: id, sha256: digest(body)} | rows]}}
        error -> {:halt, error}
      end
    end)
  end

  defp backup(_, ids, ""), do: {:ok, ids}

  defp backup(sub, ids, content) do
    id = List.first(ids, 0) + 1

    with true <- id < 1_000_000_000_000_000_000,
         :ok <- PrivateFiles.replace(Path.join(sub.dir, "revision-#{id}.conf"), content),
         do: {:ok, [id | ids]}
  end

  defp prune(sub, ids, body) do
    {keep, remove} = Enum.split(ids, @keep)

    # Deployment may lag behind more than sixteen edits. Keep the typed
    # source of the running daemon for boot validation and compensation.
    with {:ok, rows} <- revisions(sub, keep),
         {:ok, active} <- ProfileDeploy.committed(sub),
         {:ok, files} <- File.ls(sub.dir) do
      used = MapSet.new([digest(active), digest(body) | Enum.map(rows, & &1.sha256)])

      unused =
        for "source-" <> name <- files,
            Regex.match?(~r/\A[0-9a-f]{64}\.json\z/, name),
            not MapSet.member?(used, Path.rootname(name)),
            do: "source-" <> name

      stale = unused ++ Enum.map(remove, &"revision-#{&1}.conf")

      if Enum.all?(stale, &(File.rm(Path.join(sub.dir, &1)) == :ok)),
        do: PrivateFiles.sync(sub.dir),
        else: {:error, :storage}
    end
  end

  @doc false
  def command("unbound", file), do: {"/usr/local/sbin/unbound-checkconf", [file]}

  def command("dnsmasq", file),
    do: {"/usr/local/sbin/dnsmasq", ["--test", "--conf-file=" <> file]}

  def command("kea", file), do: {"/usr/local/sbin/kea-dhcp4", ["-t", file]}

  def command("kea6", file), do: {"/usr/local/sbin/kea-dhcp6", ["-t", file]}
  def command("radvd", file), do: {"/usr/local/sbin/radvd", ["-c", "-C", file]}

  defp validate(name, file) do
    {exe, args} = command(name, file)

    with {:ok, %{type: :regular, uid: 0, mode: mode}} when band(mode, 0o122) == 0o100 <-
           File.lstat(exe) do
      env = for {k, _} <- System.get_env(), k != "PATH", do: {k, nil}

      # Cold-starting Kea on a software-emulated Nano takes over six seconds.
      seconds = if name in ~w(kea kea6), do: "15", else: "6"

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
