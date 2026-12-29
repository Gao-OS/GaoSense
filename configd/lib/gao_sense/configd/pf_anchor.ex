defmodule GaoSense.Configd.PFAnchor do
  @moduledoc """
  Transaction adapter for the reserved gaosense anchor. Never adopts a
  nonempty anchor. Keep both immutable source files across a VM restart.
  Numeric pfctl dry-run output predicts both rule sets before the first
  write. Compare it with independent live reads even on a lost reply.
  """
  alias GaoSense.Configd.{FilterData, GatewayAdapter, PFPreviewCLI}
  import PFPreviewCLI, only: [digest: 1]

  @anchor "gaosense"
  @empty "# Empty GaoSense anchor\n"
  @fields ~w(baseline expected previous address parent)
  @common ["-P", "-a", @anchor]
  @dir "/var/run/gaosense-gateway"

  defp context do
    %{
      dir: @dir,
      uid: 0,
      candidate: &PFPreviewCLI.candidate/1,
      verify: &PFPreviewCLI.revalidate/1,
      run: fn args -> GatewayAdapter.run("/sbin/pfctl", args) end
    }
  end

  def validate(%{"action" => "firewall", "target" => @anchor} = op) when map_size(op) == 7 do
    if op["baseline"] != op["expected"] and op["address"] != op["previous"] and
         Enum.all?(@fields, &sha?(op[&1])),
       do: :ok,
       else: {:error, :invalid_parameters}
  end

  def validate(_), do: {:error, :invalid_parameters}
  defp sha?(sha), do: is_binary(sha) and Regex.match?(~r/\A[0-9a-f]{64}\z/, sha)

  def prepare(request, last), do: prepare(request, last, context())

  @doc false
  def prepare(request, last, ctx) do
    with {:ok, parent} <- hooks(ctx),
         {:ok, baseline} <- live(ctx),
         {:ok, previous} <- owned(ctx, last, baseline),
         {:ok, body} <- candidate(ctx, request, last),
         sha = digest(body),
         :ok <- prune(ctx, [previous, sha, last && last["previous"]]),
         :ok <- snapshot(ctx, sha, body),
         {:ok, expected} <- predict(ctx, sha),
         false <- baseline == expected do
      {:ok,
       %{
         "action" => "firewall",
         "target" => @anchor,
         "address" => sha,
         "previous" => previous,
         "baseline" => baseline,
         "expected" => expected,
         "parent" => parent
       }}
    else
      true -> {:error, :unchanged}
      error -> error
    end
  end

  defp owned(ctx, nil, baseline) do
    sha = digest(@empty)

    with true <- baseline == digest(""),
         :ok <- snapshot(ctx, sha, @empty),
         {:ok, ^baseline} <- predict(ctx, sha) do
      {:ok, sha}
    else
      _ -> {:error, :unmanaged_anchor}
    end
  end

  defp owned(ctx, %{"address" => sha, "expected" => baseline}, baseline) do
    case predict(ctx, sha) do
      {:ok, ^baseline} -> {:ok, sha}
      _ -> {:error, :unsafe_snapshot}
    end
  end

  defp owned(_, _, _), do: {:error, :drift}

  defp candidate(_, :restore, nil), do: {:error, :no_snapshot}

  defp candidate(ctx, :restore, last) do
    with {:ok, bytes} <- read(ctx, last["previous"]), :ok <- verify(ctx, bytes), do: {:ok, bytes}
  end

  # Built inside the gateway from a typed plan. Never accept this tuple
  # on either socket. Verify against the live XML before dry-running it.
  defp candidate(ctx, {:bundle, body}, _) do
    with :ok <- verify(ctx, body), do: {:ok, body}
  end

  defp candidate(_ctx, {:web, sha, data}, _) do
    with true <- sha?(sha),
         {:ok, %{content: bytes}} <- PFPreviewCLI.web_plan(data),
         true <- digest(bytes) == sha do
      {:ok, bytes}
    else
      _ -> {:error, :stale_preview}
    end
  end

  defp candidate(ctx, sha, _) do
    with true <- sha?(sha),
         {:ok, bytes} <- ctx.candidate.(sha),
         true <- digest(bytes) == sha do
      {:ok, bytes}
    else
      _ -> {:error, :stale_preview}
    end
  end

  defp verify(_, @empty), do: :ok
  defp verify(%{verify: check}, bytes), do: check.(bytes)
  defp verify(_, _), do: :ok

  def programs(op), do: programs(op, context())
  @doc false
  def programs(op, ctx) do
    with :ok <- validate(op),
         {:ok, active} <- read(ctx, op["address"]),
         {:ok, previous} <- read(ctx, op["previous"]),
         :ok <- verify(ctx, active),
         do: {:ok, {op, active, previous}}
  end

  # At boot the surrounding OPNsense policy may differ. Check the current
  # parent and compare canonical rules. Never overwrite another writer's
  # nonempty anchor. Rehydrate both snapshots before any pfctl load.
  def resume(checkpoint), do: resume(checkpoint, context())
  @doc false
  def resume({op, body, prior}, ctx) do
    with :ok <- validate(op),
         true <- digest(body) == op["address"] and digest(prior) == op["previous"],
         :ok <- verify(ctx, body),
         {:ok, parent} <- hooks(ctx),
         {:ok, current} <- live(ctx),
         true <- current == digest("") or current == op["expected"],
         :ok <- snapshot(ctx, op["address"], body),
         :ok <- snapshot(ctx, op["previous"], prior),
         {:ok, expected} <- predict(ctx, op["address"]),
         true <- expected == op["expected"] do
      if current == expected do
        :ok
      else
        change(%{op | "parent" => parent, "baseline" => current}, :after, ctx)
      end
    else
      false -> {:error, :drift}
      error -> error
    end
  end

  # Parent rules may legitimately change at boot. Compare the delegation
  # hooks and the owned anchor, independent of unrelated parent changes.
  @doc false
  def observed(op, run) do
    ctx = %{run: run}

    with :ok <- validate(op),
         {:ok, _} <- hooks(ctx),
         {:ok, actual} <- live(ctx) do
      if actual == op["expected"], do: :ok, else: :drift
    else
      _ -> :unknown
    end
  end

  def state(op), do: state(op, context())
  @doc false
  def state(op, ctx) do
    with :ok <- validate(op),
         {:ok, parent} <- hooks(ctx),
         true <- parent == op["parent"],
         {:ok, hash} <- live(ctx) do
      cond do
        hash == op["baseline"] -> :before
        hash == op["expected"] -> :after
        true -> {:error, :drift}
      end
    else
      _ -> {:error, :drift}
    end
  end

  def apply(op), do: change(op, :after, context())
  def rollback(op), do: change(op, :before, context())

  @doc false
  def change(op, goal, ctx) do
    {sha, expected} =
      if goal == :after,
        do: {op["address"], op["expected"]},
        else: {op["previous"], op["baseline"]}

    case state(op, ctx) do
      :before when goal == :before ->
        :ok

      :after when goal == :after ->
        {:error, :drift}

      phase when phase in [:before, :after] ->
        with {:ok, ^expected} <- predict(ctx, sha),
             ^phase <- state(op, ctx),
             {:ok, _} <- ctx.run.(@common ++ ["-o", "none", "-f", path(ctx, sha)]),
             ^goal <- state(op, ctx) do
          :ok
        else
          _ -> {:error, :unconfirmed}
        end

      error ->
        error
    end
  end

  # Require explicit unconditional call sites. The operator owns all
  # surrounding policy and the ordering of these calls. Do not install a
  # global rule, flush states or silently replace an unrelated ruleset.
  defp hooks(ctx) do
    with {:ok, info} <- ctx.run.(["-si"]),
         true <- Regex.match?(~r/^Status:\s+Enabled\b/m, info),
         {:ok, nat} <- ctx.run.(["-P", "-sn"]),
         {:ok, filter} <- ctx.run.(["-P", "-sr"]),
         true <- hook?(filter, "anchor") and hook?(nat, "nat-anchor") and hook?(nat, "rdr-anchor") do
      {:ok, digest(nat <> "\n" <> filter)}
    else
      _ -> {:error, :missing_anchor}
    end
  end

  defp hook?(data, kind) do
    prefix = kind <> " \"" <> @anchor <> "\""

    case data |> String.split("\n") |> Enum.filter(&String.starts_with?(&1, prefix)) do
      [line] -> line in [prefix, prefix <> " all"]
      _ -> false
    end
  end

  defp live(ctx) do
    with {:ok, nat} <- ctx.run.(@common ++ ["-sn"]),
         {:ok, filter} <- ctx.run.(@common ++ ["-sr"]) do
      rendered(FilterData.verbose(nat) <> "\n" <> FilterData.verbose(filter))
    end
  end

  defp predict(ctx, sha) do
    with {:ok, _} <- read(ctx, sha),
         {:ok, dry} <- ctx.run.(@common ++ ["-o", "none", "-nvf", path(ctx, sha)]) do
      rendered(FilterData.verbose(dry))
    end
  end

  defp rendered(data) do
    lines = data |> String.split("\n", trim: true) |> Enum.map(&String.trim/1)

    if Enum.all?(lines, &String.starts_with?(&1, ["pass ", "block ", "nat ", "no nat ", "rdr "])),
      do: {:ok, digest(Enum.join(lines, "\n"))},
      else: {:error, :unknown_policy}
  end

  defp path(ctx, sha), do: Path.join(ctx.dir, "policy-" <> sha)

  defp read(ctx, sha) do
    with true <- sha?(sha),
         {:ok, bytes} <- PFPreviewCLI.private_read(path(ctx, sha), ctx.uid),
         true <- digest(bytes) == sha do
      {:ok, bytes}
    else
      _ -> {:error, :unsafe_snapshot}
    end
  end

  defp snapshot(ctx, sha, bytes) do
    name = path(ctx, sha)

    case File.open(name, [:binary, :raw, :write, :exclusive], fn fd ->
           with :ok <- File.chmod(name, 0o600), :ok <- :file.write(fd, bytes), do: :file.sync(fd)
         end) do
      {:ok, :ok} ->
        :ok

      {:error, :eexist} ->
        case read(ctx, sha) do
          {:ok, ^bytes} -> :ok
          _ -> {:error, :unsafe_snapshot}
        end

      _ ->
        {:error, :storage}
    end
  end

  defp prune(ctx, keep) do
    with {:ok, names} <- File.ls(ctx.dir) do
      stale = for "policy-" <> id <- names, sha?(id), id not in keep, do: id
      if Enum.all?(stale, &(File.rm(path(ctx, &1)) == :ok)), do: :ok, else: {:error, :storage}
    end
  end
end
