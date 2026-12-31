defmodule GaoSense.Configd.Uplink do
  @moduledoc """
  Run from the serialized gateway writer. Each switch replaces one separate
  filter anchor. Its boot-local journal records only canonical PF digests,
  never configuration or executable input. A missing grant withdraws it.
  """
  alias GaoSense.Configd.{
    ChangeAudit,
    FilterData,
    GatewayAdapter,
    OperatorProbe,
    PrivateFiles,
    UplinkPolicy
  }

  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]
  @anchor "gaosense_uplink"
  @base ["-P", "-a", @anchor]
  @empty "# No uplink policy\n"
  @disabled %{status: :disabled}

  def store do
    %{
      dir: "/var/run/gaosense-gateway",
      uid: 0,
      run: &GatewayAdapter.run/2,
      read: fn name -> OperatorProbe.read({:dpinger, name}, nil, nil) end,
      audit: ChangeAudit.store(),
      clock: fn -> System.monotonic_time(:second) end
    }
  end

  def new(nil), do: nil
  def new(ctx), do: %{ctx: ctx, history: %{}, report: @disabled, installed: false}
  def status(nil), do: @disabled
  def status(s), do: s.report
  defp grant(ctx), do: Path.join(ctx.dir, "enable-uplink.json")
  defp journal(ctx), do: Path.join(ctx.dir, "uplink-owned.json")
  defp read(ctx), do: PrivateFiles.read(grant(ctx), ctx.uid, 16_384)

  def tick(%{ctx: ctx} = s, allowed) do
    with :ok <- PrivateFiles.directory(ctx) do
      case read(ctx) do
        :missing ->
          elem(drain(s), 1)

        {:ok, bytes} ->
          with {:ok, cfg} <- UplinkPolicy.parse(bytes),
               :ok <- allowed.(),
               {:ok, info} <- UplinkPolicy.context(cfg, ctx.run) do
            update(s, allowed, bytes, cfg, info)
          else
            _ -> revoked(s)
          end

        _ ->
          revoked(s)
      end
    else
      _ -> error(s)
    end
  catch
    _, _ -> error(s)
  end

  defp revoked(s) do
    # A revoked or invalid grant must not keep an old allow rule alive.
    {_, next} = drain(s)
    error(next)
  end

  defp update(%{ctx: ctx} = s, allowed, bytes, cfg, {identity, down} = info) do
    key = {digest(bytes), identity}
    now = ctx.clock.()

    last =
      case s.history do
        %{key: ^key, at: at} = prev when (now - at) in 1..20 -> prev
        _ -> %{}
      end

    sample = UplinkPolicy.sample(cfg, down, ctx.read)
    next = UplinkPolicy.advance(last, sample, cfg)
    report = UplinkPolicy.report(cfg, next)
    rule = UplinkPolicy.render(cfg, next.selected)

    valid = fn ->
      read(ctx) == {:ok, bytes} and allowed.() == :ok and
        UplinkPolicy.context(cfg, ctx.run) == {:ok, info} and (ctx.clock.() - now) in 0..10
    end

    with {:ok, parent} <- parent(ctx),
         {:ok, actual} <- owned(ctx),
         true <- valid.(),
         {:ok, sha} <- install(ctx, actual, parent, rule, report.status, valid, last) do
      # Only a verified selection contributes to the public switch record.
      checked = System.system_time(:second)
      decisions = UplinkPolicy.decisions(cfg, next, last, checked)
      history = %{key: key, at: now, sha: sha, body: rule, decisions: decisions}

      %{
        s
        | installed: true,
          history: Map.merge(next, history),
          report: Map.merge(report, %{checked_at: checked, decisions: decisions})
      }
    else
      {:error, :invalid_hooks} -> revoked(s)
      _ -> error(s)
    end
  end

  defp error(s),
    do: %{s | history: %{}, report: %{status: :error, checked_at: System.system_time(:second)}}

  def drain(nil), do: {:ok, nil}

  def drain(%{ctx: ctx} = s) do
    result =
      with :ok <- PrivateFiles.directory(ctx),
           {:ok, known} <- recorded(ctx) do
        if known == [] do
          # Losing a journal does not establish that a previously
          # installed pass disappeared. Never flush an unowned child.
          if not s.installed or live(ctx) == {:ok, digest("")}, do: :ok, else: :unconfirmed
        else
          with {:ok, current} <- owned(ctx),
               {:ok, _} <- install(ctx, current, nil, @empty, :drain, fn -> true end, %{}),
               :ok <- File.rm(journal(ctx)),
               :ok <- PrivateFiles.sync(ctx.dir),
               do: :ok
        end
      end

    if result == :ok, do: {:ok, new(ctx)}, else: {:error, error(s)}
  catch
    _, _ -> {:error, error(s)}
  end

  defp recorded(ctx) do
    case PrivateFiles.read(journal(ctx), ctx.uid, 192) do
      :missing ->
        {:ok, []}

      {:ok, data} ->
        [1, before, after_sha] = JSON.decode!(data)
        true = Enum.all?([before, after_sha], &Regex.match?(~r/\A[a-f0-9]{64}\z/, &1))
        {:ok, [before, after_sha]}

      _ ->
        {:error, :storage}
    end
  end

  defp owned(ctx) do
    with {:ok, known} <- recorded(ctx),
         {:ok, live} <- live(ctx),
         true <- live == digest("") or live in known do
      {:ok, live}
    else
      _ -> {:error, :drift}
    end
  end

  defp parent(ctx) do
    with {:ok, status} <- pf(ctx, ["-si"]),
         true <- Regex.match?(~r/^Status:\s+Enabled\b/m, status),
         {:ok, rules} <- pf(ctx, ["-P", "-sr"]) do
      # A quick pass must never jump ahead of the managed filter.
      normal = ~s(anchor "gaosense")
      uplink = ~s(anchor "#{@anchor}")

      hooks =
        rules
        |> String.split("\n")
        |> Enum.map(&String.trim/1)
        |> Enum.filter(&String.starts_with?(&1, [normal, uplink]))
        |> Enum.map(&String.replace_suffix(&1, " all", ""))

      if hooks == [normal, uplink], do: {:ok, digest(rules)}, else: {:error, :invalid_hooks}
    else
      _ -> {:error, :missing_anchor}
    end
  end

  defp live(ctx) do
    with {:ok, nat} <- pf(ctx, @base ++ ["-sn"]),
         true <- String.trim(FilterData.verbose(nat)) == "",
         {:ok, rules} <- pf(ctx, @base ++ ["-sr"]),
         do: hash(rules)
  end

  # Hash the entire ordered ruleset. Only accept a dry run with one
  # matching action per generated row, including an empty withdrawal.
  defp hash(output, expected \\ nil) do
    text = output |> FilterData.verbose() |> String.trim()
    rows = String.split(text, "\n", trim: true)
    true = length(rows) <= 16 and Enum.all?(rows, &String.starts_with?(&1, ["pass ", "block "]))
    true = is_nil(expected) or actions(text) == actions(expected)
    {:ok, digest(text)}
  end

  defp actions(text) do
    Regex.scan(~r/^(pass|block) /m, text, capture: :all_but_first)
  end

  defp pf(ctx, args), do: ctx.run.("/sbin/pfctl", args)

  defp install(_ctx, current, _parent, body, _goal, _, %{body: body, sha: current}),
    do: {:ok, current}

  defp install(ctx, current, parent, body, goal, valid, _last) do
    PrivateFiles.temporary(ctx.dir, body, fn file ->
      with {:ok, output} <- pf(ctx, @base ++ ["-o", "none", "-nvf", file]),
           {:ok, want} <- hash(output, body),
           true <- if(goal == :drain, do: want == digest(""), else: want != digest("")) do
        if current == want do
          # A recovery may find a completed filter swap but an unfinished
          # journal. Retire the old digest before publishing the selection.
          with true <- valid.(),
               true <- is_nil(parent) or parent(ctx) == {:ok, parent},
               {:ok, ^current} <- owned(ctx) do
            confirm(ctx, want)
          else
            _ -> {:error, :drift}
          end
        else
          # A process death or a lost command reply may leave either state.
          # Record both *after* proving ownership and before invoking pfctl.
          ChangeAudit.run(ctx.audit, :system, "uplink.switch", Atom.to_string(goal), fn ->
            with {:ok, ^current} <- owned(ctx),
                 true <- is_nil(parent) or parent(ctx) == {:ok, parent},
                 true <- valid.(),
                 {:ok, ^body} <- PrivateFiles.read(file, ctx.uid, 16_384),
                 :ok <- PrivateFiles.replace(journal(ctx), JSON.encode!([1, current, want])),
                 true <- valid.(),
                 true <- is_nil(parent) or parent(ctx) == {:ok, parent},
                 {:ok, ^current} <- live(ctx) do
              _ = pf(ctx, @base ++ ["-o", "none", "-f", file])

              case live(ctx) do
                {:ok, ^want} -> confirm(ctx, want)
                _ -> {:error, :unconfirmed}
              end
            else
              _ -> {:error, :drift}
            end
          end)
        end
      else
        _ -> {:error, :invalid_policy}
      end
    end)
  end

  defp confirm(ctx, want) do
    case PrivateFiles.replace(journal(ctx), JSON.encode!([1, want, want])) do
      :ok -> {:ok, want}
      _ -> {:error, :unconfirmed}
    end
  end
end
