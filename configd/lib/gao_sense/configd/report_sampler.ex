defmodule GaoSense.Configd.ReportSampler do
  @moduledoc """
  Optional root-side polling, isolated from the gateway writer. No ordinary Configd
  request selects a group or initiates collection. Start only on explicit
  operator opt-in. Recheck the root-owned marker before each publication.
  """
  use GenServer
  alias GaoSense.Configd.{Filter, Import, Published, ReportGroups}
  import Bitwise, only: [band: 2]

  @marker "/usr/local/etc/gaosense-reports.conf"
  @actions "/usr/local/opnsense/service/conf"
  @period 10_000

  def children do
    if enabled() == [], do: [], else: [{__MODULE__, []}]
  end

  def start_link(_), do: GenServer.start_link(__MODULE__, :ok)

  @impl true
  def init(:ok) do
    send(self(), :sample)
    {:ok, nil}
  end

  @impl true
  def handle_info(:sample, state) do
    started = System.monotonic_time(:millisecond)
    cycle()
    elapsed = System.monotonic_time(:millisecond) - started
    Process.send_after(self(), :sample, max(@period - elapsed, 1_000))
    {:noreply, state}
  end

  def handle_info(_, state), do: {:noreply, state}

  defp cycle do
    with [_ | _] = groups <- enabled(),
         {:ok, definitions} <- Import.inventory(@actions) do
      sample(groups, &Filter.sample(&1, definitions), fn group, bytes ->
        if group in enabled(), do: Published.store(group, bytes)
      end)
    end
  rescue
    # Never log untrusted output, configuration or sample bytes.
    _ -> :unavailable
  end

  # Keep all writes in this process. A collection timeout cannot interrupt
  # a rename or leave an orphaned staging file. Never overlap two cycles.
  @doc false
  def sample(groups, collect, publish, timeout \\ 4_000) do
    groups
    |> Task.async_stream(
      fn group ->
        try do
          case collect.(group) do
            {:ok, bytes, _} -> {group, bytes}
            _ -> :unavailable
          end
        rescue
          _ -> :unavailable
        catch
          _, _ -> :unavailable
        end
      end,
      max_concurrency: 2,
      ordered: false,
      timeout: timeout,
      on_timeout: :kill_task
    )
    |> Enum.each(fn
      {:ok, {group, bytes}} -> publish.(group, bytes)
      _ -> :ok
    end)
  end

  def enabled, do: enabled(@marker, 0, 0)

  @doc false
  def enabled(path, uid, gid) do
    with {:ok, %{type: :directory, uid: ^uid, mode: parent}} <- File.lstat(Path.dirname(path)),
         true <- band(parent, 0o022) == 0,
         {:ok, %{type: :regular, uid: ^uid, gid: ^gid, mode: mode, links: 1, size: n} = stat}
         when n in 1..128 <- File.lstat(path),
         0o600 <- band(mode, 0o7777),
         {:ok, bytes} when byte_size(bytes) == n <- File.read(path),
         {:ok, after_read} <- File.lstat(path),
         true <- %{after_read | atime: stat.atime} == stat,
         groups = String.split(bytes, "\n", trim: true),
         true <- length(groups) in 1..4 and groups == Enum.uniq(groups),
         true <-
           Enum.all?(
             groups,
             &(Map.has_key?(ReportGroups.groups(), &1) and not ReportGroups.manual?(&1))
           ) do
      groups
    else
      _ -> []
    end
  rescue
    _ -> []
  end
end
