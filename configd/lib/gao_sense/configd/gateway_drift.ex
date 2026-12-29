defmodule GaoSense.Configd.GatewayDrift do
  @moduledoc """
  Read-only sampler owned by the gateway writer. A single monitored worker
  runs outside the writer and never takes the device mutation lock. In-flight
  observations are discarded before any trial, even if it is later cancelled.
  """
  alias GaoSense.Configd.{BundleJournal, DriftReport, ProfileDeploy}

  def init(opts) do
    interval = opts[:drift_ms]
    if interval, do: send(self(), {:drift, :tick})

    %{
      interval: interval,
      sample: Keyword.get(opts, :sample, &DriftReport.sample/1),
      report: nil,
      worker: nil,
      timeout: Keyword.get(opts, :sample_timeout, 25_000)
    }
  end

  def read(s, force) do
    cond do
      paused?(s) -> {empty(s, :pending), s}
      s.drift.worker != nil -> {empty(s, :checking), s}
      force or is_nil(s.drift.report) -> {empty(s, :checking), start(s)}
      true -> {s.drift.report, s}
    end
  end

  defp paused?(s) do
    s.draining or s.record.pending != nil or
      BundleJournal.pending?(s.profiles) or ProfileDeploy.pending?(s.profiles)
  end

  defp empty(s, status) do
    %{status: status, revision: s.record.revision, items: [], checked_at: 0, truncated: false}
  end

  def handle(:tick, s) do
    if s.drift.interval, do: Process.send_after(self(), {:drift, :tick}, s.drift.interval)
    if paused?(s) or s.drift.worker, do: s, else: start(s)
  end

  def handle({:done, pid, result}, %{drift: %{worker: {pid, _, _}}} = s) do
    s = clear(s)
    if paused?(s), do: invalidate(s), else: put_in(s.drift.report, result)
  end

  def handle({:timeout, ref}, %{drift: %{worker: {_, ref, _}}} = s), do: failed(s)
  def handle({:down, ref}, %{drift: %{worker: {_, ref, _}}} = s), do: failed(s)
  def handle(_, s), do: s

  defp failed(s) do
    report = %{empty(s, :unknown) | checked_at: System.system_time(:second)}
    put_in(clear(s), [:drift, :report], report)
  end

  def invalidate(s), do: put_in(clear(s), [:drift, :report], nil)

  defp clear(%{drift: %{worker: nil}} = s), do: s

  defp clear(s) do
    {pid, ref, timer} = s.drift.worker
    Process.cancel_timer(timer)
    Process.demonitor(ref, [:flush])
    Process.exit(pid, :kill)
    put_in(s.drift.worker, nil)
  end

  defp start(s) do
    owner = self()
    sample = s.drift.sample

    input = %{
      source: s.source,
      profiles: s.profiles,
      revision: s.record.revision,
      policy: s.record[:policy] || s.boot_policy,
      policy_ready: s.policy_ready
    }

    {pid, ref} =
      spawn_monitor(fn ->
        Process.flag(:sensitive, true)

        try do
          send(owner, {:drift, {:done, self(), sample.(input)}})
        catch
          _, _ -> :unavailable
        end
      end)

    timer = Process.send_after(owner, {:drift, {:timeout, ref}}, s.drift.timeout)
    put_in(s.drift.worker, {pid, ref, timer})
  end
end
