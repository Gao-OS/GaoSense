defmodule GaoSense.Configd.SamplingSupervisor do
  @moduledoc """
  Keep the monitor and its in-flight probes in the same restart group.
  A lost monitor also loses its deadline timer. Drain the old task supervisor
  before a replacement monitor can start a new probe.
  """
  use Supervisor

  def start_link(opts), do: Supervisor.start_link(__MODULE__, opts)

  @impl true
  def init(opts) do
    children = [
      {Task.Supervisor, name: GaoSense.Configd.Tasks},
      {GaoSense.Configd.Monitor, opts}
    ]

    Supervisor.init(children, strategy: :one_for_all)
  end
end
