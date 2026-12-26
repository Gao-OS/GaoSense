defmodule GaoSense.Configd do
  @moduledoc """
  Single-appliance supervisor. Owns one settings writer, a periodic sampler
  and a private local socket. It can run without Phoenix or a web listener.
  """
  use Supervisor

  alias GaoSense.Configd.{Monitor, Protocol, SamplingSupervisor, Settings, Socket}

  def start_link(opts), do: Supervisor.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(opts) do
    path = Keyword.get(opts, :path, "/var/db/gaosense-configd/settings")
    socket = Keyword.get(opts, :socket, "/var/run/gaosense-configd/control.sock")

    catalog = Path.join(Path.dirname(path), "compatibility.json")

    changed = fn ->
      if pid = Process.whereis(Monitor), do: send(pid, :settings_changed)
    end

    children = [
      {Settings,
       name: Settings,
       path: path,
       on_change: changed,
       timeout_ms: Keyword.get(opts, :timeout_ms, 60_000)},
      {SamplingSupervisor,
       name: Monitor,
       settings: Settings,
       read: Keyword.get(opts, :read, &GaoSense.Configd.Diagnostics.sample/0)},
      {Socket, path: socket, handler: &Protocol.handle(&1, catalog)}
    ]

    Supervisor.init(children, strategy: :rest_for_one)
  end
end
