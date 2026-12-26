defmodule GaoSenseWeb.Application do
  use Application
  alias GaoSenseWeb.{Endpoint, Poller, Source}

  @impl true
  def start(_type, _args) do
    source = Source.mode()

    # This interval only reads the cache. Configd owns the appliance sampling timer.
    interval = if Source.configd?(), do: 2_000, else: 30_000

    children = [
      {Phoenix.PubSub, name: GaoSenseWeb.PubSub},
      {Task.Supervisor, name: GaoSenseWeb.Tasks},
      {Poller, name: Poller, interval: interval, fetch: fn -> Source.fetch(source) end},
      {GaoSenseWeb.Ntp, name: GaoSenseWeb.Ntp},
      Endpoint
    ]

    Supervisor.start_link(children, strategy: :rest_for_one, name: GaoSenseWeb.Supervisor)
  end
end
