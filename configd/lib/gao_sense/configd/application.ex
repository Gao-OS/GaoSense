defmodule GaoSense.Configd.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children =
      if Application.fetch_env!(:gao_sense_configd, :start_daemon),
        do: [GaoSense.Configd],
        else: []

    Supervisor.start_link(children, strategy: :one_for_one)
  end
end
