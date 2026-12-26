defmodule GaoSense.Configd.Application do
  use Application

  @impl true
  def start(_type, _args) do
    children =
      cond do
        not Application.fetch_env!(:gao_sense_configd, :start_daemon) -> []
        System.get_env("GAOSENSE_GATEWAY") == "1" -> GaoSense.Configd.GatewayCLI.children()
        true -> [GaoSense.Configd]
      end

    Supervisor.start_link(children, strategy: :one_for_one)
  end
end
