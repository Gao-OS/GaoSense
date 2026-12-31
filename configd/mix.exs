defmodule GaoSense.Configd.MixProject do
  use Mix.Project

  def project do
    [
      app: :gao_sense_configd,
      version: "0.26.0",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: [{:gao_sense, path: ".."}]
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto, :xmerl, :eex],
      mod: {GaoSense.Configd.Application, []}
    ]
  end
end
