defmodule GaoSense.MixProject do
  use Mix.Project

  def project do
    [
      app: :gao_sense,
      version: "0.1.0-dev",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: []
    ]
  end

  def application do
    [extra_applications: [:crypto, :inets, :ssl, :public_key]]
  end
end
