defmodule GaoSenseWeb.MixProject do
  use Mix.Project

  def project do
    [
      app: :gao_sense_web,
      version: "0.1.0-dev",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [extra_applications: [:logger, :crypto], mod: {GaoSenseWeb.Application, []}]
  end

  defp deps do
    [
      {:gao_sense, path: ".."},
      {:phoenix, "~> 1.8.18"},
      {:phoenix_live_view, "~> 1.2.17"},
      {:phoenix_html, "~> 4.4"},
      {:duskmoon_phoenix, "2.8.0"},
      {:bandit, "~> 1.8"},
      {:jason, "~> 1.4"}
    ]
  end
end
