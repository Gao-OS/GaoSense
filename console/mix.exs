defmodule GaoSenseWeb.MixProject do
  use Mix.Project

  def project do
    [
      app: :gao_sense_web,
      version: "0.1.0-dev",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      releases: [gao_sense_web: [steps: [:assemble, &include_notices/1]]],
      deps: deps()
    ]
  end

  def application do
    [extra_applications: [:logger, :crypto], mod: {GaoSenseWeb.Application, []}]
  end

  # Mix copies priv and ebin into the release, leaving package notices behind.
  defp include_notices(release) do
    dir = Path.join(release.path, "licenses")
    paths = Mix.Project.deps_paths()

    for {app, path} <- paths,
        Map.has_key?(release.applications, app),
        app != :gao_sense,
        file <- Path.wildcard(Path.join(path, "{LICENSE*,NOTICE*,COPYING*}")),
        File.regular?(file) do
      target = Path.join(dir, Atom.to_string(app))
      File.mkdir_p!(target)
      File.cp!(file, Path.join(target, Path.basename(file)))
    end

    for app <- [:duskmoon_icons, :nimble_parsec] do
      target = Path.join(dir, Atom.to_string(app))
      File.mkdir_p!(target)
      File.cp!(Path.join(Map.fetch!(paths, app), "README.md"), Path.join(target, "README.md"))
    end

    File.cp!(Path.join(dir, "telemetry/LICENSE"), Path.join(dir, "Apache-2.0.txt"))
    release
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
