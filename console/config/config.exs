import Config

config :gao_sense_web, GaoSenseWeb.Endpoint,
  url: [host: "127.0.0.1"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [formats: [html: GaoSenseWeb.ErrorHTML], layout: false],
  pubsub_server: GaoSenseWeb.PubSub,
  live_view: [signing_salt: "gs-console-live"]

config :phoenix, :json_library, Jason
config :logger, level: if(config_env() == :test, do: :warning, else: :info)
