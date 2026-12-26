import Config

config :gao_sense_configd, start_daemon: config_env() != :test
config :logger, level: if(config_env() == :test, do: :warning, else: :info)
