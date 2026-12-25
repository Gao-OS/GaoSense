import Config

# This single-node console invalidates sessions on each restart.
key = :crypto.strong_rand_bytes(64) |> Base.encode64()
port = String.to_integer(System.get_env("GAOSENSE_PORT", "4080"))
unless port in 1..65_535, do: raise("Invalid GAOSENSE_PORT")

mode =
  cond do
    config_env() == :test -> :demo
    System.get_env("GAOSENSE_DEMO") == "1" -> :demo
    true -> :gateway
  end

if mode == :gateway do
  for var <- ~w(OPNSENSE_URL OPNSENSE_KEY OPNSENSE_SECRET GAOSENSE_CONSOLE_PASSWORD) do
    if System.get_env(var) in [nil, ""], do: raise("Missing " <> var)
  end

  if byte_size(System.fetch_env!("GAOSENSE_CONSOLE_PASSWORD")) < 16 do
    raise "GAOSENSE_CONSOLE_PASSWORD must contain at least 16 bytes"
  end
end

config :gao_sense_web, :mode, mode

config :gao_sense_web, GaoSenseWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: port],
  url: [host: "127.0.0.1", port: port],
  check_origin: ["http://127.0.0.1:#{port}", "http://localhost:#{port}"],
  secret_key_base: key

if config_env() != :test and System.get_env("PHX_SERVER") == "true" do
  config :gao_sense_web, GaoSenseWeb.Endpoint, server: true
end

allow_restart = mode == :gateway and System.get_env("GAOSENSE_ENABLE_NTP_RESTART") == "1"

if allow_restart do
  for var <- ~w(OPNSENSE_ACTION_KEY OPNSENSE_ACTION_SECRET) do
    if System.get_env(var) in [nil, ""], do: raise("Missing " <> var)
  end

  if System.get_env("OPNSENSE_ACTION_KEY") == System.get_env("OPNSENSE_KEY") do
    raise "Use a separate API user and key for NTP restart"
  end
end

config :gao_sense_web, :allow_restart, allow_restart
