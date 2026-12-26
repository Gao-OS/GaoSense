import Config

# This single-node console invalidates sessions on each restart.
key = :crypto.strong_rand_bytes(64) |> Base.encode64()
port = String.to_integer(System.get_env("GAOSENSE_PORT", "4080"))
unless port in 1..65_535, do: raise("Invalid GAOSENSE_PORT")

mode =
  case {config_env(), System.get_env("GAOSENSE_LOCAL"), System.get_env("GAOSENSE_DEMO")} do
    {:test, _, _} -> :demo
    {_, "1", demo} when demo in [nil, "0"] -> :local
    {_, local, "1"} when local in [nil, "0"] -> :demo
    {_, local, demo} when local in [nil, "0"] and demo in [nil, "0"] -> :gateway
    _ -> raise "Select only one of GAOSENSE_LOCAL=1 or GAOSENSE_DEMO=1"
  end

if mode != :demo and byte_size(System.get_env("GAOSENSE_CONSOLE_PASSWORD", "")) < 16 do
  raise "GAOSENSE_CONSOLE_PASSWORD must contain at least 16 bytes"
end

if mode == :local and System.get_env("GAOSENSE_ENABLE_NTP_RESTART") == "1" do
  raise "GAOSENSE_LOCAL does not support NTP control"
end

if mode == :gateway do
  for var <- ~w(OPNSENSE_URL OPNSENSE_KEY OPNSENSE_SECRET) do
    if System.get_env(var) in [nil, ""], do: raise("Missing " <> var)
  end
end

use_configd =
  case {config_env(), mode, System.get_env("GAOSENSE_CONFIGD")} do
    {:test, _, _} -> false
    {_, :local, "1"} -> true
    {_, _, flag} when flag in [nil, "0"] -> false
    _ -> raise "GAOSENSE_CONFIGD=1 requires local mode"
  end

config :gao_sense_web, :use_configd, use_configd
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

edits =
  case {config_env(), use_configd, System.get_env("GAOSENSE_WEB_EDITS")} do
    {:test, _, _} -> false
    {_, true, "1"} -> true
    {_, _, flag} when flag in [nil, "0"] -> false
    _ -> raise "GAOSENSE_WEB_EDITS=1 requires the delegated local console"
  end

config :gao_sense_web, :web_edits, edits
