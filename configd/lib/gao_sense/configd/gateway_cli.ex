defmodule GaoSense.Configd.GatewayCLI do
  @moduledoc """
  The gateway supervisor runs in a separate release process, never inside
  Configd's normal socket service. Only the local root operator can connect.
  """
  alias GaoSense.Configd.{ChangeAudit, EditControl, Gateway, PFCheckpoint, ProfileStore, Socket}
  import Bitwise, only: [band: 2]
  @root "/var/run/gaosense-gateway"
  @socket @root <> "/guard.sock"

  def children do
    true = private?()

    [
      # A stale or unusable socket must never prevent journal recovery.
      {Gateway,
       path: @root <> "/journal",
       name: Gateway,
       drift_ms: 30_000,
       uplink: GaoSense.Configd.Uplink.store(),
       wan: GaoSense.Configd.WanPrefix.store(),
       pd: GaoSense.Configd.DelegatedPrefixes.store(),
       checkpoint: PFCheckpoint.config(),
       audit: ChangeAudit.store(),
       profiles: ProfileStore.store()},
      {Socket,
       path: @socket,
       mode: 0o600,
       request_limit: 150_000,
       handler_timeout: 177_000,
       handler: &handle/1}
    ] ++ EditControl.children() ++ GaoSense.Configd.ReportSampler.children()
  end

  defp private? do
    case File.lstat(@root) do
      {:ok, %{uid: 0, type: :directory, mode: mode}} -> band(mode, 0o7777) == 0o700
      _ -> false
    end
  end

  def handle(data) do
    with [1 | args] when is_list(args) and length(args) in 1..5 <- JSON.decode!(data),
         true <- valid_args?(args),
         {result, payload} <- Gateway.request(Gateway, args) do
      JSON.encode!([1, result, payload])
    else
      _ -> JSON.encode!([1, "error", "invalid_request"])
    end
  rescue
    _ -> JSON.encode!([1, "error", "invalid_request"])
  catch
    :exit, _ -> JSON.encode!([1, "error", "unconfirmed"])
  end

  defp valid_args?(["packet_save", key, json]),
    do:
      is_binary(key) and byte_size(key) == 64 and is_binary(json) and byte_size(json) in 1..16_384

  defp valid_args?(["alias_save", key, json]),
    do:
      is_binary(key) and byte_size(key) == 64 and is_binary(json) and byte_size(json) in 1..65_536

  defp valid_args?(["bundle_plan", rev, json]),
    do:
      is_binary(rev) and byte_size(rev) in 1..19 and is_binary(json) and
        byte_size(json) in 1..65_536

  defp valid_args?(["bundle_trial", rev, sha, json]),
    do: is_binary(sha) and byte_size(sha) == 64 and valid_args?(["bundle_plan", rev, json])

  defp valid_args?(["profile_plan", name, json]),
    do:
      name in ~w(kea kea6 radvd unbound dnsmasq) and is_binary(json) and
        byte_size(json) in 1..4096

  defp valid_args?(["profile_publish", name, sha, json]),
    do: is_binary(sha) and byte_size(sha) == 64 and valid_args?(["profile_plan", name, json])

  defp valid_args?(args), do: Enum.all?(args, &(is_binary(&1) and byte_size(&1) in 1..80))

  def present?, do: File.lstat(@socket) != {:error, :enoent}

  def run do
    count = System.fetch_env!("GAOSENSE_COUNT") |> String.to_integer()
    args = for n <- 1..count, do: System.fetch_env!("GAOSENSE_ARG#{n}")

    case args do
      [command | _]
      when command in ~w(profile_plan profile_publish bundle_plan bundle_trial alias_save packet_save) ->
        limit =
          cond do
            command == "packet_save" -> 16_384
            command in ~w(bundle_plan bundle_trial alias_save) -> 65_536
            true -> 4096
          end

        case IO.binread(:stdio, limit + 1) do
          json when is_binary(json) and byte_size(json) in 1..limit//1 ->
            send_request(args ++ [json])

          _ ->
            fail("invalid_parameters")
        end

      _ ->
        send_request(args)
    end
  end

  def send_request(args) do
    opts = [:binary, active: false, packet: 4, packet_size: 150_000, send_timeout: 1_000]

    with true <- private?(),
         {:ok, sock} <- :gen_tcp.connect({:local, @socket}, 0, opts, 1_000),
         :ok <- :gen_tcp.send(sock, JSON.encode!([1 | args])),
         {:ok, response} <- :gen_tcp.recv(sock, 0, 180_000) do
      :gen_tcp.close(sock)

      case JSON.decode!(response) do
        [1, "ok", payload] -> IO.puts(JSON.encode!(payload))
        [1, "error", code] -> fail(code)
      end
    else
      _ -> fail("unconfirmed")
    end
  end

  defp fail(code) do
    IO.puts(:stderr, "Gateway request failed (#{code}). Check status before retrying.")
    System.halt(1)
  end
end
