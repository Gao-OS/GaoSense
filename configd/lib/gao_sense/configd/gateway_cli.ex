defmodule GaoSense.Configd.GatewayCLI do
  @moduledoc """
  The gateway supervisor runs in a separate release process, never inside
  Configd's normal socket service. Only the local root operator can connect.
  """
  alias GaoSense.Configd.{EditControl, Gateway, PFCheckpoint, Socket}
  import Bitwise, only: [band: 2]
  @root "/var/run/gaosense-gateway"
  @socket @root <> "/guard.sock"

  def children do
    true = private?()

    [
      # A stale or unusable socket must never prevent journal recovery.
      {Gateway, path: @root <> "/journal", name: Gateway, checkpoint: PFCheckpoint.config()},
      {Socket, path: @socket, mode: 0o600, handler_timeout: 31_000, handler: &handle/1}
    ] ++ EditControl.children()
  end

  defp private? do
    case File.lstat(@root) do
      {:ok, %{uid: 0, type: :directory, mode: mode}} -> band(mode, 0o7777) == 0o700
      _ -> false
    end
  end

  def handle(data) do
    with [1 | args] when is_list(args) and length(args) in 1..5 <- JSON.decode!(data),
         true <- Enum.all?(args, &(is_binary(&1) and byte_size(&1) in 1..80)),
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

  def run do
    count = System.fetch_env!("GAOSENSE_COUNT") |> String.to_integer()
    args = for n <- 1..count, do: System.fetch_env!("GAOSENSE_ARG#{n}")

    opts = [:binary, active: false, packet: 4, packet_size: 16_384, send_timeout: 1_000]

    with true <- private?(),
         {:ok, sock} <- :gen_tcp.connect({:local, @socket}, 0, opts, 1_000),
         :ok <- :gen_tcp.send(sock, JSON.encode!([1 | args])),
         {:ok, response} <- :gen_tcp.recv(sock, 0, 32_000) do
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
