defmodule GaoSense.Configd.Socket do
  @moduledoc """
  Bounded local transport for the appliance daemon.

  The service owns the parent directory. Its group can traverse it and
  connect, but cannot replace the socket. The supervisor owns the listener.
  Each acceptor handles one frame at a time and closes after one response.
  """
  use Supervisor

  import Bitwise, only: [band: 2]

  @workers 8
  @request_limit 4096
  @response_limit 1_048_576
  @read_timeout 2_000
  @handler_timeout 8_000

  def start_link(opts) do
    Supervisor.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @impl true
  def init(opts) do
    path = Keyword.fetch!(opts, :path)
    handler = Keyword.fetch!(opts, :handler)

    mode = Keyword.get(opts, :mode, 0o660)
    timeout = Keyword.get(opts, :handler_timeout, @handler_timeout)

    limit = Keyword.get(opts, :request_limit, @request_limit)

    with true <- limit in 1..150_000,
         true <- is_function(handler, 1) and mode in [0o600, 0o660],
         {:ok, gid} <- parent_group(path),
         {:ok, listener} <- listen(path, limit),
         :ok <- File.chgrp(path, gid),
         :ok <- File.chmod(path, mode),
         :ok <- assign(path, opts[:uid]) do
      children =
        for id <- 1..@workers do
          Supervisor.child_spec({Task, fn -> accept(listener, handler, timeout) end},
            id: id,
            restart: :permanent
          )
        end

      Supervisor.init(children, strategy: :one_for_one)
    else
      {:error, reason} -> exit(reason)
      _ -> exit(:einval)
    end
  end

  defp parent_group(path) do
    with :absolute <- Path.type(path),
         {:ok, %{type: :directory, mode: mode, gid: gid}} <- File.lstat(Path.dirname(path)),
         0o700 <- band(mode, 0o727) do
      {:ok, gid}
    else
      _ -> {:error, :unsafe_directory}
    end
  end

  defp assign(_, nil), do: :ok
  defp assign(path, uid) when is_integer(uid) and uid > 0, do: File.chown(path, uid)

  defp listen(path, limit) do
    case bind(path, limit) do
      {:error, :eaddrinuse} ->
        with {:ok, identity} <- socket_identity(path),
             :ok <- stale?(path, [20, 80]),
             {:ok, ^identity} <- socket_identity(path),
             :ok <- File.rm(path) do
          bind(path, limit)
        else
          _ -> {:error, :eaddrinuse}
        end

      result ->
        result
    end
  end

  defp bind(path, limit) do
    :gen_tcp.listen(0, [
      :binary,
      ifaddr: {:local, path},
      active: false,
      packet: 4,
      packet_size: limit,
      backlog: @workers,
      send_timeout: @read_timeout,
      send_timeout_close: true
    ])
  end

  # lstat reports sockets, FIFOs and devices as :other. Only S_IFSOCK
  # entries may be removed, and only after a refused local connection.
  defp socket_identity(path) do
    case File.lstat(path) do
      {:ok, stat} when band(stat.mode, 0o170000) == 0o140000 ->
        {:ok, {stat.major_device, stat.inode}}

      _ ->
        {:error, :eaddrinuse}
    end
  end

  # On FreeBSD a stopped owner can exit just before its inet driver
  # releases the listener. A successful probe or a reset is never proof
  # of a stale socket. Bound retries and keep the original inode check.
  defp stale?(path, delays) do
    case :gen_tcp.connect({:local, path}, 0, [active: false], 250) do
      {:error, :econnrefused} ->
        :ok

      {:ok, client} ->
        :gen_tcp.close(client)
        recheck(path, delays)

      {:error, :econnreset} ->
        recheck(path, delays)

      _ ->
        {:error, :eaddrinuse}
    end
  end

  defp recheck(_, []), do: {:error, :eaddrinuse}

  defp recheck(path, [delay | rest]) do
    Process.sleep(delay)
    stale?(path, rest)
  end

  defp accept(listener, handler, timeout) do
    Process.flag(:sensitive, true)

    case :gen_tcp.accept(listener) do
      {:ok, socket} ->
        try do
          serve(socket, handler, timeout)
        after
          :gen_tcp.close(socket)
        end

        accept(listener, handler, timeout)

      {:error, :closed} ->
        :ok

      {:error, _reason} ->
        Process.sleep(100)
        accept(listener, handler, timeout)
    end
  end

  defp serve(socket, handler, timeout) do
    with {:ok, request} when byte_size(request) > 0 <-
           :gen_tcp.recv(socket, 0, @read_timeout),
         {:ok, reply} when is_binary(reply) <- invoke(handler, request, timeout) do
      :gen_tcp.send(socket, reply)
    end
  end

  defp invoke(handler, request, timeout) do
    task =
      Task.async(fn ->
        Process.flag(:sensitive, true)

        try do
          case handler.(request) do
            response when is_binary(response) and byte_size(response) <= @response_limit ->
              response

            _ ->
              nil
          end
        catch
          _, _ -> nil
        end
      end)

    Task.yield(task, timeout) || Task.shutdown(task, :brutal_kill)
  end
end
