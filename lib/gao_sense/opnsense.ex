defmodule GaoSense.OPNsense do
  @moduledoc """
  OPNsense 26.7 snapshot client with a single explicit NTP restart operation.

  Supply an HTTPS origin, API key and secret from trusted server configuration.
  Use `:cacertfile` for a PEM private CA, or omit it for the OS trust store.
  No user-supplied paths, redirects, unverified TLS or upstream error text.
  Both requests must succeed before a snapshot can replace the previous one.

  OPNsense's stock firmware and service privileges also cover write operations.
  This client's narrow request set does not limit how a stolen API key can be used.
  """

  @type service :: %{
          name: String.t(),
          description: String.t(),
          locked: boolean(),
          status: :running | :stopped | :unknown
        }
  @type snapshot :: %{version: String.t(), services: [service()]}
  @type reason ::
          :invalid_config
          | :unauthorized
          | :forbidden
          | :unavailable
          | :timeout
          | :invalid_response

  @spec snapshot(keyword()) :: {:ok, snapshot()} | {:error, reason()}
  def snapshot(opts) do
    with {:ok, origin, headers, tls} <- config(opts),
         {:ok, firmware} <- get(origin <> "/api/core/firmware/status", headers, tls),
         {:ok, version} <- version(firmware),
         {:ok, result} <- get(origin <> "/api/core/service/search", headers, tls),
         {:ok, services} <- services(result) do
      {:ok, %{version: version, services: services}}
    end
  end

  @doc """
  Ask OPNsense to restart ntpd once, using separate, narrowly scoped credentials.

  The API acknowledges dispatch, not service health. When the outcome is
  unconfirmed, inspect the service separately before making any further decision.
  """
  @spec restart_ntp(keyword()) ::
          :accepted | {:error, :invalid_config | :unauthorized | :forbidden | :unconfirmed}
  def restart_ntp(opts) do
    with {:ok, origin, headers, tls} <- config(opts) do
      restart_once(origin, headers, tls)
    end
  end

  # OTP 27 httpc automatically retries 503 + Retry-After even for POST.
  # Use a single HTTP/1.0 connection with no redirects, pooling or replay.
  defp restart_once("https://" <> authority = origin, headers, tls) do
    %{host: host, port: port} = URI.new!(origin)
    opts = [mode: :binary, active: false, send_timeout: 1_000] ++ tls

    request = [
      "POST /api/core/service/restart/ntpd HTTP/1.0\r\nHost: ",
      authority,
      "\r\n",
      Enum.map(headers, fn {k, v} -> [k, ": ", v, "\r\n"] end),
      "Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
    ]

    deadline = System.monotonic_time(:millisecond) + 3_000

    case :ssl.connect(String.to_charlist(host), port, opts, 2_000) do
      {:ok, socket} ->
        try do
          :ok = :ssl.send(socket, request)
          receive_response(socket, deadline, "")
        after
          :ssl.close(socket)
        end

      _ ->
        {:error, :unconfirmed}
    end
  catch
    _, _ -> {:error, :unconfirmed}
  end

  defp receive_response(socket, deadline, data) when byte_size(data) <= 16_384 do
    remaining = max(deadline - System.monotonic_time(:millisecond), 0)

    case :ssl.recv(socket, 0, remaining) do
      {:ok, bytes} -> receive_response(socket, deadline, data <> bytes)
      {:error, :closed} -> restart_result(:erlang.decode_packet(:http_bin, data, []))
      _ -> {:error, :unconfirmed}
    end
  end

  defp receive_response(_, _, _), do: {:error, :unconfirmed}

  defp restart_result({:ok, {:http_response, _, 401, _}, _}), do: {:error, :unauthorized}
  defp restart_result({:ok, {:http_response, _, 403, _}, _}), do: {:error, :forbidden}
  defp restart_result({:ok, {:http_response, _, 200, _}, data}), do: acknowledgement(data, nil)
  defp restart_result(_), do: {:error, :unconfirmed}

  defp acknowledgement(data, size) do
    case :erlang.decode_packet(:httph_bin, data, []) do
      {:ok, :http_eoh, body} when is_nil(size) or size == byte_size(body) ->
        # Keep pairs so that duplicate result keys cannot become an acknowledgement.
        decoder = %{object_finish: fn pairs, acc -> {pairs, acc} end}

        case :json.decode(body, :ok, decoder) do
          {[{"result", "ok"}], :ok, ""} -> :accepted
          _ -> {:error, :unconfirmed}
        end

      {:ok, {:http_header, _, :"Content-Length", _, value}, rest} when is_nil(size) ->
        acknowledgement(rest, String.to_integer(value))

      {:ok, {:http_header, _, header, _, _}, rest}
      when header not in [:"Transfer-Encoding", :"Content-Length"] ->
        acknowledgement(rest, size)

      _ ->
        {:error, :unconfirmed}
    end
  end

  defp config(opts) do
    with true <- Keyword.keyword?(opts),
         {:ok, url} <- Keyword.fetch(opts, :base_url),
         true <- is_binary(url),
         {:ok,
          %URI{
            scheme: "https",
            host: host,
            port: port,
            userinfo: nil,
            path: path,
            query: nil,
            fragment: nil
          } = uri} <- URI.new(url),
         true <- is_binary(host) and Regex.match?(~r/\A[a-zA-Z0-9.:-]+\z/, host),
         true <- port in 1..65_535 and path in [nil, "/"],
         true <- credential?(opts[:key]) and credential?(opts[:secret]),
         {:ok, tls} <- tls_options(opts[:cacertfile]) do
      token = Base.encode64(opts[:key] <> ":" <> opts[:secret])

      headers = [
        {~c"authorization", String.to_charlist("Basic " <> token)},
        {~c"accept", ~c"application/json"},
        {~c"connection", ~c"close"}
      ]

      {:ok, URI.to_string(%{uri | path: nil}), headers, tls}
    else
      _ -> {:error, :invalid_config}
    end
  rescue
    _ -> {:error, :invalid_config}
  end

  defp credential?(value) do
    is_binary(value) and byte_size(value) in 1..4096 and
      not Regex.match?(~r/[:\x00-\x20\x7f]/, value)
  end

  defp tls_options(nil), do: {:ok, :httpc.ssl_verify_host_options(true)}

  defp tls_options(path) when is_binary(path) do
    if File.regular?(path) do
      {:ok,
       [
         verify: :verify_peer,
         cacertfile: String.to_charlist(path),
         customize_hostname_check: [match_fun: :public_key.pkix_verify_hostname_match_fun(:https)]
       ]}
    else
      :error
    end
  end

  defp tls_options(_), do: :error

  defp get(url, headers, tls) do
    options = [ssl: tls, autoredirect: false, connect_timeout: 2_000, timeout: 3_000]
    request = {String.to_charlist(url), headers}

    case :httpc.request(:get, request, options, body_format: :binary) do
      {:ok, {{_, 200, _}, _, body}} -> decode(body)
      {:ok, {{_, 401, _}, _, _}} -> {:error, :unauthorized}
      {:ok, {{_, 403, _}, _, _}} -> {:error, :forbidden}
      {:error, :timeout} -> {:error, :timeout}
      _ -> {:error, :unavailable}
    end
  catch
    _, _ -> {:error, :unavailable}
  end

  defp decode(body) when byte_size(body) <= 2_097_152 do
    {:ok, :json.decode(body)}
  rescue
    _ -> {:error, :invalid_response}
  end

  defp decode(_), do: {:error, :invalid_response}

  defp version(%{"product" => %{"product_version" => value}})
       when is_binary(value) and byte_size(value) in 1..128,
       do: {:ok, value}

  defp version(_), do: {:error, :invalid_response}

  defp services(%{"rows" => rows} = page) when is_list(rows) do
    if Map.get(page, "total", length(rows)) == length(rows) do
      entries = Enum.map(rows, &service/1)
      if nil in entries, do: {:error, :invalid_response}, else: {:ok, entries}
    else
      {:error, :invalid_response}
    end
  end

  defp services(_), do: {:error, :invalid_response}

  defp service(%{"name" => name, "description" => description} = item)
       when is_binary(name) and name != "" and is_binary(description) do
    case Map.get(item, "id", name) do
      id when is_binary(id) and id != "" ->
        %{
          name: id,
          description: description,
          status: status(item),
          locked: item["locked"] not in [0, "0", false]
        }

      _ ->
        nil
    end
  end

  defp service(_), do: nil

  defp status(%{"running" => value}) when value in [1, "1", true], do: :running
  defp status(%{"locked" => value}) when value in [1, "1", true], do: :unknown
  defp status(%{"running" => value}) when value in [0, "0", false], do: :stopped
  defp status(_), do: :unknown
end
