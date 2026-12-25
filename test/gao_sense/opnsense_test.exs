defmodule GaoSense.OPNsenseTest do
  use ExUnit.Case, async: true

  alias GaoSense.OPNsense

  @moduletag :tmp_dir
  @version ~s({"product":{"product_version":"26.7.2","product_license":"private"}})
  @credentials [key: "fixture-key", secret: "fixture-secret"]
  @firmware "/api/core/firmware/status"
  @services "/api/core/service/search"

  setup_all do
    %{dns: fixture(dNSName: ~c"localhost"), ip: fixture(iPAddress: <<127, 0, 0, 1>>)}
  end

  defp fixture(names) do
    san = {:Extension, {2, 5, 29, 17}, false, names}

    identity =
      :public_key.pkix_test_data(%{
        root: [key: {:namedCurve, :secp256r1}, digest: :sha256],
        intermediates: [],
        peer: [key: {:namedCurve, :secp256r1}, digest: :sha256, extensions: [san]]
      })

    ca = :public_key.pem_encode([{:Certificate, hd(identity[:cacerts]), :not_encrypted}])
    %{identity: Keyword.take(identity, [:key, :cert]), ca: ca}
  end

  setup %{tmp_dir: dir} = ctx do
    %{ca: pem, identity: identity} = if ctx[:use_ip], do: ctx.ip, else: ctx.dns
    path = Path.join(dir, "ca.pem")
    File.write!(path, pem)
    opts = [ip: {127, 0, 0, 1}, active: false, mode: :binary, packet: :raw]
    {:ok, listener} = :ssl.listen(0, opts ++ identity)
    {:ok, {_, port}} = :ssl.sockname(listener)
    on_exit(fn -> :ssl.close(listener) end)
    host = if ctx[:use_ip], do: "127.0.0.1", else: "localhost"
    client = @credentials ++ [base_url: "https://#{host}:#{port}/", cacertfile: path]
    %{client: client, listener: listener, port: port, host: host}
  end

  test "reads actual OPNsense response shapes over HTTPS and projects only public fields", ctx do
    services = """
    {"total":4,"rows":[
      {"name":"unbound","id":"unbound","description":"Resolver","running":1,"locked":0},
      {"name":"openvpn","id":"openvpn/2","description":"VPN","running":0,"locked":0},
      {"name":"ntpd","description":"Clock","running":0,"locked":1},
      {"name":"custom","description":"Custom","running":null,"private":"hidden"}
    ]}
    """

    server = serve(ctx, [{200, @version}, {200, services}])
    assert {:ok, %{version: "26.7.2", services: rows} = result} = OPNsense.snapshot(ctx.client)

    assert rows == [
             %{name: "unbound", description: "Resolver", status: :running, locked: false},
             %{name: "openvpn/2", description: "VPN", status: :stopped, locked: false},
             %{name: "ntpd", description: "Clock", status: :unknown, locked: true},
             %{name: "custom", description: "Custom", status: :unknown, locked: true}
           ]

    assert Map.keys(result) |> Enum.sort() == [:services, :version]
    assert Task.await(server) == [@firmware, @services]
  end

  test "empty rows are valid", ctx do
    server = serve(ctx, [{200, @version}, {200, ~s({"total":0,"rows":[]})}])
    assert {:ok, %{version: "26.7.2", services: []}} = OPNsense.snapshot(ctx.client)
    assert Task.await(server) == [@firmware, @services]
  end

  test "never follows a redirect and discards upstream errors", ctx do
    for {code, expected} <- [
          {401, :unauthorized},
          {403, :forbidden},
          {302, :unavailable},
          {500, :unavailable}
        ] do
      server = serve(ctx, [{code, "fixture-secret"}])
      assert {:error, ^expected} = OPNsense.snapshot(ctx.client)
      assert Task.await(server) == [@firmware]
      assert {:error, :timeout} = :ssl.transport_accept(ctx.listener, 20)
    end
  end

  @tag capture_log: true
  test "the system trust store rejects the private fixture CA", ctx do
    server =
      Task.async(fn ->
        {:ok, socket} = :ssl.transport_accept(ctx.listener, 3_000)
        :ssl.handshake(socket, 3_000)
      end)

    assert {:error, :unavailable} = OPNsense.snapshot(Keyword.delete(ctx.client, :cacertfile))
    assert {:error, _} = Task.await(server)
  end

  test "malformed and incomplete responses cannot produce a partial snapshot", ctx do
    for body <- ["not JSON", "[]", ~s({"product":{}}), ~s({"product":{"product_version":null}})] do
      server = serve(ctx, [{200, body}])
      assert {:error, :invalid_response} = OPNsense.snapshot(ctx.client)
      assert Task.await(server) == [@firmware]
    end

    for body <- ["{}", ~s({"rows":[{}]}), ~s({"total":2,"rows":[]}), ~s({"rows":false})] do
      server = serve(ctx, [{200, @version}, {200, body}])
      assert {:error, :invalid_response} = OPNsense.snapshot(ctx.client)
      assert Task.await(server) == [@firmware, @services]
    end
  end

  @tag capture_log: true
  test "the private CA does not bypass hostname verification", ctx do
    server =
      Task.async(fn ->
        {:ok, socket} = :ssl.transport_accept(ctx.listener, 3_000)
        :ssl.handshake(socket, 3_000)
      end)

    ip = "https://127.0.0.1:#{ctx.port}"
    assert {:error, :unavailable} = OPNsense.snapshot(Keyword.put(ctx.client, :base_url, ip))
    assert {:error, _} = Task.await(server)
  end

  test "invalid origins and incomplete credentials fail before any request", ctx do
    for url <- [
          "http://localhost",
          "https://user:pass@localhost",
          "https://",
          "https://localhost/api",
          "https://localhost?x",
          "https://localhost#x",
          "https://bad%2ehost",
          "https://localhost:99999",
          "https://localhost:0",
          nil
        ] do
      assert {:error, :invalid_config} =
               OPNsense.snapshot(Keyword.put(ctx.client, :base_url, url))
    end

    for change <- [
          [key: ""],
          [key: "foo:bar"],
          [secret: nil],
          [secret: "bad\nheader"],
          [cacertfile: "/no/such/cafile.pem"]
        ] do
      assert {:error, :invalid_config} = OPNsense.snapshot(Keyword.merge(ctx.client, change))
    end

    assert {:error, :timeout} = :ssl.transport_accept(ctx.listener, 20)
  end

  test "unknown and missing locks fail closed even for running services", ctx do
    services = """
    {"rows":[
      {"name":"ntpd","description":"Clock","running":1},
      {"name":"ntpd","description":"Clock","running":1,"locked":null},
      {"name":"ntpd","description":"Clock","running":1,"locked":"false"},
      {"name":"ntpd","description":"Clock","running":1,"locked":0}
    ]}
    """

    server = serve(ctx, [{200, @version}, {200, services}])
    assert {:ok, %{services: rows}} = OPNsense.snapshot(ctx.client)
    assert Enum.map(rows, & &1.locked) == [true, true, true, false]
    assert Task.await(server) == [@firmware, @services]
  end

  test "only a successful NTP dispatch acknowledgement is accepted", ctx do
    result = ~s({"result":"ok"})
    assert_restart(ctx, response(200, result), :accepted)
    assert_restart(ctx, response(401, "private"), {:error, :unauthorized})
    assert_restart(ctx, response(403, "private"), {:error, :forbidden})
  end

  @tag use_ip: true
  test "restart verifies a certificate issued to a matching IP address", ctx do
    assert_restart(ctx, response(200, ~s({"result":"ok"})), :accepted)
  end

  test "ambiguous results, redirects and Retry-After never replay the POST", ctx do
    for reply <- [
          :disconnect,
          response(200, "invalid"),
          response(200, ~s({"result":"failed"})),
          response(200, ~s({"result":"ok","extra":1})),
          response(200, ~s({"result":"ok","result":"failed"})),
          response(500, ~s({"result":"ok"})),
          response(307, "", "Location: #{ctx.client[:base_url]}other\r\n"),
          response(503, "", "Retry-After: 0\r\n"),
          "HTTP/1.0 200 OK\r\nContent-Length: 40\r\n\r\n{\"result\":\"ok\"}"
        ] do
      assert_restart(ctx, reply, {:error, :unconfirmed})
    end
  end

  test "invalid restart credentials do not connect", ctx do
    assert {:error, :invalid_config} = OPNsense.restart_ntp(Keyword.delete(ctx.client, :secret))
    assert {:error, :timeout} = :ssl.transport_accept(ctx.listener, 20)
  end

  @tag capture_log: true
  test "restart rejects a CA-trusted certificate for the wrong host", ctx do
    server =
      Task.async(fn ->
        {:ok, socket} = :ssl.transport_accept(ctx.listener, 3_000)
        :ssl.handshake(socket, 3_000)
      end)

    ip = "https://127.0.0.1:#{ctx.port}"
    assert {:error, :unconfirmed} = OPNsense.restart_ntp(Keyword.put(ctx.client, :base_url, ip))
    assert {:error, _} = Task.await(server)
  end

  defp response(code, body, headers \\ "") do
    "HTTP/1.0 #{code} Fixture\r\n#{headers}Content-Length: #{byte_size(body)}\r\n\r\n#{body}"
  end

  defp assert_restart(ctx, reply, expected) do
    server =
      Task.async(fn ->
        {:ok, socket} = :ssl.transport_accept(ctx.listener, 3_000)
        {:ok, conn} = :ssl.handshake(socket, 3_000)
        [head, body] = :binary.split(read_headers(conn, ""), "\r\n\r\n")
        [request | headers] = String.split(head, "\r\n")
        assert request == "POST /api/core/service/restart/ntpd HTTP/1.0"
        assert "Host: #{ctx.host}:#{ctx.port}" in headers
        assert "authorization: Basic #{Base.encode64("write:private")}" in headers
        assert "Content-Type: application/json" in headers
        assert "Content-Length: 2" in headers
        assert "connection: close" in headers
        assert read_payload(conn, body) == "{}"
        if reply != :disconnect, do: :ok = :ssl.send(conn, reply)
        :ssl.close(conn)
      end)

    client = Keyword.merge(ctx.client, key: "write", secret: "private")
    assert OPNsense.restart_ntp(client) == expected
    Task.await(server)
    assert {:error, :timeout} = :ssl.transport_accept(ctx.listener, 30)
  end

  defp read_payload(_, bytes) when byte_size(bytes) >= 2, do: bytes

  defp read_payload(conn, bytes) do
    {:ok, chunk} = :ssl.recv(conn, 0, 3_000)
    read_payload(conn, bytes <> chunk)
  end

  defp serve(ctx, responses) do
    Task.async(fn ->
      for {code, body} <- responses do
        {:ok, socket} = :ssl.transport_accept(ctx.listener, 3_000)
        {:ok, conn} = :ssl.handshake(socket, 3_000)
        headers = read_headers(conn, "")
        [request | rest] = String.split(headers, "\r\n")
        ["GET", path, "HTTP/1.1"] = String.split(request)
        auth = Base.encode64("fixture-key:fixture-secret")
        assert Enum.any?(rest, &(&1 =~ ~r/^authorization: Basic #{auth}$/i))
        redirect = if code == 302, do: "Location: #{ctx.client[:base_url]}private\r\n", else: ""

        :ok =
          :ssl.send(conn, [
            "HTTP/1.1 #{code} Fixture\r\nConnection: close\r\nContent-Type: application/json\r\n",
            redirect,
            "Content-Length: #{byte_size(body)}\r\n\r\n",
            body
          ])

        :ssl.close(conn)
        path
      end
    end)
  end

  defp read_headers(conn, input) do
    if String.contains?(input, "\r\n\r\n") do
      input
    else
      {:ok, chunk} = :ssl.recv(conn, 0, 3_000)
      read_headers(conn, input <> chunk)
    end
  end
end
