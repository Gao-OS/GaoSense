defmodule GaoSenseWeb.EndpointTest do
  use ExUnit.Case, async: false
  alias GaoSenseWeb.Endpoint

  defp request(path, host \\ "localhost", credentials \\ nil) do
    conn = Plug.Test.conn(:get, "http://" <> host <> path)

    conn =
      if credentials, do: Plug.Conn.put_req_header(conn, "authorization", credentials), else: conn

    Endpoint.call(conn, Endpoint.init([]))
  end

  test "demo is labelled and has no controls for a live device" do
    conn = request("/")
    assert conn.status == 200
    assert conn.resp_body =~ "Demo data"
    assert conn.resp_body =~ "Gateway services"
    assert conn.resp_body =~ "Sample data only"
    refute conn.resp_body =~ "Restart ntpd"
    assert Plug.Conn.get_resp_header(conn, "cache-control") == ["private, no-store"]
  end

  test "the browser gets only the selected local assets" do
    for path <-
          ~w(/design/app.css /assets/console.css /assets/console.js /phoenix/phoenix.min.js /liveview/phoenix_live_view.min.js) do
      response = request(path)
      assert response.status == 200
      assert byte_size(response.resp_body) > 100
    end
  end

  test "rejects non-local host headers" do
    assert request("/", "untrusted.example").status == 400
  end

  test "gateway and local pages require the distinct console password" do
    previous = System.get_env("GAOSENSE_CONSOLE_PASSWORD")
    password = Base.encode64(:crypto.strong_rand_bytes(24))
    System.put_env("GAOSENSE_CONSOLE_PASSWORD", password)

    on_exit(fn ->
      Application.put_env(:gao_sense_web, :mode, :demo)

      if previous,
        do: System.put_env("GAOSENSE_CONSOLE_PASSWORD", previous),
        else: System.delete_env("GAOSENSE_CONSOLE_PASSWORD")
    end)

    for mode <- [:gateway, :local] do
      Application.put_env(:gao_sense_web, :mode, mode)
      assert request("/").status == 401
      wrong = Plug.BasicAuth.encode_basic_auth("operator", "wrong")
      assert request("/", "localhost", wrong).status == 401
      auth = Plug.BasicAuth.encode_basic_auth("operator", password)
      response = request("/", "localhost", auth)
      assert response.status == 200
      refute response.resp_body =~ password
      assert response.resp_body =~ "Read only"
    end
  end
end
