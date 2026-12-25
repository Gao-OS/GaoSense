defmodule GaoSenseWeb.Endpoint do
  use Phoenix.Endpoint, otp_app: :gao_sense_web

  @session [
    store: :cookie,
    key: "_gaosense_console",
    signing_salt: "gs-cookie",
    same_site: "Strict",
    http_only: true
  ]

  socket("/live", Phoenix.LiveView.Socket,
    websocket: [connect_info: [session: @session]],
    longpoll: false
  )

  plug(:local_host)

  plug(Plug.Static,
    at: "/design",
    from: {:duskmoon_phoenix, "priv/static/assets/css"},
    only: ~w(app.css)
  )

  plug(Plug.Static, at: "/phoenix", from: :phoenix, only: ~w(phoenix.min.js))
  plug(Plug.Static, at: "/liveview", from: :phoenix_live_view, only: ~w(phoenix_live_view.min.js))
  plug(Plug.Static, at: "/assets", from: :gao_sense_web, only: ~w(console.css console.js))
  plug(Plug.Session, @session)
  plug(GaoSenseWeb.Router)

  defp local_host(%{host: host} = conn, _) when host in ["127.0.0.1", "localhost"], do: conn
  defp local_host(conn, _), do: conn |> send_resp(400, "Invalid host") |> halt()
end

defmodule GaoSenseWeb.ErrorHTML do
  def render(template, _assigns), do: Phoenix.Controller.status_message_from_template(template)
end
