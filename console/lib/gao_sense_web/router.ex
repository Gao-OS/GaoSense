defmodule GaoSenseWeb.Router do
  use Phoenix.Router
  import Phoenix.Controller
  import Phoenix.LiveView.Router

  pipeline :browser do
    plug(:accepts, ["html"])
    plug(:fetch_session)
    plug(:protect_from_forgery)

    plug(:put_secure_browser_headers, %{
      "content-security-policy" =>
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
      "cache-control" => "private, no-store"
    })

    plug(:authenticate)
    plug(:put_root_layout, html: {GaoSenseWeb.Layout, :root})
  end

  scope "/" do
    pipe_through(:browser)
    live("/", GaoSenseWeb.DashboardLive)
  end

  defp authenticate(conn, _) do
    case GaoSenseWeb.Source.mode() do
      :demo ->
        conn

      mode when mode in [:gateway, :local] ->
        Plug.BasicAuth.basic_auth(conn,
          username: "operator",
          password: System.fetch_env!("GAOSENSE_CONSOLE_PASSWORD"),
          realm: "GaoSense"
        )
    end
  end
end
