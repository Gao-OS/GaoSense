defmodule GaoSenseWeb.Layout do
  use Phoenix.Component

  def root(assigns) do
    ~H"""
    <!DOCTYPE html>
    <html lang="en" data-theme="sunshine">
      <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="csrf-token" content={Plug.CSRFProtection.get_csrf_token()} />
        <title>Gateway services · GaoSense</title>
        <link rel="stylesheet" href="/design/app.css" />
        <link rel="stylesheet" href="/assets/console.css" />
        <script defer src="/phoenix/phoenix.min.js">
        </script>
        <script defer src="/liveview/phoenix_live_view.min.js">
        </script>
        <script defer src="/assets/console.js">
        </script>
      </head>
      <body>
        {@inner_content}
      </body>
    </html>
    """
  end
end
