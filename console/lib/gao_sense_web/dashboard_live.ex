defmodule GaoSenseWeb.DashboardLive do
  use Phoenix.LiveView

  import DuskmoonPhoenix.Component.Action.Button, only: [dm_btn: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Table, only: [dm_table: 1]
  alias GaoSenseWeb.{Poller, Source, Ntp}

  @impl true
  def mount(_, _, socket) do
    if connected?(socket), do: Poller.subscribe()

    {:ok,
     socket
     |> assign(
       mode: Source.mode(),
       management: Source.restart_enabled?(),
       prompt: nil,
       result: nil,
       filter: "all",
       query: "",
       page: "services"
     )
     |> update_view(Poller.current())}
  end

  @impl true
  def handle_info({:gateway, data}, socket), do: {:noreply, update_view(socket, data)}

  @impl true
  def handle_event("refresh", _, socket) do
    Poller.refresh()
    {:noreply, socket}
  end

  def handle_event("page", %{"page" => page}, socket) when page in ~w(services history),
    do: {:noreply, assign(socket, page: page, prompt: nil)}

  def handle_event("filter", %{"filter" => filter}, socket)
      when filter in ~w(all running stopped unknown) do
    {:noreply, socket |> assign(:filter, filter) |> select_rows()}
  end

  def handle_event("search", %{"query" => query}, socket) when is_binary(query) do
    {:noreply, socket |> assign(:query, String.slice(query, 0, 80)) |> select_rows()}
  end

  def handle_event("clear", _, socket) do
    {:noreply, socket |> assign(query: "", filter: "all") |> select_rows()}
  end

  def handle_event("prepare-ntp", _, socket) do
    if can_restart?(socket.assigns) do
      {:noreply, assign(socket, prompt: System.monotonic_time(:second) + 30, result: nil)}
    else
      {:noreply, socket}
    end
  end

  def handle_event("cancel-ntp", _, socket), do: {:noreply, assign(socket, prompt: nil)}

  def handle_event("confirm-ntp", %{"confirm" => "ntpd"}, socket) do
    until = socket.assigns.prompt

    if is_integer(until) and System.monotonic_time(:second) < until and
         can_restart?(socket.assigns) do
      {:noreply,
       socket
       |> assign(prompt: nil, result: :pending)
       |> start_async(:restart, fn -> Ntp.restart() end)}
    else
      {:noreply, assign(socket, prompt: nil)}
    end
  end

  def handle_event(_, _, socket), do: {:noreply, socket}

  @impl true
  def handle_async(:restart, {:ok, result}, socket),
    do: {:noreply, assign(socket, :result, result)}

  def handle_async(:restart, {:exit, _}, socket),
    do: {:noreply, assign(socket, :result, :unconfirmed)}

  defp can_restart?(a) do
    a.management and a.page == "services" and a.result != :pending and
      is_nil(a.data.error) and Ntp.eligible?(a.data.snapshot)
  end

  defp action_status(:pending), do: "Checking ntpd before sending a restart request…"

  defp action_status(:accepted),
    do: "OPNsense accepted the request. Restart completion is unverified."

  defp action_status(:denied), do: "Check the separate restart credentials and privilege."
  defp action_status(:cooldown), do: "Please wait 30 seconds between restart attempts."
  defp action_status(:unconfirmed), do: "Outcome unknown. Check the gateway before trying again."
  defp action_status(_), do: "No command sent. Check the service state and permissions."

  defp update_view(socket, data) do
    all = if data.snapshot, do: data.snapshot.services, else: []
    counts = Enum.frequencies_by(all, &to_string(&1.status)) |> Map.put("all", length(all))
    socket |> assign(data: data, services: all, counts: counts) |> select_rows()
  end

  defp select_rows(%{assigns: a} = socket) do
    query = String.downcase(String.trim(a.query))

    rows =
      Enum.filter(a.services, fn row ->
        (a.filter == "all" or a.filter == to_string(row.status)) and
          String.contains?(String.downcase(row.name <> " " <> row.description), query)
      end)

    assign(socket, :rows, rows)
  end

  defp label(:running), do: "Running"
  defp label(:stopped), do: "Stopped"
  defp label(:unknown), do: "Unknown"
  defp color(:running), do: "success"
  defp color(:stopped), do: "warning"
  defp color(:unknown), do: "neutral"
  defp explain(:unauthorized), do: "OPNsense rejected the API credentials."
  defp explain(:forbidden), do: "OPNsense denied access. Check both API privileges."
  defp explain(:invalid_config), do: "Check the HTTPS origin, credentials and CA file."
  defp explain(:invalid_response), do: "OPNsense returned an incomplete or unexpected response."
  defp explain(:timeout), do: "The gateway did not respond in time."
  defp explain(_), do: "Cannot contact OPNsense. Check connectivity and TLS trust."
  defp time(nil), do: "No successful polls"
  defp time(at), do: Calendar.strftime(at, "%H:%M:%S UTC")

  @impl true
  def render(assigns) do
    ~H"""
    <div class="gs">
      <header class="mast">
        <div class="wrap mast-inner">
          <div class="logo">
            <svg width="32" height="32" viewBox="0 0 32 32" fill="none" aria-hidden="true">
              <path
                d="M16 3 29 10.5V21.5L16 29 3 21.5V10.5Z"
                stroke="currentColor"
                stroke-width="2.4"
              />
              <path d="m4 11 12 7 12-7M16 18v10" stroke="currentColor" stroke-width="2.4" />
              <circle cx="16" cy="11" r="2.5" fill="currentColor" />
            </svg>
            GaoSense
          </div>
          <nav aria-label="Gateway views">
            <button
              :for={{id, name} <- [{"services", "Services"}, {"history", "Poll history"}]}
              phx-click="page"
              phx-value-page={id}
              aria-current={if id == @page, do: "page"}
            >{name}</button>
          </nav>
          <div class="mode">
            {cond do
              @mode == :demo -> "Demo data"
              @management -> "NTP control"
              true -> "Read only"
            end}
          </div>
        </div>
      </header>
      <main class="wrap">
        <div class="disconnected" role="alert">Console disconnected. Reconnecting to BEAM…</div>
        <div class="intro">
          <div>
            <div class="eyebrow">
              OPNsense · {if @mode == :demo, do: "Sample gateway", else: "Gateway"}
            </div>
            <h1>{if @page == "services", do: "Gateway services", else: "Poll history"}</h1>
          </div>
          <.dm_btn id="refresh" variant="primary" disabled={@data.refreshing} phx-click="refresh">
            <svg
              width="17"
              height="17"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.8"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path d="M17 4v5h-5M17 9a7 7 0 1 0-1.4 5.4" />
            </svg>
            {if @data.refreshing, do: "Checking…", else: "Refresh"}
          </.dm_btn>
        </div>

        <div :if={@data.error} role="alert" class="problem">
          {explain(@data.error)}
          <strong :if={@data.snapshot}>Showing the last successful snapshot. Data is stale.</strong>
        </div>

        <div class="summary">
          <section>
            <span>Firmware</span>
            <strong>{if @data.snapshot, do: @data.snapshot.version, else: "—"}</strong>
          </section>
          <section>
            <span>Services running</span>
            <strong :if={@data.snapshot}>
              {Map.get(@counts, "running", 0)} <small>of {@counts["all"]}</small>
            </strong>
            <strong :if={!@data.snapshot}>—</strong>
          </section>
          <section>
            <span>Last successful poll</span>
            <strong>{time(@data.checked_at)}</strong>
          </section>
        </div>

        <section :if={@management and @page == "services"} class="panel ntp">
          <div>
            <strong>Network time · ntpd</strong>
            <p :if={@result} role="status">{action_status(@result)}</p>
            <p :if={!@result and !can_restart?(assigns)}>
              Only a running, unlocked ntpd can be restarted.
            </p>
          </div>
          <.dm_btn
            :if={is_nil(@prompt)}
            id="prepare-ntp"
            disabled={!can_restart?(assigns)}
            phx-click="prepare-ntp"
          >
            Restart ntpd
          </.dm_btn>
          <form :if={@prompt} id="confirm-ntp" phx-submit="confirm-ntp">
            <label>
              Time sync may pause. Type ntpd within 30 seconds.
              <input type="text" name="confirm" required pattern="ntpd" autocomplete="off" />
            </label>
            <button type="button" phx-click="cancel-ntp">Cancel</button>
            <button type="submit" disabled={!can_restart?(assigns)}>Confirm restart</button>
          </form>
        </section>
        <section :if={@page == "services"} class="panel">
          <div class="tools">
            <div class="filters" aria-label="Service status" role="group">
              <button
                :for={value <- ~w(all running stopped unknown)}
                phx-click="filter"
                phx-value-filter={value}
                aria-pressed={to_string(value == @filter)}
              >
                {String.capitalize(value)} <span>{Map.get(@counts, value, 0)}</span>
              </button>
            </div>
            <form phx-change="search" phx-submit="search" role="search">
              <svg
                width="17"
                height="17"
                viewBox="0 0 20 20"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                aria-hidden="true"
              >
                <circle cx="8.5" cy="8.5" r="6" /><path d="m13 13 5 5" />
              </svg>
              <input
                id="query"
                type="search"
                name="query"
                aria-label="Search services"
                value={@query}
                maxlength="80"
                placeholder="Search services"
              />
            </form>
          </div>
          <.dm_table :if={@rows != []} id="services" data={@rows} hover>
            <:col :let={row} label="Service"><code>{row.name}</code></:col>
            <:col :let={row} label="Description">{row.description}</:col>
            <:col :let={row} label="State">
              <.dm_badge variant={color(row.status)} soft pill size="sm">
                <span class={"dot " <> to_string(row.status)}></span>{label(row.status)}
              </.dm_badge>
            </:col>
          </.dm_table>
          <div :if={@rows == []} class="empty">
            <%= cond do %>
              <% @data.snapshot == nil and @data.refreshing -> %>
                Reading gateway services…
              <% @data.snapshot == nil -> %>
                No service data available.
              <% @services == [] -> %>
                The gateway reported no services.
              <% true -> %>
                No services match these filters. <button phx-click="clear">Clear filters</button>
            <% end %>
          </div>
          <div class="panel-foot">
            <span>{length(@rows)} of {length(@services)} services</span>
            <span>Auto-refresh every 30s</span>
          </div>
        </section>
        <section :if={@page == "history"} class="panel">
          <p :if={@data.history == []} class="empty">Waiting for the first poll…</p>
          <.dm_table :if={@data.history != []} id="history" data={@data.history}>
            <:col :let={{at, _}} label="Time">{time(at)}</:col>
            <:col :let={{_, err}} label="Result">
              {if err, do: explain(err), else: "Snapshot updated"}
            </:col>
          </.dm_table>
          <div class="panel-foot">Last 12 polls since the monitor started</div>
        </section>
        <footer>
          {if @mode == :demo,
            do: "Sample data only. No gateway connected.",
            else:
              if(@management,
                do: "OPNsense API · NTP control enabled",
                else: "OPNsense API · Read-only monitoring"
              )}
        </footer>
      </main>
    </div>
    """
  end
end
