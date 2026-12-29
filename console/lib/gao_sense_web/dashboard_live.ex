defmodule GaoSenseWeb.DashboardLive do
  use Phoenix.LiveView, log: false

  import DuskmoonPhoenix.Component.Action.Button, only: [dm_btn: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Table, only: [dm_table: 1]
  alias GaoSenseWeb.{Poller, Source, Ntp}

  @impl true
  def mount(_, _, socket) do
    if connected?(socket), do: Poller.subscribe()
    if Source.edits?(), do: Process.flag(:sensitive, true)

    mode = Source.mode()
    delegated = Source.configd?()

    {:ok,
     socket
     |> assign(
       mode: mode,
       configd: delegated,
       pages: if(delegated, do: pages(:configd), else: pages(mode)),
       management: Source.restart_enabled?(),
       prompt: nil,
       result: nil,
       filter: "all",
       query: "",
       traffic_channel: nil,
       page: if(mode == :local, do: "interfaces", else: "services")
     )
     |> update_view(Poller.current())}
  end

  @impl true
  def handle_info({:gateway, data}, socket), do: {:noreply, update_view(socket, data)}

  @impl true
  def handle_event("refresh", _, %{assigns: %{configd: true}} = socket) do
    {:noreply, start_async(socket, :collect, fn -> GaoSense.Configd.Client.refresh() end)}
  end

  def handle_event("refresh", _, socket) do
    Poller.refresh()
    {:noreply, socket}
  end

  def handle_event("page", %{"page" => page}, socket) do
    if List.keymember?(socket.assigns.pages, page, 0) do
      {:noreply,
       socket
       |> assign(page: page, prompt: nil, query: "", filter: "all")
       |> update_view(socket.assigns.data)}
    else
      {:noreply, socket}
    end
  end

  def handle_event("filter", %{"filter" => filter}, socket)
      when filter in ~w(all running stopped unknown) do
    {:noreply, socket |> assign(:filter, filter) |> select_rows()}
  end

  def handle_event("search", %{"query" => query}, socket) when is_binary(query) do
    {:noreply, socket |> assign(:query, String.slice(query, 0, 80)) |> select_rows()}
  end

  def handle_event(
        "traffic",
        %{"channel" => name},
        %{assigns: %{page: "interfaces", configd: true, data: data}} = socket
      ) do
    if name in GaoSenseWeb.Telemetry.names(data.observations),
      do: {:noreply, assign(socket, traffic_channel: name)},
      else: {:noreply, socket}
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
  def handle_async(:collect, _, socket) do
    Poller.refresh()
    {:noreply, socket}
  end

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

  defp pages(:configd),
    do: [
      {"interfaces", "Interfaces"},
      {"services", "Processes"},
      {"monitor", "Monitor"},
      {"manage", "Manage"},
      {"changes", "Changes"},
      {"history", "History"}
    ]

  defp pages(:local),
    do: [{"interfaces", "Interfaces"}, {"services", "Processes"}, {"history", "Poll history"}]

  defp pages(:demo),
    do: [
      {"services", "Services"},
      {"interfaces", "Interfaces"},
      {"manage", "Manage"},
      {"changes", "Changes"},
      {"history", "Poll history"}
    ]

  defp pages(:gateway), do: [{"services", "Services"}, {"history", "Poll history"}]

  defp heading(_, "manage"), do: "Service management"
  defp heading(_, "changes"), do: "Network & firewall"
  defp heading(_, "monitor"), do: "Monitor settings"
  defp heading(_, "history"), do: "Poll history"
  defp heading(_, "interfaces"), do: "Network interfaces"
  defp heading(:local, _), do: "Local processes"
  defp heading(_, _), do: "Gateway services"

  defp update_view(socket, data) do
    %{mode: mode, page: page} = socket.assigns

    interfaces =
      page in ["interfaces", "changes"] or (page in ["monitor", "history"] and mode == :local)

    key = if interfaces, do: :interfaces, else: :services
    all = Map.get(data.snapshot || %{}, key, [])

    kind =
      cond do
        interfaces -> "Interface"
        mode == :local -> "Process"
        true -> "Service"
      end

    plural = if kind == "Process", do: "processes", else: String.downcase(kind) <> "s"
    counts = Enum.frequencies_by(all, &to_string(&1.status)) |> Map.put("all", length(all))

    socket
    |> assign(data: data, kind: kind, plural: plural, items: all, counts: counts)
    |> select_rows()
  end

  defp select_rows(%{assigns: a} = socket) do
    query = String.downcase(String.trim(a.query))

    rows =
      Enum.filter(a.items, fn row ->
        (a.filter == "all" or a.filter == to_string(row.status)) and
          String.contains?(String.downcase(row.name <> " " <> row.description), query)
      end)

    assign(socket, :rows, rows)
  end

  defp state_label("Interface", "running"), do: "Up"
  defp state_label("Interface", "stopped"), do: "Down"
  defp state_label(_, filter) when is_binary(filter), do: String.capitalize(filter)
  defp state_label(kind, status), do: state_label(kind, Atom.to_string(status))

  defp source_label(:local), do: "Local · FreeBSD"
  defp source_label(:demo), do: "Sample gateway"
  defp source_label(_), do: "Gateway"

  defp message(:configd, :starting), do: "Waiting for the first Configd sample."
  defp message(:configd, :invalid_response), do: "Configd returned invalid data."
  defp message(:configd, :unsupported), do: "Configd requires FreeBSD for native reads."
  defp message(:configd, _), do: "Configd unavailable. Check the daemon and socket permissions."
  defp message(:local, :unsupported), do: "Local monitoring requires FreeBSD."
  defp message(:local, :timeout), do: "Local sampling timed out."
  defp message(:local, _), do: "Cannot read the OPNsense version or network interfaces."
  defp message(_, reason), do: explain(reason)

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
              :for={{id, name} <- @pages}
              phx-click="page"
              phx-value-page={id}
              aria-current={if id == @page, do: "page"}
            >{name}</button>
          </nav>
          <div class="mode">
            {cond do
              @mode == :demo -> "Demo data"
              @configd -> "Local"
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
              OPNsense · {if @configd, do: "GaoSense.Configd", else: source_label(@mode)}
            </div>
            <h1>{heading(@mode, @page)}</h1>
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
          {message(if(@configd, do: :configd, else: @mode), @data.error)}
          <strong :if={@data.snapshot}>Showing the last successful snapshot. Data is stale.</strong>
        </div>

        <.live_component
          :if={@configd or @mode == :demo}
          id="network-panel"
          module={GaoSenseWeb.NetworkPanel}
          mode={@mode}
          active={@page == "changes"}
          snapshot={@data.snapshot}
          error={@data.error}
        />

        <.live_component
          :if={@configd or @mode == :demo}
          id="service-panel"
          module={GaoSenseWeb.ServicePanel}
          events={@data.events}
          mode={@mode}
          active={@page == "manage"}
          snapshot={@data.snapshot}
          error={@data.error}
        />

        <div :if={@page not in ["changes", "manage"]} class="summary">
          <section>
            <span>Firmware</span>
            <strong>{if @data.snapshot, do: @data.snapshot.version, else: "—"}</strong>
          </section>
          <section>
            <span>{case @kind do
              "Interface" -> "Interfaces up"
              "Process" -> "Processes visible"
              _ -> "Services running"
            end}</span>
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

        <.live_component
          :if={@configd}
          id="configd"
          module={GaoSenseWeb.ConfigdPanel}
          active={@page == "monitor"}
          snapshot={@data.snapshot}
          error={@data.error}
        />

        <GaoSenseWeb.TelemetryPanel.panel
          :if={@configd and @page == "interfaces" and @data.observations != []}
          points={@data.observations}
          channel={@traffic_channel}
          events={@data.events}
          stale={not is_nil(@data.error)}
          enabled={@data.snapshot.settings[:counters] != false}
          restricted={@data.snapshot.visibility == :restricted}
        />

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
        <div
          :if={
            @mode == :local and @page == "services" and
              match?(%{visibility: :restricted}, @data.snapshot)
          }
          class="problem"
          role="status"
        >
          Process visibility is restricted. Unseen processes are marked unknown.
        </div>
        <section :if={@page in ["services", "interfaces"]} class="panel">
          <div class="tools">
            <div class="filters" aria-label={@kind <> " status"} role="group">
              <button
                :for={value <- ~w(all running stopped unknown)}
                phx-click="filter"
                phx-value-filter={value}
                aria-pressed={to_string(value == @filter)}
              >
                {state_label(@kind, value)} <span>{Map.get(@counts, value, 0)}</span>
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
                aria-label={"Search " <> @plural}
                value={@query}
                maxlength="80"
                placeholder={"Search " <> @plural}
              />
            </form>
          </div>
          <.dm_table :if={@rows != []} id="services" data={@rows} hover>
            <:col :let={row} label={@kind}><code>{row.name}</code></:col>
            <:col :let={row} label={if @kind == "Interface", do: "IP addresses", else: "Description"}>
              {row.description}
            </:col>
            <:col :let={row} label={if @kind == "Interface", do: "Admin state", else: "State"}>
              <.dm_badge variant={color(row.status)} soft pill size="sm">
                <span class={"dot " <> to_string(row.status)}></span>{state_label(@kind, row.status)}
              </.dm_badge>
            </:col>
          </.dm_table>
          <div :if={@rows == []} class="empty">
            <%= cond do %>
              <% @data.snapshot == nil and @data.refreshing -> %>
                Reading {@plural}…
              <% @data.snapshot == nil -> %>
                No data available.
              <% @items == [] -> %>
                No {@plural} reported.
              <% true -> %>
                No {@plural} match these filters. <button phx-click="clear">Clear filters</button>
            <% end %>
          </div>
          <div class="panel-foot">
            <span>{length(@rows)} of {length(@items)} {@plural}</span>
            <span :if={!@configd}>Auto-refresh every 30s</span>
            <span :if={@configd && @data.snapshot}>Sampling every {@data.snapshot.settings.interval}s</span>
          </div>
        </section>
        <section :if={@page == "history"} class="panel">
          <p :if={@data.history == []} class="empty">Waiting for the first poll…</p>
          <.dm_table :if={@data.history != []} id="history" data={@data.history}>
            <:col :let={{at, _}} label="Time">{time(at)}</:col>
            <:col :let={{_, err}} label="Result">
              {if err,
                do: message(if(@configd, do: :configd, else: @mode), err),
                else: "Snapshot updated"}
            </:col>
          </.dm_table>
          <div class="panel-foot">Last 12 polls since the monitor started</div>
        </section>
        <footer>
          {cond do
            @mode == :demo ->
              "Sample data only. No gateway connected."

            @page == "manage" and Source.edits?() ->
              "Changes require the separate operator password. Keep an independent recovery console open."

            @page == "manage" ->
              "Web approvals are disabled. Only session drafts are available."

            @page == "changes" and Source.edits?() ->
              "The local watchdog checks each request. Keep a separate recovery console open."

            @page == "changes" ->
              "Drafts live in this session. Only a local operator can apply a change."

            @page == "monitor" ->
              "The sampling policy belongs to GaoSense.Configd. Gateway settings remain unchanged."

            @page == "interfaces" ->
              "Local · Up means administratively enabled. Carrier and reachability are not tested."

            @mode == :local ->
              "Local · Read-only process observations. A visible process does not establish service health."

            @management ->
              "OPNsense API · NTP control enabled"

            true ->
              "OPNsense API · Read-only monitoring"
          end}
        </footer>
      </main>
    </div>
    """
  end
end
