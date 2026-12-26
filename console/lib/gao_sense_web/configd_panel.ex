defmodule GaoSenseWeb.ConfigdPanel do
  @moduledoc "Local control panel. Only the LiveView process creating a trial receives its ticket."
  use Phoenix.LiveComponent
  alias GaoSense.Configd.Client
  alias GaoSenseWeb.{Poller, Source}

  @intervals ~w(5 10 15 30 60)

  @impl true
  def mount(socket), do: {:ok, assign(socket, ticket: nil, working: false, notice: nil)}

  @impl true
  def update(assigns, socket) do
    previous = socket.assigns[:settings]
    socket = assign(socket, assigns)
    settings = assigns.snapshot && assigns.snapshot.settings

    socket =
      if previous && previous.pending && settings && !settings.pending && socket.assigns.ticket &&
           !socket.assigns.working,
         do: assign(socket, ticket: nil, notice: "The trial is no longer active."),
         else: socket

    compat = assigns.snapshot && assigns.snapshot[:compat]
    {:ok, assign(socket, settings: settings, choices: @intervals, compat: compat)}
  end

  @impl true
  def handle_event("stage", %{"interval" => seconds, "revision" => revision}, socket)
      when seconds in @intervals do
    settings = socket.assigns.settings

    if ready?(socket) && !settings.pending && revision == Integer.to_string(settings.revision) do
      run(socket, fn -> Client.stage(settings.revision, String.to_integer(seconds)) end)
    else
      {:noreply, socket}
    end
  end

  def handle_event(action, _, socket) when action in ["confirm", "cancel"] do
    ticket = socket.assigns.ticket

    if ready?(socket) && socket.assigns.settings.pending && is_binary(ticket) do
      run(socket, fn ->
        if action == "confirm", do: Client.confirm(ticket), else: Client.cancel(ticket)
      end)
    else
      {:noreply, socket}
    end
  end

  def handle_event(_, _, socket), do: {:noreply, socket}

  defp ready?(%{assigns: a}),
    do: Source.configd?() && a.active && !a.working && !a.error && a.settings

  defp run(socket, action) do
    {:noreply, socket |> assign(working: true, notice: nil) |> start_async(:change, action)}
  end

  @impl true
  def handle_async(:change, result, socket) do
    Poller.refresh()

    updated =
      case result do
        {:ok, {:ok, ticket}} when is_binary(ticket) ->
          assign(socket, ticket: ticket, notice: "Trial started. Confirm before it expires.")

        {:ok, :ok} ->
          assign(socket, ticket: nil, notice: "Trial closed. Check the confirmed interval below.")

        {:ok, {:error, :stale_revision}} ->
          assign(socket, notice: "The policy changed. Review the current revision.")

        {:ok, {:error, :busy}} ->
          assign(socket, notice: "Another trial is already active.")

        {:ok, {:error, :storage}} ->
          assign(socket,
            ticket: nil,
            notice: "Could not save. The previous interval was restored."
          )

        {:ok, {:error, :invalid_ticket}} ->
          assign(socket, ticket: nil, notice: "This trial has expired or closed.")

        _ ->
          assign(socket, notice: "Outcome unknown. Check the current interval before retrying.")
      end

    {:noreply, assign(updated, working: false)}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div id="configd-panel" hidden={!@active} class="cfg">
      <section :if={@settings} class="panel cfg-settings">
        <h2>Sampling interval</h2>
        <p :if={@notice} role="status">{@notice}</p>
        <p>Confirmed {@settings.confirmed}s · Revision {@settings.revision}</p>
        <%= if @settings.pending do %>
          <p>
            Trying {@settings.interval}s · {div(@settings.remaining_ms + 999, 1000)}s until automatic rollback
          </p>
          <div :if={@ticket} class="cfg-buttons">
            <button disabled={@working or not is_nil(@error)} phx-click="confirm" phx-target={@myself}>Confirm interval</button>
            <button disabled={@working or not is_nil(@error)} phx-click="cancel" phx-target={@myself}>Roll back</button>
          </div>
          <p :if={!@ticket}>Only the session that started this trial can confirm or cancel it.</p>
        <% else %>
          <p>
            Choose a new interval to try it for 60 seconds. Unconfirmed changes roll back automatically.
          </p>
          <div class="cfg-buttons">
            <button
              :for={seconds <- @choices}
              disabled={@working or not is_nil(@error) or seconds == to_string(@settings.interval)}
              phx-click="stage"
              phx-target={@myself}
              phx-value-interval={seconds}
              phx-value-revision={@settings.revision}
            >
              {seconds}s
            </button>
          </div>
        <% end %>
      </section>
      <section :if={@snapshot} class="panel cfg-counters">
        <h2>Interface totals</h2>
        <table :if={@snapshot.traffic}>
          <thead>
            <tr>
              <th>Interface</th><th>RX bytes</th><th>TX bytes</th>
            </tr>
          </thead>
          <tbody>
            <tr :for={counter <- @snapshot.traffic}>
              <td><code>{counter.name}</code></td><td>{counter.rx}</td><td>{counter.tx}</td>
            </tr>
          </tbody>
        </table>
        <p :if={!@snapshot.traffic}>Interface counters unavailable.</p>
        <p :if={@snapshot.mbuf}>
          Network buffers · {@snapshot.mbuf.used} in use · {@snapshot.mbuf.cached} cached · {@snapshot.mbuf.total} total
        </p>
        <p :if={!@snapshot.mbuf}>Network buffer counts unavailable.</p>
      </section>
      <div :if={@snapshot && @compat == :invalid} class="problem" role="status">
        The OPNsense snapshot could not be read. Run <code>gaosense-import</code>
        again on the gateway.
      </div>
      <p :if={@snapshot && is_nil(@compat)}>
        To inspect OPNsense interface mappings and actions, run <code>gaosense-import</code>
        on the gateway.
      </p>
      <.live_component
        :if={is_map(@compat)}
        module={GaoSenseWeb.NativePanel}
        id="native-panel"
        compat={@compat}
      />
      <p :if={!@settings} class="empty">Waiting for a valid sample.</p>
    </div>
    """
  end
end
