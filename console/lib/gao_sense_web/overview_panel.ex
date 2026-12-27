defmodule GaoSenseWeb.OverviewPanel do
  @moduledoc "On-demand local system measurements and service discovery."
  use Phoenix.LiveComponent
  alias GaoSense.Configd.{ActionRegistry, Client}
  alias GaoSenseWeb.Source

  @impl true
  def mount(socket), do: {:ok, assign(socket, pending: nil, result: nil)}

  @impl true
  def update(%{active: active, error: error}, socket) do
    available = active and is_nil(error) and Source.configd?()
    socket = assign(socket, available: available)

    if available do
      {:ok, socket}
    else
      socket =
        if ref = socket.assigns.pending, do: cancel_async(socket, {:overview, ref}), else: socket

      {:ok, assign(socket, pending: nil, result: nil)}
    end
  end

  @impl true
  def handle_event("read", _, %{assigns: %{available: true, pending: nil}} = socket) do
    if Source.configd?() do
      ref = make_ref()

      socket =
        socket
        |> assign(pending: ref, result: nil)
        |> start_async({:overview, ref}, fn -> {Client.overview(), Client.services()} end)

      {:noreply, socket}
    else
      {:noreply, socket}
    end
  end

  def handle_event(_, _, socket), do: {:noreply, socket}

  @impl true
  def handle_async({:overview, ref}, reply, %{assigns: %{pending: ref}} = socket) do
    result =
      if socket.assigns.available and Source.configd?() do
        {system, services} =
          case reply do
            {:ok, {system, services}} -> {summary(system), scripts(services)}
            _ -> {nil, nil}
          end

        %{system: system, services: services, time: DateTime.utc_now(:second)}
      end

    {:noreply, assign(socket, result: result, pending: nil)}
  end

  def handle_async({:overview, _}, _, socket), do: {:noreply, socket}

  defp summary(
         {:ok,
          %{
            "os" => "FreeBSD",
            "release" => release,
            "cpu_count" => count,
            "cpu_percent" => percent,
            "memory_bytes" => memory,
            "free_bytes" => free,
            "uptime_seconds" => seconds
          }}
       )
       when is_binary(release) and byte_size(release) in 1..96 and
              is_integer(count) and count in 1..65_536 and is_number(percent) and percent >= 0 and
              percent <= 100 and
              is_integer(memory) and memory in 1..0xFFFF_FFFF_FFFF_FFFF and is_integer(free) and
              free >= 0 and
              free <= memory and
              is_integer(seconds) and seconds in 0..0xFFFF_FFFF_FFFF_FFFF do
    %{
      release: release,
      count: count,
      cpu: Float.round(percent * 1.0, 1),
      memory: bytes(memory),
      free: bytes(free),
      uptime: uptime(seconds)
    }
  end

  defp summary(_), do: nil

  defp scripts({:ok, rows}) when is_list(rows) do
    allowed = ActionRegistry.services()

    if length(rows) <= map_size(allowed) do
      Enum.map(rows, fn %{"name" => name, "operations" => operations} ->
        {_, ^operations} = Map.fetch!(allowed, name)
        %{name: name, verbs: Enum.join(operations, ", ")}
      end)
    end
  rescue
    _ -> nil
  end

  defp scripts(_), do: nil

  defp bytes(size) when size >= 1_073_741_824, do: "#{Float.round(size / 1_073_741_824, 1)} GiB"
  defp bytes(size), do: "#{Float.round(size / 1_048_576, 1)} MiB"

  defp uptime(seconds) when seconds < 60, do: "#{seconds}s"

  defp uptime(seconds) do
    days = div(seconds, 86_400)
    hours = div(rem(seconds, 86_400), 3600)
    minutes = div(rem(seconds, 3600), 60)
    "#{days}d #{hours}h #{minutes}m"
  end

  @impl true
  def render(assigns) do
    ~H"""
    <section id="overview-panel" class="panel native cfg-overview" aria-labelledby="overview-heading">
      <div class="native-head">
        <h2 id="overview-heading">System and services</h2>
        <div class="native-pages">
          <button
            id="read-overview"
            disabled={!@available or !is_nil(@pending)}
            phx-click="read"
            phx-target={@myself}
          >
            {if @pending, do: "Reading…", else: "Read system overview"}
          </button>
        </div>
      </div>
      <div :if={@result} role="status">
        <p>
          Checked
          <time datetime={DateTime.to_iso8601(@result.time)}>{Calendar.strftime(
            @result.time,
            "%H:%M:%S UTC"
          )}</time>
        </p>
        <%= if @result.system do %>
          <dl>
            <div>
              <dt>System</dt><dd>FreeBSD {@result.system.release}</dd>
            </div>
            <div>
              <dt>CPU</dt><dd>
                {@result.system.cpu}% · {@result.system.count} {if @result.system.count == 1,
                  do: "logical CPU",
                  else: "logical CPUs"}
              </dd>
            </div>
            <div>
              <dt>Memory</dt><dd>{@result.system.free} free of {@result.system.memory}</dd>
            </div>
            <div>
              <dt>Uptime</dt><dd>{@result.system.uptime}</dd>
            </div>
          </dl>
        <% else %>
          <p>System measurements unavailable.</p>
        <% end %>
        <h3>Installed service scripts</h3>
        <%= case @result.services do %>
          <% nil -> %>
            <p>Service discovery unavailable.</p>
          <% [] -> %>
            <p>No supported service scripts found.</p>
          <% rows -> %>
            <p>
              Service changes require a local operator. Open Manage for actions allowed on this gateway.
            </p>
            <ul>
              <li :for={row <- rows}><code>{row.name}</code><span>{row.verbs}</span></li>
            </ul>
        <% end %>
      </div>
    </section>
    """
  end
end
