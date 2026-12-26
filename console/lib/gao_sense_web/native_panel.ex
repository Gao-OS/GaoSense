defmodule GaoSenseWeb.NativePanel do
  @moduledoc "Read-only view of an imported OPNsense snapshot. Filters belong to each viewer."
  use Phoenix.LiveComponent
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Table, only: [dm_table: 1]

  alias GaoSense.Configd.{ActionRegistry, Client}
  alias GaoSenseWeb.Source

  @page_size 8
  @result_limit 8192
  @labels [native: "Native", partial: "Partial", local: "Local CLI", catalog: "Catalog only"]
  @variants %{native: "success", partial: "info", local: "warning", catalog: "neutral"}
  @defaults %{
    "system.sysctl.values" => ["hw.ncpu,kern.ostype"],
    "interface.wlan.regdomain" => ["country"],
    "system.cpu.stream" => ["1"],
    "configd.lookup" => ["interface.show.interfaces"],
    "configd.actions" => ["json"]
  }

  @impl true
  def mount(socket),
    do: {:ok, assign(socket, query: "", scope: "all", page: 1, pending: nil, result: nil)}

  @impl true
  def update(%{compat: compat} = assigns, socket) do
    available = Map.get(assigns, :active, false) and is_nil(assigns[:error]) and Source.configd?()
    socket = assign(socket, available: available)
    socket = if available, do: socket, else: clear(socket)

    if socket.assigns[:compat] == compat do
      {:ok, socket}
    else
      counts = Enum.frequencies_by(compat.actions, &ActionRegistry.support/1)

      scopes =
        for {mode, label} <- @labels, do: {to_string(mode), label, Map.get(counts, mode, 0)}

      filters = [{"all", "All", length(compat.actions)} | scopes]
      {:ok, socket |> assign(compat: compat, filters: filters) |> select_page(1)}
    end
  end

  @impl true
  def handle_event("search", %{"query" => query}, socket) when is_binary(query) do
    {:noreply, socket |> assign(:query, String.slice(query, 0, 80)) |> select_page(1)}
  end

  def handle_event("scope", %{"scope" => scope}, socket)
      when scope in ~w(all native partial local catalog) do
    {:noreply, socket |> assign(:scope, scope) |> select_page(1)}
  end

  def handle_event("reset", _, socket) do
    {:noreply, socket |> assign(query: "", scope: "all") |> select_page(1)}
  end

  def handle_event("next", _, socket),
    do: {:noreply, select_page(socket, socket.assigns.page + 1)}

  def handle_event("previous", _, socket),
    do: {:noreply, select_page(socket, socket.assigns.page - 1)}

  def handle_event("read", %{"name" => name}, %{assigns: assigns} = socket)
      when is_binary(name) do
    # The browser can only identify a row. Arguments and supported modes
    # originate on the server, independent of any other event parameters.
    with true <- assigns.available and Source.configd?() and is_nil(assigns.pending),
         %{} = action <- Enum.find(assigns.rows, &(&1.name == name)),
         true <- readable?(action) do
      args = Map.get(@defaults, action.name, [])
      ref = make_ref()

      socket =
        socket
        |> assign(result: nil, pending: %{ref: ref, name: name})
        |> start_async({:read, ref}, fn -> Client.invoke(name, args) end)

      {:noreply, socket}
    else
      _ -> {:noreply, socket}
    end
  end

  def handle_event("clear-result", _, socket), do: {:noreply, clear(socket)}
  def handle_event(_, _, socket), do: {:noreply, socket}

  @impl true
  def handle_async({:read, ref}, reply, %{assigns: %{pending: %{ref: ref, name: name}}} = socket) do
    result = if socket.assigns.available and Source.configd?(), do: result(name, reply)
    {:noreply, assign(socket, pending: nil, result: result)}
  end

  def handle_async({:read, _}, _, socket), do: {:noreply, socket}

  defp readable?(action) do
    action.name != "template.reload" and ActionRegistry.support(action) in [:native, :partial] and
      ActionRegistry.valid?(action)
  end

  defp clear(socket) do
    pending = socket.assigns.pending
    socket = if pending, do: cancel_async(socket, {:read, pending.ref}), else: socket
    assign(socket, pending: nil, result: nil)
  end

  defp result(name, {:ok, {:ok, %{value: value, sampled_at: %DateTime{} = time}}}) do
    case Jason.encode(value, pretty: true) do
      {:ok, json} ->
        %{name: name, time: time, body: preview(json), truncated: byte_size(json) > @result_limit}

      _ ->
        result(name, :failed)
    end
  end

  defp result(name, _),
    do: %{name: name, time: nil, body: "Could not read this action.", truncated: false}

  defp preview(json) when byte_size(json) <= @result_limit, do: json

  defp preview(json) do
    # Keep only the preview in LiveView state. The last UTF-8 code point
    # can straddle the byte limit.
    case :unicode.characters_to_binary(binary_part(json, 0, @result_limit)) do
      {:incomplete, prefix, _} -> :binary.copy(prefix)
      prefix when is_binary(prefix) -> :binary.copy(prefix)
    end
  end

  defp select_page(%{assigns: assigns} = socket, page) do
    query = assigns.query |> String.trim() |> String.downcase()

    matches =
      Enum.filter(assigns.compat.actions, fn action ->
        in_scope?(assigns.scope, action) and
          String.contains?(String.downcase(action.name <> " " <> action.type), query)
      end)

    count = length(matches)
    pages = max(1, div(count + @page_size - 1, @page_size))
    page = page |> max(1) |> min(pages)
    rows = Enum.slice(matches, (page - 1) * @page_size, @page_size)
    assign(clear(socket), page: page, pages: pages, rows: rows, count: count)
  end

  defp in_scope?("all", _), do: true
  defp in_scope?(scope, action), do: scope == to_string(ActionRegistry.support(action))

  defp label(action), do: @labels[ActionRegistry.support(action)]
  defp variant(action), do: @variants[ActionRegistry.support(action)]

  @impl true
  def render(assigns) do
    ~H"""
    <section id="native-panel" class="panel native" aria-labelledby="native-title">
      <div class="native-head">
        <h2 id="native-title">OPNsense snapshot</h2>
        <p>
          Imported
          <time datetime={DateTime.to_iso8601(@compat.imported_at)}>{Calendar.strftime(
            @compat.imported_at,
            "%Y-%m-%d %H:%M:%S UTC"
          )}</time>
          <span>{@compat.config.sections} configuration sections</span>
        </p>
      </div>
      <div class="native-mapping">
        <dl>
          <dt>Hostname</dt>
          <dd><code>{@compat.config.hostname || "—"}</code></dd>
          <dt>Domain</dt>
          <dd><code>{@compat.config.domain || "—"}</code></dd>
        </dl>
        <div>
          <h3>Interface mappings</h3>
          <ul>
            <li :for={link <- @compat.config.interfaces}>
              <code>{link.id}</code>
              <span aria-hidden="true">→</span>
              <code>{link.device || "Unassigned"}</code>
              <span class={link.enabled && "native-enabled"}>{if link.enabled,
                do: "Enabled",
                else: "Disabled"}</span>
            </li>
          </ul>
          <p :if={@compat.config.interfaces == []}>No interfaces configured.</p>
        </div>
      </div>

      <h3>Action definitions</h3>
      <p>
        Read a native diagnostic or try a partial implementation with preset arguments.
        PF diagnostics, service changes and gateway trials require a local operator.
      </p>
      <div class="tools">
        <div class="filters" role="group" aria-label="Action support">
          <button
            :for={{value, label, total} <- @filters}
            phx-click="scope"
            phx-value-scope={value}
            phx-target={@myself}
            aria-pressed={to_string(value == @scope)}
          >
            {label} <span>{total}</span>
          </button>
        </div>
        <form
          id="action-search"
          phx-change="search"
          phx-submit="search"
          phx-target={@myself}
          role="search"
          aria-label="Actions"
        >
          <input
            type="search"
            id="action-query"
            name="query"
            aria-label="Search actions by name or type"
            placeholder="Search by name or type"
            maxlength="80"
            phx-debounce="150"
            value={@query}
          />
        </form>
      </div>
      <.dm_table :if={@rows != []} id="native-actions" data={@rows} hover>
        <:col :let={action} label="Action"><code>{action.name}</code></:col>
        <:col :let={action} label="Type">{action.type}</:col>
        <:col :let={action} label="Parameters">
          {if action.parameterized, do: "Yes", else: "None"}
        </:col>
        <:col :let={action} label="Support">
          <.dm_badge variant={variant(action)} soft pill size="sm">
            {label(action)}
          </.dm_badge>
          <button
            :if={readable?(action)}
            type="button"
            class="native-read"
            aria-label={"Read #{action.name}"}
            phx-click="read"
            phx-value-name={action.name}
            phx-target={@myself}
            disabled={not @available or not is_nil(@pending)}
          >
            Read
          </button>
        </:col>
      </.dm_table>
      <div :if={@compat.actions == []} class="empty">No action definitions imported.</div>
      <div :if={@rows == [] && @compat.actions != []} class="empty">
        No matching actions. <button phx-click="reset" phx-target={@myself}>Clear filters</button>
      </div>
      <div :if={@rows != []} class="panel-foot">
        <span role="status">{@count} {if @count == 1, do: "action", else: "actions"} · Page {@page} of {@pages}</span>
        <div :if={@pages > 1} class="native-pages">
          <button phx-click="previous" phx-target={@myself} disabled={@page == 1}>Previous</button>
          <button phx-click="next" phx-target={@myself} disabled={@page == @pages}>Next</button>
        </div>
      </div>
      <section :if={@pending || @result} id="action-result" class="native-result" aria-live="polite">
        <div class="panel-foot">
          <h3><code>{(@pending || @result).name}</code></h3>
          <div class="native-pages">
            <button type="button" phx-click="clear-result" phx-target={@myself}>Clear result</button>
          </div>
        </div>
        <p :if={@pending} role="status">Reading…</p>
        <%= if @result do %>
          <p :if={@result.time}>
            Sampled {Calendar.strftime(@result.time, "%Y-%m-%d %H:%M:%S UTC")}
            <span :if={@result.truncated}> · Showing the first 8 KiB</span>
          </p>
          <pre :if={@result.time} tabindex="0">{@result.body}</pre>
          <p :if={!@result.time} role="alert">{@result.body}</p>
        <% end %>
      </section>
    </section>
    """
  end
end
