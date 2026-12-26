defmodule GaoSenseWeb.NativePanel do
  @moduledoc "Read-only view of an imported OPNsense snapshot. Filters belong to each viewer."
  use Phoenix.LiveComponent
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Table, only: [dm_table: 1]

  @page_size 8

  @impl true
  def mount(socket), do: {:ok, assign(socket, query: "", scope: "all", page: 1)}

  @impl true
  def update(%{compat: compat}, socket) do
    if socket.assigns[:compat] == compat do
      {:ok, socket}
    else
      total = length(compat.actions)
      native = Enum.count(compat.actions, & &1.native)

      filters = [
        {"all", "All", total},
        {"native", "Native", native},
        {"catalog", "Catalog only", total - native}
      ]

      {:ok, socket |> assign(compat: compat, filters: filters) |> select_page(1)}
    end
  end

  @impl true
  def handle_event("search", %{"query" => query}, socket) when is_binary(query) do
    {:noreply, socket |> assign(:query, String.slice(query, 0, 80)) |> select_page(1)}
  end

  def handle_event("scope", %{"scope" => scope}, socket) when scope in ~w(all native catalog) do
    {:noreply, socket |> assign(:scope, scope) |> select_page(1)}
  end

  def handle_event("reset", _, socket) do
    {:noreply, socket |> assign(query: "", scope: "all") |> select_page(1)}
  end

  def handle_event("next", _, socket),
    do: {:noreply, select_page(socket, socket.assigns.page + 1)}

  def handle_event("previous", _, socket),
    do: {:noreply, select_page(socket, socket.assigns.page - 1)}

  def handle_event(_, _, socket), do: {:noreply, socket}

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
    assign(socket, page: page, pages: pages, rows: rows, count: count)
  end

  defp in_scope?("all", _), do: true
  defp in_scope?("native", action), do: action.native
  defp in_scope?("catalog", action), do: not action.native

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
        GaoSense implements native actions in Elixir. The remaining definitions are for reference only.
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
          <.dm_badge variant={if action.native, do: "success", else: "neutral"} soft pill size="sm">
            {if action.native, do: "Native", else: "Catalog only"}
          </.dm_badge>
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
    </section>
    """
  end
end
