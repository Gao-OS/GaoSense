defmodule GaoSenseWeb.NativePanel do
  @moduledoc "Read-only view of an imported OPNsense snapshot. Filters belong to each viewer."
  use Phoenix.LiveComponent
  import DuskmoonPhoenix.Component.DataDisplay.Badge, only: [dm_badge: 1]
  import DuskmoonPhoenix.Component.DataDisplay.Table, only: [dm_table: 1]

  alias GaoSense.Configd.{ActionRegistry, Client, ReportGroups}
  alias GaoSenseWeb.{EditClient, Source}
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]

  @streams ~w(system.cpu.stream interface.stream.traffic)
  @samples 5
  @page_size 8
  @result_limit 8192
  @labels [native: "Native", partial: "Partial", local: "Local CLI", catalog: "Catalog only"]
  @variants %{native: "success", partial: "info", local: "warning", catalog: "neutral"}
  @defaults %{
    "firmware.license" => ["pkg"],
    "system.sysctl.values" => ["hw.ncpu,kern.ostype"],
    "interface.wlan.regdomain" => ["country"],
    "system.trust.ext_sources" => ["inventory"],
    "configd.lookup" => ["interface.show.interfaces"],
    "interface.list.arp" => ["json"],
    "interface.list.ndp" => ["json"],
    "configd.actions" => ["json"]
  }

  @impl true
  def mount(socket),
    do:
      {:ok,
       assign(socket,
         query: "",
         topic: "",
         scope: "all",
         page: 1,
         pending: nil,
         result: nil,
         gate: nil
       )}

  @impl true
  def update(
        %{stream: {ref, n, sample}},
        %{assigns: %{pending: %{ref: ref, name: name} = pending}} = socket
      )
      when name in @streams and is_integer(n) and n > 0 and n < @samples do
    socket =
      if socket.assigns.available and Source.configd?() do
        assign(socket,
          pending: Map.put(pending, :sample, n),
          result: result(name, {:ok, {:ok, sample}})
        )
      else
        clear(socket)
      end

    {:ok, socket}
  end

  def update(%{stream: _}, socket), do: {:ok, socket}

  def update(%{compat: compat} = assigns, socket) do
    available = Map.get(assigns, :active, false) and is_nil(assigns[:error]) and Source.configd?()
    socket = assign(socket, available: available, live: available and Source.edits?())
    socket = if available, do: socket, else: clear(socket)

    if socket.assigns[:compat] == compat do
      {:ok, socket}
    else
      topics = compat.actions |> Enum.frequencies_by(&topic/1) |> Enum.sort()

      selected =
        if List.keymember?(topics, socket.assigns.topic, 0), do: socket.assigns.topic, else: ""

      {:ok, socket |> assign(compat: compat, topics: topics, topic: selected) |> select_page(1)}
    end
  end

  @impl true
  def handle_event("search", %{"query" => query} = params, socket) when is_binary(query) do
    selected = Map.get(params, "topic", socket.assigns.topic)

    if selected == "" or List.keymember?(socket.assigns.topics, selected, 0) do
      {:noreply,
       socket |> assign(query: String.slice(query, 0, 80), topic: selected) |> select_page(1)}
    else
      {:noreply, socket}
    end
  end

  def handle_event("scope", %{"scope" => scope}, socket)
      when scope in ~w(all native partial local catalog) do
    {:noreply, socket |> assign(:scope, scope) |> select_page(1)}
  end

  def handle_event("reset", _, socket) do
    {:noreply, socket |> assign(query: "", scope: "all", topic: "") |> select_page(1)}
  end

  def handle_event("next", _, socket),
    do: {:noreply, select_page(socket, socket.assigns.page + 1)}

  def handle_event("previous", _, socket),
    do: {:noreply, select_page(socket, socket.assigns.page - 1)}

  def handle_event("live", %{"name" => name}, %{assigns: a} = socket) when is_binary(name) do
    with true <- a.live and Source.edits?() and is_nil(a.pending),
         %{} = action <- Enum.find(a.rows, &(&1.name == name)),
         true <- readable?(action) and ReportGroups.live?(name) do
      gate = %{name: name, nonce: Base.url_encode64(:crypto.strong_rand_bytes(16))}
      {:noreply, assign(socket, result: nil, gate: gate)}
    else
      _ -> {:noreply, socket}
    end
  end

  def handle_event(
        "approve",
        %{"decision" => "report_live", "nonce" => nonce, "_operator_password" => password},
        %{assigns: %{live: true, pending: nil, gate: %{nonce: nonce, name: name}}} = socket
      ) do
    if Source.edits?() and EditClient.valid_password?(password) do
      ref = make_ref()

      {:noreply,
       socket
       |> assign(gate: nil, pending: %{ref: ref, name: name, live: true})
       |> start_async({:read, ref}, fn -> EditClient.request(password, ["report_live", name]) end)}
    else
      {:noreply, assign(socket, gate: nil, result: result(name, :live_error))}
    end
  end

  def handle_event(event, %{"name" => name}, %{assigns: assigns} = socket)
      when is_binary(name) and
             (event == "read" or
                (event in ["top-hosts", "top-recent"] and name == "interface.show.top")) do
    # The browser can only identify a row. Arguments and supported modes
    # originate on the server, independent of any other event parameters.
    with true <- assigns.available and Source.configd?() and is_nil(assigns.pending),
         %{} = action <- Enum.find(assigns.rows, &(&1.name == name)),
         true <- readable?(action) do
      args =
        case event do
          "top-hosts" -> ["--hosts"]
          "top-recent" -> ["--recent"]
          "read" -> Map.get(@defaults, action.name, [])
        end

      ref = make_ref()

      parent = self()
      target = assigns[:myself]
      pending = %{ref: ref, name: name}

      socket =
        socket
        |> assign(gate: nil, result: nil, pending: pending)
        |> start_async({:read, ref}, fn ->
          if name in @streams do
            {:ok, samples} = Client.stream(name, 1, @samples)

            samples
            |> Stream.with_index(1)
            |> Enum.reduce(nil, fn
              {{:ok, sample} = reply, n}, _ when n < @samples ->
                Phoenix.LiveView.send_update(parent, target, stream: {ref, n, sample})
                reply

              {reply, _}, _ ->
                reply
            end)
          else
            Client.invoke(name, args)
          end
        end)

      {:noreply, socket}
    else
      _ -> {:noreply, socket}
    end
  end

  def handle_event("clear-result", _, socket), do: {:noreply, clear(socket)}
  def handle_event(_, _, socket), do: {:noreply, socket}

  @impl true
  def handle_async({:read, ref}, reply, %{assigns: %{pending: %{ref: ref, name: name}}} = socket) do
    result =
      cond do
        not socket.assigns.available or not Source.configd?() ->
          nil

        socket.assigns.pending[:live] && not Source.edits?() ->
          nil

        socket.assigns.pending[:live] && not match?({:ok, {:ok, %{origin: "live"}}}, reply) ->
          result(name, :live_error)

        true ->
          result(name, reply)
      end

    {:noreply, assign(socket, pending: nil, result: result)}
  end

  def handle_async({:read, _}, _, socket), do: {:noreply, socket}

  defp readable?(action) do
    action.name not in ["template.reload", "template.cleanup"] and
      ActionRegistry.support(action) in [:native, :partial] and
      ActionRegistry.valid?(action)
  end

  defp clear(socket) do
    pending = socket.assigns.pending
    socket = if pending, do: cancel_async(socket, {:read, pending.ref}), else: socket
    assign(socket, gate: nil, pending: nil, result: nil)
  end

  defp result(name, {:ok, {:ok, %{value: value, sampled_at: %DateTime{} = time} = sample}}) do
    case Jason.encode(value, pretty: true) do
      {:ok, json} ->
        %{
          name: name,
          time: time,
          origin: sample[:origin],
          body: preview(json),
          truncated: byte_size(json) > @result_limit
        }

      _ ->
        result(name, :failed)
    end
  end

  defp result(name, :live_error),
    do: %{
      name: name,
      time: nil,
      body: "Live read unavailable. Check approval, enabled report groups and service health.",
      truncated: false
    }

  defp result(name, {:ok, {:error, :unavailable}}) do
    body =
      case ActionRegistry.lookup(name) do
        %{handler: :published} ->
          group = ReportGroups.group(name)

          if ReportGroups.manual?(group) do
            "Report unavailable. Ask the operator to publish a fresh #{group} report for one reviewed input."
          else
            "Report unavailable. Ask the operator to publish a fresh #{ReportGroups.group(name)} report for this import or check the sampler."
          end

        _ when name in ["hostwatch.dump", "hostwatch.dump_full"] ->
          "Discovery unavailable. Check Hostwatch status and the existing read permissions."

        _ when name == "system.sysctl.defaults" ->
          "Configuration inputs unavailable. Re-import the appliance configuration."

        %{handler: :firmware_cache} ->
          "Local firmware cache unavailable. This read cannot refresh it."

        _ ->
          "Could not read this action."
      end

    %{name: name, time: nil, body: body, truncated: false}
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

  defp topic(action), do: hd(String.split(action.name, ".", parts: 2))

  defp hint(action) do
    case ActionRegistry.support(action) do
      :local ->
        local_operation(action)

      :native ->
        case ActionRegistry.lookup(action.name) do
          _ when action.name == "interface.show.top" ->
            "Host rates require an operator traffic report"

          _ when action.name == "firmware.audit" ->
            "Completed audit only"

          _ when action.name in @streams ->
            "5 samples · 1 s intervals"

          %{handler: :published} ->
            group = ReportGroups.group(action.name)
            seconds = ReportGroups.age_limit(group)
            limit = if rem(seconds, 60) == 0, do: "#{div(seconds, 60)} min", else: "#{seconds} s"

            source =
              cond do
                ReportGroups.archive?(group) -> "Offline import"
                ReportGroups.manual?(group) -> "Operator only"
                true -> "Published"
              end

            "#{source} · #{group} · #{limit}"

          _ when action.name in ["hostwatch.dump", "hostwatch.dump_full"] ->
            "Local discovery · Passive neighbors when disabled"

          _ when action.name in ["system.sysctl.defaults", "interface.show.carp"] ->
            "Uses imported settings"

          _ when action.name in ["interface.show.sockets", "interface.dump.sockstat"] ->
            "Visible queues · Endpoints omitted"

          %{handler: :firmware_cache} ->
            "Local firmware cache"

          _ ->
            nil
        end

      _ ->
        nil
    end
  end

  defp local_operation(action) do
    case ActionRegistry.local_scope(action.name) do
      :gateway ->
        if String.starts_with?(action.name, "interface."),
          do: "XML on confirm · 60s",
          else: "Gateway trial · 60s"

      :services ->
        case ActionRegistry.lookup(action.name) do
          %{handler: :ssh_service} -> "Local preview and guarded CLI change"
          _ -> "Service change"
        end

      :transform ->
        "Local transform"

      :keygen ->
        "Private key generation"

      kind when kind in [:network, :maintenance] ->
        if ActionRegistry.trial_gate?(action.name),
          do: "Local preview · Separate watchdog operation",
          else: "Local preview"

      _ ->
        nil
    end
  end

  defp select_page(%{assigns: assigns} = socket, page) do
    query = assigns.query |> String.trim() |> String.downcase()

    actions =
      Enum.filter(assigns.compat.actions, &(assigns.topic == "" or topic(&1) == assigns.topic))

    counts = Enum.frequencies_by(actions, &ActionRegistry.support/1)
    scopes = for {mode, label} <- @labels, do: {to_string(mode), label, Map.get(counts, mode, 0)}
    filters = [{"all", "All", length(actions)} | scopes]

    matches =
      Enum.filter(actions, fn action ->
        in_scope?(assigns.scope, action) and
          String.contains?(String.downcase(action.name <> " " <> action.type), query)
      end)

    count = length(matches)
    pages = max(1, div(count + @page_size - 1, @page_size))
    page = page |> max(1) |> min(pages)
    rows = Enum.slice(matches, (page - 1) * @page_size, @page_size)
    assign(clear(socket), filters: filters, page: page, pages: pages, rows: rows, count: count)
  end

  defp in_scope?("all", _), do: true
  defp in_scope?(scope, action), do: scope == to_string(ActionRegistry.support(action))

  defp streaming?(name), do: name in @streams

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
        Published reports expire after 30 seconds. The policy group stays valid for five minutes.
        A local operator or the optional gateway sampler can refresh them.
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
          <select name="topic" id="action-topic" aria-label="Action topic">
            <option value="" selected={@topic == ""}>All topics</option>
            <option :for={{topic, count} <- @topics} value={topic} selected={@topic == topic}>
              {topic} ({count})
            </option>
          </select>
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
          <small :if={hint(action)} class="operation-hint">
            {hint(action)}
          </small>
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
          <button
            :if={action.name == "interface.show.top" and readable?(action)}
            type="button"
            class="native-read"
            aria-label="Top hosts from the last completed NetFlow interval"
            phx-click="top-hosts"
            phx-value-name={action.name}
            phx-target={@myself}
            disabled={not @available or not is_nil(@pending)}
          >
            Top hosts · 5 min
          </button>
          <button
            :if={action.name == "interface.show.top" and readable?(action)}
            type="button"
            class="native-read"
            aria-label="Read operator-published host rates up to 30 seconds old"
            phx-click="top-recent"
            phx-value-name={action.name}
            phx-target={@myself}
            disabled={not @available or not is_nil(@pending)}
          >
            Host rates · 30 s
          </button>
          <button
            :if={@live and readable?(action) and ReportGroups.live?(action.name)}
            type="button"
            class="native-read"
            aria-label={"Live read #{action.name}"}
            phx-click="live"
            phx-value-name={action.name}
            phx-target={@myself}
            disabled={not is_nil(@pending)}
          >
            Live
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
      <section :if={@live && @gate} id="approve-live-read" class="native-result">
        <h3>Live read · <code>{@gate.name}</code></h3>
        <p>
          Query the gateway now. The operator must enable the {ReportGroups.group(@gate.name)} group. Saved reports stay unchanged.
        </p>
        <.approval gate={@gate} target={@myself} actions={[{"report_live", "Read now"}]} />
        <button type="button" phx-click="clear-result" phx-target={@myself}>Cancel</button>
      </section>
      <section :if={@pending || @result} id="action-result" class="native-result" aria-live="polite">
        <div class="panel-foot">
          <h3><code>{(@pending || @result).name}</code></h3>
          <div class="native-pages">
            <button type="button" phx-click="clear-result" phx-target={@myself}>Clear result</button>
          </div>
        </div>
        <p :if={@pending} role="status">
          <%= if streaming?(@pending.name) do %>
            Streaming · {@pending[:sample] || 0} of 5 samples
          <% else %>
            Reading…
          <% end %>
        </p>
        <%= if @result do %>
          <p :if={@result.time}>
            <span :if={@result[:origin] == "live"}>Live gateway · </span>
            <span :if={@result[:origin] == "sampler"}>Gateway sampler · </span>
            <span :if={@result[:origin] == "operator"}>Operator export · </span>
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
