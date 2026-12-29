defmodule GaoSenseWeb.PolicyFlow do
  @moduledoc """
  Render the portable policy in evaluation order. Interface counts describe
  draft entries, never packet counts or predictions about the stock ruleset.
  """
  use Phoenix.Component

  def by_interface(plan, interfaces) do
    devices = Map.new(interfaces, &{&1.id, &1.device})

    for group <- ~w(rules nat forwards),
        row <- plan[group],
        reduce: %{} do
      acc ->
        key = row["interface"]
        kind = row["action"] || group
        summary = Map.get(acc, key, %{device: devices[key], counts: %{}})
        counts = Map.update(summary.counts, kind, 1, &(&1 + 1))
        Map.put(acc, key, %{summary | counts: counts})
    end
    |> Enum.sort()
  end

  def summary(assigns) do
    assigns = assign(assigns, interfaces: by_interface(assigns.plan, assigns.interfaces))

    ~H"""
    <figure :if={@interfaces != []} class="pf-summary" aria-label="Draft entries by interface">
      <figcaption>Draft by interface</figcaption>
      <div :for={{name, data} <- @interfaces} class="pf-interface">
        <strong>{String.upcase(name)}</strong>
        <code>{data.device || "unavailable"}</code>
        <span class="pf-counts">
          <span
            :for={
              {key, label} <- [
                {"pass", "Pass"},
                {"block", "Block"},
                {"nat", "NAT"},
                {"forwards", "Forward"}
              ]
            }
            :if={data.counts[key]}
            class={"pf-count " <> key}
          >
            {data.counts[key]} {label}
          </span>
        </span>
      </div>
    </figure>
    """
  end

  def order(assigns) do
    ~H"""
    <section :if={@plan["rules"] != []} class="pf-order" aria-label="Filter order">
      <div class="plan-head">
        <strong>Filter order</strong>
        <span>First match wins</span>
      </div>
      <div class="pf-sequence" role="group" aria-label="Jump to a filter rule">
        <button
          :for={{r, i} <- Enum.with_index(@plan["rules"])}
          type="button"
          class={["pf-step", r["action"], @coverage[i] && "covered"]}
          phx-click={Phoenix.LiveView.JS.focus(to: "#pf-rules-#{i}")}
          aria-label={"Go to rule #{i + 1}, #{r["action"]} on #{r["interface"]}#{if @coverage[i], do: ", covered by rule #{@coverage[i].prior + 1}", else: ""}"}
          title={"#{r["source"]} → #{r["destination"]} · #{r["port"]}"}
        >
          {i + 1} · {String.capitalize(r["action"])}
          <svg :if={@coverage[i]} width="15" height="15" viewBox="0 0 16 16" aria-hidden="true">
            <circle cx="8" cy="8" r="7" fill="#8a4d11" />
            <path d="M8 4.5v4m0 2.5v.2" stroke="white" stroke-width="1.7" stroke-linecap="round" />
          </svg>
        </button>
      </div>
      <.conflicts coverage={@coverage} />
    </section>
    """
  end

  def conflicts(assigns) do
    assigns =
      assign(assigns, :conflicting, Enum.count(assigns.coverage, fn {_, v} -> v.conflict end))

    ~H"""
    <div :if={map_size(@coverage) > 0} class="pf-conflicts" role="status">
      <strong>Covered rules</strong>
      <span :if={@conflicting > 0}>{@conflicting} with a different action</span>
      <span :if={map_size(@coverage) > @conflicting}>{map_size(@coverage) - @conflicting} with the same action</span>
    </div>
    """
  end

  def coverage(assigns) do
    ~H"""
    <div class={["pf-issue", @issue.conflict && "conflict"]}>
      <strong>{if @issue.conflict, do: "Action conflict", else: "Redundant rule"}</strong>
      <span>Rule {@issue.prior + 1} already matches this traffic.</span>
      <button
        :if={@issue.conflict and @movable}
        type="button"
        phx-click="promote-rule"
        phx-target={@target}
        phx-value-index={@index}
        phx-value-nonce={@nonce}
      >Move rule {@index + 1} before {@issue.prior + 1}</button>
    </div>
    """
  end

  def entry(assigns) do
    r = assigns.row

    labels =
      for a <- assigns.aliases, a["name"] in [r["source"], r["destination"], r["port"]], do: a

    assigns = assign(assigns, labels: labels)

    ~H"""
    <div class="pf-flow">
      <div class="rule-title">
        <span class="rule-index">{@index + 1}</span>
        <span :if={@row["action"]} class={"rule-action " <> @row["action"]}>{@row["action"]}</span>
        <strong>{String.upcase(@row["interface"])}</strong>
        <span>{if @kind == "nat", do: "Outbound", else: "Inbound"}</span>
        <span>{if @row["family"] == "inet6", do: "IPv6", else: "IPv4"}</span>
        <span :if={@row["protocol"]}>{String.upcase(@row["protocol"])}</span>
      </div>
      <div class="pf-path">
        <div>
          <small>Source</small><code>{@row["source"]}</code>
        </div>
        <svg
          viewBox="0 0 22 16"
          fill="none"
          stroke="currentColor"
          stroke-width="1.6"
          width="22"
          height="16"
          aria-hidden="true"
        >
          <path d="M1 8H20M14 2L20 8L14 14" />
        </svg>
        <div :if={@kind != "forwards"}>
          <small>Destination</small><code>{@row["destination"]}</code>
        </div>
        <div :if={@kind == "forwards"}><small>Listen port</small><code>{@row["port"]}</code></div>
        <div :if={@kind == "rules"}><small>Port</small><code>{@row["port"]}</code></div>
        <div :if={@kind == "nat"}><small>New source</small><code>{@row["target"]}</code></div>
        <div :if={@kind == "forwards"}>
          <small>Forward to</small><code>{@row["target"]}:{@row["target_port"]}</code>
        </div>
      </div>
      <details :if={@labels != []} class="pf-aliases">
        <summary>Show referenced aliases ({length(@labels)})</summary>
        <div :for={a <- @labels}>
          <strong>{a["name"]}</strong> <code>{Enum.join(a["values"], ", ")}</code>
        </div>
      </details>
    </div>
    """
  end
end
