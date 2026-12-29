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
