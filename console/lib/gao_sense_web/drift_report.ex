defmodule GaoSenseWeb.DriftReport do
  @moduledoc """
  A private projection of one watchdog sample. Reads use one explicit
  approval each. No drift data or credentials are shared by the poller.
  """
  use Phoenix.Component
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]

  @kinds ~w(interface vlan route bridge lagg vip firewall service config)
  @states ~w(ok drift unknown)
  @status @states ++ ~w(pending checking)
  @filters [{"all", "All"}, {"drift", "Changed"}, {"unknown", "Unknown"}, {"ok", "Matched"}]

  def decode(
        %{
          "status" => status,
          "checked_at" => at,
          "revision" => revision,
          "items" => rows,
          "truncated" => truncated
        } = report
      )
      when map_size(report) == 5 and status in @status and is_integer(at) and
             at in 0..253_402_300_799 and is_integer(revision) and
             revision in 0..9_223_372_036_854_775_807 and
             is_list(rows) and length(rows) <= 128 and is_boolean(truncated) do
    if Enum.all?(rows, &item?/1) and coherent?(rows, status),
      do: {:ok, report},
      else: {:error, :unknown}
  end

  def decode(_), do: {:error, :unknown}

  # Never present an empty or contradictory response as a successful check.
  defp coherent?([], status), do: status in ~w(pending checking unknown)

  defp coherent?(rows, status) do
    states = Enum.map(rows, & &1["state"])
    status == Enum.find(~w(drift unknown ok), &(&1 in states))
  end

  defp item?(
         %{
           "kind" => kind,
           "state" => state,
           "target" => target,
           "expected" => expected,
           "actual" => actual
         } = row
       )
       when map_size(row) == 5 and kind in @kinds and state in @states and
              is_binary(target) and byte_size(target) in 1..64 and
              is_binary(expected) and byte_size(expected) <= 128 and
              is_binary(actual) and byte_size(actual) <= 128 do
    Enum.all?([target, expected, actual], &Regex.match?(~r/\A[ -~]*\z/, &1)) and
      case state do
        "ok" -> expected == actual
        "drift" -> expected != actual
        "unknown" -> true
      end
  end

  defp item?(_), do: false

  def sample do
    items =
      for {kind, target, state, expected, actual} <- [
            {"vlan", "vlan0.37", "drift", "igb0 tag 37 802.1q pcp 0", "Absent"},
            {"route", "203.0.113.0/24", "drift", "192.0.2.2 via igb0", "192.0.2.3 via igb0"},
            {"service", "unbound", "unknown", "", "Unavailable"},
            {"interface", "igb0", "ok", "192.0.2.1/24", "192.0.2.1/24"},
            {"interface", "igb1", "ok", "198.51.100.1/24", "198.51.100.1/24"},
            {"firewall", "gaosense", "ok", "Confirmed anchor", "Confirmed anchor"}
          ] do
        %{
          "kind" => kind,
          "target" => target,
          "state" => state,
          "expected" => expected,
          "actual" => actual
        }
      end

    %{
      "status" => "drift",
      "revision" => 0,
      "checked_at" => 0,
      "items" => items,
      "truncated" => false
    }
  end

  def panel(assigns) do
    rows = if assigns.report, do: assigns.report["items"], else: []

    assigns =
      assign(assigns,
        filters: @filters,
        counts: Map.put(Enum.frequencies_by(rows, & &1["state"]), "all", length(rows)),
        visible: Enum.filter(rows, &(assigns.filter == "all" or &1["state"] == assigns.filter))
      )

    ~H"""
    <section id="drift-panel" class="panel drift-panel">
      <div class="plan-head">
        <h2>Configuration drift</h2>
        <span :if={@report} class={"drift-state " <> @report["status"]} role="status">
          {title(@report["status"])}
        </span>
      </div>
      <p :if={@live}>
        The watchdog compares saved settings with runtime state every 30 seconds.
        Read the snapshot again after a fresh check. The report never changes gateway settings.
      </p>
      <p :if={!@live}>
        Sample comparison of saved settings and runtime state. No gateway is connected.
      </p>
      <.approval
        :if={@live and is_nil(@gate.working)}
        gate={@gate}
        target={@target}
        actions={[{"drift", "Read snapshot"}, {"drift_refresh", "Request check"}]}
      />
      <%= if @report do %>
        <div class="drift-toolbar">
          <div class="plan-kinds" role="group" aria-label="Filter checks">
            <button
              :for={{key, label} <- @filters}
              type="button"
              phx-click="drift-filter"
              phx-target={@target}
              phx-value-filter={key}
              aria-pressed={to_string(@filter == key)}
            >
              {label} <b>{Map.get(@counts, key, 0)}</b>
            </button>
          </div>
          <small>Revision {@report["revision"]} · {time(@report["checked_at"], @live)}</small>
        </div>
        <p :if={@report["status"] == "pending"} class="plan-error">
          Checks pause during a trial. Read a new snapshot after it ends.
        </p>
        <p :if={@report["status"] == "checking"} role="status">
          Check in progress. Read the snapshot again in a few seconds.
        </p>
        <p :if={@report["truncated"]} class="plan-error">
          Partial report. Counts reflect the displayed checks only.
        </p>
        <p :if={@visible == [] and @report["status"] not in ["pending", "checking"]}>
          No checks in this view.
        </p>
        <div :if={@visible != []} class="drift-rows">
          <div class="drift-row drift-cols" aria-hidden="true">
            <span>Resource</span><span>Expected</span><span>Observed</span><span>Result</span>
          </div>
          <div :for={row <- @visible} class="drift-row">
            <div><small>{kind(row["kind"])}</small><code>{row["target"]}</code></div>
            <div>
              <small>Expected</small><code>{if row["expected"] == "", do: "—", else: row["expected"]}</code>
            </div>
            <div>
              <small>Observed</small><code>{if row["actual"] == "", do: "—", else: row["actual"]}</code>
            </div>
            <span class={"drift-state " <> row["state"]}>{state(row["state"])}</span>
          </div>
        </div>
      <% end %>
    </section>
    """
  end

  defp kind(kind) when kind in ~w(vlan lagg vip), do: String.upcase(kind)
  defp kind(kind), do: String.capitalize(kind)
  defp time(_, false), do: "Sample"
  defp time(0, _), do: "Awaiting first check"
  defp time(at, _), do: Calendar.strftime(DateTime.from_unix!(at), "%Y-%m-%d %H:%M:%S UTC")
  defp title("drift"), do: "Differences detected"
  defp title("unknown"), do: "Incomplete check"
  defp title("ok"), do: "Checks matched"
  defp title("checking"), do: "Checking"
  defp title("pending"), do: "Paused"
  defp state("ok"), do: "Matched"
  defp state("drift"), do: "Changed"
  defp state("unknown"), do: "Unknown"
end
