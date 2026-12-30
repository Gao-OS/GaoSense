defmodule GaoSenseWeb.DriftReport do
  @moduledoc """
  A private projection of one watchdog sample. Reads use one explicit
  approval each. No drift data or credentials are shared by the poller.
  """
  use Phoenix.Component
  alias GaoSenseWeb.NetworkIPv6
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]

  @kinds ~w(interface interface6 vlan route route6 bridge lagg loopback vip firewall service config)
  @repairs ~w(vlan vip route bridge lagg loopback interface6 route6)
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

  # The selected identity must be unambiguous in the last approved snapshot.
  def repair(%{"items" => rows, "status" => "drift", "truncated" => false}, kind, target)
      when kind in @repairs do
    case Enum.filter(rows, &(&1["kind"] == kind and &1["target"] == target)) do
      [%{"state" => "drift", "actual" => "Absent", "expected" => value} = row] when value != "" ->
        if restorable?(kind, target, value), do: row

      _ ->
        nil
    end
  end

  def repair(_, _, _), do: nil

  defp restorable?("loopback", device, expected),
    do: expected == "Unassigned loopback" and Regex.match?(~r/\Alo[1-9][0-9]{0,2}\z/, device)

  defp restorable?("interface6", device, cidr) do
    GaoSenseWeb.NetworkPlan.physical?(device) and NetworkIPv6.static?(cidr)
  end

  defp restorable?("route6", target, expected) do
    with true <- NetworkIPv6.destination?(target),
         [hop, device] <- String.split(expected, " via "),
         true <- Regex.match?(~r/\A[a-z][a-z0-9.]{1,14}\z/, device),
         true <- NetworkIPv6.static?(hop <> "/64") do
      Range.disjoint?(NetworkIPv6.range(target), NetworkIPv6.range(hop <> "/128"))
    else
      _ -> false
    end
  end

  defp restorable?(_, _, _), do: true

  def plan(
        ["repair_plan", revision, kind, target],
        %{
          "revision" => rev,
          "kind" => kind,
          "target" => target,
          "actual" => "Absent",
          "expected" => expected,
          "sha256" => sha
        } = data
      )
      when map_size(data) == 6 and kind in @repairs and is_integer(rev) and rev >= 0 and
             is_binary(sha) do
    row = data |> Map.drop(~w(revision sha256)) |> Map.put("state", "drift")

    if Integer.to_string(rev) == revision and item?(row) and expected != "" and
         restorable?(kind, target, expected) and
         Regex.match?(~r/\A[0-9a-f]{64}\z/, sha),
       do: {:ok, data},
       else: {:error, :unknown}
  end

  def plan(_, _), do: {:error, :unknown}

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
      <%= if @gate.repair do %>
        <div id="repair-review">
          <h3>
            Restore missing {kind(@gate.repair["kind"])} · <code>{@gate.repair["target"]}</code>
          </h3>
          <p>Saved at revision {@report["revision"]} · <code>{@gate.repair["expected"]}</code></p>
          <p>Observed · Absent · {time(@report["checked_at"], true)}</p>
          <p :if={@gate.repair["kind"] in ~w(bridge lagg)}>
            The trial recreates the link in the down state. Check member ports and their order before confirming.
          </p>
          <p :if={@gate.repair["kind"] == "loopback"}>
            The trial creates one unnumbered loopback. Leave it down and unassigned until confirmation.
          </p>
          <p :if={@gate.repair["kind"] == "interface6"}>
            Check the saved IPv6 address and /64 on this physical port. Verify address readiness before confirming.
          </p>
          <p :if={@gate.repair["kind"] == "route6"}>
            Verify the IPv6 destination, next hop and outgoing interface before confirming.
          </p>
          <%= if @gate.digest do %>
            <p>The watchdog verified the plan. A trial changes runtime state for up to 60 seconds.
              Keep a separate recovery console open and check connectivity before confirming.</p>
            <p>SHA-256 · <code>{@gate.digest}</code></p>
          <% else %>
            <p>Check this resource against the current configuration and runtime state.
              Planning makes no changes.</p>
          <% end %>
          <.approval
            :if={!@gate.working}
            gate={@gate}
            target={@target}
            actions={
              if @gate.digest,
                do: [{"repair_trial", "Start 60s trial"}],
                else: [{"repair_plan", "Check repair plan"}]
            }
          />
          <button
            type="button"
            class="repair-select"
            phx-click="repair-discard"
            phx-target={@target}
            disabled={!!@gate.working}
          >
            Back to snapshot
          </button>
        </div>
      <% else %>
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
              <div>
                <small>{kind(row["kind"])}</small><code>{row["target"]}</code>
                <button
                  :if={@live && !@gate.working && repair(@report, row["kind"], row["target"])}
                  type="button"
                  class="repair-select"
                  phx-click="repair-select"
                  phx-target={@target}
                  phx-value-kind={row["kind"]}
                  phx-value-target={row["target"]}
                  phx-value-nonce={@gate.nonce}
                  aria-label={"Review repair for " <> row["target"]}
                >Review repair →</button>
              </div>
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
      <% end %>
    </section>
    """
  end

  defp kind("interface6"), do: "IPv6 interface"
  defp kind("route6"), do: "IPv6 route"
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
