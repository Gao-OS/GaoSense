defmodule GaoSenseWeb.PolicyFlow do
  @moduledoc """
  Render the portable policy in evaluation order. Interface counts describe
  draft entries, never packet counts or predictions about the stock ruleset.
  """
  use Phoenix.Component
  import DuskmoonPhoenix.Component.Action.Button, only: [dm_btn: 1]
  import GaoSenseWeb.OperatorApproval, only: [approval: 1]
  alias GaoSense.AliasCatalog
  alias GaoSenseWeb.{PacketSuite, PolicyDraft, PolicyTrace}
  alias Phoenix.LiveView.JS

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

  @stages %{"forwards" => "Port forward", "rules" => "Inbound filter", "nat" => "Outbound NAT"}
  @results %{
    :redirect => "Redirect",
    :translate => "Translate",
    :unknown => "Uncertain",
    :none => "No match",
    :skipped => "Skipped",
    "pass" => "Pass",
    "block" => "Block"
  }

  def forward_review(assigns) do
    count =
      for %{status: status, listen: {lo, hi}} <- assigns.rows,
          status != "pass",
          reduce: 0 do
        n -> n + hi - lo + 1
      end

    assigns = assign(assigns, :to_review, count)

    ~H"""
    <section id="pf-forward-review" aria-label="Filter checks for port forwards">
      <div class="plan-head">
        <strong>Filters after forwarding</strong>
        <span class={["pf-count", if(@to_review == 0, do: "pass", else: "review")]} role="status">
          {review_count(@to_review)}
        </span>
      </div>
      <p>Each forward needs a filter for the translated address and port.
        Checks cover this draft only.</p>
      <ol>
        <li :for={{row, i} <- Enum.with_index(@rows)}>
          <div class="plan-head">
            <button type="button" phx-click={JS.focus(to: "#pf-forwards-#{row.index}")}>
              Forward {row.index + 1}
            </button>
            <span>{String.upcase(row.interface)} · {String.upcase(row.protocol)}</span>
            <span class={["pf-count", to_string(row.status)]}>{forward_status(row.status)}</span>
          </div>
          <code><span>{span_label(row.listen)} →</span>
          <span>{row.target}:{span_label(row.mapped)}</span></code>
          <div class="plan-head">
            <button
              :if={row.kind}
              type="button"
              phx-click={JS.focus(to: "#pf-#{row.kind}-#{row.prior}")}
            >
              {if row.kind == "rules", do: "Rule", else: "Forward"} {row.prior + 1}
            </button>
            <span :if={row.status == :unmatched}>Parent policy decides</span>
            <button
              :if={@test}
              type="button"
              phx-click={JS.push("packet-forward") |> JS.focus(to: "#pf-trace")}
              phx-target={@target}
              phx-value-index={i}
              phx-value-nonce={@nonce}
            >Test port {elem(row.listen, 0)}</button>
          </div>
          <span :if={row.status == :review}>Check client addresses, source ports or dynamic references before relying on this match.</span>
          <span :if={row.status == :shadowed}>An earlier forward takes this traffic first.</span>
        </li>
      </ol>
    </section>
    """
  end

  defp review_count(0), do: "All match pass rules"
  defp review_count(1), do: "1 port to review"
  defp review_count(n), do: "#{n} ports to review"
  defp forward_status(:shadowed), do: "Shadowed"
  defp forward_status(:unmatched), do: "No filter"
  defp forward_status(:review), do: "Check overlap"
  defp forward_status(status), do: String.capitalize(status)
  defp span_label({lo, lo}), do: to_string(lo)
  defp span_label({lo, hi}), do: "#{lo}–#{hi}"

  def packet(assigns) do
    assigns =
      assign(assigns,
        fields: assigns.trace && assigns.trace.fields,
        stages: @stages,
        results: @results
      )

    ~H"""
    <section id="pf-trace" tabindex="-1" aria-label="Offline draft check">
      <div class="plan-head">
        <button
          type="button"
          aria-expanded={to_string(!is_nil(@trace))}
          aria-controls="packet-body"
          phx-click="packet-toggle"
          phx-target={@target}
          phx-value-nonce={@nonce}
        >
          {if @trace, do: "Close packet test", else: "Test a packet"}
        </button>
        <span>Draft only · No traffic sent</span>
      </div>
      <div id="packet-body" hidden={is_nil(@trace)}>
        <%= if @trace do %>
          <p>Check the rows in this draft using the egress you select.
            Parent rules, routes and existing states can change the outcome.</p>
          <form
            id="packet-input"
            phx-change="packet-change"
            phx-submit="packet-test"
            phx-target={@target}
            autocomplete="off"
          >
            <input type="hidden" name="nonce" value={@nonce} />
            <div class="plan-pair">
              <label :for={{key, title} <- [{"ingress", "Ingress"}, {"egress", "Egress"}]}>
                {title}
                <select name={"packet[#{key}]"}>
                  <option :if={key == "egress"} value="" selected={@fields[key] == ""}>
                    Skip NAT
                  </option>
                  <option :for={nic <- @interfaces} value={nic.id} selected={nic.id == @fields[key]}>
                    {String.upcase(nic.id)} · {nic.device}
                  </option>
                </select>
              </label>
            </div>
            <label>
              Protocol
              <select name="packet[protocol]">
                <option
                  :for={proto <- ~w(tcp udp icmp)}
                  value={proto}
                  selected={@fields["protocol"] == proto}
                >
                  {String.upcase(proto)}
                </option>
              </select>
            </label>
            <div
              :for={
                {key, title, port, example} <- [
                  {"source", "Source", "source_port", "203.0.113.9"},
                  {"destination", "Destination", "port", "198.51.100.1"}
                ]
              }
              class="packet-endpoint"
            >
              <label>
                {title} IP
                <input
                  name={"packet[#{key}]"}
                  value={@fields[key]}
                  placeholder={example}
                  required
                  maxlength="45"
                  spellcheck="false"
                />
              </label>
              <label :if={@fields["protocol"] != "icmp"}>
                {title} port
                <input
                  name={"packet[#{port}]"}
                  value={@fields[port]}
                  inputmode="numeric"
                  required
                  maxlength="5"
                />
              </label>
            </div>
            <p :if={@trace.error} class="plan-error" role="alert">{@trace.error}</p>
            <.dm_btn type="submit" variant="primary">Check packet</.dm_btn>
          </form>
          <ol :if={@trace.steps} id="packet-result" role="status" aria-label="Packet path">
            <li :for={step <- @trace.steps}>
              <div class="plan-head">
                <button
                  :if={is_integer(step.index)}
                  type="button"
                  phx-click={JS.focus(to: "#pf-#{step.group}-#{step.index}")}
                >
                  {@stages[step.group]} {step.index + 1}
                </button>
                <strong :if={is_nil(step.index)}>{@stages[step.group]}</strong>
                <span class={["pf-count", to_string(step.status)]}>{@results[step.status]}</span>
              </div>
              <code>{step.text}</code>
            </li>
          </ol>
          <button
            :if={@trace.steps}
            type="button"
            phx-click="packet-suite"
            phx-value-op="capture"
            phx-value-nonce={@nonce}
            phx-target={@target}
          >Save this path as a test</button>
        <% end %>
      </div>
    </section>
    """
  end

  def suite(assigns) do
    suite = assigns.suite

    assigns =
      assign(assigns,
        count: length(suite.cases),
        passed: suite.results && Enum.count(suite.results, &(&1 == [])),
        stages: @stages
      )

    ~H"""
    <section id="pf-suite" aria-label="Packet regression tests">
      <div class="plan-head">
        <strong>Packet tests · {@count}/{PolicyTrace.limit()}</strong>
        <span
          :if={@suite.results}
          role="status"
          class={["pf-count", if(@passed == @count, do: "pass", else: "block")]}
        >
          {@passed} of {@count} matched
        </span>
        <span :if={@count > 0 and !@suite.results} class="pf-count" role="status">Run again</span>
      </div>
      <p :if={@count == 0}>
        Save a checked packet above or paste tests below. Policy review reruns these tests.
      </p>
      <p :if={@suite.error} class="plan-error" role="alert">{@suite.error}</p>
      <div :if={@count > 0}>
        <p>Draft only · No traffic sent. Policy review requires every test to match.</p>
        <div class="plan-buttons">
          <.dm_btn
            type="button"
            variant="primary"
            phx-click="packet-suite"
            phx-target={@target}
            phx-value-op="run"
            phx-value-nonce={@nonce}
          >
            Run all tests
          </.dm_btn>
          <button type="button" data-copy="packet-tests-json">Copy tests</button>
        </div>
        <ol aria-label="Saved packet tests">
          <li :for={{packet, index} <- Enum.with_index(@suite.cases)}>
            <% issues = @suite.results && Enum.at(@suite.results, index) %>
            <div class="plan-head">
              <strong>{index + 1} · {String.upcase(packet["protocol"])} · {String.upcase(
                packet["ingress"]
              )}{if packet["egress"] != "", do: " → " <> String.upcase(packet["egress"])}</strong>
              <span :if={issues} class={["pf-count", if(issues == [], do: "pass", else: "block")]}>
                {if issues == [], do: "Matched", else: "Check path"}
              </span>
              <button
                type="button"
                phx-click="packet-suite"
                phx-target={@target}
                phx-value-op="remove"
                phx-value-nonce={@nonce}
                phx-value-index={index}
                aria-label={"Remove packet test #{index+1}"}
              >Remove</button>
            </div>
            <code>{endpoint(packet["source"], packet["source_port"])} → {endpoint(
              packet["destination"],
              packet["port"]
            )}</code>
            <div>Expect {Enum.join(expectations(packet["expect"]), " · ")}</div>
            <div :for={issue <- issues || []} class="plan-error">
              <button
                :if={is_integer(issue.step.index)}
                type="button"
                phx-click={JS.focus(to: "#pf-#{issue.step.group}-#{issue.step.index}")}
              >
                {@stages[issue.step.group]} {issue.step.index + 1}
              </button>
              <strong :if={is_nil(issue.step.index)}>{@stages[issue.step.group]}</strong>
              <div>
                {if issue.expected, do: "Expected #{label(issue.expected)} · "}Got {label(
                  issue.actual
                )}
              </div>
              <div>{issue.step.text}</div>
            </div>
          </li>
        </ol>
      </div>
      <div :if={@durable} class="plan-import" id="gateway-packet-tests">
        <strong>Gateway packet tests</strong>
        <p>Save tests separately to check future trials across sessions and reboots.
          The watchdog rechecks them before applying and confirming a policy.</p>
        <%= if @gate.packets do %>
          <% saved = @gate.packets["cases"] %>
          <p>{length(saved)} saved · Revision {@gate.packets["revision"]}</p>
          <p :if={saved == @suite.cases}>Your tests match the saved set.</p>
          <%= if saved != @suite.cases do %>
            <details :if={saved != []}>
              <summary>Inspect saved tests</summary>
              <pre>{Jason.encode!(saved, pretty: true)}</pre>
            </details>
            <button
              :if={saved != []}
              type="button"
              phx-click="load-gateway-tests"
              phx-value-nonce={@nonce}
              phx-target={@target}
            >Replace session tests and run</button>
            <.approval
              gate={@gate}
              prefix="packets-"
              target={@target}
              actions={[
                {"packet_save", if(@count == 0, do: "Clear gateway tests", else: "Save to gateway")}
              ]}
            >
              <fieldset class="policy-history">
                <label>
                  <input type="checkbox" name="replace_saved" value="yes" required />
                  {if @count == 0,
                    do: "Remove all saved tests from this gateway.",
                    else:
                      "Replace all saved tests with these #{@count} cases, including their IP addresses."}
                </label>
              </fieldset>
            </.approval>
          <% end %>
          <button type="button" phx-click="reset" phx-target={@target}>Close comparison</button>
        <% else %>
          <.approval
            gate={@gate}
            prefix="packets-"
            target={@target}
            actions={[{"packet_read", "Compare gateway tests"}]}
          />
        <% end %>
      </div>
      <details class="plan-import">
        <summary>{if @count > 0, do: "View or replace tests", else: "Paste packet tests"}</summary>
        <pre :if={@count > 0} id="packet-tests-json">{Jason.encode!(@suite.cases, pretty: true)}</pre>
        <form
          id="packet-suite-source"
          phx-submit="packet-suite"
          phx-target={@target}
          autocomplete="off"
        >
          <input type="hidden" name="nonce" value={@nonce} />
          <input type="hidden" name="op" value="load" />
          <label>
            Packet tests JSON · Up to 16 KiB <textarea
              name="json"
              rows="5"
              spellcheck="false"
              required
              maxlength={PacketSuite.max_bytes()}
              placeholder={
                ~s([{"ingress":"lan","egress":"","protocol":"icmp","source":"192.0.2.5","destination":"192.0.2.1","expect":{"filter":"block"}}])
              }
            ></textarea>
          </label>
          <button type="submit">{if @count > 0,
            do: "Replace and run all tests",
            else: "Load and run tests"}</button>
        </form>
      </details>
    </section>
    """
  end

  defp endpoint(ip, nil), do: ip

  defp endpoint(ip, port),
    do: if(String.contains?(ip, ":"), do: "[#{ip}]:#{port}", else: "#{ip}:#{port}")

  defp expectations(expect) do
    for stage <- ~w(forward filter nat),
        value = expect[stage],
        do: "#{if stage == "nat", do: "NAT", else: stage} #{label(value)}"
  end

  defp label(%{"target" => target, "port" => port}), do: "#{target}:#{port}"
  defp label(%{"target" => target, "port_mode" => mode}), do: "#{target} (#{mode})"
  defp label("none"), do: "no match"
  defp label(other), do: other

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
          phx-click={JS.focus(to: "#pf-rules-#{i}")}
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

  def translations(assigns) do
    ~H"""
    <section
      :for={{kind, title} <- [{"nat", "Outbound NAT"}, {"forwards", "Port forwards"}]}
      :if={@plan[kind] != []}
      class="pf-order"
      aria-label={title <> " order"}
    >
      <div class="plan-head">
        <strong>{title}</strong>
        <span>Match order</span>
      </div>
      <div class="pf-sequence">
        <%= for {row, i} <- Enum.with_index(@plan[kind]) do %>
          <button
            :if={@jump}
            type="button"
            class={["pf-step", "pf-count", kind, @coverage[kind][i] && "covered"]}
            phx-click={JS.focus(to: "#pf-#{kind}-#{i}")}
            aria-label={"Go to #{title} #{i + 1}#{if @coverage[kind][i], do: ", covered", else: ""}"}
          >
            {i + 1} · {destination(row, @plan["aliases"])}
          </button>
          <span :if={!@jump} class={["pf-count", kind]}>
            {i + 1} · {destination(row, @plan["aliases"])}
          </span>
        <% end %>
      </div>
      <div :if={map_size(@coverage[kind]) > 0} class="pf-conflicts" role="status">
        <strong>Covered translations</strong>
        <span :for={{i, issue} <- Enum.sort(@coverage[kind])}>
          {i + 1} by {issue.prior + 1} · {if issue.conflict,
            do: "different target",
            else: "same target"}
        </span>
      </div>
    </section>
    """
  end

  defp destination(row, aliases) do
    target = scalar(row["target"], aliases)

    if row["target_port"] do
      listen = scalar(row["port"], aliases) |> port_label()
      mapped = scalar(row["target_port"], aliases) |> port_label()
      "#{listen} → #{target}:#{mapped}"
    else
      "#{String.upcase(row["interface"])} → #{target}"
    end
  end

  defp port_label(value), do: String.replace(value, ":", "–")

  defp scalar(value, aliases) do
    case Enum.find(aliases, &(&1["name"] == value)) do
      %{"values" => [resolved]} -> resolved
      _ -> value
    end
  end

  def library(assigns) do
    data = assigns.gate.library
    rows = if data, do: data["aliases"], else: []

    assigns =
      assign(assigns,
        rows: rows,
        changes: if(data, do: AliasCatalog.changes(assigns.plan, rows), else: []),
        compatible: data && match?({:ok, _}, AliasCatalog.replace(assigns.plan, rows))
      )

    ~H"""
    <section class="plan-import" id="alias-library">
      <strong>Alias library</strong>
      <p>
        Keep aliases across sessions, even before adding a rule. Saving leaves the running firewall unchanged.
      </p>
      <%= if @gate.library do %>
        <p>{length(@rows)} saved · Revision {@gate.library["revision"]}</p>
        <p :if={@changes == []}>This draft matches the library.</p>
        <div :if={@changes != []} class="pf-impact" aria-label="Alias differences">
          <div :for={change <- @changes}>
            <strong>{change.name}</strong>
            <div>Saved · <code>{describe(change.saved)}</code></div>
            <div>Draft · <code>{describe(change.draft)}</code></div>
            <div :for={u <- change.usages}>{usage(u)}</div>
          </div>
        </div>
        <div :if={@changes != []}>
          <div class="plan-buttons">
            <button
              :if={@compatible}
              type="button"
              phx-click="replace-aliases"
              phx-target={@target}
              phx-value-nonce={@gate.nonce}
            >Replace draft aliases with saved set</button>
          </div>
          <p :if={!@compatible}>
            Resolve missing or incompatible draft references before importing the saved set.
          </p>
          <.approval gate={@gate} target={@target} actions={[{"alias_save", "Save draft aliases"}]}>
            <fieldset class="policy-history">
              <label>
                <input type="checkbox" name="replace_saved" value="yes" required />
                Replace all saved aliases, removing any absent from this draft.
              </label>
            </fieldset>
          </.approval>
        </div>
        <div class="plan-buttons">
          <button type="button" phx-click="reset" phx-target={@target}>Close comparison</button>
        </div>
      <% else %>
        <.approval gate={@gate} target={@target} actions={[{"alias_read", "Compare saved aliases"}]} />
      <% end %>
    </section>
    """
  end

  defp describe(nil), do: "Absent"
  defp describe(row), do: row["type"] <> " · " <> Enum.join(row["values"], ", ")

  def alias_row(assigns) do
    name = assigns.row["name"]
    assigns = assign(assigns, usages: PolicyDraft.usages(assigns.plan, name))

    ~H"""
    <div class="rule-title">
      <span class="rule-index">{@index + 1}</span>
      <strong>{@row["name"]}</strong> <span>{@row["type"]}</span>
      <code>{Enum.join(@row["values"], ", ")}</code>
      <small class="rule-refs">References · {Enum.sum(for u <- @usages, do: length(u.fields))}</small>
    </div>
    <details :if={@usages != []} class="pf-aliases pf-usages">
      <summary>
        Used in {length(@usages)} {if length(@usages) == 1, do: "entry", else: "entries"}
      </summary>
      <button
        :for={u <- @usages}
        type="button"
        phx-click={JS.focus(to: "#pf-#{u.kind}-#{u.index}")}
      >{usage(u)} →</button>
    </details>
    """
  end

  def alias_impact(assigns) do
    original = Enum.at(assigns.plan["aliases"], assigns.index)
    usages = PolicyDraft.usages(assigns.plan, original["name"])
    assigns = assign(assigns, original: original, usages: usages)

    ~H"""
    <aside :if={@usages != []} class="pf-impact">
      <strong>Editing {@original["name"]} affects these draft entries</strong>
      <div :for={u <- @usages}>{usage(u)}</div>
      <p>Saving updates all references together. Changes that invalidate an entry are rejected.</p>
    </aside>
    """
  end

  defp usage(u) do
    title = %{"rules" => "Rule", "nat" => "NAT", "forwards" => "Forward"}[u.kind]
    fields = Enum.map_join(u.fields, ", ", &String.replace(&1, "_", " "))
    "#{title} #{u.index + 1} · #{String.upcase(u.interface)} · #{fields}"
  end

  def coverage(assigns) do
    label = %{"rules" => "rule", "nat" => "NAT", "forwards" => "forward"}[assigns.kind]

    heading =
      case {assigns.kind, assigns.issue.conflict} do
        {"rules", true} -> "Action conflict"
        {"rules", false} -> "Redundant rule"
        {_, true} -> "Translation conflict"
        {_, false} -> "Redundant translation"
      end

    assigns = assign(assigns, label: label, heading: heading)

    ~H"""
    <div class={["pf-issue", @issue.conflict && "conflict"]}>
      <strong>{@heading}</strong>
      <span>{if @label == "NAT", do: @label, else: String.capitalize(@label)} {@issue.prior + 1} already matches this traffic.</span>
      <button
        :if={@issue.conflict and @movable}
        type="button"
        phx-click="promote-rule"
        phx-target={@target}
        phx-value-index={@index}
        phx-value-kind={@kind}
        phx-value-nonce={@nonce}
      >Move {@label} {@index + 1} before {@issue.prior + 1}</button>
    </div>
    """
  end

  def entry(assigns) do
    r = assigns.row

    labels =
      for a <- assigns.aliases,
          a["name"] in [
            r["source"],
            r["source_port"],
            r["destination"],
            r["port"],
            r["target"],
            r["target_port"]
          ],
          do: a

    translated =
      assigns.kind != "rules" and
        Enum.any?(labels, &(&1["name"] in [r["port"], r["target"], r["target_port"]]))

    assigns = assign(assigns, labels: labels, translated: translated)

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
          <small :if={@row["source_port"]}>Port <code>{@row["source_port"]}</code></small>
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
          <small :if={@kind == "nat" and @row["port"] != nil}>Port <code>{@row["port"]}</code></small>
        </div>
        <div :if={@kind == "forwards"}><small>Listen port</small><code>{@row["port"]}</code></div>
        <div :if={@kind == "rules"}><small>Port</small><code>{@row["port"]}</code></div>
        <div :if={@kind == "nat"}>
          <small>New source</small><code>{@row["target"]}</code>
          <small>{if @row["port_mode"] == "static",
            do: "Preserve original port",
            else: "Automatic port"}</small>
        </div>
        <div :if={@kind == "forwards"}>
          <small>Forward to</small><code>{@row["target"]}:{port_label(@row["target_port"])}</code>
        </div>
      </div>
      <small :if={@translated} class="pf-resolved">Resolved ·
      <code>{destination(@row, @aliases)}</code></small>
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
