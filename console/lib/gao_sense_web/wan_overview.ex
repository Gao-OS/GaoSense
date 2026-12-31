defmodule GaoSenseWeb.WanOverview do
  @moduledoc """
  Validate the watchdog's public WAN projection before it enters the LiveView.
  The digest stays in this session and binds one review to the gateway state.
  """
  alias GaoSenseWeb.NetworkIPv6

  @derive {Inspect, only: [:status, :controls, :services]}
  defstruct [
    :status,
    :checked_at,
    :renew_at,
    :upstream,
    :routing,
    :expires,
    :services,
    :controls,
    :lans,
    :deprecated,
    :digest,
    :deadline,
    :ref
  ]

  @ttl 60_000
  @unix 0..253_402_300_799

  def decode(
        args,
        %{
          "status" => status,
          "checked_at" => checked,
          "renew_at" => renewal,
          "expires" => expiry,
          "services" => services,
          "controls" => controls,
          "lans" => current,
          "deprecated" => old,
          "sha256" => digest
        } = data
      )
      when map_size(data) in 9..11 and is_boolean(services) and is_boolean(controls) and
             (is_nil(checked) or checked in @unix) and is_list(current) and length(current) <= 4 and
             is_list(old) and length(old) <= 4 do
    true = valid_response?(args, status) and digest?(digest)
    upstream = data["upstream"]
    true = map_size(Map.drop(data, ["upstream", "routing"])) == 9

    true =
      not Map.has_key?(data, "upstream") or (status == "bound" and upstream in ~w(primary backup))

    routing = if Map.has_key?(data, "routing"), do: routing(data["routing"])
    lans = Enum.map(current, &row/1)
    deprecated = Enum.map(old, &row/1)

    if status == "bound" do
      true = checked in @unix and renewal in @unix and expiry in @unix and renewal < expiry
      true = lans != [] and Enum.all?(lans, &(&1.kernel_expires <= expiry))
      true = Enum.all?(deprecated, fn d -> Enum.any?(lans, &(&1.device == d.device)) end)
      true = Enum.uniq_by(lans, & &1.device) == lans
      true = Enum.uniq_by(deprecated, & &1.device) == deprecated
      true = Enum.uniq_by(lans ++ deprecated, & &1.address) == lans ++ deprecated
    else
      true = is_nil(renewal) and is_nil(expiry) and lans == [] and deprecated == []
    end

    {:ok,
     %__MODULE__{
       status: status,
       checked_at: checked,
       renew_at: renewal,
       upstream: upstream,
       routing: routing,
       expires: expiry,
       services: services,
       controls: controls,
       lans: lans,
       deprecated: deprecated,
       digest: digest,
       deadline: System.monotonic_time(:millisecond) + @ttl,
       ref: make_ref()
     }}
  rescue
    _ -> {:error, :unknown}
  end

  def decode(_, _), do: {:error, :unknown}

  defp routing(%{"status" => "error", "checked_at" => t} = data)
       when map_size(data) == 2 and t in @unix,
       do: %{status: "error", checked_at: t}

  defp routing(%{"status" => sel, "checked_at" => t, "primary" => a, "backup" => b} = data)
       when map_size(data) == 4 and t in @unix and sel in ~w(primary backup blocked) and
              a in ~w(up down unknown degraded) and b in ~w(up down unknown degraded),
       do: %{status: sel, checked_at: t, primary: a, backup: b}

  # Group, rule and link numbers refer to positions in the reviewed
  # grant. Never display raw identifiers, socket paths or PF input.
  defp routing(
         %{"status" => status, "checked_at" => t, "links" => links, "groups" => groups} = data
       )
       when map_size(data) == 4 and t in @unix and length(links) in 2..4 and
              length(groups) in 1..8 do
    true = Enum.all?(links, &(&1 in ~w(up down unknown degraded)))
    rows = Enum.map(groups, &group(&1, length(links)))
    rules = Enum.flat_map(rows, & &1.rules)
    true = length(rules) <= 16 and Enum.sort(rules) === Enum.to_list(1..length(rules))

    expected =
      cond do
        Enum.all?(rows, &(&1.active == [])) -> "blocked"
        Enum.any?(rows, &(&1.active == [])) -> "partial"
        true -> "ready"
      end

    true = status == expected
    %{status: status, checked_at: t, links: links, groups: rows}
  end

  defp group(%{"rules" => rules, "active" => pool} = data, n)
       when map_size(data) == 2 and length(rules) in 1..16 and length(pool) <= n do
    true = Enum.sort(rules) == rules

    active =
      Enum.map(pool, fn %{"link" => i, "tier" => t, "weight" => w} = m ->
        true = map_size(m) == 3 and i in 1..n and t in 1..4 and w in 1..8
        %{link: i, tier: t, weight: w}
      end)

    true = Enum.uniq_by(active, & &1.link) == active
    true = length(Enum.uniq_by(active, & &1.tier)) <= 1
    true = Enum.sum_by(active, & &1.weight) <= 16
    %{active: active, rules: rules}
  end

  defp valid_response?(["wan_overview"], status),
    do: status in ~w(pending disabled paused withdrawn bound error)

  defp valid_response?(["wan_apply", "drain", sha], "paused"), do: digest?(sha)

  defp valid_response?(["wan_apply", "refresh", sha], status)
       when status in ~w(bound withdrawn disabled),
       do: digest?(sha)

  defp valid_response?(_, _), do: false
  defp digest?(value), do: is_binary(value) and Regex.match?(~r/\A[0-9a-f]{64}\z/, value)

  defp row(
         %{
           "device" => dev,
           "address" => ip,
           "preferred_until" => preferred,
           "kernel_expires" => expiry
         } = row
       )
       when map_size(row) == 4 and preferred in @unix and expiry in @unix and preferred <= expiry do
    true = Regex.match?(~r/\A[a-z][a-z0-9]{0,14}\z/, dev)
    true = NetworkIPv6.static?(ip) and String.ends_with?(ip, "::1/64")
    %{device: dev, address: ip, preferred_until: preferred, kernel_expires: expiry}
  end

  def remaining(report), do: max(0, report.deadline - System.monotonic_time(:millisecond))

  def command(%__MODULE__{controls: true} = report, action) when action in ~w(refresh drain) do
    if remaining(report) > 0, do: {:ok, ["wan_apply", action, report.digest]}, else: :error
  end

  def command(_, _), do: :error
end
