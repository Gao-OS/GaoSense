defmodule GaoSenseWeb.PDOverview do
  @moduledoc "A bounded downstream route review. Only the watchdog supplies route operands."
  alias GaoSenseWeb.NetworkIPv6

  @derive {Inspect, only: [:status, :controls]}
  defstruct [
    :status,
    :checked_at,
    :changes,
    :controls,
    :routes,
    :leases,
    :digest,
    :deadline,
    :ref
  ]

  def decode(
        args,
        %{
          "status" => status,
          "checked_at" => checked,
          "changes" => changes,
          "controls" => controls,
          "routes" => routes,
          "leases" => leases,
          "sha256" => ticket
        } = data
      )
      when map_size(data) == 7 and is_boolean(controls) do
    true = digest?(ticket) and valid_response?(args, status, controls)
    true = if status == "pending", do: is_nil(checked), else: checked in 1..253_402_300_799
    true = if status in ~w(pending error), do: is_nil(changes), else: changes in 0..16
    true = controls or leases == []
    true = controls or status == "enabled" or routes == []

    {:ok,
     %__MODULE__{
       status: status,
       checked_at: checked,
       changes: changes,
       controls: controls,
       routes: rows(routes),
       leases: rows(leases),
       digest: ticket,
       deadline: System.monotonic_time(:millisecond) + 60_000,
       ref: make_ref()
     }}
  rescue
    _ -> {:error, :unknown}
  end

  def decode(_, _), do: {:error, :unknown}

  defp valid_response?(["pd_overview"], status, _),
    do: status in ~w(pending disabled paused enabled error)

  defp valid_response?(["pd_apply", "drain", sha], "paused", false), do: digest?(sha)
  defp valid_response?(["pd_apply", "refresh", sha], "enabled", false), do: digest?(sha)
  defp valid_response?(_, _, _), do: false
  defp digest?(value), do: is_binary(value) and Regex.match?(~r/\A[0-9a-f]{64}\z/, value)

  defp rows(rows) when is_list(rows) and length(rows) <= 8 do
    parsed = Enum.map(rows, &row/1)
    true = Enum.uniq_by(parsed, & &1.prefix) == parsed
    parsed
  end

  defp row(%{"device" => dev, "prefix" => cidr, "via" => gw, "expires" => expiry} = row)
       when map_size(row) == 4 and expiry in 1..4_294_967_295 do
    true = Regex.match?(~r/\A[a-z][a-z0-9]{0,14}\z/, dev)
    true = NetworkIPv6.delegated?(cidr, gw)
    %{device: dev, prefix: cidr, via: gw, expires: expiry}
  end

  def remaining(report), do: max(0, report.deadline - System.monotonic_time(:millisecond))

  def command(%__MODULE__{controls: true} = report, action) when action in ~w(refresh drain) do
    if remaining(report) > 0, do: {:ok, ["pd_apply", action, report.digest]}, else: :error
  end

  def command(_, _), do: :error
end
