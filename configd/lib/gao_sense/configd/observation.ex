defmodule GaoSense.Configd.Observation do
  @moduledoc """
  Bounded projections for the ordinary listener. No access to config.xml or
  service control sockets. Never return command arguments or raw log lines.
  """
  alias GaoSense.Configd.{ApplianceInspection, Inspection, ReportRead}

  @services ~w(captiveportal.status ipsec.status netflow.aggregate.status radvd.status unbound.status)
  @reads ~w(firmware.local firmware.status firmware.log.show ids.list.alertlogs ntpd.status)

  def invoke(name, args, visibility, read \\ &Inspection.read/1) do
    value = dispatch(name, args, visibility, read)
    if byte_size(JSON.encode!(value)) <= 524_288, do: {:ok, value}, else: {:error, :too_large}
  rescue
    _ -> {:error, :invalid_response}
  catch
    code when code in [:unavailable, :too_large, :invalid_parameters] -> {:error, code}
  end

  defp dispatch(name, [], visibility, read) when name in @services do
    # The operator CLI may use unbound-control. The public read always
    # compares the PID file and kernel process name, even for Unbound.
    case ApplianceInspection.dispatch(name, [], read) do
      %{status: :stopped} when visibility != :full -> %{status: :unknown}
      result -> result
    end
  end

  defp dispatch("firmware.running" = name, [], visibility, read) do
    case ReportRead.dispatch(name, [], read) do
      %{busy: false} = result when visibility != :full -> %{result | busy: nil}
      result -> result
    end
  end

  defp dispatch("firmware.health" = name, [], _, read), do: ReportRead.dispatch(name, [], read)

  defp dispatch(name, [], _, read) when name in @reads,
    do: ApplianceInspection.dispatch(name, [], read)

  defp dispatch("health.fetch" = name, [id], _, read),
    do: ApplianceInspection.dispatch(name, [id], read)

  defp dispatch(_, _, _, _), do: throw(:invalid_parameters)
end
