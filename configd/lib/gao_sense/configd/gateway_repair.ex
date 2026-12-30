defmodule GaoSense.Configd.GatewayRepair do
  @moduledoc """
  Review a single missing, owned resource. A repair only restores runtime
  state. Neither a cached report nor client-supplied network arguments can
  authorize a write. Use the same journal and inverse as a network trial.
  """
  alias GaoSense.Configd.{
    Config,
    GatewayBundle,
    NetworkAdapter,
    NetworkConfig,
    NetworkXML,
    ProfileDeploy
  }

  import GaoSense.Configd.PFPreviewCLI, only: [digest: 1]

  @invalid {:error, :invalid_parameters}
  @conflict {:error, :network_config_conflict}

  def prepare(s, kind, target)
      when kind in ~w(vlan vip route bridge lagg loopback interface6 route6) and
             byte_size(target) in 1..64 do
    with {:ok, xml} <- NetworkConfig.snapshot(s.source),
         {:ok, tree} <- Config.parse(xml),
         [action, dev, value] = args <- NetworkXML.repair_input(tree, kind, target),
         :ok <- GatewayBundle.authorize(s, [%{"action" => action}], nil),
         {:ok, %{"action" => ^action, "target" => ^dev, "address" => ^value} = op} <-
           s.network.prepare(args),
         :ok <- NetworkAdapter.validate(op),
         true <- target(op) == target and NetworkXML.repairable?(tree, op),
         true <- compatible?(s, op, xml),
         {:ok, ^xml} <- NetworkConfig.snapshot(s.source) do
      revision = s.record.revision
      before = digest(xml)
      # A clone gets a fresh ownership marker on every attempt. The reviewed
      # absence, XML snapshot and requested device stay identical.
      reviewed = Map.delete(op, "owner")

      sha =
        digest(:erlang.term_to_binary({:repair_v1, revision, before, reviewed}, [:deterministic]))

      trial = %{"action" => "repair", "repair" => op, "before" => before, "address" => sha}

      review = %{
        revision: revision,
        kind: kind,
        target: target,
        expected: expected(op),
        actual: "Absent",
        sha256: sha
      }

      {:ok, trial, review}
    else
      {:error, _} = error -> error
      _ -> @conflict
    end
  rescue
    _ -> @conflict
  end

  def prepare(_, _, _), do: @invalid

  def validate(
        %{
          "action" => "repair",
          "repair" => %{"action" => action} = op,
          "before" => before,
          "address" => sha
        } = row
      )
      when map_size(row) == 4 and
             action in ~w(vlan-add route-add vip-add bridge-add lagg-add loopback-add address6-add route6-add) do
    if Enum.all?([before, sha], &(is_binary(&1) and Regex.match?(~r/\A[a-f0-9]{64}\z/, &1))),
      do: NetworkAdapter.validate(op),
      else: @invalid
  end

  def validate(_), do: @invalid

  def target(%{"action" => "vlan-add", "device" => name}), do: name
  def target(op), do: op["target"]

  defp expected(%{"action" => "vlan-add"} = op),
    do: "#{op["target"]} tag #{op["address"]} 802.1q pcp 0"

  defp expected(%{"action" => action} = op) when action in ~w(route-add route6-add),
    do: "#{op["address"]} via #{op["device"]}"

  defp expected(%{"action" => "loopback-add"}), do: "Unassigned loopback"

  defp expected(%{"action" => "bridge-add"} = op), do: op["address"] <> " unassigned, down"

  defp expected(%{"action" => "lagg-add"} = op) do
    [primary, _] = String.split(op["address"], ",")
    op["address"] <> " primary " <> primary <> " unassigned, down"
  end

  defp expected(%{"action" => action} = op) when action in ~w(vip-add address6-add),
    do: op["address"]

  defp compatible?(s, %{"action" => action}, xml)
       when action in ~w(vip-add address6-add route6-add),
       do: ProfileDeploy.compatible_dhcp?(s.profiles, xml)

  defp compatible?(_, _, _), do: true

  def current?(s, %{"action" => "repair", "repair" => op, "before" => before}) do
    with :ok <- GatewayBundle.authorize(s, [op], nil),
         {:ok, xml} <- NetworkConfig.snapshot(s.source) do
      before == digest(xml) and compatible?(s, op, xml)
    else
      _ -> false
    end
  end
end
