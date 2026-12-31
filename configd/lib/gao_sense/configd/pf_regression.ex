defmodule GaoSense.Configd.PFRegression do
  @moduledoc """
  Replay the private packet suite on the exact portable program that the
  watchdog prepared. Keep only its revision digest during the live trial.
  This check never runs on boot, undo, cancellation or journal rollback.
  """
  alias GaoSense.Configd.{Config, NetworkConfig, PFLibrary, PFPolicy, PFPreviewCLI}
  alias GaoSense.PacketTests

  def current?(%{packet_review: key} = s) when is_binary(key),
    do: review(s, s.record.pending) == {:ok, key}

  def current?(_), do: true

  def review(s, %{"action" => "bundle", "policy" => op}), do: review(s, op)

  def review(%{checkpoint: store} = s, %{"action" => "firewall"} = op)
      when is_map(store) do
    with {:ok, %{"sha256" => sha, "cases" => tests}} <- PFLibrary.read(store, :packets),
         :ok <- replay(s, op, tests) do
      {:ok, sha}
    else
      _ -> {:error, :packet_tests_failed}
    end
  rescue
    _ -> {:error, :packet_tests_failed}
  catch
    _, _ -> {:error, :packet_tests_failed}
  end

  def review(_, _), do: {:ok, nil}

  defp replay(_, _, []), do: :ok

  defp replay(s, op, tests) do
    with {:ok, {^op, bytes, _}} <- s.firewall.programs(op),
         true <- PFPreviewCLI.digest(bytes) == op["address"],
         {:ok, xml} <- NetworkConfig.snapshot(s.source),
         {:ok, %{policy: plan}} <- PFPreviewCLI.editable(xml, bytes),
         {:ok, tree} <- Config.parse(xml),
         [node] <- Config.select(tree, ["interfaces"]),
         {:ok, devices} <- Map.get(s.checkpoint, :ifaddrs, &:inet.getifaddrs/0).(),
         interfaces = interfaces(PFPolicy.assignments(node), devices),
         {:ok, results} <- PacketTests.check(tests, plan, interfaces),
         true <- Enum.all?(results, &(&1 == [])) do
      :ok
    end
  end

  defp interfaces(assignments, devices) do
    by_name = Enum.group_by(devices, &to_string(elem(&1, 0)))
    counts = Enum.frequencies_by(assignments, fn {_, row} -> row["if"] end)

    for {id, %{"if" => name, "enable" => enabled}} <- assignments,
        enabled in ["", "1"] and counts[name] == 1,
        [device] <- [by_name[name]],
        %{status: :running, description: addresses} <- [GaoSense.Local.interface(device)] do
      %{id: id, addresses: addresses}
    end
  end
end
