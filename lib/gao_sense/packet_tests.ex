defmodule GaoSense.PacketTests do
  @moduledoc """
  The portable packet regression contract shared by LiveView and the PF
  writer. Persist expectations only. Always derive the results again.
  """
  alias GaoSense.PacketPath

  def snapshot(revision, tests)
      when revision in 0..9_223_372_036_854_775_807 and is_list(tests) and length(tests) <= 16 do
    with true <- revision > 0 or tests == [],
         true <- Enum.all?(tests, &case?/1),
         true <- byte_size(JSON.encode!(tests)) <= 16_384 do
      bytes = JSON.encode!(["packet-tests-v1", revision, Enum.map(tests, &sorted/1)])
      sha = Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
      {:ok, %{"revision" => revision, "cases" => tests, "sha256" => sha}}
    else
      _ -> {:error, :invalid_parameters}
    end
  rescue
    _ -> {:error, :invalid_parameters}
  end

  def snapshot(_, _), do: {:error, :invalid_parameters}

  # Keep fingerprints independent of JSON object order.
  defp sorted(row) when is_map(row),
    do: for({key, value} <- Enum.sort(row), do: [key, sorted(value)])

  defp sorted(value), do: value

  def valid?(%{"revision" => rev, "cases" => tests} = data),
    do: snapshot(rev, tests) == {:ok, data}

  def valid?(_), do: false

  def check(tests, plan, interfaces) do
    packets = Enum.map(tests, &Map.delete(&1, "expect"))

    with {:ok, paths} <- PacketPath.run(plan, interfaces, packets) do
      {:ok, Enum.zip_with(tests, paths, &compare(&1["expect"], &2))}
    end
  end

  def capture(steps),
    do: for(step <- steps, step.status != :skipped, into: %{}, do: {key(step), value(step)})

  def case?(%{"expect" => %{"filter" => action} = expect} = row)
      when action in ~w(pass block none) do
    PacketPath.valid_packet?(Map.delete(row, "expect")) and
      (row["protocol"] != "icmp" or
         not (Map.has_key?(row, "port") or Map.has_key?(row, "source_port"))) and
      Enum.all?(expect, fn
        {"filter", _} ->
          true

        {"forward", "none"} ->
          true

        {"forward", %{"target" => ip, "port" => port} = target} ->
          map_size(target) == 2 and port in 1..65_535 and ipv4?(ip)

        {"nat", value} ->
          action == "pass" and row["egress"] != "" and nat?(value)

        _ ->
          false
      end)
  end

  def case?(_), do: false

  defp nat?("none"), do: true

  defp nat?(%{"target" => ip, "port_mode" => mode} = target),
    do: map_size(target) == 2 and mode in ~w(auto static) and ipv4?(ip)

  defp nat?(_), do: false

  defp ipv4?(text) when is_binary(text) and byte_size(text) in 7..15,
    do: match?({:ok, {_, _, _, _}}, :inet.parse_strict_address(String.to_charlist(text)))

  defp ipv4?(_), do: false

  defp compare(expect, steps) do
    for step <- steps,
        step.status == :unknown or
          (Map.has_key?(expect, key(step)) and expect[key(step)] != value(step)) do
      %{stage: key(step), expected: expect[key(step)], actual: value(step), step: step}
    end
  end

  defp key(%{group: "forwards"}), do: "forward"
  defp key(%{group: "rules"}), do: "filter"
  defp key(%{group: "nat"}), do: "nat"

  defp value(%{translation: translated}), do: translated
  defp value(%{status: status}), do: to_string(status)
end
