defmodule GaoSenseWeb.PacketSuite do
  @moduledoc """
  Session-only packet expectations. Reordering equivalent rules is allowed.
  Compare translated addresses, ports and source port policy independently
  of the explanatory text or rule numbers in a trace.
  """
  alias GaoSenseWeb.PolicyTrace

  @derive {Inspect, only: [:error]}
  defstruct cases: [], results: nil, error: nil

  @limit PolicyTrace.limit()
  @bytes 16_384
  def max_bytes, do: @bytes

  def invalidate(suite), do: %{suite | results: nil, error: nil}

  def capture(suite, %PolicyTrace{fields: fields, steps: steps}, plan, interfaces)
      when is_list(steps) do
    fields =
      if fields["protocol"] == "icmp", do: Map.drop(fields, ~w(source_port port)), else: fields

    cond do
      Enum.any?(steps, &(&1.status == :unknown)) ->
        fail(suite, "Resolve the uncertain packet path before saving a test.")

      length(suite.cases) >= @limit ->
        fail(suite, "Remove a test before adding another.")

      Enum.any?(suite.cases, &(Map.delete(&1, "expect") == fields)) ->
        fail(suite, "This packet already has a test.")

      true ->
        expect =
          for step <- steps, step.status != :skipped, into: %{}, do: {key(step), value(step)}

        check(suite, suite.cases ++ [Map.put(fields, "expect", expect)], plan, interfaces)
    end
  end

  def remove(suite, index) when is_binary(index) and byte_size(index) in 1..2 do
    case Integer.parse(index) do
      {i, ""} when i >= 0 and i < length(suite.cases) ->
        %{invalidate(suite) | cases: List.delete_at(suite.cases, i)}

      _ ->
        suite
    end
  end

  def remove(suite, _), do: suite

  def load(suite, bytes, plan, interfaces) when is_binary(bytes) and byte_size(bytes) <= @bytes do
    case decode(bytes) do
      tests when length(tests) in 1..@limit ->
        case Enum.find_index(tests, &(not valid?(&1))) do
          nil -> check(suite, tests, plan, interfaces)
          index -> fail(suite, "Test #{index + 1} needs packet fields and valid expectations.")
        end

      _ ->
        fail(suite, "Paste a JSON array of 1 to #{@limit} tests with unique keys.")
    end
  end

  def load(suite, _, _, _), do: fail(suite, "Use at most 16 KiB of packet tests.")

  defp decode(bytes) do
    {tests, nil, ""} =
      JSON.decode(bytes, nil,
        object_finish: fn pairs, state ->
          row = Map.new(pairs)
          true = length(pairs) == map_size(row)
          {row, state}
        end
      )

    tests
  rescue
    _ -> nil
  end

  defp valid?(%{"expect" => %{"filter" => action} = expect} = row)
       when action in ~w(pass block none) do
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

  defp valid?(_), do: false

  defp nat?("none"), do: true

  defp nat?(%{"target" => ip, "port_mode" => mode} = target),
    do: map_size(target) == 2 and mode in ~w(auto static) and ipv4?(ip)

  defp nat?(_), do: false

  defp ipv4?(text) when is_binary(text) and byte_size(text) in 7..15,
    do: match?({:ok, {_, _, _, _}}, :inet.parse_strict_address(String.to_charlist(text)))

  defp ipv4?(_), do: false

  def run(suite, plan, interfaces), do: check(suite, suite.cases, plan, interfaces)

  defp check(suite, tests, plan, interfaces) do
    packets = Enum.map(tests, &Map.delete(&1, "expect"))

    case PolicyTrace.run(plan, interfaces, packets) do
      {:ok, paths} ->
        results = Enum.zip_with(tests, paths, &compare(&1["expect"], &2))
        %__MODULE__{cases: tests, results: results}

      {:error, nil, reason} ->
        fail(suite, reason)

      {:error, n, reason} ->
        fail(suite, "Test #{n} · #{reason}")
    end
  end

  defp fail(suite, reason), do: %{invalidate(suite) | error: reason}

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
