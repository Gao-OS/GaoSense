defmodule GaoSenseWeb.PacketSuite do
  @moduledoc """
  Working packet expectations. Reordering equivalent rules is allowed.
  Compare translated addresses, ports and source port policy independently
  of the explanatory text or rule numbers in a trace.
  """
  alias GaoSenseWeb.PolicyTrace
  alias GaoSense.PacketTests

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
        expect = PacketTests.capture(steps)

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
        case Enum.find_index(tests, &(not PacketTests.case?(&1))) do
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

  def matched?(%{cases: []}), do: true

  def matched?(%{results: results, cases: cases}) when is_list(results),
    do: length(results) == length(cases) and Enum.all?(results, &(&1 == []))

  def matched?(_), do: false

  def run(%{cases: []} = suite, _, _), do: invalidate(suite)
  def run(suite, plan, interfaces), do: check(suite, suite.cases, plan, interfaces)

  defp check(suite, tests, plan, interfaces) do
    case PacketTests.check(tests, plan, interfaces) do
      {:ok, results} ->
        %__MODULE__{cases: tests, results: results}

      {:error, nil, reason} ->
        fail(suite, reason)

      {:error, n, reason} ->
        fail(suite, "Test #{n} · #{reason}")
    end
  end

  defp fail(suite, reason), do: %{invalidate(suite) | error: reason}
end
