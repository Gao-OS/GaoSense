defmodule GaoSense.Configd.FilterData do
  @moduledoc false
  # Fail closed on unexpected data. Never pass through rule text, arbitrary
  # labels, sequence numbers, rule checksums, or state connection endpoints.

  # FreeBSD prints this advisory to stderr before otherwise valid verbose
  # output on kernels without ALTQ. No other diagnostic is discarded.
  def verbose(data) do
    String.replace_prefix(
      data,
      "No ALTQ support in kernel\nALTQ related functions disabled\n",
      ""
    )
  end

  def info(text) do
    [_, enabled] = Regex.run(~r/^Status:\s+(Enabled|Disabled)\b/m, text)
    [_, host] = Regex.run(~r/^Hostid:\s+0x([0-9a-f]{8})$/m, text)
    [_, current] = Regex.run(~r/^State Table[^\n]*\n +current entries +(\d+) *$/m, text)

    %{
      enabled: enabled == "Enabled",
      hostid: host,
      states: uint(current),
      counters: counters(text)
    }
  end

  defp counters(text) do
    case Regex.run(~r/^Counters\n((?: [^\n]*\n?)*)/m, text) do
      [_, block] ->
        for [_, key, number] <- Regex.scan(~r/^ +([a-zA-Z0-9_.-]+) +([0-9]+)\b/m, block),
            into: %{} do
          {key, uint(number)}
        end

      nil ->
        %{}
    end
  end

  def limits(text) do
    result =
      for line <- lines(text), into: %{} do
        case String.split(line) do
          [name, "hard", "limit", num] -> {name, uint(num)}
          [name, "unlimited"] -> {name, nil}
        end
      end

    %{"states" => _, "table-entries" => _} = result
  end

  def creators(text) do
    ["Creator IDs:" | ids] = lines(text)
    true = Enum.all?(ids, &Regex.match?(~r/\A[0-9a-f]{8}\z/, &1))
    ids
  end

  def table_name?(name) when is_binary(name),
    do: Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}\z/, name)

  def table_name?(_), do: false

  def tables(text) do
    names = lines(text)
    true = Enum.all?(names, &table_name?/1)
    Enum.sort(names)
  end

  def table_counts(text) do
    {nil, counts} =
      Enum.reduce(lines(text), {nil, %{}}, fn
        <<ws, _::binary>> = row, {name, counts} when ws in [32, 9] ->
          case String.split(row) do
            ["Addresses:", count] when is_binary(name) ->
              true = not Map.has_key?(counts, name)
              {nil, Map.put(counts, name, uint(count))}

            ["Addresses:" | _] ->
              raise ArgumentError

            _ ->
              {name, counts}
          end

        row, {nil, counts} ->
          [_, table] = Regex.run(~r/\A[cpaIrhiC-]{7}\s+(\S+)\z/, row)
          true = table_name?(table)
          {table, counts}
      end)

    counts
  end

  def ip(value) when is_binary(value) and byte_size(value) in 2..45 do
    if Regex.match?(~r/\A[0-9A-Fa-f:.]+\z/, value),
      do: :inet.parse_strict_address(String.to_charlist(value)),
      else: :error
  end

  def ip(_), do: :error

  def addresses(text) do
    for line <- lines(text) do
      address = String.trim(line)
      [host | suffix] = String.split(String.replace_prefix(address, "!", ""), "/")
      {:ok, tuple} = ip(host)

      case suffix do
        [] -> :ok
        [n] -> true = uint(n) <= if(tuple_size(tuple) == 4, do: 32, else: 128)
      end

      address
    end
  end

  def rules(text) do
    # One OPNsense label can expand to multiple kernel rules.
    {nil, result} =
      Enum.reduce(lines(text), {nil, %{}}, fn line, {id, acc} ->
        case String.trim(line) do
          "[ Evaluations:" <> _ = metrics when is_binary(id) ->
            [_, evals, packets, bytes, states] =
              Regex.run(
                ~r/Evaluations: +(\d+) +Packets: +(\d+) +Bytes: +(\d+) +States: +(\d+)/,
                metrics
              )

            row = %{
              pf_rules: 1,
              evaluations: uint(evals),
              packets: uint(packets),
              bytes: uint(bytes),
              states: uint(states)
            }

            {nil, Map.update(acc, id, row, &Map.merge(&1, row, fn _, a, b -> a + b end))}

          "[" <> _ ->
            {id, acc}

          rule when is_nil(id) ->
            case Regex.run(
                   ~r/\blabel\s+"([a-f0-9]{32}|[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})"/,
                   rule
                 ) do
              [_, label] -> {label, acc}
              nil -> {nil, acc}
            end
        end
      end)

    result
  end

  def states(text) do
    {nil, rows} =
      Enum.reduce(lines(text), {nil, []}, fn
        "   age " <> record, {header, rows} when is_map(header) ->
          [_, age, expiry, p1, p2, b1, b2] =
            Regex.run(
              ~r/\A([0-9:]+), expires in ([0-9:]+), (\d+):(\d+) pkts, (\d+):(\d+) bytes\b/,
              record
            )

          details = %{
            age: seconds(age),
            expires: seconds(expiry),
            packets: uint(p1) + uint(p2),
            bytes: uint(b1) + uint(b2)
          }

          {nil, [Map.merge(header, details) | rows]}

        " " <> _, acc ->
          acc

        line, {nil, rows} ->
          [_, iface, proto, arrow] =
            Regex.run(~r/\A([a-zA-Z0-9_.:-]+) ([a-zA-Z0-9_.-]+) [^\\]*? (->|<-) /, line)

          {%{
             interface: iface,
             protocol: proto,
             direction: if(arrow == "->", do: "out", else: "in")
           }, rows}
      end)

    Enum.reverse(rows)
  end

  defp seconds(value) do
    [h, m, s] = String.split(value, ":") |> Enum.map(&uint/1)
    true = m < 60 and s < 60
    h * 3600 + m * 60 + s
  end

  defp uint(digits) when byte_size(digits) in 1..20 do
    true = Regex.match?(~r/\A[0-9]+\z/, digits)
    String.to_integer(digits)
  end

  defp lines(text), do: String.split(text, "\n", trim: true)
end
