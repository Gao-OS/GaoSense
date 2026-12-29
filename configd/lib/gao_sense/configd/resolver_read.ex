defmodule GaoSense.Configd.ResolverRead do
  @moduledoc """
  Operator-only DNS and lease reads. No server overrides, arbitrary Kea
  commands, config-get responses, hostnames or client identifiers.
  """
  alias GaoSense.Configd.FilterData

  @sockets %{
    inet: {"/var/run/kea/kea4-ctrl-socket", "lease4-get-all"},
    inet6: {"/var/run/kea/kea6-ctrl-socket", "lease6-get-all"}
  }
  @limit 2_097_152
  @delegation_limit 131_072
  @label ~r/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i

  def query(host, probe) do
    unless is_binary(host) and byte_size(host) in 1..253 and
             Enum.all?(String.split(host, "."), &Regex.match?(@label, &1)) do
      throw(:invalid_parameters)
    end

    %{a: probe.({:dns, host, :a}), aaaa: probe.({:dns, host, :aaaa})}
  end

  def resolve(host, type) when type in [:a, :aaaa] do
    # The final dot prevents search-suffix expansion of the reviewed name.
    case :inet_res.getbyname(String.to_charlist(host <> "."), type, 2_000) do
      {:ok, {:hostent, _, _, _, _, addrs}} ->
        Enum.map(addrs, &to_string(:inet.ntoa(&1)))

      {:error, :nxdomain} ->
        []

      _ ->
        throw(:unavailable)
    end
  end

  def nameservers(data) do
    for line <- String.split(data, "\n"),
        ["nameserver", address | _] <- [String.split(line)],
        {:ok, parsed} <- [FilterData.ip(address)],
        uniq: true,
        do: to_string(:inet.ntoa(parsed))
  end

  def leases(family, response) do
    case JSON.decode!(response) do
      %{"result" => 3} ->
        %{records: []}

      %{"result" => 0, "arguments" => %{"leases" => rows}} when is_list(rows) ->
        if length(rows) > 8192, do: throw(:too_large)
        %{records: Enum.map(rows, &lease(&1, family))}

      _ ->
        throw(:unavailable)
    end
  end

  defp lease(row, family) do
    {:ok, ip} = FilterData.ip(row["ip-address"])
    bits = if family == :inet, do: 32, else: 128
    true = tuple_size(ip) == if(family == :inet, do: 4, else: 8)
    prefix = Map.get(row, "prefix-len", bits)
    true = is_integer(prefix) and prefix in 0..bits
    duration = number(row["valid-lft"])
    start = number(row["cltt"])

    %{
      address: to_string(:inet.ntoa(ip)),
      prefix_len: prefix,
      valid_lifetime: duration,
      expire: start + duration,
      subnet_id: number(row["subnet-id"]),
      state: number(Map.get(row, "state", 0))
    }
  end

  defp number(value) when is_integer(value) and value in 0..0x7FFF_FFFF_FFFF_FFFF, do: value

  def request(family), do: request(family, &:gen_tcp.connect/4)

  @doc false
  def request(family, connect) do
    {path, command} = Map.fetch!(@sockets, family)
    query_socket(path, %{command: command}, connect)
  end

  @doc false
  def status6 do
    {path, _} = Map.fetch!(@sockets, :inet6)
    query_socket(path, %{command: "status-get"}, &:gen_tcp.connect/4)
  end

  # Never enumerate a large lease database from an automatic poll.
  @doc false
  def delegations(duid, connect \\ &:gen_tcp.connect/4) do
    true = Regex.match?(~r/\A[0-9a-f]{2}(?::[0-9a-f]{2}){3,127}\z/, duid)
    {path, _} = Map.fetch!(@sockets, :inet6)
    request = %{command: "lease6-get-by-duid", arguments: %{duid: duid}}
    query_socket(path, request, connect, @delegation_limit)
  end

  defp query_socket(path, request, connect, limit \\ @limit) do
    options = [:binary, active: false, send_timeout: 1_000]

    case connect.({:local, path}, 0, options, 1_000) do
      {:ok, socket} ->
        try do
          :ok = :gen_tcp.send(socket, [JSON.encode!(request), "\n"])
          receive_all(socket, System.monotonic_time(:millisecond) + 3_000, limit, [])
        after
          :gen_tcp.close(socket)
        end

      _ ->
        throw(:unavailable)
    end
  end

  defp receive_all(socket, deadline, remaining, data) do
    timeout = deadline - System.monotonic_time(:millisecond)
    if timeout <= 0, do: throw(:unavailable)

    case :gen_tcp.recv(socket, 0, timeout) do
      {:ok, bytes} when byte_size(bytes) <= remaining ->
        receive_all(socket, deadline, remaining - byte_size(bytes), [bytes | data])

      {:ok, _} ->
        throw(:too_large)

      {:error, :closed} ->
        data |> Enum.reverse() |> IO.iodata_to_binary()

      _ ->
        throw(:unavailable)
    end
  end
end
