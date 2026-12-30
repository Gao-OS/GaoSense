defmodule GaoSense.Configd.GatewayJournal do
  @moduledoc """
  Boot-local write-ahead record for kernel trials and XML commits. Retains the last
  16 committed operations and at most one unconfirmed operation. The
  filesystem directory is private to the independent watchdog.
  """
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd.{GatewayAdapter, GatewayBundle, GatewayRepair, NetworkAdapter, PFAnchor}
  @bytes 131_072

  @max 9_223_372_036_854_775_807
  @limit 16

  def load(path) do
    case read(path) do
      :empty ->
        initial = %{revision: 0, history: [], pending: nil}
        with :ok <- write(path, :empty, initial), do: {:ok, initial}

      record when is_map(record) ->
        {:ok, record}

      _ ->
        {:error, :storage}
    end
  end

  def commit(%{revision: revision, pending: op, history: history} = record)
      when revision < @max and is_map(op) do
    op =
      if Map.has_key?(op, "network"),
        do: Map.put(op, "publishing", false),
        else: Map.delete(op, "publishing")

    next = %{
      record
      | revision: revision + 1,
        history: [op | Enum.take(history, @limit - 1)],
        pending: nil
    }

    # The active policy and its inverse outlive the bounded change history.
    case policy_of(op) do
      nil -> next
      pf -> Map.put(next, :policy, pf)
    end
  end

  defp policy_of(%{"action" => "bundle", "policy" => pf}), do: pf
  defp policy_of(%{"action" => "firewall"} = op), do: op
  defp policy_of(_), do: nil

  def validate(%{"action" => "repair"} = op), do: GatewayRepair.validate(op)
  def validate(%{"action" => "bundle"} = op), do: GatewayBundle.validate(op)
  def validate(%{"action" => "template"} = op), do: GaoSense.Configd.TemplateTrial.validate(op)

  # A loopback repair never carries XML publication intent.
  def validate(%{"network" => %{"action" => "loopback-add"}}), do: {:error, :invalid_parameters}

  def validate(
        %{"network" => op, "before" => old, "after" => new, "publishing" => phase} = record
      )
      when map_size(record) == 4 and is_boolean(phase) and is_binary(old) and is_binary(new) and
             old != new do
    if Regex.match?(~r/\A[a-f0-9]{64}\z/, old) and Regex.match?(~r/\A[a-f0-9]{64}\z/, new),
      do: NetworkAdapter.validate(op),
      else: {:error, :invalid_parameters}
  end

  def validate(%{"action" => "firewall", "publishing" => true} = op),
    do: PFAnchor.validate(Map.delete(op, "publishing"))

  def validate(%{"action" => "firewall"} = op), do: PFAnchor.validate(op)
  def validate(op), do: GatewayAdapter.validate(op)

  defp owner(path) do
    {:ok, %{type: :directory, uid: uid, mode: mode}} = File.lstat(Path.dirname(path))
    0o700 = band(mode, 0o7777)
    uid
  end

  defp read(path) do
    uid = owner(path)

    case File.lstat(path) do
      {:error, :enoent} ->
        :empty

      {:ok, %{type: :regular, uid: ^uid, links: 1, mode: mode, size: size}}
      when band(mode, 0o7777) == 0o600 and size in 37..@bytes ->
        {:ok, <<"GGW1", digest::binary-size(32), body::binary>>} = File.read(path)
        ^digest = :crypto.hash(:sha256, body)
        [revision, history, pending | policy] = JSON.decode!(body)
        true = is_integer(revision) and revision in 0..@max
        true = length(history) == min(revision, @limit)

        Enum.each(history, fn op ->
          :ok = validate(op)
          false = Map.get(op, "publishing", false)
        end)

        if pending != nil, do: :ok = validate(pending)
        record = %{revision: revision, history: history, pending: pending}
        last = Enum.find_value(history, &policy_of/1)

        case policy do
          [] when is_nil(last) ->
            record

          [op] when op == last or (is_nil(last) and revision > @limit) ->
            :ok = PFAnchor.validate(op)
            Map.put(record, :policy, op)
        end

      _ ->
        :invalid
    end
  rescue
    _ -> :invalid
  end

  def write(path, old, next, valid \\ fn -> true end) do
    body = JSON.encode!([next.revision, next.history, next.pending | List.wrap(next[:policy])])
    bytes = "GGW1" <> :crypto.hash(:sha256, body) <> body
    tmp = path <> "." <> Base.url_encode64(:crypto.strong_rand_bytes(16))

    with true <- byte_size(bytes) <= @bytes,
         ^old <- read(path),
         {:ok, fd} <- File.open(tmp, [:raw, :binary, :write, :exclusive]) do
      try do
        written =
          with :ok <- File.chmod(tmp, 0o600), :ok <- :file.write(fd, bytes), do: :file.sync(fd)

        closed = File.close(fd)

        with :ok <- written,
             :ok <- closed,
             ^old <- read(path),
             true <- valid.(),
             :ok <- File.rename(tmp, path) do
          :ok
        else
          false -> {:error, :expired}
          _ -> {:error, :storage}
        end
      after
        File.rm(tmp)
      end
    else
      _ -> {:error, :storage}
    end
  end
end
