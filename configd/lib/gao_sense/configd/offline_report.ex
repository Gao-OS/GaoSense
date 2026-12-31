defmodule GaoSense.Configd.OfflineReport do
  @moduledoc """
  Historical evidence. A completed stock audit has a known file.
  Other stock caches have private, random paths or no persistent copy.
  Import a typed local result explicitly instead of enumerating temp files.
  """
  alias GaoSense.Configd.{Inspection, OfflineRegistry, PFPlan, PrivateFiles}
  @store %{dir: "/var/run/gaosense-offline", uid: 0}
  @limit 131_072
  @cache_limit 65_536

  def dispatch("firmware.audit", [], read) do
    # The generic firmware log is reused. Require a complete audit and an
    # unambiguous package-count footer before returning even a zero count.
    data = read.(:audit_progress)
    ["***GOT REQUEST TO AUDIT SECURITY***" | rest] = String.split(data, "\n")
    ["***DONE***", summary | lines] = Enum.reverse(rest)
    false = Enum.any?(lines, &String.starts_with?(&1, ["***GOT REQUEST TO ", "***DONE***"]))

    [_, n] =
      Regex.run(
        ~r/\A([0-9]{1,7}) problem(?:s|\(s\))? in (?:[0-9]{1,7} )?installed package(?:s|\(s\))? found\.?\z/,
        summary
      )

    %{source: :completed_audit, problems: String.to_integer(n), live: false}
  rescue
    _ -> throw(:unavailable)
  end

  def dispatch(name, [], read) do
    {:ok, result} = read_snapshot(name, read, @store, &now/0)
    result
  rescue
    _ -> throw(:unavailable)
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  # Only the root CLI launcher stages this one fixed input. A publication
  # uses new input and cannot extend the lifetime of a private cache entry.
  defp input do
    path = Path.join(System.fetch_env!("RELEASE_TMP"), "report-input")
    PrivateFiles.read(path, 0, @limit)
  end

  def input! do
    {:ok, bytes} = input()
    bytes
  end

  def shared(name, body) do
    true = is_integer(OfflineRegistry.lifetime(name))
    true = is_binary(body) and byte_size(body) in 1..@limit and String.valid?(body)
    summary = summarize(name, body)

    report =
      if name == "system.ha.services_cached",
        do: Map.take(summary, [:running, :total]),
        else: summary

    true = byte_size(JSON.encode!(report)) <= @cache_limit
    %{live: false, report: report}
  end

  def import_snapshot(name) do
    with ttl when is_integer(ttl) <- OfflineRegistry.lifetime(name),
         {:ok, body} <- input() do
      write_snapshot(name, body, &Inspection.read/1, @store, &now/0)
    else
      nil -> {:error, :invalid_parameters}
      _ -> {:error, :unavailable}
    end
  end

  @doc false
  def write_snapshot(name, body, read, store, clock) do
    with ttl when is_integer(ttl) <- OfflineRegistry.lifetime(name),
         true <- is_binary(body) and byte_size(body) in 1..@limit and String.valid?(body),
         at = clock.(),
         generation = digest(read.(:xml)),
         projected = summarize(name, body),
         payload = JSON.encode!([1, name, at, generation, projected]),
         true <- byte_size(payload) <= @cache_limit,
         :ok <- PrivateFiles.directory(store),
         ^generation <- digest(read.(:xml)),
         true <- (clock.() - at) in 0..(ttl - 1),
         :ok <- PrivateFiles.replace(path(store, name), payload) do
      {:ok, %{action: name, imported_at: at, lifetime_seconds: ttl, source: :operator}}
    else
      nil -> {:error, :invalid_parameters}
      {:error, _} = error -> error
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :invalid_response}
  catch
    reason when reason in [:too_large, :unavailable] -> {:error, reason}
    _, _ -> {:error, :invalid_response}
  end

  @doc false
  def read_snapshot(name, read, store, clock) do
    with ttl when is_integer(ttl) <- OfflineRegistry.lifetime(name),
         {:ok, %{type: :directory, uid: uid, mode: mode}} <- File.lstat(store.dir),
         true <- uid == store.uid and Bitwise.band(mode, 0o7777) == 0o700,
         {:ok, bytes} <- PrivateFiles.read(path(store, name), store.uid, @cache_limit),
         {:ok, [1, ^name, at, generation, data]} when is_integer(at) and is_map(data) <-
           PFPlan.decode(bytes),
         true <- valid?(name, data),
         ^generation <- digest(read.(:xml)),
         age when age >= 0 and age < ttl <- clock.() - at do
      {:ok, %{source: :operator, imported_at: at, age_seconds: age, live: false, report: data}}
    else
      _ -> {:error, :unavailable}
    end
  rescue
    _ -> {:error, :unavailable}
  catch
    _, _ -> {:error, :unavailable}
  end

  # Do not forward arbitrary map members if an on-disk record is malformed.
  defp valid?(
         "interface.portprobe",
         %{"response_bytes" => size, "message_present" => msg, "received_data" => received} = data
       ) do
    map_size(data) == 3 and is_boolean(msg) and size in 0..@limit and received == size > 0
  end

  defp valid?(
         "interface.traceroute",
         %{"rows" => n, "responses" => replies, "silent" => silent, "timeout" => timeout} = data
       ) do
    map_size(data) == 4 and n in 0..256 and replies in 0..256 and silent in 0..256 and
      n == replies + silent and is_boolean(timeout)
  end

  defp valid?("firmware.feed", %{"items" => items} = data) when is_list(items) do
    map_size(data) == 1 and length(items) <= 32 and
      Enum.all?(items, fn %{"title" => title, "published" => date} = row ->
        map_size(row) == 2 and GaoSense.Configd.ProductFeed.valid?(title, date)
      end)
  end

  defp valid?(
         "system.ha.services_cached",
         %{"services" => services, "running" => running, "total" => total} = data
       )
       when is_list(services) do
    map_size(data) == 3 and total === length(services) and total <= 128 and
      Enum.all?(services, fn %{"name" => name, "id" => id, "running" => flag} = row ->
        map_size(row) == 3 and valid_identity?(name, id) and is_boolean(flag)
      end) and running === Enum.count(services, & &1["running"])
  end

  defp valid?(_, _), do: false

  defp valid_identity?(name, id) do
    is_binary(name) and is_binary(id) and
      Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\z/, name) and
      Regex.match?(~r/\A[A-Za-z0-9_.-]{0,96}\z/, id)
  end

  defp now, do: System.system_time(:second)
  defp digest(xml), do: :crypto.hash(:sha256, xml) |> Base.encode16(case: :lower)
  defp path(store, name), do: Path.join(store.dir, name <> ".json")

  defp summarize("firmware.feed", data), do: GaoSense.Configd.ProductFeed.parse(data)

  defp summarize(name, data) do
    {:ok, payload} = PFPlan.decode(data)
    project(name, payload)
  end

  defp project("system.ha.services_cached", %{"response" => rows} = body)
       when map_size(body) == 1 and is_list(rows) and length(rows) <= 128 do
    services =
      Enum.map(rows, fn %{"name" => name, "status" => status} = row ->
        true = is_nil(row["id"]) or is_integer(row["id"]) or is_binary(row["id"])
        id = to_string(row["id"])
        true = valid_identity?(name, id)
        true = status in [true, false, 1, 0, "1", "0"]
        %{name: name, id: id, running: status in [true, 1, "1"]}
      end)

    true = Enum.uniq_by(services, &{&1.name, &1.id}) == services
    %{services: services, running: Enum.count(services, & &1.running), total: length(services)}
  end

  # Count only. No destination, reply text, remote banner, address or
  # individual hop information survives the import.
  defp project("interface.portprobe", %{"payload" => payload} = row) when is_binary(payload) do
    true = Map.keys(row) -- ["payload", "message"] == []
    message = Map.get(row, "message", "")
    true = is_binary(message)

    %{
      response_bytes: byte_size(payload),
      message_present: message != "",
      received_data: payload != ""
    }
  end

  defp project("interface.traceroute", %{"rows" => rows} = body)
       when is_list(rows) and length(rows) <= 256 do
    true = Map.keys(body) -- ["rows", "error", "notice"] == []
    true = is_binary(Map.get(body, "notice", ""))
    true = Map.get(body, "error") in [nil, "timeout reached"]

    answered =
      Enum.count(rows, fn %{"ttl" => ttl, "address" => addr, "host" => host, "probes" => probes} ->
        true = is_binary(ttl) and is_binary(addr) and is_binary(host) and is_binary(probes)
        addr != "" or Regex.match?(~r/\d(?:\.\d+)?\s*ms\b/, probes)
      end)

    %{
      rows: length(rows),
      responses: answered,
      silent: length(rows) - answered,
      timeout: body["error"] != nil
    }
  end
end
