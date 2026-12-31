defmodule GaoSense.Configd.TrustSources do
  @moduledoc """
  Identify external certificate sources. Managed domains and local public
  certificate directories have fixed data readers. No path or regular expression from a manifest
  is used for file access.
  """
  alias GaoSense.Configd.Inspection

  @root "/usr/local/md/domains"
  @local "/usr/local/etc/ssl/certs"

  defp source(@root, pattern) when pattern in ["pubcert.pem", "pubcert\\.pem", "^pubcert\\.pem$"],
    do: :public_certificates

  defp source(@local, pattern) when pattern in [".*\\.crt$", "^.*\\.crt$"], do: :local_crt
  defp source(@local, pattern) when pattern in [".*\\.pem$", "^.*\\.pem$"], do: :local_pem
  defp source(_, _), do: nil

  def list(manifests, args, read) do
    entries =
      for {name, data} <- manifests,
          %{"base" => base, "pattern" => pattern} <- [location(data)],
          do: {Path.rootname(name), source(base, pattern)}

    if args == [] do
      Enum.map(entries, &elem(&1, 0))
    else
      {enabled, other} = Enum.split_with(entries, &elem(&1, 1))
      # Even if two manifests advertise the same directory, read it once.
      groups =
        enabled
        |> Enum.group_by(&elem(&1, 1), &elem(&1, 0))
        |> Enum.sort()
        |> Enum.map(fn {key, ids} -> {ids, read.(key)} end)

      if Enum.sum_by(groups, fn {_, files} -> length(files) end) > 32, do: throw(:too_large)
      now = DateTime.utc_now()
      results = for {ids, files} <- groups, do: {ids, fingerprints(files, now)}

      certificates =
        results
        |> Enum.flat_map(&elem(&1, 1))
        |> Enum.uniq_by(& &1.sha256)
        |> Enum.sort_by(& &1.sha256)

      # Keep membership independent of deduplication. A certificate can
      # appear under multiple sources and a valid source can be empty.
      memberships =
        for {ids, items} <- results do
          %{sources: ids, sha256: Enum.map(items, & &1.sha256)}
        end

      %{
        sources: Enum.map(enabled, &elem(&1, 0)),
        restricted: Enum.map(other, &elem(&1, 0)),
        certificates: certificates,
        memberships: memberships
      }
    end
  end

  defp location(data) do
    # Accept a single [location] section with simple assignments. Ignore
    # comments, reject duplicate keys and avoid interpolation or continuations.
    ["[location]" | fields] =
      data
      |> String.split("\n")
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == "" or String.starts_with?(&1, ["#", ";"])))

    Enum.reduce(fields, %{}, fn field, acc ->
      [name, value] = String.split(field, "=", parts: 2)
      key = String.trim(name) |> String.downcase()
      false = Map.has_key?(acc, key) or String.starts_with?(key, "[")
      value = String.trim(value)
      true = value != ""
      Map.put(acc, key, value)
    end)
  rescue
    _ -> nil
  end

  defp fingerprints(files, now) when is_list(files) and length(files) <= 32 do
    files
    |> Enum.flat_map(fn pem ->
      true = byte_size(pem) in 1..32_768
      # Reject mixed bundles before decoding any non-certificate data.
      {entries, [""]} =
        pem
        |> String.trim()
        |> String.split("-----END CERTIFICATE-----", parts: 9)
        |> Enum.split(-1)

      true = length(entries) in 1..8

      Enum.map(entries, fn part ->
        "-----BEGIN CERTIFICATE-----" <> encoded = String.trim_leading(part)
        der = Base.decode64!(encoded, ignore: :whitespace)
        {:Certificate, tbs, _, _} = :public_key.pkix_decode_cert(der, :plain)
        {:Validity, from, until} = elem(tbs, 5)
        first = time(from)
        last = time(until)
        true = DateTime.compare(first, last) != :gt

        validity =
          cond do
            DateTime.compare(first, now) == :gt -> :not_yet_valid
            DateTime.compare(last, now) == :lt -> :expired
            true -> :in_period
          end

        %{
          sha256: Base.encode16(:crypto.hash(:sha256, der), case: :lower),
          der_bytes: byte_size(der),
          not_before: DateTime.to_iso8601(first),
          not_after: DateTime.to_iso8601(last),
          validity: validity
        }
      end)
    end)
    |> Enum.uniq_by(& &1.sha256)
    |> Enum.sort_by(& &1.sha256)
  end

  # RFC 5280 validity uses UTCTime through 2049, GeneralizedTime thereafter.
  # A time interval alone cannot establish certificate trust.
  defp time({:utcTime, chars}) do
    <<year::binary-size(2), tail::binary>> = to_string(chars)
    century = if String.to_integer(year) < 50, do: "20", else: "19"
    time({:generalTime, century <> year <> tail})
  end

  defp time({:generalTime, chars}) do
    <<y::binary-size(4), mo::binary-size(2), d::binary-size(2), h::binary-size(2),
      mi::binary-size(2), s::binary-size(2), "Z">> = to_string(chars)

    {:ok, date, 0} = DateTime.from_iso8601("#{y}-#{mo}-#{d}T#{h}:#{mi}:#{s}Z")
    date
  end

  def read(which) when which in [:local_crt, :local_pem] do
    directory!("/usr/local/etc/ssl")
    directory!(@local)
    suffix = if which == :local_crt, do: ".crt", else: ".pem"

    with {:ok, names} <- File.ls(@local), true <- length(names) <= 32 do
      for name <- Enum.sort(names),
          String.ends_with?(name, suffix),
          Regex.match?(~r/\A[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,252}\z/, name),
          path = Path.join(@local, name),
          readable?(path) do
        Inspection.regular(path, true)
      end
    else
      false -> throw(:too_large)
      _ -> throw(:unavailable)
    end
  end

  def read do
    directory!("/usr/local/md")
    directory!(@root)

    with {:ok, names} <- File.ls(@root), true <- length(names) <= 32 do
      for name <- Enum.sort(names),
          Regex.match?(~r/\A[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,252}\z/, name),
          path = Path.join(@root, name),
          directory!(path),
          file = Path.join(path, "pubcert.pem"),
          readable?(file) do
        Inspection.regular(file, true)
      end
    else
      false -> throw(:too_large)
      _ -> throw(:unavailable)
    end
  end

  defp directory!(path) do
    case File.lstat(path) do
      {:ok, %{type: :directory, uid: 0, mode: mode}} when Bitwise.band(mode, 0o022) == 0 -> true
      _ -> throw(:unavailable)
    end
  end

  defp readable?(path) do
    case File.lstat(path) do
      {:ok, %{type: :regular, size: size}} when size in 1..32_768 -> true
      {:error, :enoent} -> false
      _ -> throw(:unavailable)
    end
  end
end
