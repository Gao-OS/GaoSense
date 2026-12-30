defmodule GaoSense.Configd.TrustSources do
  @moduledoc """
  Identify external certificate sources. The stock managed-domain example
  has a fixed data reader. No path or regular expression from a manifest
  is used for file access.
  """
  alias GaoSense.Configd.Inspection

  @root "/usr/local/md/domains"

  def list(manifests, args, read) do
    entries =
      for {name, data} <- manifests,
          %{"base" => base, "pattern" => pattern} <- [location(data)],
          do: {Path.rootname(name), base == @root and pattern in ["pubcert.pem", "pubcert\\.pem"]}

    if args == [] do
      Enum.map(entries, &elem(&1, 0))
    else
      {enabled, other} = Enum.split_with(entries, &elem(&1, 1))
      # Even if two manifests advertise the same directory, read it once.
      items = if enabled == [], do: [], else: fingerprints(read.(:public_certificates))

      %{
        sources: Enum.map(enabled, &elem(&1, 0)),
        restricted: Enum.map(other, &elem(&1, 0)),
        certificates: items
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

  defp fingerprints(files) when is_list(files) and length(files) <= 32 do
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
        {:Certificate, _, _, _} = :public_key.pkix_decode_cert(der, :plain)

        %{
          sha256: Base.encode16(:crypto.hash(:sha256, der), case: :lower),
          der_bytes: byte_size(der)
        }
      end)
    end)
    |> Enum.uniq_by(& &1.sha256)
    |> Enum.sort_by(& &1.sha256)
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
