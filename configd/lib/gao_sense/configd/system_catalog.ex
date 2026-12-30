defmodule GaoSense.Configd.SystemCatalog do
  @moduledoc """
  Public OS reference data. Lists the local TLS library's available choices
  without exposing environment or selecting a caller-provided OpenSSL option.
  """
  # English display names for the core locale IDs in 26.7.
  @locales %{
    "en_US" => "English",
    "zh_CN" => "Chinese (Simplified)",
    "zh_TW" => "Chinese (Traditional)",
    "cs_CZ" => "Czech",
    "fr_FR" => "French",
    "de_DE" => "German",
    "el_GR" => "Greek",
    "it_IT" => "Italian",
    "ja_JP" => "Japanese",
    "ko_KR" => "Korean",
    "no_NO" => "Norwegian",
    "fa_IR" => "Persian",
    "pl_PL" => "Polish",
    "pt_BR" => "Portuguese (Brazil)",
    "pt_PT" => "Portuguese (Portugal)",
    "ru_RU" => "Russian",
    "es_ES" => "Spanish",
    "tr_TR" => "Turkish",
    "uk_UA" => "Ukrainian",
    "vi_VN" => "Vietnamese"
  }
  @core_groups ~w(ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 X25519 X448)
  @zones ~w(Africa America Antarctica Arctic Asia Atlantic Australia Europe Indian Pacific Etc)
  @fallback %{openssl: :openssl_base, ciphers: :ciphers_base, curves: :curves_base}

  def invoke("system.list.locales", [], _), do: {:ok, @locales}

  def invoke("system.list.shells", [], read) do
    with {:ok, data} <- read.(:shells) do
      entries =
        for line <- String.split(data, "\n", trim: true),
            Regex.match?(~r|\A/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\z|, line),
            not String.contains?(line, ["opnsense-", "/../", "/./"]),
            into: %{},
            do: {line, line}

      nonempty(entries)
    end
  end

  def invoke("system.list.timezones", [], read) do
    with {:ok, data} <- read.(:zones),
         {:ok, index} <- read.(:zone_table) do
      # Regional aliases live beside canonical zones. Use the installed IANA
      # table for region IDs, then include all Etc entries, even symlinks.
      canonical =
        for line <- String.split(index, "\n"),
            [_, _, zone | _] <- [String.split(line, "\t")],
            not String.starts_with?(line, "#"),
            into: MapSet.new(),
            do: zone

      true = MapSet.size(canonical) > 0

      entries =
        for "/usr/share/zoneinfo/" <> zone <- String.split(data, "\n", trim: true),
            hd(String.split(zone, "/", parts: 2)) in @zones,
            MapSet.member?(canonical, zone) or String.starts_with?(zone, "Etc/"),
            Regex.match?(~r|\A[A-Za-z]+(?:/[a-zA-Z0-9+_-]+){1,3}\z|, zone),
            into: %{},
            do: {zone, zone}

      nonempty(entries)
    end
  end

  def invoke("system.openssl.version", [], read) do
    with {:ok, data} <- library(:openssl, read) do
      ["OpenSSL", version | _] = String.split(data)
      true = Regex.match?(~r/\A[0-9][0-9A-Za-z.\-+]{1,63}\z/, version)
      {:ok, "OpenSSL " <> version}
    end
  end

  def invoke("system.tls.groups", [], read) do
    with {:ok, data} <- library(:curves, read) do
      entries =
        for line <- String.split(data, "\n"),
            [_, curve] <- Regex.scan(~r/\A\s*([a-zA-Z0-9_.-]{1,80})\s*:/, line),
            into: %{},
            do: {curve, curve}

      with {:ok, curves} <- nonempty(entries) do
        {:ok, Map.merge(Map.new(@core_groups, &{&1, &1}), curves)}
      end
    end
  end

  def invoke("system.ssl.ciphers", [], read), do: ciphers(read)

  def invoke("system.ssl.ciphers-keyval", args, read)
      when args in [[], ["TLSv1.3"], ["pre-TLSv1.3"]] do
    with {:ok, ciphers} <- ciphers(read) do
      keys =
        for {name, row} <- ciphers,
            args == [] or args == ["TLSv1.3"] == (row.version == "TLSv1.3"),
            into: %{},
            do: {name, if(row.description == "", do: name, else: row.description)}

      {:ok, keys}
    end
  end

  def invoke(_, _, _), do: {:error, :invalid_parameters}

  defp ciphers(read) do
    with {:ok, data} <- library(:ciphers, read), {:ok, descriptions} <- descriptions(read) do
      entries =
        for line <- String.split(data, "\n"),
            [_, id, name, version, rest] <-
              Regex.scan(
                ~r/\A\s*(0x[0-9a-fA-F]{2},0x[0-9a-fA-F]{2})\s+-\s+([A-Za-z0-9_-]+)\s+([A-Za-z0-9.]+)\s+(.*)\z/,
                line
              ),
            into: %{} do
          fields =
            for [_, key, value] <-
                  Regex.scan(~r/(?:^|\s)(Kx|Au|Enc|Mac)=([A-Za-z0-9_()+.-]{1,64})(?=\s|$)/, rest),
                into: %{},
                do: {key, value}

          {name,
           Map.merge(fields, %{
             version: version,
             id: id,
             description: Map.get(descriptions, id, "")
           })}
        end

      nonempty(entries)
    end
  end

  defp descriptions(read) do
    case read.(:suites) do
      {:ok, data} ->
        suites =
          for [_, id, label] <-
                Regex.scan(~r/^"(0x[0-9A-F]{2},0x[0-9A-F]{2})",(TLS_[A-Za-z0-9_]{1,128}),/m, data),
              into: %{},
              do: {id, label}

        {:ok, suites}

      {:error, :unavailable} ->
        {:ok, %{}}

      error ->
        error
    end
  end

  defp library(id, read) do
    case read.(id) do
      {:error, :unavailable} -> read.(Map.fetch!(@fallback, id))
      result -> result
    end
  end

  defp nonempty(entries) when map_size(entries) > 0, do: {:ok, entries}
  defp nonempty(_), do: {:error, :invalid_response}
end
