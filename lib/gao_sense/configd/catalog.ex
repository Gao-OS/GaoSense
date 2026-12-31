defmodule GaoSense.Configd.Catalog do
  @moduledoc """
  Allowlisted fields crossing the import, daemon and web boundaries.
  Only projections reach this codec. No configuration tree or INI options.
  """

  @types ~w(none script script_output stream_output inline)
  alias GaoSense.Configd.ActionRegistry
  @max_bytes 393_216

  def max_bytes, do: @max_bytes

  # Accept only the versioned, bounded projection, including when loading
  # from disk. Reconstruct all keys instead of forwarding arbitrary JSON.
  def decode(%{
        "imported_at" => time,
        "config" =>
          %{
            "hostname" => hostname,
            "domain" => domain,
            "interfaces" => interfaces,
            "sections" => count
          } = raw,
        "actions" => actions
      })
      when is_integer(time) and time >= 0 and is_list(interfaces) and length(interfaces) <= 512 and
             is_integer(count) and count in 0..100_000 and
             is_list(actions) and length(actions) in 1..2048 do
    {:ok, _} = DateTime.from_unix(time, :millisecond)
    rows = Enum.map(actions, &action/1)
    names = Enum.map(rows, & &1.name)
    true = names == Enum.sort(Enum.uniq(names))

    {:ok,
     %{
       imported_at: time,
       config:
         template_fields(raw, %{
           hostname: optional(hostname, 253),
           domain: optional(domain, 253),
           sections: count,
           interfaces: Enum.map(interfaces, &interface/1)
         })
         |> read_options(raw)
         |> rc_options(raw),
       actions: rows
     }}
  rescue
    _ -> {:error, :invalid_import}
  end

  def decode(_), do: {:error, :invalid_import}

  defp read_options(config, %{
         "read_options" => %{
           "ipv6" => v6,
           "share_forward" => share,
           "hostwatch_enabled" => hostwatch,
           "stock_system_267" => stock,
           "development" => dev,
           "no_root" => no_root,
           "ikev1" => ikev1,
           "legacy_ikev1" => legacy_ikev1,
           "maintenance" => maintenance,
           "carp_vips" => count
         }
       })
       when is_boolean(v6) and is_boolean(share) and is_boolean(maintenance) and
              is_boolean(hostwatch) and is_boolean(stock) and is_boolean(dev) and
              is_boolean(no_root) and
              is_boolean(ikev1) and is_boolean(legacy_ikev1) and count in 0..100_000,
       do:
         Map.put(config, :read_options, %{
           ipv6: v6,
           share_forward: share,
           hostwatch_enabled: hostwatch,
           stock_system_267: stock,
           development: dev,
           no_root: no_root,
           ikev1: ikev1,
           legacy_ikev1: legacy_ikev1,
           maintenance: maintenance,
           carp_vips: count
         })

  defp read_options(config, raw) when not is_map_key(raw, "read_options"), do: config

  defp rc_options(config, %{"rc_options" => opts}),
    do:
      Map.put(config, :rc_options, GaoSense.Configd.RcOptions.validate!(opts, config.interfaces))

  defp rc_options(config, raw) when not is_map_key(raw, "rc_options"), do: config

  @template_keys ~w(captiveportal dnsmasq flowd ipfw kea monit netflow shaper kea_dhcp4 kea_dhcp6 kea_ddns kea_ctrl_agent)a
  def template_keys, do: @template_keys

  defp template_fields(%{"templates" => values}, config) when is_map(values) do
    flags =
      Map.new(@template_keys, fn key ->
        value = Map.fetch!(values, Atom.to_string(key))
        true = is_boolean(value)
        {key, value}
      end)

    Map.put(config, :templates, flags)
  end

  defp template_fields(raw, config) when not is_map_key(raw, "templates"), do: config

  defp optional(nil, _), do: nil
  defp optional(value, limit), do: identifier(value, limit)

  defp identifier(value, limit) when is_binary(value) and byte_size(value) in 1..limit//1 do
    true = Regex.match?(~r/\A[A-Za-z0-9_][A-Za-z0-9_.-]*\z/, value)
    value
  end

  defp interface(%{"id" => id, "device" => device, "enabled" => enabled})
       when is_boolean(enabled) do
    %{id: identifier(id, 64), device: optional(device, 64), enabled: enabled}
  end

  defp action(
         %{"name" => name, "type" => type, "parameterized" => params, "native" => native} = fields
       )
       when is_binary(name) and byte_size(name) in 1..192 and type in @types and
              is_boolean(params) and is_boolean(native) do
    true = Regex.match?(~r/\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+\z/, name)
    row = %{name: name, type: type, parameterized: params, native: native}

    row =
      case fields do
        %{"support" => scope} when scope in ["partial", "local"] and not native ->
          Map.put(row, :support, scope)

        _ when not is_map_key(fields, "support") ->
          row
      end

    true = ActionRegistry.valid?(row)
    row
  end
end
