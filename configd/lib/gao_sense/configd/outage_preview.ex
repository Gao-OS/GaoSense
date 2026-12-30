defmodule GaoSense.Configd.OutagePreview do
  @moduledoc """
  Read-only operator checks before a shutdown, factory reset or PF state removal.
  Only aggregate counts leave this module.
  """
  alias GaoSense.Configd.{Config, FilterData}

  @power %{
    "system.reboot" => :reboot,
    "firmware.reboot" => :reboot,
    "system.halt" => :poweroff,
    "firmware.poweroff" => :poweroff,
    "system.reset_factory_defaults" => :factory_reset
  }

  @reset_records %{
    accounts: ~w(system user),
    certificates: ~w(cert),
    authorities: ~w(ca),
    virtual_ips: ~w(virtualip vip),
    gateways: ~w(OPNsense Gateways gateway_item),
    legacy_rules: ~w(filter rule),
    rules: ~w(OPNsense Firewall Filter rules rule),
    port_forwards: ~w(nat rule)
  }

  def dispatch(name, [], read) when is_map_key(@power, name) do
    {:ok, tree} = Config.parse(read.(:xml))
    devices = read.(:devices)
    config = Config.summary(tree)
    enabled = Enum.filter(config.interfaces, & &1.enabled)
    active = Enum.filter(enabled, &Map.has_key?(devices, &1.device))
    target = Map.fetch!(@power, name)

    result = %{
      preview: true,
      target: target,
      assigned: length(config.interfaces),
      enabled: length(enabled),
      enabled_missing_device: length(enabled) - length(active),
      enabled_with_addresses: Enum.count(active, &(devices[&1.device] != []))
    }

    if target == :factory_reset do
      counts = Map.new(@reset_records, fn {k, path} -> {k, length(Config.select(tree, path))} end)
      Map.merge(result, %{config_sections: config.sections, configured: counts})
    else
      result
    end
  end

  # A literal rule label is the only supported bulk selector. Never run
  # arbitrary substring filters and never turn a missing selector into "all".
  def dispatch("filter.kill.states", [label], read) do
    unless Regex.match?(~r/\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\z/, label),
      do: throw(:invalid_parameters)

    preview(read, :rule_label, fn age, _id ->
      age |> String.split(", ") |> Enum.member?("rlabel " <> label)
    end)
  end

  def dispatch("filter.kill.gateway_states", [address], read) do
    case FilterData.ip(address) do
      {:ok, ip} -> preview(read, :gateway, fn _age, id -> gateway(id) == ip end)
      _ -> throw(:invalid_parameters)
    end
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp gateway(id) do
    case Regex.run(~r/\s(?:gateway|route-to|reply-to|dup-to):?\s+(\S+)/, id) do
      [_, address] ->
        {:ok, ip} = FilterData.ip(address)
        ip

      nil ->
        nil
    end
  end

  defp preview(read, target, matching?) do
    text = read.(~w(-vv -s states))
    rows = FilterData.states(text)

    fields =
      Regex.scan(
        ~r/^ +age ([^\n]+)\n +id: ([a-f0-9]{16} +creatorid: [a-f0-9]{8}\b[^\n]*)$/mi,
        text,
        capture: :all_but_first
      )

    true = length(rows) == length(fields)

    affected =
      for {row, [age, id]} <- Enum.zip(rows, fields), matching?.(age, id), do: row

    %{
      preview: true,
      selector: target,
      scanned: length(rows),
      affected: length(affected),
      protocols: Enum.frequencies_by(affected, & &1.protocol),
      packets: Enum.sum_by(affected, & &1.packets),
      bytes: Enum.sum_by(affected, & &1.bytes)
    }
  end
end
