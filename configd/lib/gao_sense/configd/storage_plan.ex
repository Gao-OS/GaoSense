defmodule GaoSense.Configd.StoragePlan do
  @moduledoc """
  Read-only ZFS preflight. Only permits pool and boot environment names,
  never paths, datasets or options. No bectl/zpool mutation is dispatched.
  """
  alias GaoSense.Configd.ApplianceInspection

  @name ~r/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\z/

  def dispatch("zfs." <> op, [pool], read) when op in ~w(scrub trim) do
    check_name!(pool)

    entries =
      for line <- String.split(read.(:pools_zfs), "\n", trim: true) do
        [name, status, size, free] = String.split(line, "\t")
        true = status in ~w(ONLINE DEGRADED FAULTED OFFLINE REMOVED UNAVAIL SUSPENDED)
        size = String.to_integer(size)
        free = String.to_integer(free)
        true = free >= 0 and size >= free
        %{pool: name, health: status, size_bytes: size, free_bytes: free}
      end

    case Enum.filter(entries, &(&1.pool == pool)) do
      [] ->
        throw(:unavailable)

      [row] ->
        Map.merge(row, %{
          preview: true,
          operation: op,
          blocker: if(row.health != "ONLINE", do: :pool_not_online)
        })
    end
  end

  def dispatch("zfs.snapshot." <> op, [argument], read)
      when op in ~w(activate clone create destroy rename) do
    {from, target} =
      case {op, String.split(argument, ":")} do
        {verb, [old, new]} when verb in ~w(clone rename) -> {check_name!(old), check_name!(new)}
        {"create", [new]} -> {nil, check_name!(new)}
        {verb, [old]} when verb in ~w(destroy activate) -> {check_name!(old), nil}
        _ -> throw(:invalid_parameters)
      end

    unless ApplianceInspection.dispatch("zfs.snapshot.supported", [], read).supported,
      do: throw(:unavailable)

    rows = ApplianceInspection.dispatch("zfs.snapshot.list", [], read)
    by_name = Map.new(rows, &{&1.name, &1})
    true = map_size(by_name) == length(rows)
    [current] = Enum.filter(rows, &String.contains?(&1.active, "N"))
    true = Enum.all?(rows, &Regex.match?(~r/\A(?:-|[NRT]{1,3})\z/, &1.active))
    source = by_name[from || current.name]

    blocker =
      cond do
        is_nil(source) -> :source_missing
        Map.has_key?(by_name, target) -> :target_exists
        op in ~w(destroy rename) and source.active != "-" -> :active
        op in ~w(destroy rename) and source.mountpoint != "-" -> :mounted
        op == "activate" and String.contains?(source.active, "R") -> :already_selected
        true -> nil
      end

    %{
      preview: true,
      operation: op,
      source: from || current.name,
      target: target,
      running: current.name,
      blocker: blocker
    }
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp check_name!(value) do
    unless Regex.match?(@name, value), do: throw(:invalid_parameters)
    value
  end
end
