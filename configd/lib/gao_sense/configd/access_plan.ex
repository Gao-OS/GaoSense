defmodule GaoSense.Configd.AccessPlan do
  @moduledoc """
  Local account and SSH impact checks. Read public passwd and group fields
  only. Do not read master.passwd, run hooks or change any account.
  """
  alias GaoSense.Configd.Config
  @name ~r/\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,30}\z/

  def dispatch("auth." <> verb = action, [name], read)
      when verb in ~w(add.user sync.user sync.group user.changed) do
    unless Regex.match?(@name, name), do: throw(:invalid_parameters)
    {:ok, tree} = Config.parse(read.(:xml))
    users = records(tree, "user", "uid")
    groups = records(tree, "group", "gid")
    user = users[name]
    group = groups[name]
    local = if verb == "sync.group", do: entries(read.(:groups)), else: entries(read.(:passwd))

    result =
      case verb do
        "add.user" ->
          taken = MapSet.new(Map.values(local) ++ Enum.map(users, fn {_, row} -> row.id end))
          available = Enum.find(2000..65000, &(not MapSet.member?(taken, &1)))

          blocker =
            cond do
              user != nil or is_map_key(local, name) -> :already_exists
              available == nil -> :no_free_uid
              true -> nil
            end

          %{scope: :automation, free_uid: if(blocker == nil, do: available), blocker: blocker}

        "sync.user" ->
          shell = user != nil and (user.id == 0 or field(user.node, "shell") not in [nil, ""])
          sync(if(shell, do: user), local, name) |> Map.put(:shell, shell)

        "sync.group" ->
          members = if group, do: members(group.node), else: []
          known = MapSet.new(users, fn {_, row} -> row.id end)
          unresolved = Enum.count(members, &(not MapSet.member?(known, &1)))
          Map.merge(sync(group, local, name), %{members: length(members), unresolved: unresolved})

        "user.changed" ->
          count = if user, do: Enum.count(groups, fn {_, row} -> user.id in members(row.node) end)
          %{configured: user != nil, local: is_map_key(local, name), group_count: count}
      end

    Map.merge(result, %{preview: true, action: action, target: name})
  end

  def dispatch("openssh." <> verb = action, [], read) when verb in ~w(start stop restart) do
    {:ok, tree} = Config.parse(read.(:xml))
    enabled = Config.select(tree, ~w(system ssh enabled)) != []

    port =
      case Config.select(tree, ~w(system ssh port)) do
        [] -> 22
        [node] -> number(Config.text(node))
      end

    true = port in 1..65_535
    processes = length(Regex.scan(~r/^\s*[0-9]+\s+sshd(?:-session)?$/m, read.(:processes)))

    blocker =
      cond do
        verb == "stop" -> if processes == 0, do: :not_running
        not enabled -> :disabled
        verb == "start" and processes > 0 -> :already_running
        true -> nil
      end

    %{
      preview: true,
      action: action,
      enabled: enabled,
      port: port,
      processes: processes,
      disconnect_risk: processes > 0 and verb != "start",
      blocker: blocker
    }
  end

  def dispatch(_, _, _), do: throw(:invalid_parameters)

  defp sync(row, local, name) do
    id = local[name]
    target = row && row.id

    operation =
      cond do
        id == nil and target == nil -> :absent
        id != nil and id not in 2000..65000 -> :protected
        target != nil and target not in 2000..65000 -> :protected
        target == nil -> :remove
        id == target -> :update
        target in Map.values(local) -> :id_conflict
        id == nil -> :create
        true -> :change_id
      end

    %{operation: operation, current_id: id, configured_id: target}
  end

  defp entries(data) do
    rows =
      for line <- String.split(data, "\n", trim: true), not String.starts_with?(line, "#") do
        [name, _, id, _] = String.split(line, ":", parts: 4)
        {name, number(id)}
      end

    unique(rows)
  end

  defp records(tree, kind, key) do
    rows =
      for node <- Config.select(tree, ["system", kind]) do
        name = field(node, "name")
        true = is_binary(name) and name != ""
        {name, %{id: number(field(node, key)), node: node}}
      end

    true = length(Enum.uniq_by(rows, fn {_, row} -> row.id end)) == length(rows)
    unique(rows)
  end

  defp unique(rows) do
    if length(rows) > 8192, do: throw(:too_large)
    map = Map.new(rows)
    true = map_size(map) == length(rows)
    map
  end

  defp field(row, key) do
    case Config.select(row, [key]) do
      [] -> nil
      [node] -> Config.text(node)
    end
  end

  defp members(group) do
    for row <- Config.select(group, ["member"]),
        id <- String.split(Config.text(row), ",", trim: true),
        uniq: true,
        do: number(String.trim(id))
  end

  defp number(text) do
    true = Regex.match?(~r/\A[0-9]{1,10}\z/, text)
    String.to_integer(text)
  end
end
