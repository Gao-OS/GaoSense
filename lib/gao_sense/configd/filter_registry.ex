defmodule GaoSense.Configd.FilterRegistry do
  @moduledoc "Original PF definitions eligible for the local diagnostic operator."

  @scripts "/usr/local/opnsense/scripts/filter/"
  @state_size "{ pfctl -si | grep 'current entries' | awk '{print $1,$3}' && pfctl -s memory | grep states | awk '{print $3,$4}'; } 2>/dev/null;"

  @reads [
    {"list.tables", @scripts <> "list_tables.py", "", nil},
    {"list.table", @scripts <> "list_table.py", "%s", nil},
    {"list.states", @scripts <> "list_states.py",
     "--filter=%s --limit=%s --offset=%s --label=%s --sort_by=%s", nil},
    {"list.rule_ids", @scripts <> "list_rule_ids.py", "", nil},
    {"list.pfsync", @scripts <> "list_pfsync.py", "%s", nil},
    {"rule.stats", @scripts <> "rule_stats.py", "", "300"},
    {"diag.top", @scripts <> "pftop.py", "", "30"},
    {"diag.info", @scripts <> "pfstatistics.py", "%s", nil},
    {"diag.table_size", @scripts <> "pftablecount.py", "%s", nil},
    {"diag.state_size", @state_size, "", nil},
    {"find_table_references", @scripts <> "find_table_references.py", "%s", nil}
  ]

  def definitions do
    for {name, command, parameters, ttl} <- @reads do
      options = %{"type" => "script_output", "command" => command, "parameters" => parameters}
      options = if ttl, do: Map.put(options, "cache_ttl", ttl), else: options

      if name in ~w(list.tables list.rule_ids list.pfsync rule.stats diag.info diag.table_size diag.state_size) do
        {"filter." <> name, :native, :published, options}
      else
        {"filter." <> name, :local, :filter, options}
      end
    end
  end
end
