defmodule GaoSense.Configd.BoundariesTest do
  use ExUnit.Case, async: false

  alias GaoSense.Configd.{Actions, Executor, Import, Protocol, Services, Settings}

  @moduletag :tmp_dir
  @stop """
  [stop]
  command:/usr/local/etc/rc.d/monit stop
  type:script
  allowed_groups:wheel,wwwonly
  """
  @status """
  [status]
  command:/usr/local/etc/rc.d/monit status
  errors:no
  type:script_output
  """

  test "service authorization requires the exact action, source, permissions and operation" do
    {:ok, definitions} = Actions.parse("actions_monit.conf", @stop <> @status)
    assert Services.authorized?("monit.stop", definitions["monit.stop"])
    refute Services.authorized?("monit.status", definitions["monit.status"])
    refute Services.authorized?("monit.restart", definitions["monit.stop"])
    refute Services.authorized?("monit.stop", nil)

    for {file, definition} <- [
          {"actions_monit.plugin.conf", @stop},
          {"actions_monit.conf", String.replace(@stop, "wheel,wwwonly", "wheel")},
          {"actions_monit.conf", String.replace(@stop, "allowed_groups:wheel,wwwonly", "")},
          {"actions_monit.conf", String.replace(@stop, "type:script", "type:script_output")},
          {"actions_monit.conf", String.replace(@stop, "monit stop", "monit status")},
          {"actions_monit.conf", @stop <> "parameters:%s\n"},
          {"actions_monit.conf", @stop <> "errors:no\n"},
          {"actions_monit.conf", @stop <> "cache_ttl:30\n"}
        ] do
      {:ok, altered} = Actions.parse(file, definition)
      assert Actions.mode("monit.stop", altered["monit.stop"]) == :catalog
      refute Services.authorized?("monit.stop", altered["monit.stop"])
    end
  end

  test "socket dispatch cannot execute a local service mutation or repurpose a status read", %{
    tmp_dir: dir
  } do
    path = Path.join(dir, "compatibility.json")
    File.write!(Path.join(dir, "actions_monit.conf"), @stop <> @status)
    assert {:ok, _} = Import.publish("<opnsense/>", dir, path)

    for args <- [[], ["status"], ["monit", "stop"]] do
      assert [1, "error", "local_only"] = request(path, ["compat.invoke", "monit.stop", args])
    end

    assert [1, "error", "invalid_request"] = request(path, ["monit.stop"])
    assert [1, "error", "invalid_request"] = request(path, ["services.stop", "monit"])

    for args <- [
          ["stop"],
          [nil],
          [false],
          [%{}],
          [[]],
          [""],
          [String.duplicate("a", 257)],
          ~w(a b c d)
        ] do
      assert [1, "error", "invalid_parameters"] =
               request(path, ["compat.invoke", "monit.status", args])
    end
  end

  test "edited support flags on disk cannot promote local actions or authorize another service",
       %{tmp_dir: dir} do
    path = Path.join(dir, "compatibility.json")
    File.write!(Path.join(dir, "actions_monit.conf"), @stop)
    assert {:ok, _} = Import.publish("<opnsense/>", dir, path)
    [1, %{"actions" => [row]} = data] = JSON.decode!(File.read!(path))
    assert row["support"] == "local"

    for altered <- [
          %{row | "native" => true},
          %{row | "support" => "partial"},
          %{row | "name" => "dnsmasq.reload"},
          %{row | "name" => "monit.status", "type" => "script_output"},
          row |> Map.delete("support") |> Map.put("native", true)
        ] do
      File.write!(path, JSON.encode!([1, %{data | "actions" => [altered]}]))
      assert {:error, :invalid_import} = Executor.invoke(path, altered["name"], [])
    end
  end

  test "a native neighbor read loses support if its TTL or options differ from the registered definition",
       %{tmp_dir: dir} do
    path = Path.join(dir, "compatibility.json")
    file = Path.join(dir, "actions_interface.conf")

    definition = """
    [list.arp]
    command:/usr/local/opnsense/scripts/interfaces/list_arp.py
    parameters:%s %s
    type:script_output
    cache_ttl:30
    """

    File.write!(file, definition)
    assert {:ok, %{actions: [%{native: true}]}} = Import.publish("<opnsense/>", dir, path)

    for modified <- [
          String.replace(definition, "cache_ttl:30", "cache_ttl:60"),
          String.replace(definition, "%s %s", "%s"),
          definition <> "allowed_groups:wheel\n"
        ] do
      File.write!(file, modified)
      assert {:ok, _} = Import.publish("<opnsense/>", dir, path)
      assert {:error, :catalog_only} = Executor.invoke(path, "interface.list.arp", [])
    end
  end

  test "the socket protocol rejects malformed patches before creating a trial", %{tmp_dir: dir} do
    path = Path.join(dir, "settings")
    server = start_supervised!({Settings, name: Settings, path: path})
    original = Settings.snapshot(server)

    for patch <- [
          %{},
          %{"counters" => nil},
          %{"counters" => "false", "interval" => 10},
          %{"interval" => 10, "revision" => 0},
          %{"counters" => false, "history" => []},
          %{"counters" => %{"enabled" => false}},
          %{"Interval" => 10}
        ] do
      assert [1, "error", "invalid_settings"] = request(path, ["settings.stage", 0, patch])
    end

    for interval <- ["10", 10.0, nil, [10], 11] do
      assert [1, "error", "invalid_interval"] =
               request(path, ["settings.stage", 0, %{"interval" => interval, "counters" => false}])
    end

    assert [1, "error", "invalid_request"] = request(path, ["settings.restore", 0, -1])
    assert [1, "error", "invalid_request"] = request(path, ["settings.restore", "0", 0])
    assert [1, "error", "unknown_revision"] = request(path, ["settings.restore", 0, 99])
    assert ^original = Settings.snapshot(server)
    assert [1, "ok", ticket] = request(path, ["settings.stage", 0, %{"counters" => false}])
    assert [1, "ok", true] = request(path, ["settings.cancel", ticket])
    assert ^original = Settings.snapshot(server)
  end

  defp request(path, args), do: Protocol.handle(JSON.encode!([1 | args]), path) |> JSON.decode!()
end
