defmodule GaoSense.Configd.ImportTest do
  use ExUnit.Case, async: false
  import Bitwise, only: [band: 2]
  alias GaoSense.Configd
  alias GaoSense.Configd.{Catalog, Client, Import, Monitor, Protocol}

  @xml """
  <opnsense>
    <system><hostname>gateway</hostname><user><password>PRIVATE</password></user></system>
    <interfaces><wan><if>igb0</if><enable/><descr>中文 PRIVATE</descr></wan></interfaces>
    <OPNsense><Plugin><credential>PRIVATE</credential></Plugin></OPNsense>
    <cert><prv>PRIVATE</prv></cert>
  </opnsense>
  """
  @interface """
  [show.interfaces]
  type:script_output
  command:/usr/bin/netstat -i -n -W -b -d --libxo json
  [show.memory]
  type:script_output
  command:/usr/bin/netstat -m --libxo json
  """
  @system """
  [show.mbuf]
  type:script_output
  command:/usr/bin/netstat -m --libxo json
  [restart]
  type:script
  command:/not/a/command PRIVATE
  parameters:PRIVATE %s
  message:PRIVATE
  """

  setup do
    tmp = Path.join(System.tmp_dir!(), "gsimp-" <> Base.encode16(:crypto.strong_rand_bytes(6)))
    directory = Path.join(tmp, "conf")
    File.mkdir_p!(Path.join(directory, "actions.d"))
    File.chmod!(tmp, 0o700)
    File.write!(Path.join(directory, "actions_interface.conf"), @interface)
    File.write!(Path.join(directory, "actions.d/actions_system.conf"), @system)
    File.write!(Path.join(directory, "ignore.txt"), "not an action")
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{dir: directory, path: Path.join(tmp, "compatibility.json"), tmp: tmp}
  end

  test "imports both layouts together, and only projected fields survive", ctx do
    assert {:error, :not_imported} = Import.load(ctx.path)
    assert {:ok, summary} = Import.publish(@xml, ctx.dir, ctx.path)
    assert {:ok, ^summary} = Import.load(ctx.path)
    assert 0o600 == band(File.stat!(ctx.path).mode, 0o777)
    assert %{hostname: "gateway", sections: 4, interfaces: [%{device: "igb0"}]} = summary.config
    assert Enum.count(summary.actions, & &1.native) == 3

    assert %{name: "system.restart", native: false, parameterized: true} =
             Enum.at(summary.actions, 2)

    for bytes <- [File.read!(ctx.path), request(["compat.snapshot"], ctx.path)] do
      refute bytes =~ "PRIVATE"
      refute bytes =~ "/usr/bin"
      refute bytes =~ "command"
      refute bytes =~ "password"
    end
  end

  test "ambiguous overlays, malformed XML, symlinks or oversized files preserve the last success",
       ctx do
    assert {:ok, summary} = Import.publish(@xml, ctx.dir, ctx.path)
    previous = File.read!(ctx.path)
    assert {:error, :invalid_config} = Import.publish("<not-valid>", ctx.dir, ctx.path)
    overlay = Path.join(ctx.dir, "actions_system.plugin.conf")
    File.write!(overlay, "[restart]\ntype:none")
    assert {:error, :invalid_actions} = Import.publish(@xml, ctx.dir, ctx.path)
    File.write!(overlay, String.duplicate("x", 1_048_577))
    assert {:error, :too_large} = Import.publish(@xml, ctx.dir, ctx.path)
    File.rm!(overlay)
    File.ln_s!(ctx.path, overlay)
    assert {:error, :invalid_actions} = Import.publish(@xml, ctx.dir, ctx.path)
    assert previous == File.read!(ctx.path)
    assert {:ok, ^summary} = Import.load(ctx.path)
    assert Enum.sort(File.ls!(ctx.tmp)) == ["compatibility.json", "conf"]
  end

  test "empty action sets and unsafe or damaged snapshots fail closed", ctx do
    File.rm_rf!(ctx.dir)
    File.mkdir!(ctx.dir)
    assert {:error, :invalid_actions} = Import.publish(@xml, ctx.dir, ctx.path)

    for data <- ["broken", "[2,{}]", "[1,{}]", String.duplicate(" ", Catalog.max_bytes() + 1)] do
      File.write!(ctx.path, data)
      File.chmod!(ctx.path, 0o600)
      assert {:error, :invalid_import} = Import.load(ctx.path)
    end

    File.write!(Path.join(ctx.dir, "actions_interface.conf"), @interface)
    assert {:ok, _} = Import.publish(@xml, ctx.dir, ctx.path)
    File.chmod!(ctx.path, 0o644)
    assert {:error, :invalid_import} = Import.load(ctx.path)
    File.rm!(ctx.path)
    File.ln_s!(ctx.dir, ctx.path)
    assert {:error, :invalid_import} = Import.load(ctx.path)
  end

  test "import fields cannot expand the dispatch set or override the supported schema", ctx do
    assert {:ok, _} = Import.publish(@xml, ctx.dir, ctx.path)
    [1, data] = JSON.decode!(File.read!(ctx.path))
    assert {:ok, safe} = Catalog.decode(Map.put(data, "secret", "PRIVATE"))
    refute inspect(safe) =~ "PRIVATE"
    first = hd(data["actions"])

    for changed <- [
          [first, first],
          [%{first | "name" => "settings.stage"}],
          [%{first | "parameterized" => true}],
          [%{first | "type" => "script"}],
          [%{first | "native" => "yes"}]
        ] do
      assert {:error, :invalid_import} = Catalog.decode(%{data | "actions" => changed})
    end
  end

  test "no command or user-supplied parameter can be forwarded to the dispatcher", ctx do
    file = Path.join(ctx.dir, "actions.d/actions_system.conf")
    File.write!(file, @system <> "allowed_groups:wheel\n")
    File.write!(Path.join(ctx.dir, "actions_settings.conf"), "[status]\ntype:none\n")
    assert {:ok, _} = Import.publish(@xml, ctx.dir, ctx.path)
    assert [1, "error", "catalog_only"] = response(["compat.invoke", "settings.status"], ctx.path)
    assert [1, "error", "catalog_only"] = response(["compat.invoke", "system.restart"], ctx.path)
    assert [1, "error", "unknown_action"] = response(["compat.invoke", "other"], ctx.path)

    for invalid <- [
          ["compat.snapshot", "other"],
          ["compat.invoke", 1],
          ["compat.invoke", "system.show.mbuf", "extra"]
        ] do
      assert [1, "error", "invalid_request"] = response(invalid, ctx.path)
    end

    File.write!(file, String.replace(@system, "netstat", "modified"))
    assert {:ok, _} = Import.publish(@xml, ctx.dir, ctx.path)

    assert [1, "error", "catalog_only"] =
             response(["compat.invoke", "system.show.mbuf"], ctx.path)
  end

  @tag :unix
  test "a live daemon sees a new catalog without restart, while invalid imports leave monitoring usable",
       ctx do
    path = Path.join(ctx.tmp, "control.sock")

    read = fn ->
      {:ok,
       %{
         version: "fixture",
         visibility: :restricted,
         services: [],
         interfaces: [],
         traffic: [%{name: "lo0", rx: 1, tx: 3}],
         mbuf: %{used: 2, cached: 1, total: 3}
       }}
    end

    start_supervised!({Configd, path: Path.join(ctx.tmp, "settings"), socket: path, read: read})
    assert {:error, :not_imported} = Client.compatibility(path)
    assert {:error, :not_imported} = Client.invoke("system.show.mbuf", path)
    assert {:ok, _} = Import.publish(@xml, ctx.dir, ctx.path)
    assert {:ok, %{imported_at: %DateTime{}} = imported} = Client.compatibility(path)

    assert Enum.any?(1..100, fn _ ->
             case Monitor.current() do
               {:ok, _} ->
                 true

               _ ->
                 Process.sleep(10)
                 false
             end
           end)

    assert {:ok, %{compat: ^imported, sampled_at: timestamp}} = Client.snapshot(path)

    for action <- ["system.show.mbuf", "interface.show.memory"] do
      assert {:ok, %{sampled_at: ^timestamp, value: %{total: 3}}} = Client.invoke(action, path)
    end

    assert {:ok, %{value: [%{name: "lo0"}]}} = Client.invoke("interface.show.interfaces", path)
    assert {:error, :catalog_only} = Client.invoke("system.restart", path)
    File.write!(ctx.path, "broken")
    assert {:error, :invalid_import} = Client.compatibility(path)
    assert {:error, :invalid_import} = Client.invoke("system.show.mbuf", path)
    assert {:ok, %{compat: :invalid, version: "fixture"}} = Client.snapshot(path)
  end

  defp request(args, path), do: Protocol.handle(JSON.encode!([1 | args]), path)
  defp response(args, path), do: request(args, path) |> JSON.decode!()
end
