defmodule GaoSense.Configd.ActionsTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.Actions

  @buffers "/usr/bin/netstat -m --libxo json"
  @interfaces "/usr/bin/netstat -i -n -W -b -d --libxo json"

  test "legacy and drop-in files share topics, case-sensitive dotted paths and sorted inventory" do
    {:ok, legacy} =
      Actions.parse("/conf/actions_example.conf", """
      [restart]
      command = /path/one
      parameters:--fixed
      type:script

      [diag.Dump-2]
      type:stream_output
      parameters:--name %s
      command:/path/two
      """)

    {:ok, addon} =
      Actions.parse("/conf/actions.d/actions_example.addon.conf", """
      [diag.names]
      type:inline
      command:template.list
      """)

    {:ok, merged} = Actions.merge(legacy, addon)
    assert {:ok, ^merged} = Actions.merge(addon, legacy)

    assert Actions.summary(merged) == [
             %{
               name: "example.diag.Dump-2",
               type: "stream_output",
               native: false,
               parameterized: true
             },
             %{name: "example.diag.names", type: "inline", native: false, parameterized: false},
             %{name: "example.restart", type: "script", native: false, parameterized: false}
           ]
  end

  test "INI defaults, literal percent signs, comments and blank lines follow the raw parser" do
    input = """
    # ignored
    [DEFAULT]
    Type=script
    allowed_groups=wheel,wwwonly
    cache_ttl = -1
    [lookup] ; note
    COMMAND : /path/dummy --value=a:b
    PARAMETERS : --name=%s
        --note=%(literal)s
    message:progress 100%
       ; comment
    description = First # literal ; text

       second
    Errors:no
    [other]
    type:script_output
    command: /path/other
    parameters:
    """

    {:ok, actions} = Actions.parse("actions_metadata.conf", String.replace(input, "\n", "\r\n"))
    assert actions["metadata.lookup"].type == "script"

    assert actions["metadata.lookup"].options == %{
             "command" => "/path/dummy --value=a:b",
             "parameters" => "--name=%s\n--note=%(literal)s",
             "message" => "progress 100%",
             "description" => "First # literal ; text\n\nsecond",
             "type" => "script",
             "allowed_groups" => "wheel,wwwonly",
             "cache_ttl" => "-1",
             "errors" => "no"
           }

    assert actions["metadata.other"].options["parameters"] == ""
    assert actions["metadata.other"].type == "script_output"
  end

  test "unknown and missing types become none and payloads cannot leak through summaries or inspect" do
    {:ok, result} =
      Actions.parse("actions_other.conf", """
      [missing]
      command:SECRET
      [custom]
      type:SECRET
      command:/path/script
      parameters:SECRET %s
      message:SECRET
      description:SECRET
      environment:SECRET
      """)

    refute inspect(result) =~ "SECRET"
    refute JSON.encode!(Actions.summary(result)) =~ "SECRET"
    assert Enum.all?(Actions.summary(result), &(&1.type == "none" and not &1.native))
  end

  test "only pinned definitions can be projected onto native metrics" do
    for {topic, name, command} <- [
          {"system", "show.mbuf", @buffers},
          {"interface", "show.memory", @buffers},
          {"interface", "show.interfaces", @interfaces}
        ] do
      key = topic <> "." <> name
      filename = "actions_" <> topic <> ".conf"
      definition = "[#{name}]\ntype:script_output\ncommand:#{command}\n"
      {:ok, exact} = Actions.parse(filename, definition <> "parameters:\nmessage:Test\n")
      assert Actions.native?(key, exact[key])
      assert [%{native: true, parameterized: false}] = Actions.summary(exact)
      {:ok, addon} = Actions.parse("actions_" <> topic <> ".plugin.conf", definition)
      refute Actions.native?(key, addon[key])

      for changed <- [
            definition <> "parameters:%s",
            definition <> "parameters:-m",
            definition <> "allowed_groups:wheel",
            definition <> "environment:ignored",
            definition <> "errors:no",
            definition <> "cache_ttl:1",
            String.replace(definition, "script_output", "script"),
            String.replace(definition, command, command <> " extra"),
            "[DEFAULT]\nallowed_groups:wheel\n" <> definition
          ] do
        {:ok, parsed} = Actions.parse(filename, changed)
        refute Actions.native?(key, parsed[key])
      end
    end
  end

  test "duplicate leaves and subtree conflicts are rejected in every ordering" do
    {:ok, leaf} = Actions.parse("actions_topic.conf", "[show]\n")
    {:ok, subtree} = Actions.parse("actions_topic.extra.conf", "[show.info]\n")

    for {a, b} <- [{leaf, leaf}, {leaf, subtree}, {subtree, leaf}] do
      assert {:error, :invalid_actions} = Actions.merge(a, b)
    end

    for invalid <- [
          "[show]\n[show.info]",
          "[show.info]\n[show]",
          "[show]\n[show]",
          "[show]\ncommand:one\nCOMMAND=two"
        ] do
      assert {:error, :invalid_actions} = Actions.parse("actions_test.conf", invalid)
    end
  end

  test "rejects invalid topic, section, syntax, encoding or incomplete executable action" do
    for invalid <- ["actions_.conf", "actions_foo.conf.bak", "actions_foo bar.conf", "wrong.conf"] do
      assert {:error, :invalid_actions} = Actions.parse(invalid, "[ignored]")
    end

    for invalid <- [
          "command:outside",
          "[missing",
          "[two parts]",
          "[show..bad]",
          "[show]\nnot-an-option",
          "[show]\ncommand:bad\0",
          "[show]\ntype:script\n",
          "[show]\ntype:inline\ncommand:",
          <<255>>
        ] do
      assert {:error, :invalid_actions} = Actions.parse("actions_test.conf", invalid)
    end
  end

  test "file, field, line and action count limits fail atomically" do
    for data <- [
          String.duplicate("a", 1_048_577),
          String.duplicate("#\n", 32_769),
          "[show]\n" <> Enum.map_join(1..129, "\n", &"key#{&1}:value"),
          Enum.map_join(1..2_049, "\n", &"[item#{&1}]")
        ] do
      assert {:error, :too_large} = Actions.parse("actions_test.conf", data)
    end
  end
end
