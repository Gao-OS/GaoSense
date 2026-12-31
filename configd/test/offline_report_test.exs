defmodule GaoSense.Configd.OfflineReportTest do
  use ExUnit.Case, async: true

  alias GaoSense.Configd.{
    ActionRegistry,
    Actions,
    Filter,
    Import,
    OfflineRegistry,
    OfflineReport,
    Protocol,
    Published,
    ReportGroups
  }

  @moduletag :tmp_dir
  @xml "<opnsense><system><hostname>test</hostname></system></opnsense>"
  @feed ~S"""
  <?xml version="1.0" encoding="UTF-8"?>
  <rss version="2.0" xmlns:atom="urn:test">
  <channel>
    <atom:link href="private-url" />
    <item><title><![CDATA[Release 1]]></title><pubDate>Dec 31</pubDate><link>private</link></item>
    <item><title>Patch &amp; Update</title><description><![CDATA[private body]]></description></item>
  </channel>
  </rss>
  """
  @services ~S|{"response":[{"name":"dnsmasq","status":true,"pidfile":"private"},{"name":"kea","id":"6","status":0}]}|
  @probe ~S|{"message":"private","payload":"private"}|
  @trace ~S|{"rows":[{"ttl":"1","host":"*","address":"","probes":"* *"},{"ttl":"2","host":"private","address":"192.0.2.1","probes":"1 ms"}],"error":"timeout reached"}|

  setup %{tmp_dir: dir} do
    for {name, _, _, fields} <- OfflineRegistry.definitions() do
      [topic, action] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{action}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs, store: %{dir: Path.join(dir, "cache"), uid: File.stat!(dir).uid}}
  end

  defp xml(:xml), do: @xml

  defp write(store, name, body),
    do: OfflineReport.write_snapshot(name, body, &xml/1, store, fn -> 200 end)

  defp read(store, name, at \\ 200),
    do: OfflineReport.read_snapshot(name, &xml/1, store, fn -> at end)

  test "native reads require a published summary or completed audit and never accept a destination",
       %{defs: defs, tmp_dir: dir} do
    path = Path.join(dir, "catalog")
    assert {:ok, _} = Import.publish(@xml, dir, path)
    no_read = fn _ -> flunk("unexpected probe") end

    for {name, row} <- defs do
      assert Actions.mode(name, row) == :native
      assert is_nil(ActionRegistry.local_scope(name))

      assert [1, "error", "invalid_parameters"] =
               Protocol.handle(JSON.encode!([1, "compat.invoke", name, ["target"]]), path)
               |> JSON.decode!()

      if name != "firmware.audit" do
        assert [1, "error", "unavailable"] =
                 Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
                 |> JSON.decode!()
      end

      assert {:error, :invalid_parameters} =
               Filter.invoke(name, ["example.invalid"], defs, no_read)

      for key <- ~w(command type parameters allowed_groups cache_ttl) do
        changed = %{row | options: Map.put(row.options, key, "changed")}
        assert {:error, :denied} = Filter.invoke(name, [], Map.put(defs, name, changed), no_read)
      end
    end
  end

  test "publications accept fresh typed input, refuse sampler and hide HA instance data", ctx do
    for {name, input, expected} <- [
          {"firmware.feed", @feed,
           %{
             "items" => [
               %{"title" => "Release 1", "published" => "Dec 31"},
               %{"title" => "Patch & Update", "published" => nil}
             ]
           }},
          {"system.ha.services_cached", @services, %{"running" => 1, "total" => 2}},
          {"interface.portprobe", @probe,
           %{"response_bytes" => 7, "message_present" => true, "received_data" => true}},
          {"interface.traceroute", @trace,
           %{"rows" => 2, "responses" => 1, "silent" => 1, "timeout" => true}}
        ] do
      group = ReportGroups.group(name)
      assert ReportGroups.manual?(group)
      refute ReportGroups.live?(name)

      reader = fn
        :xml -> @xml
        :archive_input -> input
      end

      none = fn _ -> flunk("denied before reading") end
      generation = fn -> [1] end
      assert {:error, :denied} = Published.collect(group, ctx.defs, none, generation, "sampler")

      assert {:error, :denied} =
               Published.collect(group, Map.delete(ctx.defs, name), none, generation)

      assert {:error, _} =
               Published.collect(
                 group,
                 ctx.defs,
                 fn
                   :xml -> @xml
                   :archive_input -> "bad"
                 end,
                 generation
               )

      assert {:ok, bytes, 1} = Published.collect(group, ctx.defs, reader, generation)
      refute bytes =~ ~r/private|dnsmasq|192\.0\.2/
      [2, "operator", ^group, at, [1], id, _] = JSON.decode!(bytes)
      expires = at + 1000 * OfflineRegistry.lifetime(name)

      assert {:ok, %{value: %{"live" => false, "report" => ^expected}}} =
               Published.decode(bytes, name, at, id, [1], expires - 1)

      assert {:error, :unavailable} = Published.decode(bytes, name, at, id, [1], expires + 1)
      assert {:error, :unavailable} = Published.decode(bytes, name, at, id, [2], at)
      fake = String.replace(bytes, ~s("operator"), ~s("sampler"))
      assert {:error, :unavailable} = Published.decode(fake, name, at, id, [1], at)
      # The input does not implicitly replace the private cache.
      assert {:error, :unavailable} = read(ctx.store, name)
    end
  end

  test "only a complete, unambiguous security job can supply the audit count", %{defs: defs} do
    head = "***GOT REQUEST TO AUDIT SECURITY***"
    report = head <> "\nprivate\n2 problem(s) in 1 installed package(s) found.\n***DONE***"

    assert {:ok, %{live: false, problems: 2} = result} =
             Filter.invoke("firmware.audit", [], defs, fn :audit_progress -> report end)

    assert {:ok, ^result} =
             GaoSense.Configd.Passive.invoke("firmware.audit", [], fn :audit_progress ->
               report
             end)

    refute JSON.encode!(result) =~ "private"

    for broken <- [
          String.replace(report, "AUDIT SECURITY", "UPDATE"),
          report <> "\nnext",
          head <> "\n***DONE***",
          head <> "\n" <> report,
          String.replace(report, "2 problem(s)", "error")
        ] do
      assert {:error, :unavailable} =
               Filter.invoke("firmware.audit", [], defs, fn :audit_progress -> broken end)
    end
  end

  test "reports retain projected fields only, enforce individual expiry and reject clock reversal",
       %{store: store} do
    for {name, input, ttl} <- [
          {"firmware.feed", @feed, 1800},
          {"system.ha.services_cached", @services, 5},
          {"interface.portprobe", @probe, 300},
          {"interface.traceroute", @trace, 300}
        ] do
      assert {:error, :unavailable} = read(store, name)
      assert {:ok, %{lifetime_seconds: ^ttl}} = write(store, name, input)
      assert {:ok, %{live: false, report: data}} = read(store, name, 200 + ttl - 1)
      file = Path.join(store.dir, name <> ".json")
      refute File.read!(file) =~ ~r/private|192\.0\.2|example.invalid/
      assert Bitwise.band(File.stat!(file).mode, 0o777) == 0o600
      assert {:error, :unavailable} = read(store, name, 200 + ttl)
      assert {:error, :unavailable} = read(store, name, 199)

      case name do
        "firmware.feed" ->
          assert %{
                   "items" => [
                     %{"title" => "Release 1", "published" => "Dec 31"},
                     %{"title" => "Patch & Update"}
                   ]
                 } = data

        "system.ha.services_cached" ->
          assert %{"running" => 1, "total" => 2, "services" => [%{"id" => ""}, %{"id" => "6"}]} =
                   data

        "interface.portprobe" ->
          assert %{"response_bytes" => 7, "received_data" => true, "message_present" => true} =
                   data

        "interface.traceroute" ->
          assert %{"rows" => 2, "responses" => 1, "silent" => 1, "timeout" => true} = data
      end
    end
  end

  test "unsafe feeds, metadata errors and duplicate keys cannot overwrite a prior import", %{
    store: store
  } do
    assert {:ok, _} = write(store, "firmware.feed", @feed)

    for body <- [
          "<rss/>",
          @feed <> "<rss/>",
          String.replace(@feed, "<rss", "<!DOCTYPE rss><rss"),
          String.replace(@feed, "Release 1", "<b>private</b>"),
          String.replace(@feed, "<pubDate>", "<title>second</title><pubDate>"),
          String.duplicate("1", 131_073)
        ] do
      assert {:error, _} = write(store, "firmware.feed", body)
    end

    assert {:ok, _} = read(store, "firmware.feed")

    for {name, body} <- [
          {"firmware.audit", "anything"},
          {"../file", "anything"},
          {"system.ha.services_cached", ~S|{"response":[],"response":[]}|},
          {"system.ha.services_cached", ~S|{"response":[{"status":"error","name":"bad"}]}|},
          {"interface.portprobe", ~S|{"payload":"","target":"private"}|},
          {"interface.traceroute", ~S|{"rows":[{}]}|}
        ] do
      assert {:error, _} = write(store, name, body)
    end
  end

  test "a malformed stored projection cannot escape its field contract", %{store: store} do
    name = "interface.portprobe"
    assert {:ok, _} = write(store, name, @probe)
    path = Path.join(store.dir, name <> ".json")
    [1, ^name, at, digest, data] = JSON.decode!(File.read!(path))

    for unsafe <- [
          Map.put(data, "private", "forbidden"),
          Map.put(data, "response_bytes", -1),
          %{}
        ] do
      File.write!(path, JSON.encode!([1, name, at, digest, unsafe]))
      assert {:error, :unavailable} = read(store, name)
    end
  end

  test "source drift and unsafe storage invalidate the snapshot", %{store: store} do
    name = "interface.portprobe"
    assert {:ok, _} = write(store, name, @probe)

    assert {:error, :unavailable} =
             OfflineReport.read_snapshot(name, fn :xml -> @xml <> "\n" end, store, fn -> 200 end)

    Process.put(:counter, 0)
    drift = fn :xml -> Integer.to_string(Process.put(:counter, 1)) end

    assert {:error, :unavailable} =
             OfflineReport.write_snapshot(name, @probe, drift, store, fn -> 200 end)

    path = Path.join(store.dir, name <> ".json")
    File.chmod!(path, 0o640)
    assert {:error, :unavailable} = read(store, name)
    File.chmod!(path, 0o600)
    File.ln!(path, path <> ".link")
    assert {:error, :unavailable} = read(store, name)
  end
end
