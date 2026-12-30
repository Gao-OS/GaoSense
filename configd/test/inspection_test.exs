defmodule GaoSense.Configd.InspectionTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{Actions, Filter, Import, InspectionRegistry, Lookup, Protocol}

  @moduletag :tmp_dir
  @xml """
  <opnsense>
    <system><secret>private</secret></system>
    <filter><rule><interface>wan</interface><type>block</type><descr>private</descr>
      <source><any/></source><destination><address>192.0.2.1</address><port>80</port></destination>
    </rule></filter>
    <nat><outbound><rule><interface>lan</interface><target>wanip</target>
      <source><network>lan</network></source></rule></outbound></nat>
    <OPNsense><Gateways><gateway_item><name>GW</name><interface>wan</interface>
      <gateway>192.0.2.2</gateway><ipprotocol>inet</ipprotocol><monitor>private</monitor>
    </gateway_item></Gateways></OPNsense>
  </opnsense>
  """

  setup %{tmp_dir: dir} do
    for {name, _, _, fields} <- InspectionRegistry.definitions() do
      [topic, action] = String.split(name, ".", parts: 2)
      opts = Enum.map_join(fields, "\n", fn {k, v} -> "#{k}:#{v}" end)
      File.write!(Path.join(dir, "actions_#{topic}.conf"), "[#{action}]\n#{opts}\n", [:append])
    end

    {:ok, defs} = Import.inventory(dir)
    %{defs: defs}
  end

  test "the socket cannot invoke privileged reads even with a valid imported definition", %{
    tmp_dir: dir,
    defs: defs
  } do
    path = Path.join(dir, "compatibility.json")
    assert {:ok, _} = Import.publish(@xml, dir, path)

    for {name, mode, _, _} <- InspectionRegistry.definitions() do
      assert Actions.mode(name, defs[name]) == mode
      drifted = put_in(defs, [name, Access.key!(:options), "allowed_groups"], "other")
      assert Actions.mode(name, drifted[name]) == :catalog
      assert {:error, :denied} = Filter.invoke(name, [], drifted, fn _ -> flunk("probe") end)

      if mode == :local do
        assert [1, "error", "local_only"] =
                 Protocol.handle(JSON.encode!([1, "compat.invoke", name, []]), path)
                 |> JSON.decode!()

        assert {:error, :invalid_parameters} =
                 Filter.invoke(name, ["--reset"], defs, fn _ -> flunk("probe") end)
      else
        if GaoSense.Configd.ActionRegistry.lookup(name).handler in [
             :observation,
             :passive,
             :published
           ] do
          assert {:error, :invalid_parameters} =
                   Filter.invoke(name, ["--reset"], defs, fn _ -> flunk("probe") end)
        else
          assert {:error, :denied} = Filter.invoke(name, [], defs, fn _ -> flunk("probe") end)
        end
      end
    end
  end

  test "stock read variants admit no additional flags, groups or unreviewed sources" do
    alias GaoSense.Configd.ActionRegistry

    for {name, field, value, mode} <- [
          {"interface.list.assign-opts", "cache_ttl", "30", :partial},
          {"interface.routes.list", "parameters", "%s %s", :partial},
          {"system.diag.disk", "command", "/bin/df -ahT --libxo json", :native}
        ] do
      %{options: opts, source: file} = ActionRegistry.lookup(name)
      variant = Map.replace!(opts, field, value)
      assert ActionRegistry.match_definition(name, file, variant) == mode
      assert ActionRegistry.match_definition(name, "actions_other.conf", variant) == :catalog

      for changed <- [
            Map.put(variant, "allowed_groups", "wheel"),
            Map.put(variant, field, value <> " extra")
          ] do
        assert ActionRegistry.match_definition(name, file, changed) == :catalog
      end
    end
  end

  test "only the two exact 26.7 DHCP help variants share the baseline handlers", %{defs: defs} do
    for name <- ~w(dnsmasq.list.dhcp_options dnsmasq.list.dhcp_options6) do
      old = put_in(defs[name].options["cache_ttl"], "86400")
      assert Actions.mode(name, old[name]) == :native

      for {key, value} <- [
            {"cache_ttl", "60"},
            {"parameters", "%s"},
            {"command", "other"},
            {"allowed_groups", "wheel"}
          ] do
        other = put_in(old[name].options[key], value)
        assert Actions.mode(name, other[name]) == :catalog
      end

      assert Actions.mode(name, %{old[name] | source: "actions_dnsmasq.other.conf"}) == :catalog
    end

    diverts = put_in(defs["filter.list.diverts"].options["cache_ttl"], "86400")
    assert Actions.mode("filter.list.diverts", diverts["filter.list.diverts"]) == :catalog
  end

  test "DHCP options overlay local help on quoted IANA names and bound expansion" do
    read = fn
      :dhcp4 ->
        {:ok,
         "Code,Name\r\n0,Pad\r\n3,Router\r\n4,\"TIME,\r\nSERVER\"\r\n5-7,Unassigned\r\n255,End"}

      :dhcp6 ->
        {:ok, "0,Reserved\n23,DNS\n30-65535,Unassigned"}

      :help4 ->
        {:ok, "Supported options:\n    3 router\n  6 dns-server\n"}

      :help6 ->
        {:ok, " 24 domain-search\n"}
    end

    assert {:ok,
            %{"Common" => %{"3" => "router [3]"}, "Assigned" => assigned, "Unassigned" => unused}} =
             Lookup.invoke("dnsmasq.list.dhcp_options", [], read)

    assert assigned == %{"4" => "time, server [4]"}
    assert Map.keys(unused) |> Enum.sort() == ["5", "7"]

    assert {:ok, %{"Assigned" => %{"23" => "dns [23]"}, "Unassigned" => empty}} =
             Lookup.invoke("dnsmasq.list.dhcp_options6", [], read)

    assert empty == %{}

    assert {:error, :too_large} =
             Lookup.invoke("dnsmasq.list.dhcp_options6", [], fn
               :dhcp6 -> {:ok, "1-65535,Expanded"}
               key -> read.(key)
             end)
  end

  test "MAC vendor lookup joins only exact neighbor entries and pages records" do
    read = fn
      :oui ->
        {:ok,
         "Registry,Assignment,Organization\nMA-L,AABBCC,\"Name, \"\"A\"\"\",private\n" <>
           Enum.map_join(
             1..100,
             "\n",
             &"MA-L,#{String.pad_leading(to_string(&1), 6, "0")},Name,private"
           )}

      :arp ->
        {:ok,
         ~s({"arp":{"arp-cache":[{"mac-address":"AA:BB:CC:00:11:22","ip-address":"192.0.2.1","interface":"igb0"}]}})}

      :ndp ->
        {:ok,
         ~s({"ndp":{"neighbor-cache":[{"mac-address":"aa:bb:cc:00:11:22","address":"fe80::1%igb0","interface":"igb0"}]}})}
    end

    assert {:ok, %{ip: ["192.0.2.1"], ip6: ["fe80::1%igb0"], org: "Name, \"A\""} = row} =
             Lookup.invoke("interface.capture.macinfo", ["aa:bb:cc:00:11:22"], read)

    assert {:ok, [^row]} = Lookup.invoke("interface.capture.macinfo", [], read)

    assert {:ok, %{vendors: page, next: 100, total: 101, sha256: digest}} =
             Lookup.invoke("interface.list.macdb", [], read)

    assert map_size(page) == 100
    assert byte_size(digest) == 64

    assert {:ok, %{sha256: ^digest, vendors: %{"AABBCC" => "Name, \"A\""}, next: nil}} =
             Lookup.invoke("interface.list.macdb", ["100"], read)

    refute JSON.encode!(page) =~ "private"
  end

  test "GeoIP includes valid update metadata without leaking download paths or URLs" do
    data = %{
      address_count: 200,
      file_count: 5,
      timestamp: "2026-12-30T12:34:56",
      locations_filename: "private/Locations.csv",
      url: "private",
      address_sources: %{IPv4: "private/IPv4.csv", IPv6: nil, source: "private"}
    }

    read = fn row ->
      Lookup.invoke("filter.geoip.stats", [], fn :geoip -> {:ok, JSON.encode!(row)} end)
    end

    assert {:ok, result} = read.(data)
    refute JSON.encode!(result) =~ "private"
    assert result["locations_filename"] == "Locations.csv"
    assert result["address_sources"] == %{"IPv4" => "IPv4.csv", "IPv6" => nil}
    assert result["timestamp"] == data.timestamp
    assert {:error, :invalid_response} = read.(%{data | timestamp: "invalid"})
    assert {:error, :invalid_response} = read.(%{data | locations_filename: "host?secret"})
  end

  test "only supported spellings can request a diagnostic" do
    assert {:ok, %{"8000" => "Intrusion Detection"}} = Lookup.invoke("filter.list.diverts", [])

    assert {:ok, %{address_count: 10, file_count: 2}} =
             Lookup.invoke("filter.geoip.stats", [], fn :geoip ->
               {:ok, ~s({"address_count":10,"file_count":2,"token":"private"})}
             end)

    for {name, arg} <- [
          {"interface.list.macdb", "-1"},
          {"interface.capture.macinfo", "ab:01"},
          {"filter.geoip.stats", "/tmp/file"},
          {"dnsmasq.list.dhcp_options", "--version"}
        ] do
      assert {:error, :invalid_parameters} =
               Lookup.invoke(name, [arg], fn _ -> flunk("probe") end)
    end

    assert {:error, :invalid_response} =
             Lookup.invoke("interface.list.macdb", [], fn :oui -> {:ok, "\"bad"} end)
  end

  test "local XML and generated PF readers project only selected fields", %{defs: defs} do
    read = fn
      :xml ->
        @xml

      :internal ->
        ~s({"source_nat":[{"interface":"wan","token":"private"}],"destination_nat":[{"to_port":"80"}],"filter":[{"type":"pass"}]})

      ~w(-s osfp) ->
        "OS fingerprints\nClass Version Subtype\nFreeBSD\t15\n"
    end

    invoke = fn name ->
      assert {:ok, rows} = Filter.invoke(name, [], defs, read)
      refute JSON.encode!(rows) =~ "private"
      rows
    end

    assert [%{address: "192.0.2.2", name: "GW"}] = invoke.("interface.gateways.list")

    assert [%{source: %{any: true}, destination: %{port: "80"}}] =
             invoke.("filter.list.legacy_rules")

    assert [%{target: "wanip", source: %{network: "lan"}}] =
             invoke.("filter.list.legacy_outbound_nat")

    assert [%{"interface" => "wan"}] = invoke.("filter.list.automatic_source_nat")
    assert [%{"to_port" => "80"}] = invoke.("filter.list.automatic_destination_nat")
    assert [%{"type" => "pass"}] = invoke.("filter.list.non_mvc_rules")
    assert ["FreeBSD 15"] = invoke.("filter.list.osfp")
  end

  test "DNS reads never reset statistics or emit TXT payloads or DHCP client IDs", %{defs: defs} do
    read = fn
      :leases ->
        "duid private\n12 aa:bb:cc:dd:ee:ff 192.0.2.3 name private\n42 1 2001:db8::1 name private\n"

      :checkconf ->
        :ok

      {:unbound, "status"} ->
        "version: 1\nunbound (pid 42) is running...\n"

      {:unbound, "stats_noreset"} ->
        "total.num.queries=15\ntime.up=10.00002\n"

      {:unbound, "list_insecure"} ->
        "test.\n"

      {:unbound, "list_local_zones"} ->
        "internal. static\n"

      {:unbound, "list_local_data"} ->
        "test. 42 IN TXT private\n"

      {:unbound, "dump_cache"} ->
        "START_RRSET_CACHE\ntest. IN TXT private\nEND_RRSET_CACHE\n"

      {:unbound, "dump_infra"} ->
        "192.0.2.9 test. ttl 5 rtt 10 lame\n"
    end

    inspect = fn name ->
      assert {:ok, data} = Filter.invoke(name, [], defs, read)
      refute JSON.encode!(data) =~ "private"
      data
    end

    assert %{records: [%{hwaddr: "aa:bb:cc:dd:ee:ff"}, %{hwaddr: nil}]} =
             inspect.("dnsmasq.list.leases")

    assert %{valid: true} = inspect.("unbound.check")
    assert %{status: :running} = inspect.("unbound.status")
    assert %{"total.num.queries" => "15"} = inspect.("unbound.stats")
    assert ["test."] = inspect.("unbound.listinsecure")
    assert [%{type: "static"}] = inspect.("unbound.listlocalzones")
    assert [%{rrtype: "TXT", ttl: 42}] = inspect.("unbound.listlocaldata")
    assert [%{rrtype: "TXT", ttl: nil}] = inspect.("unbound.dumpcache")
    assert [%{lame: true, counters: %{"rtt" => 10}}] = inspect.("unbound.dumpinfra")
  end
end
