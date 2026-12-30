defmodule GaoSense.Configd.DriftReportTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.{DriftReport, EditControl, PFAnchor, PrivateFiles}
  @moduletag :tmp_dir
  @xml """
  <opnsense><system><password>PRIVATE</password></system>
  <interfaces><lan><if>igb0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
  <opt1><if>igb2</if></opt1><opt2><if>igb3</if></opt2></interfaces>
  <vlans><vlan><vlanif>vlan0.7</vlanif><if>igb0</if><tag>7</tag></vlan></vlans>
  <bridges><bridged><bridgeif>bridge2</bridgeif><members>opt1,opt2</members></bridged></bridges>
  <laggs><lagg><laggif>lagg1</laggif><members>igb4,igb5</members>
  <proto>failover</proto><primary_member>igb4</primary_member></lagg></laggs>
  <virtualip><vip><interface>lan</interface><mode>ipalias</mode><subnet>192.0.2.50</subnet><subnet_bits>32</subnet_bits></vip></virtualip>
  <OPNsense><Gateways><gateway_item><name>GW</name><gateway>192.0.2.2</gateway><interface>lan</interface></gateway_item></Gateways></OPNsense>
  <staticroutes><route><network>198.51.100.0/24</network><gateway>GW</gateway><enabled>1</enabled></route></staticroutes></opnsense>
  """
  @live """
  igb0: flags=8843<UP> metric 0 mtu 1500
  \tinet 192.0.2.1/24 broadcast 192.0.2.255
  \tinet 192.0.2.50/32 broadcast 192.0.2.50
  \tdescription: PRIVATE
  vlan0.7: flags=8042 metric 0 mtu 1500
  \tvlan: 7 vlanproto: 802.1q vlanpcp: 0 parent interface: igb0
  bridge2: flags=8042 metric 0 mtu 1500
  \tmember: igb3 flags=143
  \tmember: igb2 flags=143
  lagg1: flags=8842 metric 0 mtu 1500
  \tlaggproto failover
  \tlaggport: igb4 flags=5<MASTER,ACTIVE>
  \tlaggport: igb5 flags=0<>
  """

  defp run("/sbin/ifconfig", ~w(-f inet:cidr -a)), do: {:ok, @live}

  defp run("/usr/bin/netstat", ~w(-rWn -f inet --libxo json)) do
    path = ~w(statistics route-information route-table rt-family)

    route = %{
      "destination" => "198.51.100.0/24",
      "gateway" => "192.0.2.2",
      "flags" => "UGS",
      "interface-name" => "igb0",
      "weight" => 1,
      "mtu" => 1500
    }

    family = %{"address-family" => "Internet", "rt-entry" => [route]}
    {:ok, JSON.encode!(Enum.reduce(Enum.reverse(path), [family], &%{&1 => &2}))}
  end

  setup %{tmp_dir: dir} do
    File.chmod!(dir, 0o700)
    path = Path.join(dir, "config.xml")
    :ok = PrivateFiles.replace(path, @xml)

    %{
      input: %{
        revision: 7,
        source: %{path: path, uid: File.stat!(dir).uid},
        policy: nil,
        profiles: nil,
        policy_ready: true
      }
    }
  end

  test "compares loopback declarations without exposing descriptions or offering assigned devices",
       %{input: ctx} do
    models = """
    <Interfaces><loopbacks version="1.0.0">
    <loopback><deviceId>37</deviceId><description>PRIVATE</description></loopback>
    <loopback><deviceId>38</deviceId></loopback></loopbacks></Interfaces>
    """

    xml =
      @xml
      |> String.replace("</OPNsense>", models <> "</OPNsense>")
      |> String.replace("</interfaces>", "<opt3><if>lo38</if></opt3></interfaces>")

    :ok = PrivateFiles.replace(ctx.source.path, xml)
    report = DriftReport.sample(ctx, &run/2)
    refute inspect(report) =~ "PRIVATE"

    assert [
             %{expected: "Unassigned loopback", actual: "Absent", target: "lo37"},
             %{expected: "Assigned loopback", actual: "Absent", target: "lo38"}
           ] =
             Enum.filter(report.items, &(&1.kind == "loopback"))

    runner = fn
      "/sbin/ifconfig", _ ->
        {:ok, @live <> "lo37: flags=8008<LOOPBACK,MULTICAST> metric 0 mtu 16384\n"}

      path, args ->
        run(path, args)
    end

    assert Enum.any?(
             DriftReport.sample(ctx, runner).items,
             &(&1.target == "lo37" and &1.state == :ok)
           )
  end

  test "compares declared addresses, logical bridge members, failover priority and FIB", %{
    input: ctx
  } do
    assert %{revision: 7, status: :ok, truncated: false, items: rows} =
             DriftReport.sample(ctx, &run/2)

    assert Enum.sort(Enum.map(rows, & &1.kind)) == ~w(bridge interface lagg route vip vlan)
    refute JSON.encode!(rows) =~ "PRIVATE"

    changed = fn
      "/sbin/ifconfig", _ ->
        {:ok,
         @live
         |> String.replace("igb4 flags", "igb5 flags")
         |> String.replace("192.0.2.50/32", "192.0.2.49/32")
         |> String.replace("vlan: 7", "vlan: 9")}

      path, args ->
        run(path, args)
    end

    assert %{status: :drift, items: altered} = DriftReport.sample(ctx, changed)
    assert Enum.sort(for %{kind: k, state: :drift} <- altered, do: k) == ~w(lagg vip vlan)
  end

  test "absence, parser errors and changing XML do not produce false matches", %{input: ctx} do
    missing = fn
      "/sbin/ifconfig", _ -> {:ok, hd(String.split(@live, "vlan0.7:"))}
      _, _ -> {:error, :unavailable}
    end

    assert %{status: :drift, items: rows} = DriftReport.sample(ctx, missing)
    assert Enum.any?(rows, &(&1.kind == "route" and &1.state == :unknown))
    assert Enum.any?(rows, &(&1.kind == "vlan" and &1.actual == "Absent"))
    assert %{status: :unknown} = DriftReport.sample(ctx, fn _, _ -> {:ok, "PRIVATE"} end)

    race = fn path, args ->
      File.write!(ctx.source.path, @xml <> "\n")
      run(path, args)
    end

    assert %{status: :unknown, items: [%{kind: "config"}]} = DriftReport.sample(ctx, race)
  end

  test "limits the response and prioritizes differences", %{input: ctx} do
    repeated =
      String.duplicate("<vlan><if>igb0</if><tag>7</tag><vlanif>vlan0.7</vlanif></vlan>", 130)

    xml =
      @xml
      |> String.replace("</vlans>", repeated <> "</vlans>")
      |> String.replace("192.0.2.50", "192.0.2.51")

    File.write!(ctx.source.path, xml)

    assert %{status: :drift, truncated: true, items: [%{kind: "vip"} | _] = items} =
             DriftReport.sample(ctx, &run/2)

    assert length(items) == 128
  end

  test "only the authenticated edit protocol can read or refresh a report" do
    for verb <- ~w(drift drift_refresh) do
      dispatch = fn [^verb] -> {:ok, %{status: :checking}} end

      request = fn args, password ->
        EditControl.handle(
          JSON.encode!([1, password, args]),
          &(&1 == "operator"),
          dispatch,
          nil,
          nil
        )
        |> JSON.decode!()
      end

      assert [1, "ok", %{"status" => "checking"}] = request.([verb], "operator")
      assert [1, "error", "denied"] = request.([verb], "wrong")
      assert [1, "error", "invalid_request"] = request.([verb, "extra"], "operator")
    end
  end

  test "PF observation reads the managed anchor without enforcing the old parent digest" do
    op =
      Map.new(
        ~w(baseline expected previous address parent),
        &{&1, GaoSense.Configd.PFPreviewCLI.digest(&1)}
      )
      |> Map.merge(%{"action" => "firewall", "target" => "gaosense"})

    read = fn
      ["-si"] -> {:ok, "Status: Enabled\n"}
      ["-P", "-sn"] -> {:ok, "nat-anchor \"gaosense\" all\nrdr-anchor \"gaosense\" all\n"}
      ["-P", "-sr"] -> {:ok, "anchor \"gaosense\" all\n"}
      ["-P", "-a", "gaosense", op] when op in ["-sn", "-sr"] -> {:ok, ""}
    end

    assert :drift = PFAnchor.observed(op, read)

    assert :ok =
             PFAnchor.observed(
               %{op | "expected" => GaoSense.Configd.PFPreviewCLI.digest("")},
               read
             )

    assert :unknown = PFAnchor.observed(op, fn _ -> {:error, :failed} end)
  end
end
