defmodule GaoSense.Configd.ServiceProfileTest do
  use ExUnit.Case, async: true
  alias GaoSense.Configd.ServiceProfile

  @xml """
  <opnsense>
    <system><hostname>router</hostname><domain>example.test</domain><secret>private</secret></system>
    <interfaces>
      <wan><enable>1</enable><if>vtnet1</if><ipaddr>dhcp</ipaddr></wan>
      <lan><enable/><if>vtnet0</if><ipaddr>192.168.1.129</ipaddr><subnet>25</subnet></lan>
    </interfaces>
    <dnsmasq>
      <dhcp_ranges><start_addr>192.168.1.130</start_addr><end_addr>192.168.1.199</end_addr></dhcp_ranges>
      <dhcp_ranges><start_addr>::1000</start_addr><end_addr>::2000</end_addr></dhcp_ranges>
      <hosts><ip>2001:db8::2,192.168.1.209</ip></hosts>
    </dnsmasq>
  </opnsense>
  """
  @host %{"domain" => "PC.Example.test.", "address" => "192.168.1.130", "ttl" => "300"}
  @pool %{
    "interface" => "lan",
    "start" => "192.168.1.210",
    "end" => "192.168.1.229",
    "dns" => "192.168.1.129",
    "lease" => "3600"
  }

  defp render(service, params, xml \\ @xml), do: ServiceProfile.render(service, params, xml)

  test "Unbound renders a single absolute local A record" do
    assert {:ok, %{service: "unbound", content: content}} = render("unbound", @host)

    assert content == """
           server:
               local-data: "pc.example.test. 300 IN A 192.168.1.130"
           """
  end

  test "dnsmasq matches the physical interface, tags the new range and scopes both options" do
    assert {:ok, %{content: content}} = render("dnsmasq", @pool)

    assert content == """
           dhcp-range=tag:vtnet0,set:gaosense,192.168.1.210,192.168.1.229,255.255.255.128,3600
           dhcp-option=tag:gaosense,option:router,192.168.1.129
           dhcp-option=tag:gaosense,option:dns-server,192.168.1.129
           """
  end

  test "Kea uses one assigned network, a persistent lease database and typed lifetimes" do
    xml = String.replace(@xml, "lan>", "opt2>")
    assert {:ok, %{content: content}} = render("kea", %{@pool | "interface" => "opt2"}, xml)
    assert %{"Dhcp4" => dhcp} = JSON.decode!(content)
    assert dhcp["interfaces-config"]["interfaces"] == ["vtnet0"]
    assert dhcp["valid-lifetime"] == 3600
    assert dhcp["lease-database"] == %{"type" => "memfile", "persist" => true}

    assert [
             %{
               "id" => 1,
               "subnet" => "192.168.1.128/25",
               "pools" => [%{"pool" => "192.168.1.210 - 192.168.1.229"}],
               "option-data" => options
             }
           ] = dhcp["subnet4"]

    assert options == [
             %{"name" => "routers", "data" => "192.168.1.129"},
             %{"name" => "domain-name-servers", "data" => "192.168.1.129"}
           ]
  end

  test "review binds the service, XML bytes and exact rendered file without exporting the XML" do
    for {svc, params} <- [{"unbound", @host}, {"dnsmasq", @pool}, {"kea", @pool}] do
      assert {:ok, %{sha256: sha, content: body} = profile} = render(svc, params)
      assert {:ok, ^profile} = render(svc, JSON.encode!(params))
      assert sha == Base.encode16(:crypto.hash(:sha256, [svc, 0, @xml, 0, body]), case: :lower)
      refute inspect(profile) =~ "private"
      assert {:ok, %{sha256: changed, content: ^body}} = render(svc, params, @xml <> "\n")
      refute sha == changed
    end
  end

  test "only one bounded object with a known schema and scalar strings is accepted" do
    assert {:error, :invalid_config} = render("unbound", @host, "<opnsense>")
    assert {:error, :invalid_parameters} = render("custom", @host)

    for data <- [
          nil,
          %{},
          "[]",
          "{",
          123,
          "null",
          Map.delete(@host, "ttl"),
          Map.put(@host, "extra", "unsafe"),
          JSON.encode!(@host) <> "{}",
          String.duplicate(" ", 4096) <> JSON.encode!(@host),
          ~s({"domain":"a.test","domain":"b.test","address":"192.168.1.8","ttl":"300"}),
          %{@host | "ttl" => 300},
          %{@host | "domain" => %{}},
          @pool
        ] do
      assert {:error, :invalid_parameters} = render("unbound", data)
    end
  end

  test "reject invalid DNS labels, active stock names, injection, noncanonical IPv4 and TTLs" do
    xml =
      String.replace(@xml, "</opnsense>", """
        <OPNsense><unboundplus><hosts><host><hostname>db</hostname>
        <domain>Example.test</domain></host></hosts></unboundplus></OPNsense></opnsense>
      """)

    for {key, bad} <- [
          {"domain",
           [
             "router.example.test",
             "db.EXAMPLE.test.",
             "x.test..",
             "host",
             "a..b",
             "*.test",
             "-pc.test",
             "pc-.test",
             "192.0.2.9",
             "x.test\"\nserver:",
             String.duplicate("a", 64) <> ".test",
             String.duplicate("a.", 127) <> "x"
           ]},
          {"ttl", ["59", "86401", "+300", "0300", "300\n"]},
          {"address",
           ["192.168.01.2", "127.0.0.1", "0.0.0.0", "224.0.0.1", "2001:db8::1", "1.2.3.4\n"]}
        ],
        value <- bad do
      assert {:error, :invalid_parameters} = render("unbound", Map.put(@host, key, value), xml)
    end
  end

  test "DHCP refuses ambiguous, unsafe, disabled, virtual and non-static interface assignments" do
    for {old, new} <- [
          {"vtnet0", "vtnet1"},
          {"vtnet0", "lo0"},
          {"vtnet0", "egress\nfoo=1"},
          {"<enable/>", ""},
          {"<enable/>", "<enable>0</enable>"},
          {"<enable/>", "<enable/><virtual>1</virtual>"},
          {"</lan>", "</lan><lan/>"},
          {"</if>", "</if><if>igb3</if>"},
          {"192.168.1.129", "dhcp"},
          {"192.168.1.129", "192.168.1.128"},
          {"<subnet>25", "<subnet>31"},
          {"<subnet>25", "<subnet>16/25"}
        ],
        svc <- ~w(kea dnsmasq) do
      assert {:error, :invalid_parameters} = render(svc, @pool, String.replace(@xml, old, new))
    end
  end

  test "DHCP protects network endpoints, router, DNS, reserved addresses and existing ranges" do
    for {key, bad} <- [
          {"start",
           ["192.168.1.123", "192.168.1.128", "192.168.1.129", "192.168.1.209", "192.168.1.230"]},
          {"end", ["192.168.1.255", "192.168.2.1", "192.168.1.231\n"]},
          {"dns", ["192.168.1.210", "192.168.1.255", "169.254.0.1", "8.8.8.8,1.1.1.1"]},
          {"interface", ["wan", "vtnet0", "lan\n", "opt0", "*"]},
          {"lease", ["599", "604801", "1h", "3600\n"]}
        ],
        value <- bad,
        svc <- ~w(kea dnsmasq) do
      assert {:error, :invalid_parameters} = render(svc, Map.put(@pool, key, value))
    end

    for xml <- [
          String.replace(@xml, ">dhcp<", ">192.168.1.213<"),
          String.replace(
            @xml,
            "</opnsense>",
            "<virtualip><vip><subnet>192.168.1.222</subnet></vip></virtualip></opnsense>"
          )
        ],
        svc <- ~w(kea dnsmasq) do
      assert {:error, :invalid_parameters} = render(svc, @pool, xml)
    end

    overlapping = %{@pool | "start" => "192.168.1.199", "end" => "192.168.1.203"}
    assert {:error, :invalid_parameters} = render("dnsmasq", overlapping)
    assert {:ok, _} = render("kea", overlapping)
  end
end
