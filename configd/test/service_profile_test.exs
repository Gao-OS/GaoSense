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

  test "local DNS blocks are canonical, disjoint and cannot shadow a gateway or override" do
    record = %{"domain" => "printer.lan.test", "address" => "192.168.1.22", "ttl" => "60"}

    profile = %{
      "hosts" => [record],
      "forwards" => [%{"domain" => "corp.test", "address" => "192.168.1.22"}]
    }

    render = fn names ->
      ServiceProfile.render(
        "unbound",
        Map.put(profile, "blocked", Enum.map(names, &%{"domain" => &1})),
        @xml
      )
    end

    assert {:ok, a} = render.(["Z.ads.test.", "a.ads.test"])
    assert {:ok, ^a} = render.(["a.ads.test", "z.ads.test"])
    assert a.content =~ ~s(local-zone: "a.ads.test." always_nxdomain)
    assert {:ok, prev} = ServiceProfile.render("unbound", profile, @xml)
    assert {:ok, ^prev} = render.([])

    for bad <- [
          ["foo"],
          ["router.example.test"],
          ["printer.lan.test"],
          ["lan.test"],
          ["bad.corp.test"],
          ["evil.local"],
          ["x.localhost"],
          ["home.arpa"],
          ["bad.test", "BAD.test."],
          ["bad.test", "more.bad.test"],
          ["x.test\nserver:"],
          Enum.map(1..17, &"ads#{&1}.test")
        ] do
      assert {:error, :invalid_parameters} = render.(bad)
    end
  end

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
          {"address", ["192.168.01.2", "127.0.0.1", "0.0.0.0", "224.0.0.1", "::1", "1.2.3.4\n"]}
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

  @forward %{"domain" => "Corp.Example.org.", "address" => "192.168.1.208"}
  @dns %{"hosts" => [@host], "forwards" => [@forward]}
  @range Map.take(@pool, ~w(start end))
  @extra %{"start" => "192.168.1.230", "end" => "192.168.1.250"}
  @printer %{"mac" => "02:00:00:00:00:AB", "address" => "192.168.1.201", "hostname" => "Printer"}
  @fax %{"mac" => "02:00:00:00:00:AC", "address" => "192.168.1.202", "hostname" => "Fax"}
  @dhcp Map.merge(Map.drop(@pool, ~w(start end)), %{
          "pools" => [@range, @extra],
          "reservations" => [@printer, @fax]
        })

  @lan6 "<ipaddrv6>2001:db8:1::9</ipaddrv6><subnetv6>64</subnetv6>"
  @xml6 @xml
        |> String.replace("</lan>", @lan6 <> "</lan>")
        |> String.replace(~r/<dhcp_ranges><start_addr>::.*?<\/dhcp_ranges>/, "")
  @v6 %{"start" => "2001:0DB8:1::0100", "end" => "2001:db8:1::1ff", "dns" => "2001:db8:1::53"}
  @dual Map.merge(@dhcp, %{"dhcp6" => [@v6], "domain" => "lab.example.test"})

  test "Dnsmasq serves one stateful range on the selected static /64 with its own DNS option" do
    assert {:ok, %{content: old}} = render("dnsmasq", Map.delete(@dual, "dhcp6"), @xml6)
    assert {:ok, %{content: content}} = render("dnsmasq", JSON.encode!(@dual), @xml6)

    assert content ==
             old <>
               """
               # gaosense-dhcp6 vtnet0 2001:db8:1::9/64
               dhcp-range=tag:vtnet0,set:gaosense6,2001:db8:1::100,2001:db8:1::1ff,64,3600
               dhcp-option=tag:gaosense6,option6:23,[2001:db8:1::53]
               """

    assert {:error, :invalid_parameters} = render("kea", @dual, @xml6)
    assert {:error, :invalid_parameters} = render("dnsmasq", @dual)
    assert {:error, :invalid_parameters} = render("dnsmasq", Map.put(@dhcp, "extra", @v6), @xml6)

    for rows <- [[], [@v6, @v6], [Map.delete(@v6, "dns")], [Map.put(@v6, "ra", "1")], @v6] do
      assert {:error, :invalid_parameters} = render("dnsmasq", %{@dual | "dhcp6" => rows}, @xml6)
    end

    for {key, value} <- [
          {"start", "2001:db8:1::"},
          {"start", "2001:db8:1::200"},
          {"start", "2001:db8:1::9"},
          {"end", "2001:db8:2::200"},
          {"end", "2001:db8:1::1:0100"},
          {"dns", "2001:db8:1::1ff"},
          {"dns", "192.168.1.2"},
          {"dns", "::ffff:192.0.2.1"},
          {"dns", "fe80::1%vtnet0"},
          {"dns", "fd00::1]\nenable-ra"}
        ] do
      rows = [Map.put(@v6, key, value)]
      assert {:error, :invalid_parameters} = render("dnsmasq", %{@dual | "dhcp6" => rows}, @xml6)
    end

    for field <- [
          "",
          String.replace(@lan6, "64", "60"),
          String.replace(@lan6, "2001:db8:1::9", "track6")
        ] do
      assert {:error, :invalid_parameters} =
               render("dnsmasq", @dual, String.replace(@xml6, @lan6, field))
    end
  end

  test "existing DHCPv6 assignments, constructors, providers and scoped options take precedence" do
    for entry <- [
          "<virtualip><vip><subnet>2001:db8:1::100</subnet></vip></virtualip>",
          "<OPNsense><Gateways><gateway_item><ipprotocol>inet6</ipprotocol><gateway>2001:db8:1::1ff</gateway></gateway_item></Gateways></OPNsense>",
          "<OPNsense><Kea><dhcp6><general><enabled>1</enabled></general></dhcp6></Kea></OPNsense>",
          "<dhcpdv6><lan><enable/></lan></dhcpdv6>",
          "<dnsmasq><hosts><ip>::100</ip></hosts></dnsmasq>",
          "<dnsmasq><dhcp_ranges><start_addr>::10</start_addr><constructor>lan</constructor></dhcp_ranges></dnsmasq>",
          "<dnsmasq><dhcp_options><type>set</type><tag>match</tag><option6>23</option6></dhcp_options></dnsmasq>",
          "<dnsmasq><dhcp><enable_ra>1</enable_ra></dhcp></dnsmasq>"
        ] do
      assert {:error, :invalid_parameters} =
               render(
                 "dnsmasq",
                 @dual,
                 String.replace(@xml6, "</opnsense>", entry <> "</opnsense>")
               )
    end
  end

  test "Unbound forwards over IPv6 but never back to the assigned address or an alias" do
    params = fn address -> %{@dns | "forwards" => [%{@forward | "address" => address}]} end
    assert {:ok, %{content: content}} = render("unbound", params.("2001:0DB8:1::2"), @xml6)
    assert content =~ "forward-addr: 2001:db8:1::2"

    xml =
      String.replace(
        @xml6,
        "</opnsense>",
        "<virtualip><vip><subnet>fd00::2</subnet></vip></virtualip></opnsense>"
      )

    for ip <- ["FD00:0::2", "2001:DB8:1::09", "::1", "ff02::1"] do
      assert {:error, :invalid_parameters} = render("unbound", params.(ip), xml)
    end
  end

  test "single-item lists preserve historical content and review hashes for each service" do
    assert {:ok, old} = render("unbound", @host)
    assert {:ok, ^old} = render("unbound", %{@dns | "forwards" => []})

    for svc <- ~w(kea dnsmasq) do
      assert {:ok, old} = render(svc, @pool)
      assert {:ok, ^old} = render(svc, %{@dhcp | "pools" => [@range], "reservations" => []})
    end
  end

  test "a name accepts one canonical address of each family but no ambiguous overrides" do
    v6 = %{@host | "domain" => "pc.example.test", "address" => "2001:0DB8:0::1"}
    both = %{@dns | "hosts" => [@host, v6]}
    assert {:ok, %{content: body}} = render("unbound", both)
    assert body =~ "pc.example.test. 300 IN A 192.168.1.130"
    assert body =~ "pc.example.test. 300 IN AAAA 2001:db8::1"
    assert {:ok, _} = render("unbound", %{v6 | "address" => "fd42::abcd"})

    assert {:error, :invalid_parameters} =
             render("unbound", %{@dns | "hosts" => [v6, %{v6 | "address" => "fd42::1"}]})

    for ip <-
          ~w(:: ::1 ::ffff:192.0.2.1 fe80::1 fc00::1%em0 ff02::1 2001:::1 2001::1/64) ++
            ["fd42::1\n"] do
      assert {:error, :invalid_parameters} = render("unbound", %{v6 | "address" => ip})
    end
  end

  test "optional DHCP domain is canonical and scoped to the managed subnet or tag" do
    params = Map.put(@dhcp, "domain", "Lab.EXAMPLE.test.")
    assert {:ok, %{content: file}} = render("kea", params)
    [subnet] = JSON.decode!(file)["Dhcp4"]["subnet4"]
    assert %{"name" => "domain-name", "data" => "lab.example.test"} in subnet["option-data"]
    assert {:ok, %{content: file}} = render("dnsmasq", params)
    assert file =~ "dhcp-option=tag:gaosense,option:domain-name,lab.example.test\n"

    xml =
      String.replace(
        @xml,
        "</dnsmasq>",
        "<dhcp_options><interface>lan</interface><type>set</type><option>15</option></dhcp_options></dnsmasq>"
      )

    assert {:error, :invalid_parameters} = render("dnsmasq", params, xml)
    assert {:ok, _} = render("dnsmasq", @dhcp, xml)

    for svc <- ~w(kea dnsmasq) do
      assert {:ok, _} = render(svc, Map.put(@pool, "domain", "lab.example.test"))

      assert {:error, :invalid_parameters} =
               render(svc, Map.put(@dhcp, "unknown", "lab.example.test"))

      for domain <- [
            nil,
            "",
            "localhost",
            "-x.example",
            "site.test\nport=0",
            "192.0.2.1",
            "a.test,b.test"
          ] do
        assert {:error, :invalid_parameters} = render(svc, %{params | "domain" => domain})
      end
    end
  end

  test "Unbound canonicalizes multiple local and forwarding records without changing DNSSEC" do
    hosts = [@host, %{@host | "domain" => "fax.example.test", "address" => "192.168.1.202"}]
    zones = [@forward, %{@forward | "domain" => "site.example.net"}]
    data = JSON.encode!(%{"hosts" => hosts, "forwards" => zones})
    assert {:ok, %{content: content, sha256: sha}} = render("unbound", data)

    assert content == """
           server:
               local-data: "pc.example.test. 300 IN A 192.168.1.130"
               local-data: "fax.example.test. 300 IN A 192.168.1.202"
           forward-zone:
               name: "corp.example.org."
               forward-addr: 192.168.1.208
           forward-zone:
               name: "site.example.net."
               forward-addr: 192.168.1.208
           """

    assert {:ok, %{content: "forward-zone:" <> _, sha256: changed}} =
             render("unbound", %{@dns | "hosts" => []})

    refute sha == changed
  end

  test "Unbound rejects conflicting DNS names, self-forwarding, malformed rows and nested duplicate keys" do
    for bad <- [
          %{"hosts" => [], "forwards" => []},
          %{@dns | "hosts" => %{}},
          %{@dns | "hosts" => [@host, %{@host | "domain" => "pc.example.test"}]},
          %{@dns | "forwards" => [@forward, %{@forward | "domain" => "CORP.EXAMPLE.ORG"}]},
          %{@dns | "forwards" => [%{@forward | "domain" => @host["domain"]}]},
          %{@dns | "forwards" => [%{@forward | "address" => "192.168.1.129"}]},
          %{@dns | "forwards" => [%{@forward | "address" => "192.168.1.2@853"}]},
          %{@dns | "forwards" => [%{@forward | "domain" => "."}]},
          %{@dns | "forwards" => [%{@forward | "domain" => "ok.test\nserver:"}]},
          %{@dns | "forwards" => [Map.put(@forward, "port", "53")]},
          Map.put(@dns, "extra", []),
          ~s({"hosts":[],"forwards":[{"domain":"a.test","domain":"b.test","address":"10.0.0.1"}]})
        ] do
      assert {:error, :invalid_parameters} = render("unbound", bad)
    end
  end

  test "Unbound protects active XML aliases, wildcard overrides, forwarding policies and local VIPs" do
    for part <- [
          "<dots><dot><enabled>1</enabled><domain>corp.example.org</domain><type>dot</type></dot></dots>",
          "<domains><domain><enabled>1</enabled><domain>corp.example.org</domain></domain></domains>",
          "<aliases><alias><enabled>1</enabled><hostname>PC</hostname><domain>example.test</domain></alias></aliases>",
          "<hosts><host><enabled>1</enabled><hostname>*</hostname><domain>example.test</domain></host></hosts>"
        ] do
      xml =
        String.replace(
          @xml,
          "</opnsense>",
          "<OPNsense><unboundplus>#{part}</unboundplus></OPNsense></opnsense>"
        )

      assert {:error, :invalid_parameters} = render("unbound", @dns, xml)
      disabled = String.replace(part, "<enabled>1</enabled>", "<enabled>0</enabled>")
      assert {:ok, _} = render("unbound", @dns, String.replace(xml, part, disabled))
    end

    xml =
      String.replace(
        @xml,
        "</opnsense>",
        "<virtualip><vip><subnet>192.168.1.208</subnet></vip></virtualip></opnsense>"
      )

    assert {:error, :invalid_parameters} = render("unbound", @dns, xml)
  end

  test "dnsmasq only tags reservations for the intended device and Kea binds in the same subnet" do
    data = JSON.encode!(@dhcp)
    assert {:ok, %{content: text}} = render("dnsmasq", data)

    assert text == """
           dhcp-range=tag:vtnet0,set:gaosense,192.168.1.210,192.168.1.229,255.255.255.128,3600
           dhcp-range=tag:vtnet0,set:gaosense,192.168.1.230,192.168.1.250,255.255.255.128,3600
           dhcp-host=02:00:00:00:00:ab,set:gaosense,tag:vtnet0,192.168.1.201,printer,3600
           dhcp-host=02:00:00:00:00:ac,set:gaosense,tag:vtnet0,192.168.1.202,fax,3600
           dhcp-option=tag:gaosense,option:router,192.168.1.129
           dhcp-option=tag:gaosense,option:dns-server,192.168.1.129
           """

    assert {:ok, %{content: json}} = render("kea", data)
    [subnet] = JSON.decode!(json)["Dhcp4"]["subnet4"]

    assert subnet["pools"] == [
             %{"pool" => "192.168.1.210 - 192.168.1.229"},
             %{"pool" => "192.168.1.230 - 192.168.1.250"}
           ]

    assert subnet["reservations"] == [
             %{
               "hw-address" => "02:00:00:00:00:ab",
               "ip-address" => "192.168.1.201",
               "hostname" => "printer"
             },
             %{
               "hw-address" => "02:00:00:00:00:ac",
               "ip-address" => "192.168.1.202",
               "hostname" => "fax"
             }
           ]
  end

  test "pools and bindings share a single collision check including both endpoints and XML" do
    for svc <- ~w(kea dnsmasq),
        bad <- [
          %{@dhcp | "pools" => []},
          %{@dhcp | "pools" => [@range, %{@extra | "start" => "192.168.1.229"}]},
          %{@dhcp | "pools" => [%{@extra | "start" => "192.168.1.251"}]},
          %{@dhcp | "pools" => [Map.put(@range, "mode", "static")]},
          %{@dhcp | "dns" => "192.168.1.201"},
          %{@dhcp | "reservations" => [@printer, %{@fax | "hostname" => "PRINTER"}]},
          %{@dhcp | "reservations" => [@printer, %{@fax | "mac" => "02:00:00:00:00:ab"}]},
          %{@dhcp | "reservations" => [@printer, %{@fax | "address" => "192.168.1.201"}]},
          %{@dhcp | "reservations" => [Map.put(@printer, "extra", "bad")]},
          %{@dhcp | "reservations" => [Map.delete(@printer, "mac")]},
          Map.put(@dhcp, "domain_search", "example.org")
        ] do
      assert {:error, :invalid_parameters} = render(svc, bad)
    end

    collides = %{@dhcp | "reservations" => [%{@printer | "address" => "192.168.1.199"}]}
    assert {:error, :invalid_parameters} = render("dnsmasq", collides)
    assert {:ok, _} = render("kea", collides)
  end

  test "MACs, hostnames and static addresses have strict DHCP syntax and scope" do
    for {key, values} <- [
          {"address",
           ~w(192.168.1.1 192.168.1.128 192.168.1.129 192.168.1.209 192.168.1.210 192.168.1.250 192.168.1.255 192.168.2.1 192.168.1.01)},
          {"mac",
           [
             "ff:ff:ff:ff:ff:ff",
             "01:00:00:00:00:01",
             "00:00:00:00:00:00",
             "00:11:22:33:44",
             "02:00:00:00:00:zz"
           ]},
          {"hostname",
           [
             "ignore",
             "Infinite",
             "wpad",
             "42",
             "20h",
             "router",
             "host.test",
             "bad,name",
             "x\nserver=",
             "-printer",
             String.duplicate("x", 64)
           ]}
        ],
        value <- values,
        svc <- ~w(kea dnsmasq) do
      bad = %{@dhcp | "reservations" => [Map.put(@printer, key, value)]}
      assert {:error, :invalid_parameters} = render(svc, bad)
    end
  end

  test "stock reservation MAC, hostname and address are reserved across services" do
    for entry <- [
          "<hw_address>02:00:00:00:00:ab</hw_address>",
          "<hostname>Printer.example.test</hostname>",
          "<ip_address>192.168.1.201</ip_address>"
        ],
        svc <- ~w(kea dnsmasq) do
      xml =
        String.replace(@xml, "</opnsense>", """
        <OPNsense><Kea><dhcp4><reservations><reservation>#{entry}</reservation></reservations></dhcp4></Kea></OPNsense>
        </opnsense>
        """)

      assert {:error, :invalid_parameters} = render(svc, @dhcp, xml)
    end

    xml =
      String.replace(
        @xml,
        "<hosts>",
        "<hosts><hwaddr>02:00:00:00:01:02,02:00:00:00:00:ac</hwaddr>"
      )

    assert {:error, :invalid_parameters} = render("dnsmasq", @dhcp, xml)
  end

  test "dnsmasq protects higher-priority tagged options and permits the stock DNS default" do
    for {scope, key, result} <- [
          {"<interface>lan</interface>", "3", :error},
          {"<tag>abc</tag>", "6", :error},
          {"<interface>opt1</interface>", "6", :ok},
          {"<interface>lan</interface>", "15", :ok},
          {"", "6", :ok}
        ] do
      xml =
        String.replace(@xml, "</dnsmasq>", """
        <dhcp_options><type>set</type>#{scope}<option>#{key}</option><value>0.0.0.0</value></dhcp_options>
        </dnsmasq>
        """)

      assert {^result, _} = render("dnsmasq", @dhcp, xml)
      assert {:ok, _} = render("kea", @dhcp, xml)
    end
  end

  test "bounded host, forward, pool and binding lists enforce row limits" do
    hosts = for i <- 1..16, do: %{@host | "domain" => "host#{i}.test"}
    forwards = for i <- 1..8, do: %{@forward | "domain" => "zone#{i}.org"}
    dns = %{"hosts" => hosts, "forwards" => forwards}
    assert {:ok, _} = render("unbound", dns)

    assert {:error, :invalid_parameters} =
             render("unbound", %{"hosts" => [@host | hosts], "forwards" => []})

    assert {:error, :invalid_parameters} =
             render("unbound", %{"hosts" => [], "forwards" => [@forward | forwards]})

    pools = for n <- 210..217, do: %{"start" => "192.168.1.#{n}", "end" => "192.168.1.#{n}"}

    reservations =
      for n <- 220..235,
          do: %{
            "mac" => "02:00:00:00:00:#{Integer.to_string(n, 16)}",
            "address" => "192.168.1.#{n}",
            "hostname" => "device#{n}"
          }

    dhcp = %{@dhcp | "pools" => pools, "reservations" => reservations}
    assert {:ok, _} = render("dnsmasq", dhcp)
    assert {:error, :invalid_parameters} = render("kea", %{@dhcp | "pools" => [@extra | pools]})

    assert {:error, :invalid_parameters} =
             render("kea", %{dhcp | "reservations" => [@printer | reservations]})
  end
end
