alias GaoSense.Configd.ServiceProfile
[dir] = System.argv()

xml = """
<opnsense>
  <system><hostname>router</hostname><domain>example.test</domain></system>
  <interfaces><lan><enable/><if>vtnet0</if><ipaddr>192.168.1.9</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::9</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces>
  <dnsmasq><dhcp_ranges><start_addr>192.168.1.100</start_addr><end_addr>192.168.1.199</end_addr></dhcp_ranges></dnsmasq>
</opnsense>
"""

dns = %{
  "hosts" => [
    %{"domain" => "edge.example.test", "address" => "192.168.1.10", "ttl" => "300"},
    %{"domain" => "edge.example.test", "address" => "2001:db8::77", "ttl" => "300"},
    %{"domain" => "printer.example.test", "address" => "192.168.1.42", "ttl" => "600"}
  ],
  "forwards" => [
    %{"domain" => "corp.example.org", "address" => "192.168.1.2"},
    %{"domain" => "office.example.com", "address" => "2001:db8:1::2"}
  ]
}

dhcp = %{
  "interface" => "lan",
  "lease" => "3600",
  "dns" => "192.168.1.9",
  "domain" => "lab.example.test",
  "pools" => [
    %{"start" => "192.168.1.210", "end" => "192.168.1.210"},
    %{"start" => "192.168.1.235", "end" => "192.168.1.235"}
  ],
  "reservations" => [
    %{"mac" => "02:00:00:00:00:42", "address" => "192.168.1.42", "hostname" => "printer"},
    %{"mac" => "02:00:00:00:00:43", "address" => "192.168.1.43", "hostname" => "fax"}
  ]
}

dual_stack =
  Map.put(dhcp, "dhcp6", [
    %{"start" => "2001:db8:1::100", "end" => "2001:db8:1::100", "dns" => "2001:db8:1::53"}
  ])

kea6 = %{
  "interface" => "lan",
  "lease" => "3600",
  "dhcp6" => dual_stack["dhcp6"],
  "delegation" => [%{"prefix" => "2001:db8:2::", "length" => "56", "size" => "64"}]
}

ra = %{"interface" => "lan", "mode" => "managed", "dns6" => "2001:db8:1::53"}

for {name, params} <- [
      {"unbound", dns},
      {"dnsmasq", dual_stack},
      {"kea", dhcp},
      {"kea6", kea6},
      {"radvd", ra}
    ] do
  {:ok, %{content: content}} = ServiceProfile.render(name, JSON.encode!(params), xml)
  File.write!(Path.join(dir, name), content)
end

# Runtime plan just after a WAN prefix change. The previous LAN prefix
# can still carry existing connections during the retirement interval.
at = 1_800_000_000

active = %{
  "dev" => "vtnet0",
  "mac" => "02:00:00:00:00:01",
  "address" => "2001:db8:41::1",
  "preferred" => at + 210,
  "expires" => at + 300
}

retired = %{active | "address" => "2001:db8:31::1", "preferred" => at, "expires" => at + 180}
wan = GaoSense.Configd.WanServicePlan.render([at, [active], [retired]])
File.write!(Path.join(dir, "wan-kea6"), wan["kea6"])
File.write!(Path.join(dir, "wan-radvd"), wan["radvd"])
[{owner, ip}] = Map.to_list(wan["unbound"])
File.write!(Path.join(dir, "wan-dns"), "#{owner} #{ip}\n")
