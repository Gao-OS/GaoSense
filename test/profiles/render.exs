alias GaoSense.Configd.ServiceProfile
[dir] = System.argv()

xml = """
<opnsense>
  <system><hostname>router</hostname><domain>example.test</domain></system>
  <interfaces><lan><enable/><if>vtnet0</if><ipaddr>192.168.1.9</ipaddr><subnet>24</subnet></lan></interfaces>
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
    %{"domain" => "office.example.com", "address" => "192.168.1.3"}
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

for {name, params} <- [{"unbound", dns}, {"dnsmasq", dhcp}, {"kea", dhcp}] do
  {:ok, %{content: content}} = ServiceProfile.render(name, JSON.encode!(params), xml)
  File.write!(Path.join(dir, name), content)
end
