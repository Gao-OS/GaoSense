# WAN DHCPv6 prefix delegation

The optional gateway watchdog can request one IPv6 prefix and allocate a /64
to a dedicated LAN or OPT. It uses a BEAM UDP client and a finite FreeBSD
address lifetime. It leaves both interface assignments in the stock XML
unchanged. For routes towards clients served by a local Kea6 instance see
[downstream delegation](delegated-prefixes.md).

## Prepare an isolated link

Use an independent management connection and a trusted, directly connected
DHCPv6 server. Check the server DUID with the operator of that server.
A DUID selects a peer and provides no authentication. The configuration
also limits eligible prefixes to one aligned aggregate. Use the smallest
aggregate that covers the expected delegations.

1. Assign two distinct Ethernet devices in OPNsense. Enable both and leave
   the IPv6 address type unset. Disable any stock WAN DHCPv6 client and
   tracking on these ports. Reserve UDP/546 on the WAN. Check for a
   usable WAN link-local address and allow DHCPv6 UDP traffic on the lab link.
2. Reserve the LAN for this client. Keep DAD enabled and disable acceptance
   of router advertisements on that interface. Leave global and ULA
   addresses, overlapping routes and local DHCPv6 pools off this /64.
3. Configure forwarding, an upstream route and packet filtering separately.
   This client numbers the gateway interface only. It does not change the
   default route, rewrite DNS records, announce a prefix to hosts, or
   migrate a static [Kea6 and radvd deployment](service-ipv6.md).

## Configure the client

No client runs by default. As root, use a regular file with mode 0600 and
one hard link, owned by root. Stage it privately in the same directory, then
rename it to /usr/local/etc/gaosense-wan-pd.json. The parent must be owned
by root with no group or other write access. Replace the example devices,
DUIDs, IAID and documentation addresses with your lab values.

~~~json
{
  "version": 1,
  "wan": "igb0",
  "lan": "igb1",
  "client": "00:03:00:01:02:00:00:00:00:01",
  "server": "00:03:00:01:02:00:00:00:00:02",
  "iaid": 7,
  "aggregate": "2001:db8:100::/48",
  "length": 56,
  "subnet": 19
}
~~~

Use a stable, unique client DUID and a 32-bit unsigned IAID. Each DUID is
4–130 lowercase hexadecimal octets separated by colons. The aggregate
must be global unicast or ULA, /32 to /64. The server must delegate the
exact requested length (/48 to /64, within the aggregate). The zero-based
subnet number must fit in the bits up to /64. For example, a delegation of
2001:db8:100:200::/56 with subnet 19 produces 2001:db8:100:213::1/64.

The first check runs after five seconds and subsequent checks ten seconds
after completion. A running watchdog can pick up the file on its next check.
The root console can also force a check and read its latest result.

~~~sh
gaosense-gateway wan_refresh
gaosense-gateway wan_status
ifconfig -L igb1 inet6
gaosense-gateway audit
~~~

## Lease and address lifecycle

The client implements a restricted [DHCPv6](https://www.rfc-editor.org/rfc/rfc9915.html)
exchange. It solicits an IA_PD, requests the advertised prefix and checks
the client, server, transaction, IAID, status, prefix length, alignment and
timers. It renews at T1 and rebinds at T2, retaining the server pin.
Each exchange has a short deadline. A later poll retries after a failure.
Relays, Rapid Commit, Prefix Exclude, multiple active prefixes and leases
with less than 30 seconds preferred or 60 seconds valid are unsupported.

The writer requires the installed interface.newipv6 definition and checks
local settings, XML and device identity again after the exchange. Gateway
trials and pending recovery suspend the checks. The client tracks remaining
time monotonically. The status fields renew_at and expires are Unix
timestamps projected from that clock. kernel_expires is the earlier running
address deadline, capped at five minutes per refresh. The kernel still
expires the address if the watchdog stops.

On a prefix change, the watchdog installs the new address, waits for DAD
and then removes the previous address. A failed check of the new address
causes a rollback attempt while the previous address still has its original
deadline. An explicit zero lifetime for the current prefix withdraws it
immediately, even when the same reply offers a replacement. In that case
a failed replacement leaves the LAN unnumbered until a successful retry.

After a restart, the watchdog solicits again. Its private boot-local
journal at /var/run/gaosense-gateway/wan.json records address ownership
through interrupted updates. The MAC, interface, flags and remaining
lifetimes must agree before a mutation. Keep the journal intact on a
conflict. Inspect the live addresses, competing writers and audit records.
Do not run another network manager on the reserved segment.

To stop, run gaosense-gateway wan_drain, check that the address is gone,
remove the configuration file and run gaosense-gateway wan_refresh.
Expect disabled. A drain pauses automatic checks until a successful
refresh or watchdog restart. The server expires the lease on its own.
