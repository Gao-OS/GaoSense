# WAN DHCPv6 prefix delegation

The optional gateway watchdog can request one IPv6 prefix and allocate a
distinct /64 to each of one to four dedicated LAN or OPT ports. It uses a
BEAM UDP client and finite FreeBSD address lifetimes. The client leaves
the interface assignments in the stock XML unchanged. For routes
towards clients served by a local Kea6 instance see
[downstream delegation](delegated-prefixes.md).

## Prepare an isolated link

Use an independent management connection and a trusted, directly connected
DHCPv6 server. Check the server DUID with the operator of that server.
A DUID selects a peer and provides no authentication. The configuration
also limits eligible prefixes to one aligned aggregate per provider. Use the smallest
aggregate that covers the expected delegations.

1. Assign distinct Ethernet devices in OPNsense. Enable each port and leave
   the IPv6 address type unset. Disable any stock WAN DHCPv6 client and
   tracking on these ports. Reserve UDP/546 on the WAN. Check for a
   usable WAN link-local address and allow DHCPv6 UDP traffic on the lab link.
2. Reserve each downstream port for this client. Keep DAD enabled and
   disable acceptance of router advertisements on these interfaces. Leave
   global and ULA addresses, overlapping routes and local DHCPv6 pools off
   the assigned /64s. Each port must have a distinct MAC address.
3. Configure forwarding, an upstream route and packet filtering separately.
   Version 1 and later versions with services disabled only number the gateway
   interfaces. For stateless DHCPv6, SLAAC and DNS in versions 2 and 3, follow the
   [WAN services guide](wan-services.md) first. Keep static
   [Kea6 and radvd deployments](service-ipv6.md) separate.

## Configure the client

No client runs by default. As root, use a regular file of at most 4096 bytes with mode 0600 and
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

Version 1 remains supported. To use multiple downstream ports, retire an
old prefix gradually or opt into managed services, use version 2. Replace
the top-level lan and subnet fields with lans, grace and services.

~~~json
{
  "version": 2,
  "wan": "igb0",
  "lans": [
    {"lan": "igb1", "subnet": 19},
    {"lan": "igb2", "subnet": 20}
  ],
  "grace": 90,
  "services": false,
  "client": "00:03:00:01:02:00:00:00:00:01",
  "server": "00:03:00:01:02:00:00:00:00:02",
  "iaid": 7,
  "aggregate": "2001:db8:100::/48",
  "length": 56
}
~~~

Use one to four entries. Device names and subnet numbers must both be
unique. With the same example delegation the second port gets
2001:db8:100:214::1/64. A delegated /64 permits only subnet 0 on one
port. Drain the old configuration before removing a LAN, moving a subnet
between ports, changing the WAN or replacing a NIC.

Set grace to an integer from 0 to 300 seconds. Zero removes predecessors
immediately after a successful change. Set services to true only after
preparing the service group. Allow more than 40 seconds of remaining
preferred lifetime for activation and aim for 300 seconds or more.

## Primary and backup

Version 3 accepts exactly two directly connected providers in priority order.
Assign the first device to WAN and the second to a dedicated, enabled OPT port.
Use different devices from the downstream LANs. Follow the same prerequisites
on both links, including packet filtering. The client DUID and IAID pair
must differ between providers, and their aggregates must be disjoint.
The LAN mapping, grace period and service policy apply to both providers.
Every subnet must fit both delegated prefix lengths.

~~~json
{
  "version": 3,
  "upstreams": [
    {
      "wan": "igb0", "iaid": 7,
      "client": "00:03:00:01:02:00:00:00:00:01",
      "server": "00:03:00:01:02:00:00:00:00:02",
      "aggregate": "2001:db8:100::/48", "length": 56
    },
    {
      "wan": "igb3", "iaid": 8,
      "client": "00:03:00:01:02:00:00:00:00:03",
      "server": "00:03:00:01:02:00:00:00:00:04",
      "aggregate": "2001:db8:200::/48", "length": 56
    }
  ],
  "grace": 120, "services": false,
  "lans": [{"lan": "igb1", "subnet": 19}, {"lan": "igb2", "subnet": 20}]
}
~~~

The writer starts with the primary. A down link, missing usable link-local
address or receive timeout during acquisition or renewal can trigger one fresh solicitation on
the other device. It rechecks local authorization before switching. The new
exchange never presents the first link's lease. A valid explicit withdrawal
drains the binding. Conflicting assignments, a busy socket, invalid replies and
failed service activation do not trigger failover.

A healthy backup remains selected until failure, lease expiry or a fresh
start. The bound status and Dynamic IPv6 page show `primary` or `backup`.
To retry the primary deliberately, drain the binding and refresh. This
interrupts service. The mechanism does not monitor Internet reachability,
change routing policy, install a default route or preserve existing flows.
Configure upstream routing and filtering independently for both prefixes.
[Monitored IPv4 routing](uplink-routing.md) runs independently of this lease.

## Checking the client

The first check runs after five seconds and subsequent checks ten seconds
after completion. A running watchdog can pick up the file on its next check.
The root console can also force a check and read its latest result.

~~~sh
gaosense-gateway wan_refresh
gaosense-gateway wan_status
ifconfig -L igb1 inet6
gaosense-gateway audit
~~~

If the local status reports `wan_port_in_use`, check
`sockstat -6 -l -P udp -p 546` and the stock WAN DHCPv6 configuration.
An RA hook can also start the stock client after a delay. The gateway
leaves the other client alone and will not extend existing lifetimes
without a reply from the configured upstream.

## Web approval

With [web approvals](console.md#dynamic-ipv6) enabled, use **Manage →
Dynamic IPv6** to read the last check with the separate change password.
The view omits the client and server DUIDs, MAC addresses and private
settings. The service flag describes management intent. Check actual
health on the appliance, especially after a failed renewal.

Allow changes only on a disposable gateway with an independent console.
In the root-owned mode-0700 directory `/var/run/gaosense-gateway`, create
a root-owned regular file named `enable-wan-web` with one hard link, mode
0600 and exactly the line `wan-web-v1` followed by a single LF. Remove
that file to revoke web control. Keep the private WAN configuration and
the service grants separate. The web grant does not enable a client,
configure ports, change XML or grant direct access to the root socket.

With a valid configuration and an idle writer, read again, review
**refresh** or **withdrawal**, then enter the change password again.
One review per gateway is valid for 60 seconds. A new review, an attempt
to use it or a restart invalidates it. The watchdog checks the grant,
XML, installed actions, lease and journals again before accepting a change.
An unchanged timer poll leaves the review valid. Verify the result locally
after a lost reply. Do not repeat a change from a stale screen.

Refresh runs the same check as `wan_refresh`, respecting T1. Withdrawal
runs `wan_drain` immediately and pauses automatic checks. Both can interrupt
connectivity and have no timed confirmation window. Keep the upstream
configuration on the appliance. Remove it locally for permanent shutdown.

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

Version 2 adds lans and deprecated to the status. Each entry includes its
device, address, preferred_until and kernel_expires. The original device
and address fields identify the first listed LAN.

On a prefix change, the watchdog waits for DAD on every new address,
rechecks the assignments and authorization, and synchronizes the optional
services before retiring the old addresses. A failed trial rolls back new
aliases. A failed renewal cannot extend an old deadline. An uncertain
service deployment must stop before its new aliases can be removed.

During grace the previous /64 on each port has zero preferred lifetime.
Its valid lifetime ends at the earlier of the original kernel deadline and
the grace deadline. Repeated checks cannot extend either limit. A third
generation removes the oldest /64 early. A zero valid lifetime from the
pinned server revokes the current delegation immediately on every port,
including when the same reply offers a replacement. This also clears any
deprecated aliases. Failure of the new allocation then leaves the LANs
unnumbered until a successful retry.

After a restart, the watchdog solicits again. Its private boot-local
journal at /var/run/gaosense-gateway/wan.json records address ownership
through interrupted updates. The watchdog can read the single-port 0.18
journal. It tracks attempted updates alongside the last confirmed
lifetimes. After a writer restart it quiesces the service group, then removes
the verified aliases from all journaled generations before a fresh exchange.
Conflicts block renewal and retry cleanup even with the upstream offline.
A normal retry within the same process can compensate an unfinished trial,
complete retirement after publication or continue a partial drain. The MAC, interface, flags
and remaining lifetimes must agree before a mutation. Keep the journal
intact on a conflict. Inspect the live addresses, competing writers and audit records.
Do not run another network manager on the reserved segment.

To stop, run gaosense-gateway wan_drain, check that all active and
deprecated addresses and managed services are gone, remove the
configuration file and run gaosense-gateway wan_refresh.
Expect disabled. A drain pauses automatic checks until a successful
refresh or watchdog restart. The server expires the lease on its own.
