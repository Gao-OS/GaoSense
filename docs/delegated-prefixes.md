# Downstream IPv6 routes

A [deployed Kea6 profile](service-ipv6.md) can delegate prefixes to routers
on its LAN. The gateway watchdog can install a temporary FreeBSD route for
each active IA_PD lease whose router you have registered. This option is
off by default. It handles downstream delegations from one configured pool.
[WAN prefix acquisition and renumbering](wan-prefix.md), PF policy and DNS remain
separate.

## Prepare the link

Use an isolated lab and retain console access. Route the pool aggregate
to the gateway upstream. Check IPv6 forwarding, firewall policy and a
working static /64 on the selected Ethernet interface. Keep the stock
prefix watcher and other route managers for this pool disabled. A route
read followed by a write cannot exclude an unrelated kernel writer.

Deploy the independent Kea6 service with a PD pool and the lease commands
hook. Give each downstream router a stable unicast address on that /64,
outside the dynamic address pool. Verify reachability in both directions
and obtain its DHCPv6 DUID and IA_PD IAID locally. These identifiers select
a lease and do not authenticate the router. Use a trusted segment.

## Register the routers

As root, run `gaosense-gateway pd_drain` before changing the bindings.
Prepare a regular, root-owned file with mode 0600 and a single hard link.
Use a temporary file with private permissions in the same directory, then
rename it to `/usr/local/etc/gaosense-pd.json`. This directory must be
root-owned and disallow group and other writes. The watchdog can read
the file automatically on its next poll or after a restart.

For example, if `em0` serves `2001:db8:1::/64` and the pool is
`2001:db8:2::/56` with /64 delegations, a single binding might look like
this. Replace the device, identifiers and documentation addresses.

```json
{
  "version": 1,
  "device": "em0",
  "routers": [
    {
      "duid": "00:03:00:01:02:00:00:01:02:03",
      "iaid": 17,
      "via": "2001:db8:1::2"
    }
  ]
}
```

- Supply the physical device from the deployed profile. A logical
  assignment such as OPT3 is invalid. Use one to eight unique DUID and IAID pairs.
- Encode the DUID as 4–128 lowercase hexadecimal octets separated by
  colons. Use an unsigned 32-bit JSON integer for the IAID.
- Use a canonical global or ULA address for `via`. Link-local addresses,
  scope IDs and next hops learned from lease data are unsupported.
- Keep the file within 16 KiB. Duplicate keys and extra fields fail
  validation. At most eight active prefixes can be managed in total.

## Verify and monitor

Run the following commands from the root console.

```sh
gaosense-gateway pd_refresh
gaosense-gateway pd_status
netstat -rnW -f inet6
```

A successful refresh resumes polling. Status reports the last check, its
Unix timestamp and any routes and changes from that check. A route's
`expires` is its current kernel deadline in Unix seconds. Confirm the
destination, next hop, interface and `UGS2` flags in the live table, then
test traffic to a host behind the downstream router. An enabled watcher
with an empty route list may simply have no active matching lease.

The first automatic check runs after five seconds. Checks repeat 15
seconds after completion and skip pending trials or recovery. The
watchdog verifies the active service and profile, queries
`lease6-get-by-duid` once per distinct DUID on the local Kea6 socket,
then checks the profile and bindings again. Each response is limited to
128 KiB and 256 records. The poll accepts only active, unexpired IA_PD
leases for the configured subnet, prefix length and aligned pool range.
It never requests all leases or changes the lease database.

FreeBSD receives the earlier of the lease end and a 180-second deadline.
Long leases refresh at 90 seconds remaining. Shortened deadlines take
effect on the next successful check. A released prefix is withdrawn and
a changed next hop replaces the previous route. Routes with five seconds
or less remaining are withdrawn or skipped. During a watcher outage the
kernel still expires the installed routes.

## Recovery and withdrawal

The root-only `/var/run/gaosense-gateway/pd.json` journal tracks intended
routes across watchdog restarts. A matching destination alone gives no
ownership. The gateway checks the device, next hop, route flags, weight,
expiry and absence of multipath before changing or withdrawing a route.
It rereads the routing table after each write. The audit records the
operation and device without client identifiers.

A failed lookup or invalid binding prevents refresh. Existing deadlines
remain in force. On `pd_conflict`, `storage` or `unconfirmed`, inspect
the live table and private files before retrying. A poll can have applied
earlier changes before encountering a conflict. Keep the journal intact.
Wait for uncertain routes to expire and resolve competing configuration
before running `pd_refresh` again.

To stop, run `gaosense-gateway pd_drain`, verify the route list and kernel
table, then remove the bindings file. Run `gaosense-gateway pd_refresh`
and confirm `disabled`. Draining pauses automatic renewal until a
successful refresh or watchdog restart. Removing the file keeps the
feature disabled across boots. This operation leaves the Kea leases,
the service profile and the stock configuration intact.
