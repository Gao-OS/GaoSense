# Reviewing port forwards in the firewall editor

Open **Changes → Firewall** and add or import a port forward. The **Filters
after forwarding** list connects each listening port to its translated IPv4
endpoint and the first applicable inbound filter in this draft. Select a
forward or rule number to jump to that entry. Editing an alias, changing rule
order, replacing the draft or using Undo recomputes the list.

Suppose WAN TCP ports `9440–9444` forward to `192.168.1.2:8440–8444`.
Rule 1 blocks port `8442` on that host. Rule 2 passes `8440–8443` for the
same clients. The draft then has four distinct outcomes.

| Listening port | Translated port | Draft result |
| --- | --- | --- |
| 9440–9441 | 8440–8441 | Pass by rule 2 |
| 9442 | 8442 | Block by rule 1 |
| 9443 | 8443 | Pass by rule 2 |
| 9444 | 8444 | No filter. The parent policy decides. |

The analysis checks earlier forwards on the original port before checking
quick filters on the translated address and port. A **Shadowed** result
means the earlier forward takes the entire client selection. The endpoint
shown for the shadowed row is its intended mapping. **Check overlap** marks
the first possible match when client addresses, source ports or dynamic
interface references prevent a single verdict. The editor never skips an
uncertain earlier entry to claim a later pass.

Once the draft includes a filter, **Test port** fills in the packet form
with the first listening port in that range. Supply a client IP for a broad
source, and the original ingress IP if the snapshot lacks a single IPv4
address. Adjust the source port as needed. **Check packet** evaluates this
one example independently. It sends no packets and grants no approval.

The portable format permits up to 64 listening ports per forward and 256
per draft. Adjacent results with the same deciding entry are grouped.
The review count includes each port in each forward without a proven
draft pass, including intentional blocks. The check covers the draft
alone. Parent rules, active states, routes and application availability
still require separate verification.

## Replaying packet tests

In **Changes → Firewall**, add or import a draft with at least one filter.
Use **Test a packet** or a **Test port** link, check the path, then select
**Save this path as a test** if the observed behavior is what you intend.
A saved path includes the destination translation, inbound filter result
and, when checked, the source translation and port mode. An unresolved
path cannot become a baseline.

After changing an alias, editing a filter, reordering rules, replacing the
draft or using Undo, choose **Run all tests** to inspect the result.
**Review policy** also reruns all session tests. A failed or uncertain
path stops review. Changing tests invalidates an open policy review.
The console checks the cases again before compilation and a timed trial,
including a deployment that carries this policy. Every packet starts
with the same interface snapshot and no state. Renumbering a rule with the same
effect preserves the result. A path that depends on a missing prefix or
an ambiguous address needs review, even if the test only specifies a
filter. Follow a numbered rule link to inspect its entry.
**No match** leaves the decision to the parent and is distinct from a block.

The working set stays in this editor when you switch between Firewall
and Deployment. Other sections, a new interface snapshot or a disconnected
session can clear it. Use **Copy tests** for an external copy. The text
includes packet addresses. Test data stays out of the policy export.
Offline replay sends no traffic.

### Keeping a gateway-wide set

Enable [PF persistence](policy-history.md) and authenticated Web edits.
After **Check status**, open a firewall draft with a filter and select
**Compare gateway tests**. Enter the separate change password to inspect
the saved revision. Choose **Replace session tests and run** to load it.
Loading discards the session copy and leaves the gateway unchanged.

To publish local cases, compare first, check the replacement box and
approve **Save to gateway**. All subsequent portable PF trials on this
gateway must satisfy the saved cases, including trials from other browsers,
the root CLI, policy history, alias refresh and deployments. A test may
intentionally express a requirement the current draft fails. Saving tests
never changes a running rule. To remove the requirement, remove all
session cases, compare, and explicitly approve **Clear gateway tests**.
A stale save fails even when an intervening revision restored identical
cases. After a lost response, compare again before retrying.

The root CLI offers the same operations. `gaosense-gateway packet_read`
returns the cases, revision and SHA-256. Feed the array alone to
`gaosense-gateway packet_save SHA256` on standard input using the digest
from the latest read. An empty array clears the set and advances its revision.
The watchdog atomically replaces
`/usr/local/etc/gaosense-policy/packets.json` (root, mode 0600) in the
private PF directory. Treat the file and its backups as sensitive. The
audit entry records the operation and outcome without packet addresses.

Before a trial the watchdog reads the saved cases itself, reconstructs the
exact candidate program and resolves logical interfaces from the appliance
XML and current network addresses. For deployments it checks again after
network staging and before loading PF. At confirmation it rechecks both
the suite revision and the paths. A missing interface, uncertain result,
changed expectation or unreadable library prevents application or triggers
rollback. A nonempty set also refuses generated PF text without a portable
plan. A gateway without persistence has only the session checks. A missing
file starts at revision zero with no tests.

Boot recovery, cancellation, expiry and the explicit **Restore previous
firewall policy** operation remain available independently of the tests.
The saved set does not constrain unrelated network-only changes, parent PF
rules, or established connections. Verify connectivity before confirming.

### Supplying expected results

Use **Paste packet tests** or **View or replace tests** to load a JSON
array of 1–16 cases, up to 16 KiB. A valid set replaces the previous
tests and runs immediately. The example below uses the
[VNET policy](../test/freebsd/policy-alias.json) with WAN address
`198.51.100.1` and LAN address `192.168.1.1`.

~~~json
[
  {
    "ingress": "wan", "egress": "lan", "protocol": "tcp",
    "source": "192.0.2.9", "source_port": "50500",
    "destination": "198.51.100.1", "port": "9443",
    "expect": {
      "forward": {"target": "192.168.1.2", "port": 8443},
      "filter": "pass", "nat": "none"
    }
  },
  {
    "ingress": "lan", "egress": "wan", "protocol": "tcp",
    "source": "192.168.1.2", "source_port": "50600",
    "destination": "192.0.2.9", "port": "8080",
    "expect": {
      "filter": "pass",
      "nat": {"target": "192.0.2.1", "port_mode": "auto"}
    }
  }
]
~~~

- Use active logical interface names. Set `egress` to `""` to skip NAT.
- Supply literal addresses of the same family. For `tcp` or `udp`, pass
  both ports as decimal strings. For `icmp`, omit both ports.
- Require `expect.filter` to be `pass`, `block` or `none`. Omit an optional
  translation check, specify `"none"` to require no match, or specify its
  exact IPv4 target with the translated integer port for a forward or
  `auto` or `static` port mode for NAT. Only expect NAT after a pass
  with an egress selected. PF chooses the actual automatic source port.
- Malformed inputs, unknown fields or duplicate object keys reject the
  whole import. Earlier cases remain available for a fresh run.
