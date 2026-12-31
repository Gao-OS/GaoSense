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
draft or using Undo, choose **Run all tests**. Every packet starts with the
same interface snapshot and no state. Renumbering a rule with the same
effect preserves the result. A path that depends on a missing prefix or
an ambiguous address needs review, even if the test only specifies a
filter. Follow a numbered rule link to inspect its entry.
**No match** leaves the decision to the parent and is distinct from a block.

Use **Copy tests** to keep a set outside this session. The text includes
the packet addresses. Leaving the editor, losing the session or receiving
a changed interface snapshot clears the tests. Closing the single packet
form leaves saved cases available. Testing never sends a packet, contacts
Configd, changes an approval or includes test data in the policy export.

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
