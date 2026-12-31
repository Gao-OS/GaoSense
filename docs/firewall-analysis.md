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
