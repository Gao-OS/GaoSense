# Gateway deployment order

A [gateway bundle](../opnsense/sysutils/gaosense#gateway-bundles) contains
one to eight network operations, an optional firewall policy and up to
three saved service profiles. The [local console](console.md#local-network-and-firewall-changes)
and watchdog derive the same execution order. The request still accepts
only `network`, `policy` and `services`. The watchdog rejects supplied steps
or dependencies.

## Reading a plan

Review `bundle_plan` before starting the timed trial. Its `network` and
`profiles` arrays follow execution order. Each entry in `steps` gives a
unique `id` and the IDs it `requires`. Network numbers start at one and
refer to the returned array. The watchdog runs one step at a time.

For example, queue an IPv6 route, an independent VLAN and then the route's
new gateway. With a firewall draft and the Kea6 and radvd profiles, the
resulting order is as follows.

| Step | Operation | Direct prerequisites |
| --- | --- | --- |
| `network/1` | Create VLAN | None |
| `network/2` | Add IPv6 gateway to the proposed XML | None |
| `network/3` | Add IPv6 route | `network/2` |
| `firewall` | Load the managed PF anchor | All three network steps |
| `service/kea6` | Activate DHCPv6 | `firewall` |
| `service/radvd` | Activate router advertisements | `service/kea6` |
| `publish` | Publish XML on confirmation | `service/radvd` |

Gateway definitions change the proposed XML only. The trial can change
kernel, firewall and service state while the installed XML remains unchanged.

## How ordering works

The [planner](../lib/gao_sense/configd/deployment_order.ex) pairs explicit
IPv4 and IPv6 gateways with routes by exact next hop. An addition precedes
every dependent route. A deletion follows every dependent route removal.
Opposing changes at one next hop fail review. A route with no queued
gateway still needs a valid next hop in the installed configuration.

The [stable topological sort](../lib/gao_sense/configd/dependency_graph.ex)
selects the earliest ready entry in the submitted list after each step.
Unknown endpoints, duplicate nodes and cycles fail planning. Resource
conflicts, overlapping routes and unsupported service combinations also
fail preflight. The existing [service groups](../lib/gao_sense/configd/profile_groups.ex)
define the allowed sequences. The bundle planner can reorder those groups,
including Unbound, Kea6 and radvd. Standalone service batch commands keep
their existing argument order.

## Approval and recovery

The review digest covers the execution order, prerequisites, revision,
prepared operations, XML hashes and service reviews. Two requests that
produce the same plan against the same state can share a digest. Moving
an independent step changes the digest. The trial rebuilds the plan before
any activation. Obtain a fresh review after upgrading the watchdog and
console together.

The persisted network list uses approved positions. Recovery validates
the stored order and reverses only attempted operations. Before publication,
a failed trial restores attempted services in reverse, restores PF if
attempted and unwinds the attempted kernel changes. If XML publication
already committed, [restart recovery](architecture.md#coordinated-gateway-trials)
finishes publication.
