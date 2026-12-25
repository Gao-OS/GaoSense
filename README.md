# GaoSense

[![Gateway checks](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml/badge.svg)](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml)

GaoSense is a FreeBSD router and firewall project with an Elixir/OTP control
plane. Our first goal is a gateway that keeps its last confirmed policy when
a management change breaks connectivity or the control process crashes.

**Lab prototype.** Generate a PF candidate and rehearse configuration recovery
without root access. The Mix tasks leave interfaces, forwarding and running
firewall rules untouched. The project has no installer or active management
listener. Do not deploy the example on a live gateway.

## Try it

Use Elixir 1.18.4 and Erlang/OTP 27 or newer. The control core has no Hex dependencies.

```sh
mix compile --warnings-as-errors
mix test --warnings-as-errors
mix gaosense.preview
mix gaosense.rehearse
```

The [FreeBSD lab guide](docs/freebsd-lab.md) covers an isolated VNET test and a static two-NIC IPv4
gateway. Use `mix gaosense.preview --wan vtnet0 --lan vtnet1` to change the
interface names. The example reserves gateway TCP 443 for LAN client
`192.168.50.2` and generates outbound NAT for `192.168.50.0/24`. It has
no exceptions for host-initiated connections, IPv6, loopback, DHCP or DNS.

The rehearsal stages a management port change, lets it expire, confirms a
second change and restarts the worker during a third. It verifies the restored
revision using a temporary checkpoint. See the [reliability model](docs/architecture.md)
for the persistence and privilege boundaries.

## Scope

| Stage | Deliverable |
| --- | --- |
| Implemented | Validated PF preview, serialized trials, deadline enforcement and recovery from a confirmed checkpoint |
| FreeBSD 15.1 CI | Test PF syntax, management isolation, outbound NAT and explicit policy restoration in three VNET jails |
| Next reliability milestone | Prove cold boot and automatic rollback when the management path fails |
| System integration | Add an independent watchdog, a privileged executor, console rescue and FreeBSD packages |
| Management | Add Phoenix with Duskmoon UI, IPv6, VLANs, WAN events and YellowDog integration |

The project targets native FreeBSD facilities. Existing OPNsense plugins and
configuration files are outside the current compatibility scope.
