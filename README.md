# GaoSense

A FreeBSD router and firewall project built around an Elixir/OTP control plane.
The first engineering goal is to keep the gateway recoverable when a management
change disconnects its operator or the control process restarts.

**Status — lab prototype.** The first slice generates a FreeBSD PF candidate.
It never configures interfaces, loads firewall rules, starts a listener or
enables forwarding. Do not deploy the generated policy on a live gateway.

## Preview

Use Elixir 1.18.4 and OTP 27 or newer. The core has no Hex dependencies.

```sh
mix compile --warnings-as-errors
mix test --warnings-as-errors
mix gaosense.preview
mix gaosense.preview --wan vtnet0 --lan vtnet1
```

The [FreeBSD lab guide](docs/freebsd-lab.md) describes a static two-NIC IPv4
lab and the syntax-only check. The example reserves LAN access to TCP 443
on the gateway for `192.168.50.2`, with outbound NAT for the LAN subnet.
Host-originated connections, IPv6, loopback, DHCP and DNS have no exceptions
in this deliberately narrow example. PF state and reachability need independent
validation with real traffic.

## Roadmap

1. Prove candidate validation, timed confirmation and last-confirmed recovery
   without requiring a privileged process.
2. Test an independent recovery watchdog and a small privileged executor in
   an isolated FreeBSD VM. Verify cold boot and WAN address changes there.
3. Add an unprivileged Phoenix management service and Duskmoon UI. Require a
   fresh management connection to confirm a live change.
4. Add package builds, console recovery, IPv6, VLANs and service integration.
