# GaoSense

[![Gateway checks](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml/badge.svg)](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml)

**A Phoenix LiveView and Duskmoon console for OPNsense.** GaoSense uses
Elixir/OTP to monitor a gateway. The native plugin can run its sampler and
settings service in a separate BEAM process, [GaoSense.Configd](configd).
OPNsense keeps control of boot, network configuration, PF, NAT, updates
and recovery.

| Mode | Where it runs | What it does |
| --- | --- | --- |
| [Native plugin](opnsense/sysutils/gaosense) | On the gateway, as a dedicated user | Reads firmware version, interfaces, addresses and observable daemon processes without PHP, stock configd or API keys |
| [Native plugin with Configd](opnsense/sysutils/gaosense#separate-daemon) | Two separate service accounts on the gateway | Adds interface byte totals, mbuf counts and trial changes to the sampler's interval |
| [Remote console](docs/console.md) | On a management host | Uses the HTTPS API for firmware and service status, with optional NTP restart |
| Demo | On a development machine | Exercises the UI using sample data only |

The target is OPNsense 26.7. **Experimental, pending validation on an
OPNsense appliance.** Both native services start disabled. Live web consoles
require authentication and listen on loopback. Keep the stock GUI and
recovery console available.

## Run a demo

With Erlang/OTP 27 and Elixir 1.18.4, run these commands from the repository root.

```sh
cd console
mix deps.get
GAOSENSE_DEMO=1 mix phx.server
```

Open [127.0.0.1:4080](http://127.0.0.1:4080/). The demo uses sample data and
never contacts a gateway. No database, CDN or JavaScript build step is needed.

![GaoSense network interfaces with sample data](docs/images/interfaces.png)

[Mobile view](docs/images/interfaces-mobile.png) · [Services](docs/images/console.png) · [Architecture](docs/architecture.md)

## What works

- One supervised poller shares snapshots across all viewers. Refreshes coalesce.
- Search by interface name or IP address, filter by state and inspect the last 12 polls.
- Failed checks preserve the last complete snapshot with a stale warning.
- The native view distinguishes administrative state from physical link health.
  Hidden processes show as unknown when the OS restricts visibility.
- Remote NTP control requires explicit setup, separate credentials, confirmation
  and a fresh service check. The [ACL plugin](opnsense/sysutils/gaosense-acl)
  defines three separately assignable API privileges for remote use.

With the separate daemon enabled, the [Monitor panel](docs/images/monitor.png)
shows network counters and lets an operator try a sampling interval for 60
seconds. [Mobile view](docs/images/monitor-mobile.png). Both previews use
sample data.

## OPNsense compatibility

Version 0.3.0 adds a [read-only local import](opnsense/sysutils/gaosense#native-import).
The Monitor tab displays interface assignments and a searchable action catalog.
The pinned core fixture has 366 actions. Three map to native diagnostics.
The rest stay with stock configd. See [supported formats and limits](configd#native-import).

![Imported OPNsense sample and native actions](docs/images/native.png)

[Mobile preview](docs/images/native-mobile.png)

## Development

From the repository root, test the core, standalone daemon and console.

```sh
mix test --warnings-as-errors
(cd configd && mix test --warnings-as-errors && MIX_ENV=prod mix release)
cd console
mix deps.get --check-locked
mix test --warnings-as-errors
MIX_ENV=prod mix release
```

The [PF and checkpoint exercises](docs/policy-lab.md) and [FreeBSD VNET tests](docs/freebsd-lab.md)
are isolated experiments. The console never sends their PF rules or checkpoint
data to OPNsense. Do not load the lab rules on a gateway.
