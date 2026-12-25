# GaoSense

[![Gateway checks](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml/badge.svg)](https://github.com/Gao-OS/GaoSense/actions/workflows/ci.yml)

**An Elixir/OTP management plane for OPNsense.** OPNsense owns the gateway,
including FreeBSD, PF, network configuration, service lifecycle, updates and
recovery. GaoSense runs on a management host, talks to the OPNsense HTTPS API
and serves a Phoenix LiveView console built with Duskmoon Phoenix.

The initial target is OPNsense 26.7. Gateway monitoring is read-only by default.
A separate opt-in action can request one NTP service restart. The integration
has been exercised with local HTTPS fixtures. Testing on a real OPNsense
appliance is still pending.

## Run a demo

With Erlang/OTP 27 and Elixir 1.18.4, run these commands from the repository root.

```sh
cd console
mix deps.get
GAOSENSE_DEMO=1 mix phx.server
```

Open [127.0.0.1:4080](http://127.0.0.1:4080/). The demo uses sample data and
never contacts a gateway. No database, CDN or JavaScript build step is needed.

![GaoSense services console with sample data](docs/images/console.png)

[Mobile view](docs/images/console-mobile.png) · [Connect an appliance](docs/console.md) · [Architecture](docs/architecture.md)

## What works

- BEAM polls firmware and service state once per gateway, shared by all viewers.
- The console supports refresh, service search, status filters and the last 12 poll results.
- Failed checks keep the last complete snapshot visible with a stale warning.
- NTP control requires explicit setup, separate credentials, confirmation and a fresh service check.
- The optional [os-gaosense-acl plugin](opnsense/sysutils/gaosense-acl) defines three separately assignable API privileges.

## Development

Run core tests at the repository root and web tests in the console project.

```sh
mix test --warnings-as-errors
cd console
mix deps.get --check-locked
mix test --warnings-as-errors
MIX_ENV=prod mix release
```

The [PF and checkpoint exercises](docs/policy-lab.md) and [FreeBSD VNET tests](docs/freebsd-lab.md)
are isolated experiments. The console never sends their PF rules or checkpoint
data to OPNsense. Do not load the lab rules on a gateway.
