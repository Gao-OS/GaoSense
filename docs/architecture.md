# Reliability model

GaoSense targets a FreeBSD gateway that continues forwarding according to the
last confirmed policy when its management service fails. This is a design goal.
The current implementation rehearses configuration changes in memory and on
disk, with no connection to the running firewall.

## Implemented boundary

| Component | Responsibility |
| --- | --- |
| `GaoSense.Policy` | Pure validation and deterministic PF rendering for a static IPv4 lab |
| `GaoSense.Trial` | Serialize edits, check the base revision and own one pending trial |
| `GaoSense.Checkpoint` | Store one validated confirmed revision in a private directory |

```mermaid
stateDiagram-v2
    [*] --> Confirmed: read checkpoint
    Confirmed --> Pending: valid edit at current revision
    Pending --> Confirmed: cancel or expire
    Pending --> Confirmed: restart from disk
    Pending --> Confirmed: write failed
    Pending --> Confirmed: confirm and advance revision
```

The operator stages changes against the revision they read. An opaque BEAM
reference identifies the current trial. It cannot authenticate an operator.
Another edit is rejected while the trial is open. A stale reference cannot
close a later trial. Both the timer and incoming requests check a monotonic
deadline. Confirmation is admitted only before that deadline. A disk write
which has already started can complete later.

The file holds a SHA-256 checksum and a versioned JSON array. Startup checks the
checksum, schema and policy. A missing or damaged file stops startup. Initial
creation never replaces an existing file. Confirmation syncs a temporary file
and publishes it by rename in the same directory. A crash after rename and
before the reply can leave a successful commit with an unknown outcome for the
caller. Read the current revision before retrying.

This prototype assumes a single writer and a trusted local directory.
The checksum detects accidental changes. There is no authentication of disk
contents, interprocess lock, directory sync guarantee or power-loss test.
The temporary rehearsal directory is removed on normal completion.

## Before live configuration

1. **Boot independently.** Load a restrictive baseline before bringing up
   external interfaces. Keep a console recovery path usable if the BEAM,
   storage, management address or Phoenix fails.
2. **Separate privileges.** Run Phoenix and the policy compiler unprivileged.
   A small local executor must validate typed operations, peer identity,
   revision and target interfaces. Exclude arbitrary commands and paths.
3. **Arm recovery first.** Persist the previous policy and arm a watchdog
   outside the lifetime of the management VM. Validate the candidate using the
   target FreeBSD parser. Reapply the previous policy on watchdog expiry or
   reboot during a trial. Track PF states, routes and interface side effects.
4. **Confirm over a fresh path.** Require a new authenticated connection
   through the intended management interface before accepting the revision.
   Check both allowed and denied traffic, including stale connections.
5. **Package for recovery.** Test upgrades, downgrade compatibility and
   reinstall from trusted media. A successful process restart alone cannot
   establish recovery after a power failure.

Phoenix, Duskmoon UI, a service adapter for YellowDog and package management
belong above this boundary. There is no PHP or configd runtime dependency and
no promise of OPNsense plugin or configuration compatibility.
