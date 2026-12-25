# Standalone PF and recovery experiment

This lab is independent of the OPNsense management service. Never apply a lab
ruleset to an OPNsense installation. The user interface has no route to this
experiment.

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

