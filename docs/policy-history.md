# Persistent managed firewall history

Enable [persistent managed policy](../opnsense/sysutils/gaosense#persistent-managed-policy)
before using history. Keep an independent management connection for the trial.
The watchdog owns only the reserved `gaosense` anchor. The OPNsense
configuration, parent PF rules, external aliases and state table are outside
the archive.

## Read, review and trial

Use the [Phoenix editor](console.md#reopening-a-confirmed-firewall-policy) or
the local root CLI. The index contains only a digest, program kind and
counts. Counts for a portable policy are ordered as aliases, filter rules,
outbound NAT rules and forwards. The first entry is current. The second
is the ordinary undo target. Identify versions by the full digest, since
positions change at confirmation. The digest covers the generated program,
including its original source and plan comments.

Only confirmed changes to the effective rules enter history. Renaming an
alias without changing the expanded rules returns `unchanged` at trial.
Export `policy.json` to keep such edits when closing the editor.

```sh
gaosense-gateway policy_history
gaosense-gateway policy_version "$sha256"
gaosense-gateway status
gaosense-gateway policy_trial "$revision" "$sha256"
```

Choose a portable version and inspect its complete typed policy before
requesting a trial. The revision comes from current gateway status and
can reset after reboot. Confirm the returned ticket only after checking
management reachability, filtering and both traffic directions from
separate peers. Test with new connections. To abandon the trial, use
`gaosense-gateway cancel "$ticket"` or let the 60-second deadline expire.
Use `gaosense-gateway confirm "$ticket"` to keep the change.

A trial rebuilds the old policy against current XML. Unrelated XML changes
are allowed only if the compiled body is identical. The watchdog verifies
the action inventory, expected current anchor and delegation hooks, runs
a numeric PF dry run and checks the result after loading. An expired
digest or changed interface binding stops the request. A cancelled
trial leaves durable history untouched. Empty anchors and XML-generated
programs are visible for reference. Use `restore REV` to return to one of them
when it is the immediate undo target. The watchdog revalidates all
nonempty programs before loading them.

## Storage and upgrades

One private file, `/usr/local/etc/gaosense-policy/confirmed`, retains up to
eight distinct programs, including current and undo. Choosing a prior digest
moves it to the front on confirmation. Both single-policy and coordinated
network confirmations use this file. A checksummed replacement is synced
and renamed atomically. On a standalone policy confirmation, the watchdog
rechecks the entire archive after probing PF and checks the trial deadline
before renaming. An unreadable or corrupt checkpoint blocks writes.
The boot-local watchdog journal remains separate.

**Before enabling 0.17**, keep an offline backup of the last 0.16 `GPF1`
checkpoint if one exists. GaoSense 0.17 reads `GPF1` without modifying it.
The next successful confirmation writes `GPF2`. Older releases cannot read
`GPF2`. Before downgrading, verify the parent policy, recovery console and
availability of the compatible backup.
