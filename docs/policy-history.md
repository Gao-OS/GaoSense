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
Save the [alias library](#independent-alias-library) or export the full draft to retain these edits.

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

## Portable port matching and translation

The version 1 JSON draft can include optional fields for more specific
matches. Omitted fields preserve existing behavior. Review compatibility
before downgrading. Older releases reject the new fields and port ranges.

| Collection | Optional fields | Defaults |
| --- | --- | --- |
| `rules` | `source_port` | `any` |
| `nat` | `protocol`, `source_port`, `port` (destination), `port_mode` | `any`, `any`, `any`, `auto` |
| `forwards` | `source_port` | `any` |

Only TCP and UDP accept specific port matches. Write ports as decimal
strings from `1` to `65535` without leading zeros. A range like `1000:1023`
includes both ends. A port alias can combine up to 32 non-overlapping
ports and ranges. Outbound NAT with `port_mode` set to `static` preserves
the original source port. Check for collisions between clients sharing a
translated address before enabling it.

For a forward, `port` and `target_port` each require one port or one
range, directly or through a single-value alias. Both sides must have
equal length. Mapping `9440:9443` to `8440:8443` sends 9440 to 8440 and
9443 to 8443. The compiler emits one ordered redirect per pair, capped
at 64 per entry and 256 in total. The archive keeps the original entry
and alias names. A separate inbound permit must match the translated
destination and ports. This expansion is specific to portable JSON.
The installed XML compiler still requires scalar forward ports.

## Independent alias library

In **Changes → Firewall → Aliases**, finish any open row edit and choose
**Compare saved aliases**. The watchdog checks the operator password.
Review each difference between the saved set and the draft, including
the affected filter, NAT and forward fields. Choose one direction.

- **Save draft aliases** replaces the entire library, including unused
  entries. It removes names missing from the draft. Check the replacement
  box and approve again. You can save before adding a filter rule.
- **Replace draft aliases with saved set** copies the whole library into
  this session. Existing rules keep their references. Missing names,
  incompatible address families, invalid ports or multi-value translation
  targets block the copy. Use the normal draft editor for a coordinated
  rename and **Undo last draft change** to undo a copy.

Both operations leave the live anchor and its history untouched. A policy
is self-contained and keeps its original aliases on restore or reboot.
To use a saved change, reopen a portable policy under **Filter rules**,
load the saved aliases into that draft, review the complete policy, then
start and confirm a separate trial. A rename that produces identical
rules can be saved in the library. Export the complete draft to retain its
corresponding reference changes.

### Root CLI

Read the existing library first. Supply its full `sha256` as the
precondition for the save. The input is a JSON array of portable
`name`, `type` and `values` entries, up to 64 aliases, 32 members each and
64 KiB including the draft envelope. Supported types are `host`, `network`
and `port`. An empty array explicitly clears the library. The following
example assumes an isolated gateway with an empty library.

```sh
gaosense-gateway alias_read
printf '%s\n' '[{"name":"web","type":"port","values":["443"]}]' |
    gaosense-gateway alias_save "$library_sha256"
gaosense-gateway alias_read
```

The file `/usr/local/etc/gaosense-policy/aliases.json` is private to root
and has mode 0600. An absent file reports revision zero. The watchdog
validates the full set, writes and syncs a private copy, then rechecks
the staged bytes and the original library revision, contents and permissions
before atomic replacement. A stale or unconfirmed save requires a fresh
read. Only the latest set is stored. Back it up separately. Stop the watchdog
before restoring a backup so there is only one writer. A
corrupt library blocks catalog operations while confirmed PF recovery
continues to use its own checkpoint.

To refresh only the aliases of the **current portable policy**, inspect
the existing references, then review the proposed replacement.

```sh
gaosense-gateway policy_current
gaosense-gateway alias_plan
gaosense-gateway status
gaosense-gateway alias_trial "$revision" "$review_sha256"
```

Use the `sha256` from `alias_plan` for the trial. Its `changes` entries
identify affected fields by rule kind, zero-based index and interface.
The review covers the old checkpoint, saved alias revision, current XML
and compiled replacement. A missing reference or incompatible translation
blocks compilation. Both the trial and confirmation require matching
`filter.refresh_aliases` and `filter.reload` definitions. This operation
targets the managed anchor only. It never fetches URLs, invokes upstream
scripts or modifies external tables. Test new traffic and use the same
confirm or cancel procedure as a policy trial. Cancelling restores the
previous policy while keeping the independently saved library.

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
