# EEx template inventory and private generations

The Configd socket and the local operator command have separate storage and
authority. Neither executes installed Jinja templates, interpolates XML text
into shell code, edits live rc files, reloads services or changes boot policy.

## Installed template inventory

`template.list` walks `/usr/local/opnsense/service/templates` and returns
sorted rows such as `OPNsense/Monit [2]`. The count includes distinct source
keys from `+TARGETS` and `+TARGETS.D/*.TARGET`. Strict entries count, duplicate
source keys count once, and different sources sharing a destination count
separately. Nested modules and empty directories are included. Target paths,
cleanup expressions and template contents stay off the socket.

A missing installation returns an empty list. Unsafe or unreadable trees fail
the whole read. Limits are eight directory levels, 8,192 entries, 512 modules,
256 overlay entries per module, 64 KiB per manifest and 1 MiB of manifests
in total. The inventory covers installed plugins as well as core modules.
Listing a module gives it no execution rights.

## Compiled targets

The release embeds eight [EEx templates](../configd/priv/templates) for ten
rc files. Only eight boolean conditions survive XML projection. The Kea
template selects between two fixed setup values by testing for the installed
`/usr/local/opnsense/scripts/kea/setup.sh`. The 26.7 layout uses
`pluginctl -c kea_sync`. No script runs.

| Namespace under OPNsense | Bundle files | Condition |
| --- | --- | --- |
| Captiveportal | `captiveportal` | Any enabled zone |
| Dnsmasq | `dnsmasq` | Legacy enable flag |
| IPFW | `ipfw` | Any enabled zone or enabled shaper rule |
| Kea | `kea` | DHCPv4 or DHCPv6 enabled with assigned interfaces in the same family |
| Monit | `monit` | General enable flag |
| Netflow | `netflow`, `flowd`, `flowd_aggregate` | Capture interfaces and targets for Netflow, collection flag for both flowd files |
| Shaper | `dnctl` | Any enabled pipe |
| Syslog | `syslog_ng` | Fixed stock values |

The socket accepts `template.reload` or `template.cleanup` with one exact
namespace, for example `OPNsense/Kea` or `OPNsense.Kea`. Reload renders the
primary rc snippet using the **last import** and stages one mode-0600
`rc.<lowercase namespace>.preview` under `/var/db/gaosense-configd`. Cleanup
removes only that regular, single-link preview. Both actions remain partial.
They do not replace the installed module's other outputs or accept wildcards.
Re-run `gaosense-import` after upgrading to 0.20 before invoking imported actions.

## Local publication and rollback

The root-only command works in `/var/db/gaosense-templates`. It reads the current
appliance XML directly. Preview and apply require an accepted owner, a private
single-link `/conf/config.xml` in mode 0600 or 0640 and a safe parent directory.
History and restore work without the XML. The CLI takes an exclusive FreeBSD
lock for every operation. It accepts no input or destination paths.

1. Run `gaosense-template preview`. Inspect all ten files and record
   `revision` and `sha256`. The digest binds that revision, the exact XML
   bytes and the rendered generation. The generation ID alone identifies
   file content and cannot authorize publication.
2. Run `gaosense-template apply REV SHA256` using the values just reviewed.
   The command regenerates the output, checks for drift, stages private files
   and rechecks the XML under its native lock before switching the manifest.
   Applying the already selected generation leaves the revision unchanged.
3. Run `gaosense-template history` to review the active generation and up to
   eight retained revisions. Files live under `<generation>/<file>` in the
   private directory. No filesystem symlink selects the active generation.
4. Run `gaosense-template restore REV TARGET` with the current and desired
   revision numbers. It selects the prior file set as a new revision.
   Revision zero represents no selection and is available until evicted.

Directories use mode 0700. Files use mode 0600. The command verifies exact
filenames, ownership, type, link count and the digest of each retained
generation. A single rename publishes `current.json` with the active revision
and history after the new files and directories are synchronized. A crash
before this switch leaves the prior selection active. The next invocation
validates retained content before removing known staging files and discarded
generations. If the switch returns `unconfirmed`, inspect history before
retrying. Missing metadata alongside existing generations or corrupt content
blocks further publication. Preserve the private directory for investigation.

## Compatibility checks

[The optional comparison](../test/compare_templates.py) needs Python with
Jinja2 and both full pinned source trees used by the action migration report.
After `MIX_ENV=test mix compile` in `configd`, run
`python3 test/compare_templates.py` at the project root. The test compares
installed counts against upstream and matches rendered bytes for both tree
samples and enabled and disabled fixtures. The release has no Python dependency.

[ExUnit tests](../configd/test/template_bundle_test.exs) exercise stale
approvals, interruption after staging, restart cleanup, rollback with the
XML offline and unsafe paths. The [FreeBSD appliance test](../test/freebsd/appliance.sh)
also exercises the packaged CLI in a disposable guest.
