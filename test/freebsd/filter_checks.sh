#!/bin/sh
# Only an ephemeral FreeBSD CI guest. No host pfctl invocation. The VNET
# jail has neither external interfaces nor a route out of the test VM.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "${1:-}" = --ephemeral-ci ] &&
    [ "$(sysctl -n kern.vm_guest)" != none ] && [ "$(id -u)" = 0 ] &&
    [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
operator=/usr/local/sbin/gaosense-filter
test -x "$operator"
name="gs_filter_$$"
kldload -n pf
jail -c name="$name" path=/ persist vnet
trap 'jail -r "$name"' EXIT
trap 'exit 1' HUP INT TERM
test "$(jexec "$name" sysctl -n security.jail.jailed)" = 1
test "$(jexec "$name" ifconfig -l)" = lo0
jexec "$name" /sbin/pfctl -f - <<'RULES'
table <gs_diag> persist { 192.0.2.0/24 }
pass in from <gs_diag> to any label "123456789abcdef0123456789abcdef0"
RULES
jexec "$name" /sbin/pfctl -e
failures=0
check() {
    expect=$1
    shift
    echo "Checking $1"
    if ! result=$(jexec "$name" "$operator" "$@") || ! printf '%s\n' "$result" | grep -qF "$expect"; then
        echo "Failed to verify $1 on the isolated fixture" >&2
        failures=1
    fi
}
deny() {
    if jexec "$name" "$operator" "$@"; then exit 1; else test "$?" = 64; fi
}

check '"enabled":true' filter.diag.info
check '"used":0' filter.diag.state_size
check '"gs_diag":1' filter.diag.table_size
check '"gs_diag"' filter.list.tables
check '"192.0.2.0/24"' filter.list.table gs_diag
check '"gs_diag"' filter.find_table_references 192.0.2.8
check '"matches":[]' filter.find_table_references 198.51.100.10
check '"123456789abcdef0123456789abcdef0"' filter.list.rule_ids
check '"pf_rules":1' filter.rule.stats
check '"hostid":' filter.list.pfsync
check '"total":0' filter.list.states 5
check '"details":[]' filter.diag.top
deny filter.list.table '-T'
deny filter.list.states 201
deny filter.add.table gs_diag
deny filter.delete.table gs_diag
# This action is now a fixed, read-only impact query. Reject every
# argument, including anything resembling an execution flag.
check '"preview":true' filter.flush.states
check '"affected":0' filter.flush.states
check '"addresses":1' filter.kill.table gs_diag
deny filter.flush.states apply
deny filter.kill.table '-T'
deny monit.stop
jexec "$name" /sbin/pfctl -t gs_diag -T show | grep -qF 192.0.2.0/24
check '"published":2' publish states
check '"published":2' publish tables
check '"published":7' publish pf
if [ "$failures" -ne 0 ]; then
    # These tables and rules were created above in a fresh isolated VNET.
    jexec "$name" /sbin/pfctl -q -P -S -vv -s Tables
    jexec "$name" /sbin/pfctl -q -P -S -v -s rules
    exit 1
fi
echo "Verified local PF diagnostics, impact previews and mutation denials inside a disconnected VNET"
