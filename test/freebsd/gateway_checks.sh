#!/bin/sh
# Only in the stock disposable VM set up by appliance.sh. Both jails have
# private network stacks, a single epair and no connection to a host NIC.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "$#" -eq 1 ] && [ "$1" = --ephemeral-ci ] &&
    [ "$(sysctl -n kern.vm_guest)" != none ] && [ "$(id -u)" = 0 ] &&
    [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64

root=/var/run/gaosense-gateway
child=$root-child.pid
for item in "$root" "$root.pid" "$child"; do
    [ ! -e "$item" ] && [ ! -L "$item" ] || exit 64
done
rc=/usr/local/etc/rc.d/gaosense_gateway
operator=/usr/local/sbin/gaosense-gateway
test -x "$rc"
test -x "$operator"
cmp /conf/config.xml opnsense-fixtures/src/etc/config.xml.sample

gw="gs_trial_$$"
lan="gs_peer_$$"
created=""
link=""
renamed=no
cleanup() {
    if [ "$renamed" = yes ]; then
        jexec "$gw" ifconfig gsl0 destroy 2>/dev/null || true
    fi
    for name in $created; do jail -r "$name" || true; done
    if [ -n "$link" ] && [ "$renamed" = no ]; then
        ifconfig "$link" destroy 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

echo "Gateway lab: provisioning two isolated VNETs"
kldload -n pf
kldload -n if_epair
for name in "$gw" "$lan"; do
    jail -c name="$name" path=/ persist vnet
    created="$name $created"
    test "$(jexec "$name" sysctl -n security.jail.jailed)" = 1
    test "$(jexec "$name" ifconfig -l)" = lo0
done

link=$(ifconfig epair create)
peer=${link%a}b
ifconfig "$link" vnet "$gw"
ifconfig "$peer" vnet "$lan"
jexec "$gw" ifconfig "$link" name gsl0
renamed=yes
jexec "$lan" ifconfig "$peer" name peer0
jexec "$gw" ifconfig gsl0 inet 192.168.50.1/24 up
jexec "$gw" ifconfig gsl0 inet 192.168.50.4/32 alias
jexec "$lan" ifconfig peer0 inet 192.168.50.2/24 up
jexec "$gw" /sbin/pfctl -f - <<'RULES'
table <gaosense_test> persist
block drop in quick on gsl0 inet proto tcp from <gaosense_test> to 192.168.50.1 port 443
pass all no state
RULES
jexec "$gw" /sbin/pfctl -e
jexec "$gw" nc -4 -d -k -l 443 >/dev/null &
sleep 1

management() {
    jexec "$lan" nc -4 -n -z -w 2 -s 192.168.50.2 "192.168.50.${1:-1}" 443
}

blocked() {
    if management; then echo "Unexpected management access" >&2; exit 1; fi
    # A second listener address verifies the peer and listener are still up.
    management 4
}

guard() {
    jexec "$gw" "$operator" "$@"
}

ready() {
    tries=0
    until guard status > /dev/null; do
        tries=$((tries + 1))
        [ "$tries" -lt 15 ] || exit 1
        sleep 1
    done
    jexec "$gw" "$rc" onestatus
    test "$(stat -f '%u:%Lp' "$root")" = 0:700
    test -S "$root/guard.sock"
    for item in "$root/guard.sock" "$root/journal"; do
        test "$(stat -f '%u:%Lp' "$item")" = 0:600
    done
}

stage() {
    echo "Gateway lab: staging $2 at revision $1"
    result=$(guard stage "$@")
    ticket=$(printf '%s\n' "$result" | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
    test "${#ticket}" -eq 48
}

add_entry() {
    stage "$1" filter.add.table gaosense_test 192.168.50.2
    blocked
}

remove_entry() {
    stage "$1" filter.delete.table gaosense_test 192.168.50.2
    management
}

secondary() {
    jexec "$gw" /sbin/ifconfig -f inet:cidr gsl0 inet | grep -qF 'inet 192.168.50.3/32'
}

absent() {
    if secondary; then echo "Unexpected secondary address" >&2; exit 1; fi
    management
    management 4
}

management
management 4
jexec "$gw" "$rc" onestart
ready
echo "Gateway lab: management listener reachable with an empty PF table"
add_entry 0
echo "Gateway lab: management blocked, leaving the trial unattended for 61 seconds"
sleep 61
# Check the data plane BEFORE making a watchdog request. A lazy rollback
# on a subsequent status read must never satisfy this test.
management
if guard confirm "$ticket"; then exit 1; fi
echo "Verified unattended recovery of management TCP after the 60 second deadline"

add_entry 0
victim=$(cat "$child")
case "$victim" in ''|*[!0-9]*) exit 1 ;; esac
test "$victim" -gt 1
test "$(jexec "$gw" /bin/ps -p "$victim" -o ucomm= | tr -d ' ')" = beam.smp
echo "Gateway lab: simulating watchdog VM failure during a trial"
jexec "$gw" /bin/kill -KILL "$victim"
tries=0
until management; do
    tries=$((tries + 1))
    [ "$tries" -lt 10 ] || exit 1
    sleep 1
done
ready
test "$(cat "$child")" != "$victim"
if guard confirm "$ticket"; then exit 1; fi
echo "Verified early recovery from the journal after watchdog restart"

add_entry 0
guard cancel "$ticket"
management
add_entry 0
guard confirm "$ticket"
blocked
remove_entry 1
guard cancel "$ticket"
blocked
remove_entry 1
guard confirm "$ticket"
management
echo "Verified staged, cancelled and confirmed PF host additions and deletions"

absent
jexec "$gw" /sbin/ifconfig -f inet:cidr -a inet
stage 2 alias-add gsl0 192.168.50.3/32
secondary
management 3
guard cancel "$ticket"
absent
stage 2 alias-add gsl0 192.168.50.3/32
guard confirm "$ticket"
secondary
management 3
stage 3 alias-remove gsl0 192.168.50.3/32
absent
guard cancel "$ticket"
secondary
management 3
stage 3 alias-remove gsl0 192.168.50.3/32
guard confirm "$ticket"
absent
guard status | grep -qF '"revision":4'
echo "Verified secondary IPv4 transactions and preserved the primary and unrelated alias"

add_entry 4
jexec "$gw" "$rc" onestop
management
if jexec "$gw" "$rc" onestatus || guard status; then exit 1; fi
test ! -e "$root.pid"
test ! -e "$child"
cmp /conf/config.xml opnsense-fixtures/src/etc/config.xml.sample
echo "Verified graceful watchdog shutdown reverted a pending trial"
