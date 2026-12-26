#!/bin/sh
# Only for the disposable stock FreeBSD CI guest. Use the original, unchanged
# config.xml.sample. All pfctl commands execute inside a new isolated VNET.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "$#" -eq 1 ] && [ "$1" = --ephemeral-ci ] &&
    [ "$(sysctl -n kern.vm_guest)" != none ] && [ "$(id -u)" = 0 ] &&
    [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64

dir=/var/db/gaosense-pf
preview=$dir/filter.preview
operator=/usr/local/sbin/gaosense-pf
test -x "$operator"
[ ! -e "$dir" ] && [ ! -L "$dir" ] || exit 64
cmp /conf/config.xml opnsense-fixtures/src/etc/config.xml.sample
gw="gs_preview_$$"
lan="gs_preview_peer_$$"
created=""
link=""
renamed=no
cleanup() {
    if [ "$renamed" = yes ]; then
        jexec "$gw" ifconfig mismatch0 destroy 2>/dev/null || true
    fi
    for name in $created; do jail -r "$name" || true; done
    if [ -n "$link" ] && [ "$renamed" = no ]; then
        ifconfig "$link" destroy 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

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
jexec "$gw" ifconfig "$link" name mismatch0
renamed=yes
jexec "$lan" ifconfig "$peer" name peer0
jexec "$gw" ifconfig mismatch0 inet 192.168.1.1/24 up
jexec "$gw" ifconfig mismatch0 inet6 2001:db8:1::1/64
jexec "$lan" ifconfig peer0 inet 192.168.1.2/24 up
jexec "$lan" ifconfig peer0 inet 192.0.2.2/32 alias
jexec "$gw" route add -host 192.0.2.2 192.168.1.2
jexec "$gw" nc -4 -d -k -l 443 >/dev/null &
sleep 1

connect_from() {
    jexec "$lan" nc -4 -n -z -w 2 -s "$1" 192.168.1.1 443
}
connect_from 192.168.1.2
connect_from 192.0.2.2

# Verify that the installed command can only preview and never mutates PF.
if jexec -U nobody "$gw" "$operator" preview; then exit 1; fi
if jexec "$gw" "$operator" apply; then exit 1; else test "$?" = 64; fi
if jexec "$gw" "$operator" preview /tmp/other; then exit 1; else test "$?" = 64; fi
before=$(jexec "$gw" /sbin/pfctl -sr)
summary=$(jexec "$gw" "$operator" preview)
after=$(jexec "$gw" /sbin/pfctl -sr)
test "$before" = "$after"
printf '%s\n' "$summary" | grep -qF '"rules":2'
printf '%s\n' "$summary" | grep -qF '"syntax":"ok"'
test "$(stat -f '%u:%Lp' "$dir")" = 0:700
test "$(stat -f '%u:%Lp' "$preview")" = 0:600
grep -qxF 'pass in quick on mismatch0 inet from (mismatch0:network) to any keep state' "$preview"
grep -qxF 'pass in quick on mismatch0 inet6 from { (mismatch0:network) fe80::/10 } to any keep state' "$preview"

# Only this test harness adds a default policy and loads it, and only into
# the disconnected jail. Its peer has an on-subnet and an off-subnet IP.
{
    printf 'block drop in all\npass out all no state\n'
    cat "$preview"
} | jexec "$gw" /sbin/pfctl -f -
jexec "$gw" /sbin/pfctl -e
connect_from 192.168.1.2
if connect_from 192.0.2.2; then exit 1; fi
connect_from 192.168.1.2
jexec "$gw" /sbin/pfctl -d
connect_from 192.0.2.2
cmp /conf/config.xml opnsense-fixtures/src/etc/config.xml.sample
rm "$preview"
rmdir "$dir"
echo "Verified offline PF preview and isolated LAN policy on the pinned OPNsense sample"
