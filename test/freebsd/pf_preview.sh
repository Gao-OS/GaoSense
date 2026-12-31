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
marker=/usr/local/etc/gaosense-persist
archive=/usr/local/etc/gaosense-policy
for owned in "$marker" "$archive"; do
    [ ! -e "$owned" ] && [ ! -L "$owned" ] || exit 64
done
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
# Track only the long-lived socket. The preceding short connections may
# still be visible while PF processes their last FINs on a busy guest.
jexec "$lan" nc -4 -d -n -w 60 -p 24024 -s 192.168.1.2 192.168.1.1 443 >/dev/null &
peer_pid=$!
established() {
    jexec "$gw" /sbin/pfctl -P -s states |
        grep -F '192.168.1.2:24024 ' | grep -F 'ESTABLISHED:ESTABLISHED'
}
session_error() {
    echo "Isolated TCP preservation check failed: $1" >&2
    jexec "$gw" /sbin/pfctl -P -s states >&2 || true
    exit 1
}
tries=0
until session=$(established); do
    kill -0 "$peer_pid" || session_error "client exited before preview"
    tries=$((tries + 1))
    test "$tries" -lt 100 || session_error "no established connection"
    sleep 0.1
done
impact=$(jexec "$gw" /usr/local/sbin/gaosense-filter filter.flush.states) ||
    session_error "preview command failed"
printf '%s\n' "$impact" | grep -qF '"preview":true' || session_error "missing preview flag"
printf '%s\n' "$impact" | grep -Eq '"affected":[1-9][0-9]*' || session_error "no affected state"
test "$session" = "$(established)" || session_error "established connection changed"
kill -TERM "$peer_pid" || session_error "client exited during preview"
wait "$peer_pid" || true
echo "Verified PF impact preview preserves the established TCP session"
jexec "$gw" /sbin/pfctl -d
connect_from 192.0.2.2
cmp /conf/config.xml opnsense-fixtures/src/etc/config.xml.sample
echo "Verified offline PF preview and isolated LAN policy on the pinned OPNsense sample"

# Remove the first test's extra local address and host route before adding
# a distinct transit network on a second physical link.
jexec "$gw" route delete -host 192.0.2.2
jexec "$lan" ifconfig peer0 inet 192.0.2.2 -alias
# Three disconnected VNETs. The upstream peer has no route back to LAN.
wan="gs_upstream_$$"
jail -c name="$wan" path=/ persist vnet
created="$wan $created"
uplink=$(ifconfig epair create)
outside=${uplink%a}b
ifconfig "$uplink" vnet "$gw"
ifconfig "$outside" vnet "$wan"
jexec "$gw" ifconfig "$uplink" name mismatch1
jexec "$wan" ifconfig "$outside" name peer0
jexec "$gw" ifconfig mismatch1 inet 192.0.2.1/24 up
jexec "$wan" ifconfig peer0 inet 192.0.2.9/24 up
jexec "$lan" route add default 192.168.1.1
jexec "$gw" sysctl net.inet.ip.forwarding=1
jexec "$wan" nc -4 -d -k -l 8080 >/dev/null &
jexec "$lan" nc -4 -d -k -l 8443 >/dev/null &
sleep 1
# Verify the inside listener, both links and both return paths before
# testing translations. The external peer must then lose its LAN route.
jexec "$wan" route add -net 192.168.1.0/24 192.0.2.1
jexec "$wan" nc -4 -n -z -w 3 192.168.1.2 8443
jexec "$wan" route delete -net 192.168.1.0/24
if jexec "$wan" route -n get 192.168.1.2 >/dev/null 2>&1; then exit 1; fi
guard=/usr/local/sbin/gaosense-gateway
rc=/usr/local/etc/rc.d/gaosense_gateway
run=/var/run/gaosense-gateway
[ ! -e "$run" ] && [ ! -L "$run" ] || exit 64
control() { jexec "$gw" "$guard" "$@"; }
pf() { jexec "$gw" /sbin/pfctl "$@"; }
diagnose() {
    echo "Isolated policy trial failed. Inspecting only the synthetic test policy."
    pf -P -sr
    pf -P -sn
    if [ -f "$preview" ]; then pf -P -a gaosense -o none -nvf "$preview"; fi
    pf -P -a gaosense -vvsr
    pf -P -a gaosense -vvsn
    pf -P -ss
    jexec "$lan" netstat -rn -f inet
    jexec "$gw" netstat -rn -f inet
    control status
    exit 1
}
trial() {
    if ! result=$(control "$@"); then diagnose; fi
    ticket=$(printf '%s\n' "$result" | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
    test "${#ticket}" -eq 48
}
outbound() { jexec "$lan" nc -4 -n -z -w 2 -s 192.168.1.2 192.0.2.9 8080; }
forwarded() { jexec "$wan" nc -4 -n -z -v -w 3 -s 192.0.2.9 192.0.2.1 9443; }
active() {
    if connect_from 192.168.1.2; then diagnose; fi
    outbound || diagnose
    forwarded || diagnose
}
original() {
    connect_from 192.168.1.2 || diagnose
    if outbound || forwarded; then diagnose; fi
}
echo "Verifying digest-bound policy handoff"
summary=$(jexec "$gw" "$operator" plan < test/freebsd/policy.json)
sha=$(printf '%s\n' "$summary" | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')
test "$sha" = "$(sha256 -q "$preview")"
if printf '%s\n' '{"rules":[]}' | jexec "$gw" "$operator" plan; then exit 1; fi
test "$sha" = "$(sha256 -q "$preview")"
install -m 0600 -o root -g wheel /dev/null "$marker"
jexec "$gw" "$rc" onestart
tries=0
until control status >/dev/null; do
    tries=$((tries + 1))
    test "$tries" -lt 15
    sleep 1
done
if control firewall 0 "$sha"; then exit 1; fi
# Drop transit by default. Only the owned anchor provides the explicit
# passes and translation. Management remains open in the parent policy.
pf -f - <<'RULES'
set state-policy floating
nat-anchor "gaosense"
rdr-anchor "gaosense"
block drop in all
pass out all
pass in on mismatch0 inet proto tcp to 192.168.1.1 port 443 no state
anchor "gaosense"
anchor "gaosense_uplink"
RULES
pf -e
parent=$(pf -P -sr; pf -P -sn)
original
if control firewall 0 "$(sha256 -q /conf/config.xml)"; then exit 1; fi
echo "Switching the reserved anchor with a managed filter, SNAT and port forward"
trial firewall 0 "$sha"
active
control cancel "$ticket"
original
echo "Verified cancellation returned to an empty anchor and restored management"
trial firewall 0 "$sha"
control confirm "$ticket"
active
trial restore 1
original
control cancel "$ticket"
active
trial restore 1
control confirm "$ticket"
original
# Exercise three translation aliases on the same isolated links. A single
# port edit has to change both the filter and rdr or the new stream fails.
alias_plan=test/freebsd/policy-alias.json
echo "Checking scoped static-port SNAT and both ends of an alias range"
sed -e 's/"9443"/"9442:9443"/' -e 's/"8443"/"8442:8443"/' \
    -e 's/"target": "egress"/"target": "egress", "protocol": "tcp", "port": "8080", "port_mode": "static"/' \
    "$alias_plan" | jexec "$gw" "$operator" plan
trial firewall 2 "$(sha256 -q "$preview")"
active
lower_port() { jexec "$wan" nc -4 -n -z -w 3 -s 192.0.2.9 192.0.2.1 9442; }
# Port 9442 must not reach the already listening 8443.
if lower_port; then diagnose; fi
jexec "$lan" nc -4 -d -l 8442 >/dev/null &
range_listener=$!
sleep 1
lower_port || diagnose
wait "$range_listener"
control cancel "$ticket"
original
jexec "$gw" "$operator" plan < "$alias_plan"
first=$(sha256 -q "$preview")
# Bind the real LAN and WAN packet paths before the first successful trial.
packet_sha=$(control packet_read | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')
test "${#packet_sha}" -eq 64
control packet_save "$packet_sha" <<'TESTS' | grep -qF '"revision":1'
[
  {"ingress":"wan","egress":"lan","protocol":"tcp","source":"192.0.2.9","source_port":"50500","destination":"192.0.2.1","port":"9443","expect":{"forward":{"target":"192.168.1.2","port":8443},"filter":"pass","nat":"none"}},
  {"ingress":"lan","egress":"wan","protocol":"tcp","source":"192.168.1.2","source_port":"50600","destination":"192.0.2.9","port":"8080","expect":{"filter":"pass","nat":{"target":"192.0.2.1","port_mode":"auto"}}}
]
TESTS
test "$(stat -f '%u:%Lp' "$archive/packets.json")" = 0:600
trial firewall 2 "$first"
control confirm "$ticket"
active
sed 's/"8443"/"8444"/' "$alias_plan" | jexec "$gw" "$operator" plan
second=$(sha256 -q "$preview")
test "$first" != "$second"
if control firewall 3 "$first"; then exit 1; fi
# This valid plan redirects to a different port. It must fail before PF
# can change, even when the operator submits the correct program digest.
if control firewall 3 "$second"; then exit 1; fi
control status | grep -qF '"pending":null'
active
if printf '[]\n' | control packet_save "$packet_sha"; then exit 1; fi
packet_sha=$(control packet_read | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')
printf '[]\n' | control packet_save "$packet_sha" | grep -qF '"revision":2'
echo "Verified stored packet expectations, changed redirect refusal and explicit clear"
trial firewall 3 "$second"
if forwarded; then diagnose; fi
jexec "$lan" nc -4 -d -l 8444 >/dev/null &
changed_listener=$!
sleep 1
active
wait "$changed_listener"
control cancel "$ticket"
active
# Persist just the aliases. Replacing the private library must leave live
# PF and the confirmed program untouched until a separate timed trial.
old_catalog=$(control alias_read | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')
test "${#old_catalog}" -eq 64
catalog=$(sed -n '/^  "aliases": \[/,/^  \],/p' "$alias_plan" |
    sed '1s/^  "aliases": //;$s/,$//;s/"8443"/"8445"/')
printf '%s\n' "$catalog" | control alias_save "$old_catalog" | grep -qF '"revision":1'
test "$(stat -f '%u:%Lp' "$archive/aliases.json")" = 0:600
if printf '[]\n' | control alias_save "$old_catalog"; then exit 1; fi
active
alias_sha=$(control alias_plan | sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p')
test "${#alias_sha}" -eq 64
trial alias_trial 3 "$alias_sha"
if forwarded; then diagnose; fi
jexec "$lan" nc -4 -d -l 8445 >/dev/null &
changed_listener=$!
sleep 1
active
wait "$changed_listener"
control cancel "$ticket"
active
control policy_current | grep -qF "$first"
echo "Verified independent alias storage, stale refusal and linked port refresh rollback"
trial restore 3
control confirm "$ticket"
original
echo "Verified alias-based SNAT, rdr, linked filter reload, stale approval and restore"
# At revision 4, the old plain plan is older than the single undo slot.
# Its port mapping must work even after removing the CLI preview.
control status | grep -qF '"revision":4'
control status | grep -qF '"policy_persistent":true'
rm "$preview"
history=$(control policy_history)
checkpoint_hash=$(sha256 -q "$archive/confirmed")
printf '%s\n' "$history" | grep -qF "$sha"
printf '%s\n' "$history" | grep -qF "$first"
if printf '%s\n' "$history" | grep -qF "$second"; then exit 1; fi
control policy_version "$first" | grep -qF '"target":"client"'
if control policy_trial 4 "$second"; then exit 1; fi
trial policy_trial 4 "$sha"
active
control cancel "$ticket"
original
test "$(sha256 -q "$archive/confirmed")" = "$checkpoint_hash"
trial policy_trial 4 "$sha"
control confirm "$ticket"
active
control policy_current | grep -qF "$sha"
trial restore 5
control confirm "$ticket"
original
echo "Verified managed PF history, re-trial without a CLI preview, cancellation and undo"
test "$parent" = "$(pf -P -sr; pf -P -sn)"
test -z "$(pf -P -a gaosense -sr; pf -P -a gaosense -sn)"
control status | grep -qF '"revision":6'
. test/freebsd/uplink.sh
uplink_checks
jexec "$gw" "$rc" onestop
mv "$run" "$run.completed-pf-$$"
cmp /conf/config.xml opnsense-fixtures/src/etc/config.xml.sample
rm "$archive/confirmed" "$archive/aliases.json" "$archive/packets.json" "$marker"
rmdir "$archive" "$dir"
echo "Verified PF filter, outbound NAT, port forward, cancellation and snapshot restore"
