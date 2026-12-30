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
changed=no
checking_bundles=no
cleanup() {
    if [ "$?" -ne 0 ] && [ "$checking_bundles" = yes ]; then
        # Only synthetic addresses and policies exist in this disposable
        # jail. Keep the original tabs and spaces visible for parser checks.
        echo "Gateway lab: bundle failure, disposable VNET diagnostics" >&2
        jexec "$gw" ifconfig -f inet:cidr -a | cat -vet || true
        jexec "$gw" /usr/bin/netstat -rWn -f inet6 --libxo json || true
        jexec "$gw" /sbin/pfctl -sr || true
        guard status || true
    fi
    if [ "$changed" = yes ]; then
        install -m 0600 opnsense-fixtures/src/etc/config.xml.sample /conf/config.xml
    fi
    if [ "$renamed" = yes ]; then
        for dev in bridge13 lagg13 gsb0 gsb1 gsl2 gsl3; do
            jexec "$gw" ifconfig "$dev" destroy 2>/dev/null || true
        done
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

restart_during_trial() {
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
}
add_entry 0
restart_during_trial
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

# The same watchdog and journal now manage a lab-only, static LAN. Its
# management listener and the peer are independent of both configd VMs.
kldload -n if_vlan
jexec "$gw" ifconfig gsl0 inet 192.168.50.4 -alias
jexec "$lan" ifconfig peer0 inet 198.51.100.10/32 alias
jexec "$lan" nc -4 -d -k -l 8443 >/dev/null &
changed=yes
xml=/conf/config.xml
test ! -e /conf/.gaosense
# Adapt the pinned sample to the isolated link and its named gateway.
sed -e 's|<hostname>OPNsense</hostname>|<hostname>lab-only</hostname>|' \
    -e 's|<if>mismatch0</if>|<if>gsl0</if>|' \
    -e 's|192\.168\.1\.|192.168.50.|g' \
    -e 's|<OPNsense>|<OPNsense><Gateways version="1.0.0"><gateway_item uuid="26450000-0000-4000-8000-000000000000"><name>GW_TEST</name><interface>lan</interface><ipprotocol>inet</ipprotocol><gateway>192.168.50.2</gateway><disabled>0</disabled></gateway_item></Gateways>|' \
    opnsense-fixtures/src/etc/config.xml.sample > "$xml"
chmod 0640 "$xml"
before=$(sha256 -q "$xml")
jexec "$gw" "$rc" onestart
ready
management

persist() {
    echo "Gateway lab: testing persistence of $2 at revision $1"
    sum=$(sha256 -q "$xml")
    result=$(guard persist "$@") || {
        jexec "$gw" /sbin/ifconfig -f inet:cidr -a
        jexec "$gw" /usr/bin/netstat -rWn -f inet --libxo json
        guard status
        exit 1
    }
    ticket=$(printf '%s\n' "$result" | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
    test "${#ticket}" -eq 48
    test "$sum" = "$(sha256 -q "$xml")"
}

routed() {
    jexec "$gw" nc -4 -n -z -w 2 198.51.100.10 8443
}

persist 4 address-set gsl0 192.168.50.9/24
management 9
guard cancel "$ticket"
management
test "$before" = "$(sha256 -q "$xml")"

persist 4 address-set gsl0 192.168.50.9/24
management 9
restart_during_trial
test "$before" = "$(sha256 -q "$xml")"
echo "Verified watchdog restart restored the primary address without touching XML"

persist 4 address-set gsl0 192.168.50.9/24
management 9
printf '\n' >> "$xml"
external=$(sha256 -q "$xml")
if guard confirm "$ticket"; then exit 1; fi
test "$external" = "$(sha256 -q "$xml")"
management

# A competing PHP-style flock must prevent publication.
persist 4 address-set gsl0 192.168.50.9/24
if lockf -kn -t 0 "$xml" jexec "$gw" "$operator" confirm "$ticket"; then exit 1; fi
management
test "$external" = "$(sha256 -q "$xml")"
test ! -e /conf/.gaosense
persist 4 address-set gsl0 192.168.50.9/24
management 9
guard confirm "$ticket"
grep -qF '<ipaddr>192.168.50.9</ipaddr>' "$xml"
test "$(stat -f '%u:%g:%Lp' "$xml")" = 0:0:640
test "$(stat -f '%u:%Lp' /conf/.gaosense)" = 0:700
test "$(stat -f '%u:%Lp' /conf/.gaosense/config-*.xml)" = 0:600
test "$(sha256 -q /conf/.gaosense/config-*.xml)" = "$external"
echo "Verified address, competing XML writers and private backup"

persist 5 vlan-add gsl0 37
jexec "$gw" ifconfig vlan0.37 | grep -q 'vlan: 37 .*parent interface: gsl0'
guard confirm "$ticket"
grep -qF '<vlanif>vlan0.37</vlanif>' "$xml"
persist 6 vlan-delete gsl0 37
guard cancel "$ticket"
jexec "$gw" ifconfig vlan0.37
persist 6 vlan-delete gsl0 37
guard confirm "$ticket"
if jexec "$gw" ifconfig vlan0.37 || grep -qF 'vlan0.37' "$xml"; then exit 1; fi
echo "Verified VLAN creation, restoration and removal"

if routed; then exit 1; fi
persist 7 route-add 198.51.100.0/24 192.168.50.2
routed
guard confirm "$ticket"
grep -qF '<gateway>GW_TEST</gateway>' "$xml"

# Rehearse runtime-only repair on the isolated network. A cancelled repair
# restores the absence seen during review. Neither path may publish XML.
repair_trial() {
    review=$(guard repair_plan "$@")
    digest=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    test "${#digest}" -eq 64
    result=$(guard repair_trial "$@" "$digest")
    ticket=$(printf '%s\n' "$result" | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
    test "${#ticket}" -eq 48
}
saved=$(sha256 -q "$xml")
jexec "$gw" route -n delete -net 198.51.100.0/24 192.168.50.2
if routed; then exit 1; fi
repair_trial 8 route 198.51.100.0/24
routed
guard cancel "$ticket"
if routed; then exit 1; fi
test "$saved" = "$(sha256 -q "$xml")"
repair_trial 8 route 198.51.100.0/24
routed
guard confirm "$ticket"
routed
test "$saved" = "$(sha256 -q "$xml")"
echo "Verified missing route repair cancellation and confirmation over TCP"
persist 9 route-delete 198.51.100.0/24 192.168.50.2
if routed; then exit 1; fi
guard cancel "$ticket"
routed
persist 9 route-delete 198.51.100.0/24 192.168.50.2
guard confirm "$ticket"
if routed || grep -qF '198.51.100.0/24' "$xml"; then exit 1; fi
management 9
guard status | grep -qF '"revision":10'
test "$(find /conf/.gaosense -name 'config-*.xml' | wc -l | tr -d ' ')" = 5
if grep -qF 'lab-only' "$root/journal"; then exit 1; fi
grep -qF '<hostname>lab-only</hostname>' "$xml"
# Only the address and the two empty, versioned collections may differ.
normalized=$(sed -e 's|<ipaddr>192\.168\.50\.9</ipaddr>|<ipaddr>192.168.50.1</ipaddr>|' \
    -e 's|<vlans version="1\.0\.0"></vlans><staticroutes version="1\.0\.1"></staticroutes>||' "$xml" | sha256 -q)
test "$normalized" = "$external"
echo "Verified static route changes using peer TCP and all five confirmed XML transactions"

# Give the peer a second on-link address distinct from the stock GW_TEST.
# Pair an owned gateway with a static route and an unassigned VLAN.
checking_bundles=yes
jexec "$lan" ifconfig peer0 inet 192.168.50.3/32 alias
baseline=$(sha256 -q "$xml")
create='{"network":[
    {"action":"vlan-add","target":"gsl0","address":"120"},
    {"action":"gateway-add","target":"GS_LAN","address":"192.168.50.3"},
    {"action":"route-add","target":"198.51.100.0/24","address":"192.168.50.3"}
],"policy":null,"services":[]}'
remove='{"network":[
    {"action":"route-delete","target":"198.51.100.0/24","address":"192.168.50.3"},
    {"action":"gateway-delete","target":"GS_LAN","address":"192.168.50.3"},
    {"action":"vlan-delete","target":"gsl0","address":"120"}
],"policy":null,"services":[]}'

bundle() {
    echo "Reviewing network bundle at revision $1"
    sum=$(sha256 -q "$xml")
    review=$(printf '%s\n' "$2" | guard bundle_plan "$1")
    digest=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    test "${#digest}" -eq 64
    result=$(printf '%s\n' "$2" | guard bundle_trial "$1" "$digest")
    ticket=$(printf '%s\n' "$result" | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
    test "${#ticket}" -eq 48
    test "$sum" = "$(sha256 -q "$xml")"
}

bundle 10 "$create"
routed
jexec "$gw" ifconfig vlan0.120 | grep -q 'vlan: 120 .*parent interface: gsl0'
guard cancel "$ticket"
if routed || jexec "$gw" ifconfig vlan0.120; then exit 1; fi
test "$baseline" = "$(sha256 -q "$xml")"
test ! -e /usr/local/etc/gaosense-services/bundle.json
management 9
echo "Verified VLAN and route cancellation before grouped XML publication"

bundle 10 "$create"
routed
guard confirm "$ticket"
grep -qF '<name>GS_LAN</name>' "$xml"
grep -qF '<gateway>GS_LAN</gateway>' "$xml"
grep -qF '<vlanif>vlan0.120</vlanif>' "$xml"
test "$(find /conf/.gaosense -name 'config-*.xml' | wc -l | tr -d ' ')" = 6
test "$baseline" = "$(sha256 -q /conf/.gaosense/config-00000000000000000006.xml)"
guard status | grep -qF '"revision":11'

# The route still references the new gateway. A standalone deletion must fail.
if printf '%s\n' '{"network":[{"action":"gateway-delete","target":"GS_LAN","address":"192.168.50.3"}],"policy":null,"services":[]}' |
    guard bundle_plan 11; then exit 1; fi
routed
bundle 11 "$remove"
if routed || jexec "$gw" ifconfig vlan0.120; then exit 1; fi
guard confirm "$ticket"
guard status | grep -qF '"revision":12'
test "$baseline" = "$(sha256 -q "$xml")"
test ! -e /usr/local/etc/gaosense-services/bundle.json
test "$(find /conf/.gaosense -name 'config-*.xml' | wc -l | tr -d ' ')" = 7
jexec "$lan" ifconfig peer0 inet 192.168.50.3 -alias
management 9
echo "Verified coordinated VLAN, gateway and route commits, live TCP and exact XML restoration"

# An isolated epair for each member, with no physical NIC or path to the
# host. Neither link clone may activate an unnumbered port on its own.
kldload -n if_bridge
kldload -n if_lagg
for dev in gsb0 gsb1 gsl2 gsl3; do
    spare=$(ifconfig epair create)
    ifconfig "$spare" vnet "$gw"
    ifconfig "${spare%a}b" vnet "$lan"
    if [ "$dev" = gsb0 ]; then jexec "$lan" ifconfig "${spare%a}b" name peer1; fi
    if [ "$dev" = gsb1 ]; then jexec "$lan" ifconfig "${spare%a}b" name peer2; fi
    jexec "$gw" ifconfig "$spare" name "$dev"
done
ports='<opt1><enable>1</enable><if>gsb0</if></opt1><opt2><enable>1</enable><if>gsb1</if></opt2>'
models='<bridges version="1.0.0"></bridges><laggs version="1.0.0"></laggs><virtualip version="1.0.1"></virtualip>'
sed -e "s|</interfaces>|$ports</interfaces>$models|" "$xml" > /conf/gs-links.xml
cat /conf/gs-links.xml > "$xml"
before_mac=$(jexec "$gw" ifconfig gsl3 | awk '$1 == "ether" { print $2 }')
test -n "$before_mac"
links='{"network":[
    {"action":"bridge-add","target":"bridge13","address":"gsb0,gsb1"},
    {"action":"lagg-add","target":"lagg13","address":"gsl2,gsl3"},
    {"action":"vip-add","target":"gsl0","address":"192.168.50.8/32"}
],"policy":null,"services":[]}'
unlink=$(printf '%s\n' "$links" | sed 's/-add"/-delete"/g')
check_links() {
    for port in gsb0 gsb1; do jexec "$gw" ifconfig bridge13 | grep -q "member: $port "; done
    jexec "$gw" ifconfig lagg13 | grep -q 'laggproto failover'
    jexec "$gw" ifconfig lagg13 | grep -q 'laggport: gsl2 .*MASTER'
    jexec "$gw" ifconfig lagg13 | grep -q 'laggport: gsl3 '
    management 8
    management 9
}
check_detached() {
    if jexec "$gw" ifconfig bridge13 >/dev/null 2>&1 || jexec "$gw" ifconfig lagg13 >/dev/null 2>&1; then exit 1; fi
    test "$before_mac" = "$(jexec "$gw" ifconfig gsl3 | awk '$1 == "ether" { print $2 }')"
    if jexec "$gw" ifconfig gsl0 | grep -qF 'inet 192.168.50.8 '; then exit 1; fi
    management 9
}
bundle 12 "$links"
check_links
guard cancel "$ticket"
check_detached
cmp /conf/gs-links.xml "$xml"
bundle 12 "$links"
check_links
guard confirm "$ticket"
grep -qF '<members>opt1,opt2</members>' "$xml"
grep -qF '<members>gsl2,gsl3</members>' "$xml"
grep -qF '<mode>ipalias</mode><subnet>192.168.50.8</subnet>' "$xml"
saved=$(sha256 -q "$xml")
jexec "$gw" ifconfig gsl0 inet 192.168.50.8 -alias
if jexec "$gw" ifconfig gsl0 | grep -qF 'inet 192.168.50.8 '; then exit 1; fi
management 9
repair_trial 13 vip gsl0
check_links
guard confirm "$ticket"
check_links
test "$saved" = "$(sha256 -q "$xml")"
echo "Verified missing VIP repair and primary TCP connectivity without XML publication"
for kind in bridge lagg; do
    dev="${kind}13"
    if [ "$kind" = bridge ]; then rev=14; else rev=15; fi
    jexec "$gw" ifconfig "$dev" destroy
    repair_trial "$rev" "$kind" "$dev"
    check_links
    guard cancel "$ticket"
    if jexec "$gw" ifconfig "$dev" >/dev/null 2>&1; then exit 1; fi
    test "$saved" = "$(sha256 -q "$xml")"
    repair_trial "$rev" "$kind" "$dev"
    guard confirm "$ticket"
    check_links
    test "$saved" = "$(sha256 -q "$xml")"
    echo "Verified missing $kind repair cancellation and confirmation without XML publication"
done
bundle 16 "$unlink"
check_detached
guard cancel "$ticket"
check_links
bundle 16 "$unlink"
check_detached
guard confirm "$ticket"
guard status | grep -qF '"revision":17'
cmp /conf/gs-links.xml "$xml"
rm /conf/gs-links.xml
test "$(find /conf/.gaosense -name 'config-*.xml' | wc -l | tr -d ' ')" = 9
echo "Verified bridge members, failover LAGG, alias TCP, rollback, MAC recovery and exact XML restoration"
# Use a clean static interface fixture. Never convert track6, DHCPv6 or
# SLAAC to a static address as a side effect of this test.
cat > "$xml" <<'XML'
<opnsense><interfaces><lan><if>gsl0</if><enable>1</enable><ipaddr>192.168.50.9</ipaddr><subnet>24</subnet></lan></interfaces>
<OPNsense><Gateways version="1.0.0"></Gateways></OPNsense><staticroutes version="1.0.1"></staticroutes></opnsense>
XML
original6=$(sha256 -q "$xml")
jexec "$gw" ifconfig gsl0 inet6 -accept_rtadv -no_dad -ifdisabled
jexec "$lan" ifconfig peer0 inet6 -accept_rtadv -no_dad -ifdisabled
jexec "$lan" ifconfig peer0 inet6 2001:db8:1::2 prefixlen 64 alias
jexec "$lan" ifconfig peer0 inet6 2001:db8:2::10 prefixlen 128 alias
jexec "$lan" nc -6 -d -k -l 8444 >/dev/null &
persist 17 address6-add gsl0 2001:db8:1::1/64
guard confirm "$ticket"
grep -qF '<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6>' "$xml"
persist 18 address6-set gsl0 2001:db8:1::9/64
jexec "$gw" ifconfig gsl0 | grep -qF 'inet6 2001:db8:1::9 prefixlen 64'
guard cancel "$ticket"
jexec "$gw" ifconfig gsl0 | grep -qF 'inet6 2001:db8:1::1 prefixlen 64'
persist 18 address6-set gsl0 2001:db8:1::9/64
guard confirm "$ticket"
jexec "$gw" nc -6 -w 3 -n -z 2001:db8:1::2 8444
echo "Verified static IPv6 addition, address swap, DAD and rollback"
saved6=$(sha256 -q "$xml")
jexec "$gw" ifconfig gsl0 inet6 2001:db8:1::9 -alias
repair_trial 19 interface6 gsl0
jexec "$gw" nc -6 -w 3 -n -z 2001:db8:1::2 8444
guard cancel "$ticket"
if jexec "$gw" ifconfig gsl0 | grep -qF 'inet6 2001:db8:1::9 '; then exit 1; fi
repair_trial 19 interface6 gsl0
guard confirm "$ticket"
jexec "$gw" nc -6 -w 3 -n -z 2001:db8:1::2 8444
test "$(sha256 -q "$xml")" = "$saved6"
echo "Verified static IPv6 repair and cancellation without XML publication"
create6='{"network":[{"action":"gateway6-add","target":"GS_V6","address":"2001:db8:1::2"},{"action":"route6-add","target":"2001:db8:2::/64","address":"2001:db8:1::2"}],"policy":null,"services":[]}'
remove6='{"network":[{"action":"route6-delete","target":"2001:db8:2::/64","address":"2001:db8:1::2"},{"action":"gateway6-delete","target":"GS_V6","address":"2001:db8:1::2"}],"policy":null,"services":[]}'
routed6() {
    jexec "$gw" nc -6 -n -z -w 3 2001:db8:2::10 8444
}
if routed6; then exit 1; fi
echo "Checking delegated prefix lease expiry on isolated IPv6 link"
jexec "$gw" /usr/bin/env -i PATH=/bin:/usr/bin:/sbin:/usr/sbin HOME=/nonexistent \
    LANG=C.UTF-8 ERL_FLAGS='+S 2:2 +fnu' RELEASE_DISTRIBUTION=none \
    RELEASE_COOKIE="$(openssl rand -hex 32)" RELEASE_TMP="$root" \
    /bin/timeout -k 2 75 /usr/local/libexec/gaosense-configd/bin/gao_sense_configd \
    eval "$(cat test/freebsd/pd_checks.exs)"
if routed6; then exit 1; fi
bundle 20 "$create6"
routed6
guard cancel "$ticket"
if routed6; then exit 1; fi
bundle 20 "$create6"
guard confirm "$ticket"
routed6
grep -qF '<ipprotocol>inet6</ipprotocol>' "$xml"
saved6=$(sha256 -q "$xml")
jexec "$gw" route -n delete -inet6 2001:db8:2::/64 2001:db8:1::2
if routed6; then exit 1; fi
repair_trial 21 route6 2001:db8:2::/64
routed6
guard cancel "$ticket"
if routed6; then exit 1; fi
repair_trial 21 route6 2001:db8:2::/64
guard confirm "$ticket"
routed6
test "$(sha256 -q "$xml")" = "$saved6"
echo "Verified IPv6 route repair, cancellation and TCP reachability without XML publication"
bundle 22 "$remove6"
guard confirm "$ticket"
if routed6; then exit 1; fi
persist 23 address6-delete gsl0 2001:db8:1::9/64
guard confirm "$ticket"
test "$(sha256 -q "$xml")" = "$original6"
guard status | grep -qF '"revision":24'
management 9
echo "Verified IPv6 next hop and static route over TCP, compensation and exact XML restoration"
echo "Gateway lab: requesting a WAN prefix over the isolated epair"
guard wan_drain
jexec "$lan" ifconfig peer1 up
jexec "$gw" ifconfig gsb0 up
jexec "$gw" ifconfig gsb0 inet6 -accept_rtadv -no_dad -ifdisabled
jexec "$lan" ifconfig peer2 up
jexec "$gw" ifconfig gsb1 up
jexec "$gw" ifconfig gsb1 inet6 -accept_rtadv -no_dad -ifdisabled
if ! jexec "$gw" ifconfig gsl0 | grep -q 'inet6 fe80:'; then
    jexec "$gw" ifconfig gsl0 inet6 fe80::11 prefixlen 64 alias
fi
if ! jexec "$lan" ifconfig peer0 | grep -q 'inet6 fe80:'; then
    jexec "$lan" ifconfig peer0 inet6 fe80::12 prefixlen 64 alias
fi
sleep 3
cat > "$xml" <<'XML'
<opnsense><interfaces><wan><if>gsl0</if><enable/></wan>
<lan><if>gsb0</if><enable/></lan>
<opt1><if>gsb1</if><enable/></opt1></interfaces></opnsense>
XML
original_pd=$(sha256 -q "$xml")
wan=/usr/local/etc/gaosense-wan-pd.json
test ! -e "$wan"
cat > "$wan" <<'JSON'
{"version":2,"wan":"gsl0","iaid":7,"aggregate":"2001:db8::/32","length":56,
 "lans":[{"lan":"gsb0","subnet":19},{"lan":"gsb1","subnet":20}],"grace":60,"services":false,
 "client":"00:03:00:01:02:00:00:00:00:01","server":"00:03:00:01:02:00:00:00:00:02"}
JSON
chmod 0600 "$wan"
# The package lab removes the global Elixir and Erlang installations.
# Run the peer with the shipped release, just like the PD route checks.
jexec "$lan" /usr/bin/env -i PATH=/bin:/usr/bin:/sbin:/usr/sbin HOME=/nonexistent \
    LANG=C.UTF-8 ERL_FLAGS='+S 2:2 +fnu' RELEASE_DISTRIBUTION=none \
    RELEASE_COOKIE="$(openssl rand -hex 32)" RELEASE_TMP="$root" \
    /bin/timeout -k 2 150 /usr/local/libexec/gaosense-configd/bin/gao_sense_configd \
    eval "$(cat test/freebsd/wan_peer.exs)" &
peer_pid=$!
for n in $(jot 60); do
    if [ -f "$root/peer-ready" ]; then break; fi
    kill -0 "$peer_pid" || exit 1
    sleep 1
done
test -f "$root/peer-ready"
guard wan_refresh
jexec "$gw" ifconfig -L gsb0 | grep -E 'inet6 2001:db8:b:13::1 prefixlen 64 pltime [0-9]+ vltime [0-9]+'
jexec "$gw" ifconfig -L gsb1 | grep -E 'inet6 2001:db8:b:14::1 prefixlen 64 pltime [0-9]+ vltime [0-9]+'
# The watchdog must complete two renewals, first with a new /56, then
# with the same prefix. The peer exits after the second reply.
wait "$peer_pid"
guard wan_status | grep -qF '"address":"2001:db8:c:13::1/64"'
jexec "$gw" ifconfig -L gsb0 | grep -E 'inet6 2001:db8:c:13::1 prefixlen 64 pltime [0-9]+ vltime [0-9]+'
jexec "$gw" ifconfig -L gsb1 | grep -E 'inet6 2001:db8:c:14::1 prefixlen 64 pltime [0-9]+ vltime [0-9]+'
# Both predecessors remain valid for existing flows, never preferred.
jexec "$gw" ifconfig -L gsb0 | grep -E 'inet6 2001:db8:b:13::1 prefixlen 64 .*pltime 0 vltime [1-9][0-9]*'
jexec "$gw" ifconfig -L gsb1 | grep -E 'inet6 2001:db8:b:14::1 prefixlen 64 .*pltime 0 vltime [1-9][0-9]*'
guard wan_status | grep -qF '"deprecated":['
# The peer has exited. Crash the writer and verify both generations are
# removed without waiting for a DHCP response or sending a guard request.
victim=$(cat "$child")
case "$victim" in ''|*[!0-9]*) exit 1 ;; esac
test "$victim" -gt 1
test "$(jexec "$gw" /bin/ps -p "$victim" -o ucomm= | tr -d ' ')" = beam.smp
jexec "$gw" /bin/kill -KILL "$victim"
for n in $(jot 30); do
    sleep 1
    test -s "$child" && test "$(cat "$child")" != "$victim" || continue
    ports=$(jexec "$gw" ifconfig -L -a)
    if ! printf '%s\n' "$ports" | grep -Eq 'inet6 2001:db8:[bc]:1[34]::1 '; then break; fi
done
test "$(cat "$child")" != "$victim"
for dev in gsb0 gsb1; do
    listing=$(jexec "$gw" ifconfig -L "$dev")
    if printf '%s\n' "$listing" | grep -qF 'inet6 2001:db8:'; then exit 1; fi
done
ready
management 9
guard status | grep -qF '"revision":24'
echo "Verified WAN cleanup after a writer crash with the upstream offline"
guard wan_drain
rm "$wan" "$root/peer-ready"
guard wan_refresh | grep -qF '"status":"disabled"'
if jexec "$gw" ifconfig gsb0 | grep -qF '2001:db8:'; then exit 1; fi
if jexec "$gw" ifconfig gsb1 | grep -qF '2001:db8:'; then exit 1; fi
test "$(sha256 -q "$xml")" = "$original_pd"
echo "Verified WAN DHCPv6-PD exchange, two LANs, renumbering, previous-prefix grace, renewal and withdrawal"
# Check the non-publishing repair path against the native OPNsense model.
cat > "$xml" <<'XML'
<opnsense><interfaces/><OPNsense><Interfaces><loopbacks version="1.0.0">
<loopback uuid="61a50000-0000-4000-8000-000000000037"><deviceId>37</deviceId>
<description>Lab lo37</description></loopback></loopbacks></Interfaces></OPNsense></opnsense>
XML
saved=$(sha256 -q "$xml")
if guard repair_plan 24 loopback lo0; then exit 1; fi
repair_trial 24 loopback lo37
jexec "$gw" ifconfig lo37 | grep -qF 'description: GaoSense-'
guard cancel "$ticket"
if jexec "$gw" ifconfig lo37 2>/dev/null; then exit 1; fi
repair_trial 24 loopback lo37
guard confirm "$ticket"
guard status | grep -qF '"revision":25'
jexec "$gw" ifconfig lo37 | grep -qF 'description: GaoSense-'
if guard repair_plan 25 loopback lo37; then exit 1; fi
test "$(sha256 -q "$xml")" = "$saved"
jexec "$gw" ifconfig lo37 destroy
jexec "$gw" ifconfig lo0
echo "Verified missing loopback repair, cancellation and confirmation without XML publication"
checking_bundles=no
jexec "$gw" "$rc" onestop
