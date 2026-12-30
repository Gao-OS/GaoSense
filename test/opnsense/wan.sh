# Sourced only after guest.sh verifies the disposable Nano VM and test CD.
# No routed interfaces or physical links. Keep the production XML intact
# outside this independent, discarded image.
wan_client_idle() {
    if pgrep -x dhcp6c >/dev/null; then return 1; fi
    listeners=$(sockstat -6 -l -P udp -p 546) || return 1
    if printf '%s\n' "$listeners" | grep -q 'udp6'; then return 1; fi
    return 0
}

# Bringing a virtio interface up and completing IPv6 DAD are asynchronous.
# Require one usable scoped address before attaching any of the four peers.
wan_link_ready() {
    ifconfig "$1" | awk '
        $1 == "inet6" && $2 ~ /^fe80:/ {
            n++
            if ($0 !~ /tentative|duplicated|detached|deprecated/) ready++
        }
        END {exit !(n == 1 && ready == 1)}'
}

wan_setup() {
    step "Installing the package on a separate Nano disk"
    ASSUME_ALWAYS_YES=yes pkg add "$media/gaosense.pkg"
    check_pkg
    gaosense-import >/dev/null
    test ! -e "$marker"
    install -o root -g wheel -m 0600 /dev/null "$marker"
    reload
    check_hooks 1
    empty_anchor
    step "Preparing only the four private IPv6 hubs"
    /usr/local/etc/rc.d/dnsmasq stop
    # On this fresh Nano disk the original WAN is vtnet0 or vtnet1.
    # The factory rtsold hook can start dhcp6c after RATIMEOUT, even if
    # no RA arrived. Stop both paths before claiming the client socket.
    if pgrep -x rtsold >/dev/null; then pkill -TERM -x rtsold; fi
    if [ -f /var/etc/dhcp6c.conf ]; then
        step "Retiring stock DHCPv6 startup on this disposable disk"
        touch /tmp/rtsold.vtnet0.done /tmp/rtsold.vtnet1.done
        mv /var/etc/dhcp6c.conf /root/gs-stock-dhcp6c.conf
    fi
    if pgrep -x dhcp6c >/dev/null; then pkill -TERM -x dhcp6c; fi
    wait_for wan_client_idle
    if pgrep -x radvd >/dev/null; then /usr/local/sbin/pluginctl -s radvd stop; fi
    for port in 3 4 5 6; do
        dev=vtnet$port
        ifconfig "$dev" | grep -qF "ether 52:54:00:12:00:0$((port+1))"
        ifconfig "$dev" up
        ifconfig "$dev" inet6 -accept_rtadv -no_dad -ifdisabled
        if ! ifconfig "$dev" | grep -q 'inet6 fe80:'; then
            ifconfig "$dev" inet6 "fe80::$port" prefixlen 64 alias
        fi
    done
    sysctl net.inet6.ip6.forwarding=1 >/dev/null
    pfctl -a gaosense -f - <<'PF'
pass quick on { vtnet3 vtnet4 vtnet5 vtnet6 } inet6 proto ipv6-icmp all no state
pass quick on { vtnet3 vtnet4 vtnet5 vtnet6 } inet6 proto udp from any port { 546 547 } to any port { 546 547 } no state
PF
    /usr/local/bin/python3 -I -B - "$xml" <<'PY'
import sys
from xml.etree import ElementTree as ET
tree = ET.parse(sys.argv[1])
ports = tree.find("interfaces")
ports.clear()
for name, device in (("wan", "vtnet4"), ("lan", "vtnet5"), ("opt1", "vtnet6"), ("opt2", "vtnet3")):
    node = ET.SubElement(ports, name)
    ET.SubElement(node, "enable").text = "1"
    ET.SubElement(node, "if").text = device
tree.find("dnsmasq/enable").text = "0"
tree.write(sys.argv[1], encoding="utf-8", xml_declaration=True)
PY
    ownership
    # Unbound must allow queries sourced from the newly assigned /64s.
    step "Checking stock resolver and disposable prefix ACL"
    unbound_helper context
    acl=/var/unbound/etc/gs-wan-lab.conf
    test ! -e "$acl"
    printf 'server:\n  access-control: 2001:db8::/32 allow\n' > "$acl"
    chown unbound:unbound "$acl"
    unbound_helper check
    unbound_helper reload
    wait_for unbound_helper context
    install -d -m 0700 "$profiles"
    for service in kea6 radvd unbound; do
        install -d -m 0700 "$profiles/$service"
        printf '%s\n' "$service-v1" > "$profiles/$service/enable-live"
    done
    "$watchdog" onestart
    wait_for guard_ready
    gaosense-gateway wan_drain | grep -qF '"status":"paused"'
    for dev in vtnet3 vtnet4 vtnet5 vtnet6; do
        step "Waiting for IPv6 address readiness on $dev"
        if ! wait_for wan_link_ready "$dev"; then
            counts=$(ifconfig "$dev" | awk '
                $1=="inet6" && $2 ~ /^fe80:/ {n++}
                /tentative/ {t++}
                /duplicated/ {d++}
                /detached/ {a++}
                END {print n+0, "link local", t+0, "tentative", d+0, "duplicate", a+0, "detached"}')
            step "$dev has $counts"
            exit 1
        fi
    done
    step "Checking exclusive DHCPv6 and RA access"
    # A queued factory reload may have finished during the address checks.
    # Only quiesce the known stock daemons on this disposable Nano image.
    if pgrep -x dnsmasq >/dev/null; then /usr/local/etc/rc.d/dnsmasq stop; fi
    if pgrep -x radvd >/dev/null; then /usr/local/sbin/pluginctl -s radvd stop; fi
    if pgrep -x dhcp6c >/dev/null; then pkill -TERM -x dhcp6c; fi
    if ! wait_for wan_client_idle; then step "Stock client or UDP 546 still active"; exit 1; fi
    if pgrep -x kea-dhcp6 >/dev/null; then step "Existing Kea6 process"; exit 1; fi
    if pgrep -x radvd >/dev/null; then step "Existing RA process"; exit 1; fi
    listeners=$(sockstat -6 -l -P udp -p 547)
    if printf '%s\n' "$listeners" | grep -q udp6; then step "UDP 547 in use"; exit 1; fi
    step "Writing fresh dual provider configuration"
    test ! -e "$cfg"
    cat > "$cfg" <<'JSON'
{"version":3,"grace":300,"services":true,
 "lans":[{"lan":"vtnet5","subnet":19},{"lan":"vtnet6","subnet":20}],
 "upstreams":[
  {"wan":"vtnet4","iaid":7,"aggregate":"2001:db8::/40","length":56,
   "client":"00:03:00:01:02:00:00:00:00:01","server":"00:03:00:01:02:00:00:00:00:02"},
  {"wan":"vtnet3","iaid":8,"aggregate":"2001:db8:ab00::/40","length":56,
   "client":"00:03:00:01:02:00:00:00:00:03","server":"00:03:00:01:02:00:00:00:00:04"}]}
JSON
}

wan_health() {
    gen=$1
    for pair in vtnet5:13 vtnet6:14; do
        dev=${pair%:*}
        address="2001:db8:$gen:${pair#*:}::1"
        ifconfig -L "$dev" | grep -F "inet6 $address prefixlen 64" | grep -qE 'pltime [1-9]'
        host="gw-$dev.pd.home.arpa."
        /usr/bin/drill "@$address" "$host" AAAA |
            awk -v h="$host" -v a="$address" '$1 == h && $4 == "AAAA" && $5 == a {ok=1} END {exit !ok}'
    done
    for name in kea6 radvd; do
        "/usr/local/etc/rc.d/gaosense_$name" onestatus >/dev/null
        test -s "$runtime/wan-services/$name/active.conf"
        test ! -e "$profiles/$name/active.conf"
    done
    test -s "$runtime/wan-services.json"
}

wan_renumbered() (
    # Read only the bounded summary, never the lease identity or XML.
    for n in $(jot "$((attempts + 55))"); do
        if status=$(gaosense-gateway wan_status); then
            if printf '%s\n' "$status" | grep -qF "2001:db8:$1:13::1/64"; then return 0; fi
            if [ $((n % 5)) = 1 ]; then
                summary=$(printf '%s\n' "$status" | /usr/local/bin/python3 -I -B -c '
import json, sys, time
s = json.load(sys.stdin)
now = int(time.time())
print(s["status"], s.get("reason","ok"), "age", now - s.get("checked_at",now),
      "renew in", s.get("renew_at",now) - now)')
                step "Watchdog $summary"
                if ! pfctl -a gaosense -sr | grep -q vtnet4; then step "Missing WAN PF rules"; fi
                if pgrep -x dhcp6c >/dev/null; then step "Stock DHCPv6 client started"; fi
                if [ ! -s "$runtime/wan-services.json" ]; then step "No active WAN service journal"; fi
            fi
        fi
        sleep 1
    done
    gaosense-gateway status | grep -qF '"recovery_required":false' || step "Gateway recovery required"
    return 1
)

wan_check() {
    step "Verifying two delegated aliases and Unbound AAAA responses $1"
    wan_health "$1"
    gaosense-gateway wan_status | /usr/local/bin/python3 -I -B -c '
import json, sys
data = json.load(sys.stdin)
gen = sys.argv[1]
def addresses(g):
    return {"2001:db8:"+g+":"+s+"::1/64" for s in ("13","14")}
assert data["status"] == "bound" and data["services"]
assert {r["address"] for r in data["lans"]} == addresses(gen)
assert data["upstream"] == ("backup" if gen=="ab01" else "primary")
previous = {"c":"b","ab01":"c"}.get(gen)
assert {r["address"] for r in data["deprecated"]} == (addresses(previous) if previous else set())
' "$1"
    step "Observe both LANs $1"
    read -r ack
    test "$ack" = GS-OBSERVED
}

wan_quiet() {
    test ! -e "$runtime/wan-services.json" && test "$(cat "$runtime/wan.json")" = '[1,[]]' || return 1
    for dev in vtnet5 vtnet6; do
        listing=$(ifconfig "$dev") || return 1
        if printf '%s\n' "$listing" | grep -q 'inet6 2001:db8:'; then return 1; fi
    done
    if pgrep -x kea-dhcp6 >/dev/null || pgrep -x radvd >/dev/null; then return 1; fi
    hosts=$(/usr/sbin/chroot -u unbound -g unbound -G unbound / /usr/local/libexec/gaosense-unbound hosts) || return 1
    if printf '%s\n' "$hosts" | grep -q 'gw-vtnet[56]\.pd\.home\.arpa'; then return 1; fi
}

wan_sample() {
    pid=$(cat "$child")
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
    test "$(ps -p "$pid" -o ucomm= | tr -d ' ')" = beam.smp
    rss=$(ps -p "$pid" -o rss= | tr -d ' ')
    fds=$(procstat -f "$pid" | awk '$3 ~ /^[0-9]+$/ {n++} END {print n+0}')
    test "$fds" -gt 0 && test "$rss" -gt 0 || exit 1
    printf '%s %s %s\n' "$pid" "$rss" "$fds" >> /tmp/gs-wan.samples
}

wan_soak() {
    step "Sampling live watchdog and both downstream services for two minutes"
    : >/tmp/gs-wan.samples
    due=$(date +%s)
    for sample in $(jot 25); do
        delay=$((due - $(date +%s)))
        if [ "$delay" -gt 0 ]; then sleep "$delay"; fi
        due=$((due + 5))
        wan_health ab01
        wan_sample
    done
    result=$(awk '
        NR == 1 {pid=$1; rss=$2; fds=$3}
        $1 != pid {exit 1}
        {if ($2>mr) mr=$2; if ($3>mf) mf=$3}
        END {
            if (NR!=25 || $2>rss+65536 || $3>fds+24) exit 1
            printf "Watchdog RSS KiB %d to %d peak %d descriptors %d to %d peak %d", rss,$2,mr,fds,$3,mf
        }' /tmp/gs-wan.samples)
    step "$result"
}

wan_restart() {
    old=$(cat "$child")
    case "$old" in ''|*[!0-9]*) exit 1 ;; esac
    test "$old" -gt 1
    test "$(ps -p "$old" -o ucomm= | tr -d ' ')" = beam.smp
    /bin/kill -KILL "$old"
    for n in $(jot "$attempts"); do
        sleep 1
        test -s "$child" && test "$(cat "$child")" != "$old" || continue
        if wan_quiet && guard_ready; then return 0; fi
    done
    return 1
}

dynamic_wan() (
    runtime=/var/run/gaosense-gateway
    profiles=/usr/local/etc/gaosense-services
    cfg=/usr/local/etc/gaosense-wan-pd.json
    child=/var/run/gaosense-gateway-child.pid
    wan_setup
    before=$(sha256 -q "$xml")
    step "WAN exchange b"
    read -r ack
    test "$ack" = GS-UPSTREAM
    if ! gaosense-gateway wan_refresh >/dev/null; then
        wan_client_idle || step "UDP 546 or stock client in use"
        if ! pfctl -a gaosense -sr | grep -q vtnet4; then step "Missing WAN PF rules"; fi
        if [ "$(sha256 -q "$xml")" != "$before" ]; then step "Guest XML changed"; fi
        for dev in vtnet3 vtnet4 vtnet5 vtnet6; do
            n=$(ifconfig "$dev" | awk '$1=="inet6" && $2 ~ /^fe80:/ {n++} END {print n+0}')
            step "$dev has $n link local addresses"
        done
        if gaosense-gateway audit | grep -qF 'wan.services'; then step "WAN deployment attempted"; fi
        if [ -s "$runtime/wan-services.json" ]; then step "Service journal retained"; fi
        if [ -s "$runtime/wan.json" ]; then step "Alias journal retained"; fi
        exit 1
    fi
    wan_check b
    step "WAN exchange c"
    # The lease response precedes DAD and the service transaction.
    wan_renumbered c
    read -r ack
    test "$ack" = GS-RENEWED
    wan_check c
    step "Verified coordinated renumbering across two LANs"
    step "WAN exchange ab01"
    wan_renumbered ab01
    read -r ack
    test "$ack" = GS-RENEWED
    wan_check ab01
    for dev in vtnet5 vtnet6; do
        if ifconfig "$dev" | grep -qF 'inet6 2001:db8:b:'; then exit 1; fi
    done
    step "Verified automatic PD failover and retirement across both LANs"
    wan_soak
    step "Killing the writer with no upstream replies"
    wan_restart
    step "Verified removal of dynamic DNS services and aliases while offline"
    rm "$cfg"
    for i in 2 3; do
        wan_restart
        step "Verified clean watchdog restart $i"
    done
    test "$(sha256 -q "$xml")" = "$before"
    gaosense-gateway status | grep -qF '"recovery_required":false'
    "$watchdog" onestop
    step "Verified independent WAN lifecycle and three writer restarts"
)
