#!/bin/sh
# Mounted from the lab CD. Never invoke on a real appliance.
set -eu
umask 077
export PATH=/bin:/usr/bin:/sbin:/usr/sbin:/usr/local/bin:/usr/local/sbin
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = FreeBSD ] &&
    [ "$(kenv smbios.system.product)" = GaoSense-Disposable-26.7 ] &&
    [ "$(sysctl -n security.jail.jailed)" = 0 ] &&
    [ "$(sysctl -n kern.vm_guest)" != none ] || exit 64
media=/tmp/gslab
[ "$(sha256 -q "$media/gaosense.pkg")" = "$(cat "$media/digest")" ] || exit 1
first=/root/gaosense-test-first-boot
web=/usr/local/etc/rc.d/gaosense
backend=/usr/local/etc/rc.d/gaosense_configd
watchdog=/usr/local/etc/rc.d/gaosense_gateway
secret=/usr/local/etc/gaosense.password
operator=/usr/local/etc/gaosense.operator
xml=/conf/config.xml
backups=/var/db/gaosense-backups
hook=/usr/local/etc/inc/plugins.inc.d/gaosense.inc
marker=/usr/local/etc/gaosense-persist
checkpoint=/usr/local/etc/gaosense-policy/confirmed
expected=/root/gaosense-test-policy
attempts=45
http_timeout=4
if [ "${2:-}" = tcg ]; then
    attempts=180
    http_timeout=12
fi
step() {
    printf '\nGS-STEP %s\n' "$1"
}
wait_for() {
    count=0
    until "$@"; do
        count=$((count + 1))
        [ "$count" -lt "$attempts" ] || return 1
        sleep 1
    done
}
stock_gui() {
    # Self-signed factory certificate, accessible only inside this guest.
    case "$(curl -sk --max-time 3 -o /dev/null -w '%{http_code}' https://127.0.0.1/)" in
        200|30[12378]) return 0 ;;
        *) return 1 ;;
    esac
}
stock() {
    step "Checking stock configd socket"
    test -S /var/run/configd.socket
    step "Checking stock PF"
    pfctl -si | grep -q 'Status: Enabled'
    step "Checking stock Web GUI"
    wait_for stock_gui
}
login() {
    printf 'user = "operator:%s"\n' "$(cat "$secret")" |
        curl -fs --max-time "$http_timeout" --config - http://127.0.0.1:4080/ > /tmp/gs-page &&
        grep -Fq 'GaoSense.Configd' /tmp/gs-page &&
        grep -Fq '26.7' /tmp/gs-page
}
console() {
    step "Checking delegated console"
    if ! wait_for login; then
        code=$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:4080/ || true)
        step "Console unavailable or missing delegated version - anonymous HTTP $code"
        if [ -S /var/run/gaosense-configd/control.sock ]; then step "Configd socket present"; fi
        if [ -f /tmp/gs-page ]; then
            if grep -Fq 'GaoSense.Configd' /tmp/gs-page; then step "Delegated marker present"; fi
            if grep -Fq '26.7' /tmp/gs-page; then step "Version present"; fi
        fi
        exit 1
    fi
    step "Checking anonymous access denial and BEAM service UIDs"
    rm /tmp/gs-page
    test "$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:4080/)" = 401
    "$backend" onestatus
    "$web" onestatus
    test -S /var/run/gaosense-configd/control.sock
    test "$(ps -p "$(cat /var/run/gaosense-child.pid)" -o uid= | tr -d ' ')" = "$(id -u _gaosense)"
    test "$(ps -p "$(cat /var/run/gaosense-configd-child.pid)" -o uid= | tr -d ' ')" = "$(id -u _gsconfigd)"
}
lan() {
    ifconfig -f inet:cidr -a inet | awk -v target="192.168.1.$1/24" '
        /^[a-z]/ {dev=$1; sub(/:$/, "", dev)}
        $1=="inet" && $2==target && dev ~ /^vtnet[01]$/ {print dev}'
}
ownership() {
    step "Stock /conf UID/GID/mode $(stat -f '%u/%g/%Lp' /conf)"
    step "Stock config.xml UID/GID/mode/links $(stat -f '%u/%g/%Lp/%l' "$xml")"
    test ! -L /conf && test -d /conf || exit 1
    test ! -L "$xml" && test -f "$xml" || exit 1
    uid=$(id -u wwwonly)
    test "$uid" = 789
    test "$(opnsense-version -R 'CORE_USER=CORE_UID')" = "wwwonly=$uid"
    case "$(stat -f '%u/%g/%Lp' /conf)" in
        789/0/700|789/0/750|789/0/755) ;;
        *) exit 1 ;;
    esac
    test "$(stat -f '%u/%g/%Lp/%l' "$xml")" = 789/0/640/1
}
check_pkg() {
    test "$(pkg query '%n-%v' os-gaosense)" = "$(pkg query -F "$media/gaosense.pkg" '%n-%v')"
}
guard_ready() {
    gaosense-gateway status | grep -q '"revision":0'
}
reload() {
    # The appliance alone controls the parent ruleset.
    /usr/local/etc/rc.filter_configure
}
check_hooks() {
    parent_nat=$(pfctl -P -sn) || return 1
    parent_filter=$(pfctl -P -sr) || return 1
    printf '%s\n' "$parent_nat" | awk -v want="$1" '
        /^nat-anchor "gaosense"( all)?$/ {nat++}
        /^rdr-anchor "gaosense"( all)?$/ {rdr++}
        END {exit !(nat+0 == want && rdr+0 == want)}' || return 1
    printf '%s\n' "$parent_filter" | awk -v want="$1" '
        /^anchor "gaosense"( all)?$/ {n++}
        END {exit !(n+0 == want)}'
}
policy() {
    pfctl -P -a gaosense -sr
}
empty_anchor() {
    rules=$(policy) || return 1
    translations=$(pfctl -P -a gaosense -sn) || return 1
    test -z "$rules$translations"
}
same_policy() {
    rules=$(policy) || return 1
    test -n "$rules" && test "$rules" = "$(cat "$expected")"
}
trial() {
    result=$(gaosense-gateway "$@")
    ticket=$(printf '%s\n' "$result" | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
    test "${#ticket}" = 48
}
client() {
    # The CD is private. Load only the public test code in argv.
    account=$1
    shift
    /usr/sbin/chroot -u "$account" -g _gaosense -G _gaosense / \
        /usr/local/bin/python3 -I -B -c "$(cat "$media/edit.py")" "$(id -u "$account")" "$@"
}
check_dns() {
    /usr/bin/drill @127.0.0.1 edge.example.test A |
        awk -v want="$1" '$1=="edge.example.test." && $4=="A" && $5==want {ok=1} END {exit !ok}'
}
check_dual_dns() {
    check_dns "$1"
    /usr/bin/drill @127.0.0.1 edge.example.test AAAA |
        awk '$1=="edge.example.test." && $4=="AAAA" && $5=="2001:db8::77" {ok=1} END {exit !ok}'
}
unbound_helper() {
    /usr/sbin/chroot -u unbound -g unbound -G unbound / /usr/local/libexec/gaosense-unbound "$1" >/dev/null
}
dhcp_client() {
    if [ "${2:-}" = reboot ]; then
        # Read the original expiry before generating any client traffic.
        remaining=$(gaosense-gateway leases kea | /usr/local/bin/python3 -I -B -c '
import json, sys, time
rows = json.load(sys.stdin)["leases"]
print(next((row["expires"] - int(time.time()) for row in rows
            if row["address"] == "192.168.1.42"), 0))')
        step "DHCP client on $nic remaining $remaining"
    else
        step "DHCP client on $nic"
    fi
    read -r result
    test "$result" = GS-LEASED
    gaosense-gateway leases "$1" | grep -qF '192.168.1.42'
    step "Verified $1 active lease through the watchdog"
}
deploy_dhcp() {
    step "Checking the unprivileged Unbound helper"
    test -x /usr/local/libexec/gaosense-unbound
    unbound_helper current
    step "Checking stock Unbound control and context"
    unbound_helper context
    step "Checking stock Unbound forwards"
    unbound_helper forwards
    step "Enabling the lab DNS and DHCPv4 deployment markers"
    resolver=/usr/local/etc/gaosense-services/unbound
    printf '%s\n' unbound-v1 > "$resolver/enable-live"
    profiles=/usr/local/etc/gaosense-services/dnsmasq
    fragment=/usr/local/etc/dnsmasq.conf.d/gaosense.conf
    rc=/usr/local/etc/rc.d/dnsmasq
    test ! -e "$fragment"
    "$rc" status
    printf '%s\n' dnsmasq-v1 > "$profiles/enable-live"
    saved_xml=$(sha256 -q "$xml")
    cat "$operator" "$secret" "$media/policy.json" | client _gaosense activate "$nic"
    test "$saved_xml" = "$(sha256 -q "$xml")"
    if ifconfig vlan0.43 >/dev/null 2>&1; then exit 1; fi
    same_policy
    step "Verified cancelled network policy and service trial"
    test "$(stat -f '%u/%Lp/%l' "$fragment")" = 0/600/1
    cmp "$profiles/current.conf" "$fragment"
    cmp "$resolver/current.conf" /usr/local/etc/unbound.opnsense.d/gaosense.conf
    check_dns 192.168.1.10
    step "Injecting one failed restart in the disposable guest"
    # Restore the real script before reporting failure. The rollback has to
    # put back the first fragment and actually restart the packaged service.
    cp -p "$rc" "$rc.gs-original"
    cat > "$rc" <<'FAILED_RESTART'
#!/bin/sh
if [ "$1" = restart ]; then
    /bin/mv -f "$0.gs-original" "$0"
    exit 1
fi
exec "$0.gs-original" "$@"
FAILED_RESTART
    cat "$operator" "$secret" | client _gaosense rollback
    test ! -e "$rc.gs-original"
    "$rc" status
    cmp "$profiles/current.conf" "$fragment"
    grep -qF '192.168.1.42,printer,3600' "$fragment"
    rm "$profiles/enable-live" "$resolver/enable-live"
    cmp "$resolver/current.conf" /usr/local/etc/unbound.opnsense.d/gaosense.conf
    check_dns 192.168.1.10
    test ! -e /usr/local/etc/gaosense-services/transaction.json
    step "Both services restored after the second operation failed"
    dhcp_client dnsmasq
}

check_links() {
    # Only stock OPNsense brings these two unassigned devices up at boot.
    step "Checking bridge13 membership and $1 state"
    ifconfig bridge13 | awk -v want="$1" '
        NR==1 {state=(/(<|,)UP(,|>)/ ? "up" : "down")}
        $1=="member:" {members[$2]++; n++}
        END {exit !(state==want && n==2 && members["vtnet2"] && members["vtnet3"])}'
    step "Checking lagg13 failover primary and $1 state"
    ifconfig lagg13 | awk -v want="$1" '
        NR==1 {state=(/(<|,)UP(,|>)/ ? "up" : "down")}
        $1=="laggproto" && $2=="failover" {failover=1}
        $1=="laggport:" {n++; if (/MASTER/) primary=$2; else standby=$2}
        END {exit !(state==want && failover && n==2 && primary=="vtnet4" && standby=="vtnet5")}'
    step "Checking OPT3 primary and IP Alias VIP"
    ifconfig -f inet:cidr vtnet6 inet | awk '
        $1=="inet" {addr[++n]=$2}
        END {exit !(n==2 && addr[1]=="198.18.0.1/24" && addr[2]=="198.18.0.77/32")}'
}
check_ipv6_profiles() {
    step "Checking Kea DHCPv6 with delegated prefixes and router advertisements on OPT3"
    test -x /usr/local/sbin/kea-dhcp6
    test -x /usr/local/sbin/radvd
    cat > /root/gs-kea6.json <<'KEA6'
{"interface":"opt3","lease":"3600",
 "dhcp6":[{"start":"2001:db8:6::100","end":"2001:db8:6::1ff","dns":"2001:db8:6::53"}],
 "delegation":[{"prefix":"2001:db8:7::","length":"56","size":"64"}]}
KEA6
    echo '{"interface":"opt3","mode":"managed","dns6":"2001:db8:6::53"}' > /root/gs-radvd.json
    for name in kea6 radvd; do
        review=$(gaosense-gateway profile_plan "$name" < "/root/gs-$name.json")
        sha=$(printf '%s\n' "$review" | /usr/local/bin/python3 -I -B -c '
import json, sys
review = json.load(sys.stdin)
if review["service"] != sys.argv[1] or review["validated"] is not True:
    raise RuntimeError("unexpected profile response")
text = review["content"]
if sys.argv[1] == "kea6":
    subnet, = json.loads(text)["Dhcp6"]["subnet6"]
    if (subnet["interface"] != "vtnet6" or subnet["subnet"] != "2001:db8:6::/64" or
        subnet["pd-pools"] != [{"prefix":"2001:db8:7::","prefix-len":56,"delegated-len":64}]):
        raise RuntimeError("unexpected DHCPv6 subnet")
elif not all(item in text for item in ("interface vtnet6 {", "prefix 2001:db8:6::/64 {",
                                       "AdvManagedFlag on;", "RDNSS 2001:db8:6::53 {")):
    raise RuntimeError("unexpected router advertisement")
print(review["sha256"])' "$name")
        gaosense-gateway profile_publish "$name" "$sha" < "/root/gs-$name.json" > /dev/null
        gaosense-gateway profile_history "$name" | grep -qF '"deployable":false'
        test ! -e "/usr/local/etc/gaosense-services/$name/active.conf"
    done
    rm /root/gs-kea6.json /root/gs-radvd.json
}
check_link_xml() {
    step "Checking saved bridge LAGG and VIP definitions"
    /usr/local/bin/python3 -I -B - "$xml" <<'PY'
import sys
from xml.etree import ElementTree
tree = ElementTree.parse(sys.argv[1])
for path, fields in (
    ("bridges/bridged", dict(bridgeif="bridge13", members="opt1,opt2", proto="rstp")),
    ("laggs/lagg", dict(laggif="lagg13", members="vtnet4,vtnet5", primary_member="vtnet4", proto="failover")),
    ("virtualip/vip", dict(interface="opt3", mode="ipalias", subnet="198.18.0.77", subnet_bits="32")),
):
    saved, = [row for row in tree.findall(path) if all(row.findtext(k) == v for k, v in fields.items())]
    if not saved.get("uuid"):
        raise RuntimeError("missing model identifier")
PY
}
# Only the throwaway image transitions from stock Dnsmasq to standalone
# Kea. A deployment itself never edits the factory service enable flags.
deploy_kea() {
    step "Preparing independent DHCPv4 on the disposable LAN"
    root=/usr/local/etc/gaosense-services
    nic=$(lan 9)
    cp -p "$xml" /root/gs-dnsmasq.xml
    step "Checking five isolated unnumbered VirtIO ports"
    for i in 2 3 4 5 6; do
        ifconfig "vtnet$i" | awk -v mac="52:54:00:12:00:0$((i+1))" '
            $1=="ether" && $2==mac {valid=1}
            $1=="inet" || $1=="inet6" {address=1}
            END {exit !(valid && !address)}'
    done
    step "Preparing unnumbered OPT1 and OPT2 plus static OPT3 outside the DHCP LAN"
    ifconfig vtnet6 inet 198.18.0.1/24 up
    /usr/local/etc/rc.d/dnsmasq stop
    /usr/local/bin/python3 -I -B - "$xml" <<'PY'
from pathlib import Path
import re
import sys
path = Path(sys.argv[1])
current = path.read_bytes()
block, = re.findall(rb'<dnsmasq(?:\s[^>]*)?>.*?</dnsmasq>', current, re.S)
if block.count(b'<enable>1</enable>') != 1:
    raise RuntimeError("factory DHCP service changed")
interfaces, = [row for row in re.findall(rb'<interfaces>.*?</interfaces>', current, re.S)
               if b"<wan>" in row and b"<lan>" in row]
if re.search(rb"<opt[0-9]+\b", interfaces):
    raise RuntimeError("factory interface assignments changed")
# Supply only the physical assignments. GaoSense has to create all four
# virtual devices/addresses through the trial and confirmation below.
ports = (b'<opt1><enable>1</enable><if>vtnet2</if><descr>GSBR1</descr></opt1>'
         b'<opt2><enable>1</enable><if>vtnet3</if><descr>GSBR2</descr></opt2>'
         b'<opt3><enable>1</enable><if>vtnet6</if><descr>GSVIP</descr>'
         b'<ipaddr>198.18.0.1</ipaddr><subnet>24</subnet></opt3>')
current = current.replace(interfaces, interfaces.replace(b"</interfaces>", ports + b"</interfaces>"))
path.write_bytes(current.replace(block, block.replace(b'<enable>1</enable>', b'<enable>0</enable>')))
PY
    ownership
    step "Preparing the private Kea instance"
    test -x /usr/local/etc/rc.d/gaosense_kea
    test -e /usr/local/lib/kea/hooks/libdhcp_lease_cmds.so
    printf '%s\n' kea-v1 > "$root/kea/enable-live"
    printf '%s\n' unbound-v1 > "$root/unbound/enable-live"
    cat > /root/gs-dns.json <<'DNS'
{"hosts":[
    {"domain":"edge.example.test","address":"192.168.1.12","ttl":"300"},
    {"domain":"edge.example.test","address":"2001:db8::77","ttl":"300"}
],"forwards":[]}
DNS
    review=$(gaosense-gateway profile_plan unbound < /root/gs-dns.json)
    sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    gaosense-gateway profile_publish unbound "$sha" < /root/gs-dns.json > /dev/null
    step "Checking standalone Kea preflight"
    gaosense-gateway profile_preview kea > /dev/null
    step "Checking Unbound and Kea under one approval"
    review=$(gaosense-gateway batch_preview unbound kea)
    sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    test "$(printf '%s' "$sha" | wc -c | tr -d ' ')" = 64
    step "Activating Unbound and independent Kea"
    gaosense-gateway batch_deploy unbound kea "$sha" | grep -qF '"status":"running"'
    step "Injecting a failed Kea start and verifying automatic recovery"
    gaosense-gateway profile_history kea | /usr/local/bin/python3 -I -B -c '
import json, sys
fields = json.load(sys.stdin)["params"]
fields["lease"] = "7200"
print(json.dumps(fields))' > /root/gs-kea.json
    review=$(gaosense-gateway profile_plan kea < /root/gs-kea.json)
    sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    gaosense-gateway profile_publish kea "$sha" < /root/gs-kea.json > /dev/null
    rc=/usr/local/etc/rc.d/gaosense_kea
    cp -p "$rc" "$rc.gs-original"
    cat > "$rc" <<'FAIL'
#!/bin/sh
if [ "$1" = onestart ]; then
    /bin/mv "$0.gs-original" "$0"
    exit 1
fi
exec "$0.gs-original" "$@"
FAIL
    review=$(gaosense-gateway profile_preview kea)
    sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    if result=$(gaosense-gateway profile_deploy kea "$sha" 2>&1); then exit 1; fi
    case "$result" in *rolled_back*) ;; *) echo "$result"; exit 1 ;; esac
    test ! -e "$rc.gs-original"
    test ! -e "$root/transaction.json"
    review=$(gaosense-gateway profile_compare kea 1)
    sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    gaosense-gateway profile_restore kea 1 "$sha" > /dev/null
    rm "$root/kea/enable-live" "$root/unbound/enable-live"
    check_dual_dns 192.168.1.12
    /usr/local/etc/rc.d/gaosense_kea onestatus
    dhcp_client kea
    step "Reviewing VLAN bridge LAGG VIP PF and DNS publication"
    printf '%s\n' unbound-v1 > "$root/unbound/enable-live"
    sed -i '' 's/192\.168\.1\.12/192.168.1.13/' /root/gs-dns.json
    review=$(gaosense-gateway profile_plan unbound < /root/gs-dns.json)
    sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    gaosense-gateway profile_publish unbound "$sha" < /root/gs-dns.json >/dev/null
    /usr/local/bin/python3 -I -B -c '
import json,sys
network = [
    {"action":"vlan-add","target":sys.argv[1],"address":"43"},
    {"action":"bridge-add","target":"bridge13","address":"vtnet2,vtnet3"},
    {"action":"lagg-add","target":"lagg13","address":"vtnet4,vtnet5"},
    {"action":"vip-add","target":"vtnet6","address":"198.18.0.77/32"}
]
print(json.dumps(dict(network=network, policy=json.load(sys.stdin), services=["unbound"])))' \
        "$nic" < "$media/policy.json" > /root/gs-bundle.json
    state=$(gaosense-gateway status)
    rev=$(printf '%s\n' "$state" | sed -n 's/.*"revision":\([0-9]*\).*/\1/p')
    review=$(gaosense-gateway bundle_plan "$rev" < /root/gs-bundle.json)
    sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    before=$(sha256 -q "$xml")
    step "Checking live network PF and DNS before the XML swap"
    trial bundle_trial "$rev" "$sha" < /root/gs-bundle.json
    test "$(sha256 -q "$xml")" = "$before"
    ifconfig vlan0.43 | grep -q "vlan: 43 .*parent interface: $nic"
    check_links down
    same_policy
    check_dual_dns 192.168.1.13
    step "Confirming four network changes PF and DNS with one operator ticket"
    gaosense-gateway confirm "$ticket"
    grep -qF '<vlanif>vlan0.43</vlanif>' "$xml"
    check_link_xml
    ownership
    test ! -e "$root/bundle.json" && test ! -e "$root/transaction.json" || exit 1
    rm "$root/unbound/enable-live"
    echo 'gaosense_kea_enable="YES"' > /etc/rc.conf.d/gaosense_kea
    sysctl -n kern.boottime > "$first"
}
# Exercise the actual two-parameter 26.7 route.del definition. The guest
# has no external connectivity. No default route is changed.
route_cycle() {
    step "Checking 26.7 route creation with a named LAN gateway"
    add='{"network":[{"action":"gateway-add","target":"GS_NANO","address":"192.168.1.88"},{"action":"route-add","target":"203.0.113.0/24","address":"192.168.1.88"}],"policy":null,"services":[]}'
    del='{"network":[{"action":"route-delete","target":"203.0.113.0/24","address":"192.168.1.88"},{"action":"gateway-delete","target":"GS_NANO","address":"192.168.1.88"}],"policy":null,"services":[]}'
    for json in "$add" "$del"; do
        state=$(gaosense-gateway status)
        rev=$(printf '%s\n' "$state" | sed -n 's/.*"revision":\([0-9]*\).*/\1/p')
        if [ "$json" = "$del" ]; then step "Checking 26.7 managed route deletion"; fi
        review=$(printf '%s\n' "$json" | gaosense-gateway bundle_plan "$rev")
        sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
        test "${#sha}" = 64
        printf '%s\n' "$json" > /root/gs-route.json
        trial bundle_trial "$rev" "$sha" < /root/gs-route.json
        gaosense-gateway confirm "$ticket"
        if [ "$json" = "$add" ]; then
            grep -qF '<gateway>GS_NANO</gateway>' "$xml"
            route -n get 203.0.113.5 | grep -qF 'gateway: 192.168.1.88'
        else
            if grep -qF 'GS_NANO' "$xml" || route -n get 203.0.113.5 2>/dev/null | grep -qF 'gateway: 192.168.1.88'; then exit 1; fi
        fi
    done
    rm /root/gs-route.json
    step "Verified managed route removal on the installed 26.7 definitions"
}

drift_check() {
    want=$1
    gaosense-gateway drift_refresh | grep -qF '"status":"checking"'
    tries=0
    while :; do
        report=$(gaosense-gateway drift)
        case "$report" in
            *'"status":"checking"'*) tries=$((tries + 1)); test "$tries" -lt "$attempts"; sleep 1 ;;
            *) break ;;
        esac
    done
    printf '%s\n' "$report" | /usr/local/bin/python3 -I -B -c '
import sys,json
report=json.load(sys.stdin)
checks={(i["kind"], i["target"]):i["state"] for i in report["items"]}
for kind,dev,want in (("vlan","vlan0.43",sys.argv[1]),("interface",sys.argv[2],"ok"),
                      ("bridge","bridge13","ok"),("lagg","lagg13","ok"),
                      ("interface","vtnet6","ok"),("interface6","vtnet6","ok"),("vip","vtnet6","ok"),
                      ("firewall","gaosense","ok"),("service","unbound","ok"),("service","kea","ok")):
    if checks.get((kind,dev)) != want:
        print("\nGS-STEP Unexpected observation for "+kind+" "+dev+" "+checks.get((kind,dev),"missing"),flush=True)
        sys.exit(1)
if sys.argv[1]=="drift" and report["status"]!="drift":
    sys.exit(1)
' "$want" "$nic"
}
repair_vlan() {
    for decision in cancel confirm; do
        step "Reviewing VLAN repair for $decision"
        state=$(gaosense-gateway status)
        rev=$(printf '%s\n' "$state" | sed -n 's/.*"revision":\([0-9]*\).*/\1/p')
        review=$(gaosense-gateway repair_plan "$rev" vlan vlan0.43)
        sha=$(printf '%s\n' "$review" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
        test "${#sha}" = 64
        if ifconfig vlan0.43 >/dev/null 2>&1; then exit 1; fi
        step "Staging VLAN repair for $decision"
        trial repair_trial "$rev" vlan vlan0.43 "$sha"
        ifconfig vlan0.43 | grep -q "vlan: 43 .*parent interface: $nic"
        test "$(sha256 -q "$xml")" = "$before"
        gaosense-gateway "$decision" "$ticket"
        test "$(sha256 -q "$xml")" = "$before"
        if [ "$decision" = cancel ]; then
            if ifconfig vlan0.43 >/dev/null 2>&1; then exit 1; fi
            drift_check drift
        else
            ifconfig vlan0.43 | grep -q "vlan: 43 .*parent interface: $nic"
            drift_check ok
        fi
    done
    step "Verified VLAN repair cancellation and confirmation without rewriting XML"
}
stage_policy() {
    step "Planning the isolated TCP block rule"
    summary=$(gaosense-pf plan < "$media/policy.json")
    sha=$(printf '%s\n' "$summary" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    test "$sha" = "$(sha256 -q /var/db/gaosense-pf/filter.preview)"
    step "Checking socket isolation between Configd and the console"
    client _gsconfigd denied
    step "Checking separate operator authentication and cancellation"
    cat "$operator" "$secret" "$media/policy.json" | client _gaosense trial "$sha"
    empty_anchor
    step "Trialling the managed policy on the stock parent"
    trial firewall 1 "$sha"
    policy > "$expected"
    test "$(wc -l < "$expected" | tr -d ' ')" = 1
    grep -Eq "^block .*in quick on $nic .*proto tcp from 192\.0\.2\.9 to 198\.51\.100\.7 port .*12345" "$expected"
    step "Confirming and checking the private checkpoint"
    gaosense-gateway confirm "$ticket"
    same_policy
    test -s "$checkpoint"
    test "$(stat -f '%u/%g/%Lp/%l' "$checkpoint")" = 0/0/600/1

    step "Checking cancellation when a trial anchor disappears"
    summary=$(sed 's/"12345"/"12346"/' "$media/policy.json" | gaosense-pf plan)
    sha=$(printf '%s\n' "$summary" | sed -n 's/.*"sha256":"\([a-f0-9]*\)".*/\1/p')
    test "$sha" = "$(sha256 -q /var/db/gaosense-pf/filter.preview)"
    trial firewall 2 "$sha"
    policy | grep -q '12346'
    # Simulate a reload that empties only our disposable guest anchor.
    pfctl -a gaosense -f - < /dev/null
    empty_anchor
    gaosense-gateway cancel "$ticket"
    same_policy
    check_hooks 1
}
step "Checking OPNsense release"
version=$(pkg query '%v' opnsense)
case "$version" in 26.7|26.7_*) ;; *) exit 1 ;; esac
step "Running OPNsense $version"
stock
ownership
for dev in vtnet0 vtnet1; do
    count=$(ifconfig -f inet:cidr "$dev" inet | awk '$1 == "inet" {n++} END {print n+0}')
    step "$dev IPv4 address count $count"
done

case "$1" in
first)
    test ! -e "$first"
    test ! -e "$web"
    test ! -e "$secret"
    test ! -e "$operator"
    test ! -e /conf/.gaosense
    test ! -e "$backups"
    sysctl -n kern.boottime > "$first"
    step "Installing the FreeBSD build"
    ASSUME_ALWAYS_YES=yes pkg add "$media/gaosense.pkg"
    check_pkg
    if "$web" enabled || "$backend" enabled || "$watchdog" enabled || /usr/local/etc/rc.d/gaosense_kea enabled; then exit 1; fi
    files=$(find /usr/local/opnsense/service/conf -name 'actions_*.conf' | wc -l | tr -d ' ')
    step "Importing stock config.xml and $files installed definition files"
    summary=$(gaosense-import)
    counts=$(printf '%s\n' "$summary" | sed -nE 's/^Imported [0-9]+ sections and ([0-9]+) actions \(([0-9]+) native, ([0-9]+) partial, ([0-9]+) local, ([0-9]+) catalog\)$/\1 total \2 native \3 partial \4 local \5 catalog/p')
    test -n "$counts"
    step "Installed actions - $counts"
    test -s /var/db/gaosense-configd/compatibility.json
    step "Checking native gateway lookup on appliance XML"
    gaosense-filter interface.gateways.list > /dev/null
    step "Checking installed package and filesystem inventory"
    gaosense-filter zfs.snapshot.supported | grep -Eq '"supported":(true|false)'
    gaosense-filter firmware.local | grep -F '"name":"os-gaosense"' > /dev/null
    openssl rand -hex 32 > "$secret"
    openssl rand -hex 32 > "$operator"
    chmod 0600 "$secret" "$operator"
    mkdir -p /etc/rc.conf.d
    printf '%s\n' 'gaosense_enable="YES"' 'gaosense_use_configd="YES"' > /etc/rc.conf.d/gaosense
    echo 'gaosense_web_edits="YES"' >> /etc/rc.conf.d/gaosense
    echo 'gaosense_gateway_web_edits="YES"' > /etc/rc.conf.d/gaosense_gateway
    echo 'gaosense_configd_enable="YES"' > /etc/rc.conf.d/gaosense_configd
    step "Starting Configd and console for the first time"
    "$backend" onestart
    "$web" onestart
    console

    step "Checking the disabled and invalid marker paths"
    test ! -e "$marker" && test ! -L "$marker" || exit 1
    test -f "$hook"
    php -l "$hook"
    reload
    check_hooks 0
    install -o root -g wheel -m 0644 /dev/null "$marker"
    reload
    check_hooks 0
    step "Enabling fixed filter and translation hooks on the stock parent"
    chmod 0600 "$marker"
    reload
    check_hooks 1
    empty_anchor
    step "Starting local watchdog and identifying LAN"
    nic=$(lan 1)
    case "$nic" in vtnet0|vtnet1) ;; *) exit 1 ;; esac
    test -z "$(lan 9)"
    "$watchdog" onestart
    wait_for guard_ready
    step "Staging a static address on $nic"
    before=$(sha256 -q "$xml")
    trial persist 0 address-set "$nic" 192.168.1.9/24
    test "$(sha256 -q "$xml")" = "$before"
    test "$(lan 9)" = "$nic"
    step "Confirming the LAN address and checking backup"
    gaosense-gateway confirm "$ticket"
    ownership
    step "Checking private backup"
    test "$(stat -f '%u/%Lp' "$backups")" = 0/700
    test "$(stat -f '%u/%Lp' "$backups"/config-*.xml)" = 0/600
    test "$(sha256 -q "$backups"/config-*.xml)" = "$before"
    grep -qF '<ipaddr>192.168.1.9</ipaddr>' "$xml"
    stage_policy
    route_cycle
    deploy_dhcp
    step "Reloading the stock parent and checking the single delegation"
    reload
    check_hooks 1
    wait_for same_policy
    echo 'gaosense_gateway_enable="YES"' > /etc/rc.conf.d/gaosense_gateway
    printf '%s\n' 'gaosense_enable="YES"' 'gaosense_use_configd="YES"' > /etc/rc.conf.d/gaosense
    "$watchdog" onestop
    sync
    ;;
second)
    step "Checking new boot and the kernel LAN address before starting any operator command"
    test -s "$first"
    test "$(cat "$first")" != "$(sysctl -n kern.boottime)"
    check_pkg
    grep -qF '<ipaddr>192.168.1.9</ipaddr>' "$xml"
    test -z "$(lan 1)"
    case "$(lan 9)" in vtnet0|vtnet1) ;; *) exit 1 ;; esac
    step "Checking automatic PF recovery before any operator request"
    "$watchdog" onestatus
    check_hooks 1
    wait_for same_policy
    step "Verified identical managed rule after reboot"
    console
    step "Checking persistent profile and change history across reboot"
    private=/usr/local/etc/gaosense-services/unbound/current.conf
    test "$(stat -f '%u/%g/%Lp/%l' "$private")" = 0/0/600/1
    grep -qF 'edge.example.test. 300 IN A 192.168.1.10' "$private"
    test "$(stat -f '%u/%Lp' /usr/local/etc/gaosense-audit)" = 0/700
    gaosense-gateway audit | grep -qF '"action":"profile.publish"'
    gaosense-gateway audit | grep -qF '"action":"firewall.confirm"'
    step "Checking persistent DNS revisions and DHCP deployment"
    gaosense-gateway profile_compare unbound 2 | grep -qF 'corp.example.org'
    cmp /usr/local/etc/gaosense-services/dnsmasq/current.conf /usr/local/etc/dnsmasq.conf.d/gaosense.conf
    /usr/local/etc/rc.d/dnsmasq status
    check_dns 192.168.1.10
    step "Verified persistent Unbound response after reboot"
    step "Verifying disabled edit listener after reboot"
    client _gaosense disabled
    step "Restoring the previous empty policy after reboot"
    state=$(gaosense-gateway status)
    rev=$(printf '%s\n' "$state" | sed -n 's/.*"revision":\([0-9]*\).*/\1/p')
    test -n "$rev"
    trial restore "$rev"
    empty_anchor
    gaosense-gateway confirm "$ticket"
    empty_anchor
    check_hooks 1
    deploy_kea
    step "Testing static IPv6 confirmation on OPT3 outside the DHCP LAN"
    ifconfig vtnet6 inet6 -accept_rtadv -no_dad -ifdisabled
    rev=$(gaosense-gateway status | sed -n 's/.*"revision":\([0-9]*\).*/\1/p')
    before=$(sha256 -q "$xml")
    trial persist "$rev" address6-add vtnet6 2001:db8:6::1/64
    test "$(sha256 -q "$xml")" = "$before"
    ifconfig vtnet6 | grep -qF 'inet6 2001:db8:6::1 prefixlen 64'
    gaosense-gateway confirm "$ticket"
    grep -qF '<ipaddrv6>2001:db8:6::1</ipaddrv6>' "$xml"
    check_ipv6_profiles
    step "Verified private Kea DHCPv6 and radvd profiles without activation"
    ownership
    sync
    ;;
third)
    step "Checking independent Kea and persistent DNS after a second reboot"
    test "$(cat "$first")" != "$(sysctl -n kern.boottime)"
    nic=$(lan 9)
    case "$nic" in vtnet0|vtnet1) ;; *) exit 1 ;; esac
    "$watchdog" onestatus
    /usr/local/etc/rc.d/gaosense_kea status
    check_dual_dns 192.168.1.13
    wait_for same_policy
    grep -qF '<vlanif>vlan0.43</vlanif>' "$xml"
    ifconfig vlan0.43 | grep -q "vlan: 43 .*parent interface: $nic"
    check_link_xml
    check_links up
    ifconfig vtnet6 | grep -qF 'inet6 2001:db8:6::1 prefixlen 64'
    step "Verified static IPv6 address on OPT3 after reboot"
    gaosense-gateway audit | grep -qF '"action":"bundle.confirm"'
    gaosense-gateway policy_current | grep -qF '"port":"12345"'
    step "Verified coordinated VLAN XML editable PF policy and DNS after reboot"
    dhcp_client kea reboot
    step "Observing saved and live settings after boot"
    drift_check ok
    before=$(sha256 -q "$xml")
    ifconfig vlan0.43 destroy
    drift_check drift
    test "$(sha256 -q "$xml")" = "$before"
    if ifconfig vlan0.43 >/dev/null 2>&1; then exit 1; fi
    step "Verified drift detection without configuration or kernel repair"
    repair_vlan
    step "Stopping independent DHCP before restoring factory service settings"
    /usr/local/etc/rc.d/gaosense_kea stop
    rm /etc/rc.conf.d/gaosense_kea
    "$watchdog" onestop
    step "Removing disposable links and addresses"
    ifconfig vlan0.43 destroy
    ifconfig bridge13 destroy
    ifconfig lagg13 destroy
    ifconfig vtnet6 inet6 2001:db8:6::1 -alias
    ifconfig vtnet6 inet 198.18.0.77 -alias
    ifconfig vtnet6 inet 198.18.0.1 -alias
    for dev in vtnet2 vtnet3 vtnet4 vtnet5 vtnet6; do ifconfig "$dev" down; done
    cat /root/gs-dnsmasq.xml > "$xml"
    ownership
    rm /usr/local/etc/unbound.opnsense.d/gaosense.conf
    unbound_helper remove
    unbound_helper reload
    rm /usr/local/etc/dnsmasq.conf.d/gaosense.conf
    /usr/local/sbin/pluginctl -s dnsmasq start
    wait_for /usr/local/etc/rc.d/dnsmasq status
    rm "$marker" "$operator" /etc/rc.conf.d/gaosense_gateway
    reload
    check_hooks 0
    step "Removing GaoSense and checking recovery paths"
    pkg delete -y os-gaosense
    test ! -e "$web"
    test ! -e "$backend"
    test ! -e "$hook"
    test ! -e "$watchdog"
    test ! -e /usr/local/etc/rc.d/gaosense_kea
    test ! -e /usr/local/libexec/gaosense-unbound
    test ! -e /var/run/gaosense.pid
    test ! -e /var/run/gaosense-configd.pid
    grep -qF '<ipaddr>192.168.1.9</ipaddr>' "$xml"
    stock
    ;;
*) exit 64 ;;
esac
printf '\nGS-DONE %s\n' "$1"
