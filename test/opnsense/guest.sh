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
xml=/conf/config.xml
backups=/var/db/gaosense-backups
step() {
    printf '\nGS-STEP %s\n' "$1"
}
wait_for() {
    count=0
    until "$@"; do
        count=$((count + 1))
        [ "$count" -lt 45 ] || return 1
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
        curl -fs --max-time 4 --config - http://127.0.0.1:4080/ > /tmp/gs-page &&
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
    test ! -e /conf/.gaosense
    test ! -e "$backups"
    sysctl -n kern.boottime > "$first"
    step "Installing the FreeBSD build"
    ASSUME_ALWAYS_YES=yes pkg add "$media/gaosense.pkg"
    check_pkg
    if "$web" enabled || "$backend" enabled || "$watchdog" enabled; then exit 1; fi
    files=$(find /usr/local/opnsense/service/conf -name 'actions_*.conf' | wc -l | tr -d ' ')
    step "Importing stock config.xml and $files installed definition files"
    gaosense-import
    test -s /var/db/gaosense-configd/compatibility.json
    openssl rand -hex 32 > "$secret"
    chmod 0600 "$secret"
    mkdir -p /etc/rc.conf.d
    printf '%s\n' 'gaosense_enable="YES"' 'gaosense_use_configd="YES"' > /etc/rc.conf.d/gaosense
    echo 'gaosense_configd_enable="YES"' > /etc/rc.conf.d/gaosense_configd
    step "Starting Configd and console for the first time"
    "$backend" onestart
    "$web" onestart
    console

    step "Starting local watchdog and identifying LAN"
    nic=$(lan 1)
    case "$nic" in vtnet0|vtnet1) ;; *) exit 1 ;; esac
    test -z "$(lan 9)"
    "$watchdog" onestart
    wait_for guard_ready
    step "Staging a static address on $nic"
    before=$(sha256 -q "$xml")
    result=$(gaosense-gateway persist 0 address-set "$nic" 192.168.1.9/24)
    ticket=$(printf '%s\n' "$result" | sed -n 's/.*"id":"\([a-f0-9]*\)".*/\1/p')
    test "${#ticket}" = 48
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
    if "$watchdog" onestatus; then exit 1; fi
    console
    step "Removing GaoSense and checking recovery paths"
    pkg delete -y os-gaosense
    test ! -e "$web"
    test ! -e "$backend"
    test ! -e /var/run/gaosense.pid
    test ! -e /var/run/gaosense-configd.pid
    grep -qF '<ipaddr>192.168.1.9</ipaddr>' "$xml"
    stock
    ;;
*) exit 64 ;;
esac
printf '\nGS-DONE %s\n' "$1"
