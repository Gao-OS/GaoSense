#!/bin/sh
# Disposable CI VM only. The three VNETs have no connection to a real NIC.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "${1:-}" = --ephemeral-ci ] &&
  [ "$(sysctl -n kern.vm_guest)" != none ] || exit 64

test -s lab.pf
test -s changed.pf
kldload -n pf
kldload -n if_epair
gw="gs_gw_$$"
lan="gs_lan_$$"
wan="gs_wan_$$"
created=""
links=""

cleanup() {
  for name in $created; do jail -r "$name" || true; done
  for nic in $links; do ifconfig "$nic" destroy 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

for name in "$gw" "$lan" "$wan"; do
  jail -c name="$name" path=/ persist vnet
  created="$name $created"
done

# Connect each peer to the gateway using its own point-to-point link.
connect() {
  a=$(ifconfig epair create)
  links="$a $links"
  b=${a%a}b
  ifconfig "$a" vnet "$gw"
  ifconfig "$b" vnet "$1"
  jexec "$gw" ifconfig "$a" name "$2"
  jexec "$1" ifconfig "$b" name peer0
  jexec "$gw" ifconfig "$2" inet "$3/24" up
  jexec "$1" ifconfig peer0 inet "$4/24" up
}

connect "$lan" gsl0 192.168.50.1 192.168.50.2
connect "$wan" gsw0 192.0.2.1 192.0.2.2
jexec "$lan" ifconfig peer0 inet 192.168.50.3/32 alias
jexec "$lan" route add default 192.168.50.1
# No default route or route to the LAN on the upstream peer.
if jexec "$wan" route -n get 192.168.50.3 >/dev/null 2>&1; then
  echo "Unexpected return route on upstream peer" >&2
  exit 1
fi

jexec "$gw" pfctl -vnf "$PWD/lab.pf"
jexec "$gw" pfctl -nf "$PWD/changed.pf"
jexec "$gw" nc -4 -d -k -l 443 >/dev/null &
jexec "$wan" nc -4 -d -k -l 8080 >/dev/null &
sleep 1

management() {
  jexec "$lan" nc -4 -n -z -w 2 -s "192.168.50.$1" 192.168.50.1 443
}

from_wan() {
  jexec "$wan" nc -4 -n -z -w 2 192.0.2.1 443
}

deny() {
  if "$@"; then
    echo "Unexpected connection via $*" >&2
    exit 1
  fi
}

# Establish positive controls before filtering so a missing listener or
# invalid client address cannot silently satisfy the denial checks.
management 2
management 3
from_wan
echo "Both LAN addresses and WAN reached the isolated test listener before filtering"

jexec "$gw" pfctl -f "$PWD/lab.pf"
jexec "$gw" pfctl -e
jexec "$gw" sysctl net.inet.ip.forwarding=1
management 2
deny management 3
deny from_wan
management 2
echo "Only the configured LAN management address reached TCP 443"

jexec "$lan" nc -4 -n -z -w 3 -s 192.168.50.3 192.0.2.2 8080
echo "LAN to upstream TCP succeeded without an upstream return route to LAN"

# Rehearse a policy switch and explicit restore using fresh connections.
# This is not the independent rollback watchdog.
jexec "$gw" pfctl -f "$PWD/changed.pf"
management 3
deny management 2
jexec "$gw" pfctl -f "$PWD/lab.pf"
management 2
deny management 3
echo "Management changed to .3 and returned to .2 on explicit restore"
