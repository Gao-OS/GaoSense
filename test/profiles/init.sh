#!/bin/sh
# PID 1 inside the disposable initramfs only.
[ "$$" -eq 1 ] && [ -f /veth.ko ] && [ -f /kea ] || exit 1
set -eu
export PATH=/bin KEA_LOCKFILE_DIR=/run/kea KEA_PIDFILE_DIR=/run/kea
/bin/busybox --install -s /bin
trap 'poweroff -f' EXIT
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
printf 'root:x:0:0:root:/:/bin/sh\nunbound:x:102:102::/:/bin/false\nnobody:x:65534:65534::/:/bin/false\n' >/etc/passwd
printf 'root:x:0:\nunbound:x:102:\nnogroup:x:65534:\n' >/etc/group

# veth0 emulates DHCP clients. The guest has no physical or virtual uplink.
insmod /veth.ko
ip link add vtnet0 type veth
ip addr add 192.168.1.9/24 dev vtnet0
ip addr add 192.168.1.2/24 dev vtnet0
ip link set vtnet0 up
ip link set veth0 up
ip -6 addr add 2001:db8:1::9/64 dev vtnet0
ip -6 addr add 2001:db8:1::2/64 dev vtnet0
ip link set lo up
unbound-checkconf /unbound
dnsmasq --test --conf-file=/dnsmasq
kea-dhcp4 -t /kea
kea-dhcp6 -t /kea6
radvd -c -C /radvd
kea-dhcp6 -t /wan-kea6
radvd -c -C /wan-radvd

cat >/report <<'END'
#!/bin/sh
if [ "$1" = bound ]; then
    echo "$ip $hostname $router $dns $lease $domain" >>/tmp/leases
fi
END
chmod 755 /report
probe() {
    : >/tmp/leases
    for suffix in 42 43 44 45; do
        ip link set veth0 down
        ip link set veth0 address 02:00:00:00:00:$suffix
        ip link set veth0 up
        udhcpc -i veth0 -B -q -t 3 -T 2 -n -O 15 -s /report
    done
    cat /tmp/leases
    # The two dynamic clients can acquire the singleton pools in either order.
    options='192.168.1.9 192.168.1.9 3600 lab.example.test'
    [ "$(sed -n 1p /tmp/leases)" = "192.168.1.42 printer $options" ]
    [ "$(sed -n 2p /tmp/leases)" = "192.168.1.43 fax $options" ]
    grep -Fxq "192.168.1.210  $options" /tmp/leases
    grep -Fxq "192.168.1.235  $options" /tmp/leases
    echo "$1 reservations, both pools and DHCP options passed"
}

cat >/unbound.conf <<'END'
server:
    directory: "/etc/unbound"
    use-syslog: no
    interface: 127.0.0.1
    do-ip6: yes
    module-config: "iterator"
    pidfile: /tmp/unbound.pid
include: "/unbound"
END
mkdir /etc/dnsmasq.conf.d
cp /dnsmasq /etc/dnsmasq.conf.d/gaosense.conf
cat >/dnsmasq.conf <<'END'
conf-dir=/etc/dnsmasq.conf.d,*.conf
dhcp-option=6,0.0.0.0
dhcp-option=option6:23,[::]
END
sleep 3
dnsmasq --no-daemon --listen-address=192.168.1.2,2001:db8:1::2 --except-interface=lo --bind-interfaces \
    --no-resolv --no-hosts --conf-file=/dnsmasq.conf --no-ping --address=/corp.example.org/192.168.1.47 \
    --address=/office.example.com/192.168.1.48 &
dns=$!
unbound -d -c /unbound.conf &
unb=$!
sleep 1
query() {
    nslookup -type="$1" -retry=2 -timeout=2 "$2" 127.0.0.1 >/tmp/answer
    cat /tmp/answer
    grep -Fxq "Address: $3" /tmp/answer
}
query A edge.example.test 192.168.1.10
query AAAA edge.example.test 2001:db8::77
query A printer.example.test 192.168.1.42
query A web.corp.example.org 192.168.1.47
query A web.office.example.com 192.168.1.48
cat >/report6 <<'END'
#!/bin/sh
if [ "$1" = bound ]; then
    echo "$ipv6 $dns $lease" >/tmp/lease6
fi
END
chmod 755 /report6
udhcpc6 -i veth0 -q -t 3 -T 2 -n -O 23 -s /report6
prefix=2001:0db8:0001:0000:0000:0000:0000
[ "$(cat /tmp/lease6)" = "$prefix:0100 $prefix:0053 3600" ]
echo "Dnsmasq DHCPv6 stateful lease, DNS and lifetime passed"
probe dnsmasq
kill "$dns" "$unb"
wait "$dns"
wait "$unb"

# The second address was only for Dnsmasq. Give Kea a single raw DHCP
# socket on this interface and let pending multicast traffic settle.
ip addr del 192.168.1.2/24 dev vtnet0
ip -6 addr del 2001:db8:1::2/64 dev vtnet0
sleep 2
kea-dhcp4 -c /kea &
kea=$!
sleep 2
probe Kea
kill "$kea"
wait "$kea"
# Check real RA flags, prefix and RDNSS on the receiving end of the veth.
sleep 3
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
check-ra &
observer=$!
sleep 1
[ -f /tmp/check-ra.ready ]
radvd -n -m stderr -C /radvd -p /run/radvd.pid &
ra=$!
kea-dhcp6 -c /kea6 &
kea6=$!
sleep 3
wait "$observer"
cat >/report6 <<'END'
#!/bin/sh
if [ "$1" = bound ]; then
    echo "$ipv6 $dns $lease" >/tmp/kea6
    echo "$ipv6prefix $ipv6prefix_lease" >/tmp/pd
fi
END
udhcpc6 -i veth0 -d -q -t 3 -T 2 -n -O 23 -s /report6
[ "$(cat /tmp/kea6)" = "$prefix:0100 $prefix:0053 3600" ]
grep -Eq '^2001:0db8:0002:00[0-9a-f]{2}:0000:0000:0000:0000/64 3600$' /tmp/pd
echo "Kea DHCPv6 stateful lease, DNS and lifetime passed"
echo "Kea DHCPv6 delegated prefix and lifetime passed: $(cat /tmp/pd)"
kill "$kea6" "$ra"
wait "$kea6"
wait "$ra"

# Change the delegated prefix on the same LAN. Serve a short-lived
# gateway mapping and stateless DHCPv6 while the old prefix expires.
read -r owner address </wan-dns
[ "$owner $address" = "gw-vtnet0.pd.home.arpa. 2001:db8:41::1" ]
ip -6 addr add "$address/64" dev vtnet0
ip -6 addr add 2001:db8:31::1/64 dev vtnet0
cat >/wan-unbound.conf <<END
server:
    username: ""
    chroot: ""
    directory: "/tmp"
    pidfile: "/run/wan-unbound.pid"
    use-syslog: no
    interface: $address
    access-control: 2001:db8::/32 allow
    module-config: "iterator"
    local-zone: "pd.home.arpa." static
remote-control:
    control-enable: yes
    control-interface: /run/unbound.ctl
    control-use-cert: no
END
control() {
    unbound-control -c /wan-unbound.conf "$@"
}
unbound-checkconf /wan-unbound.conf
sleep 3
unbound -d -c /wan-unbound.conf &
unb=$!
sleep 1
control local_data "$owner 20 IN AAAA $address"
control list_local_data >/tmp/records
awk -v n="$owner" -v a="$address" '$1==n && $2==20 && $3=="IN" && $4=="AAAA" && $5==a {hit++} END {exit hit!=1}' /tmp/records
nslookup -type=AAAA -retry=2 -timeout=2 "$owner" "$address" >/tmp/answer
cat /tmp/answer
grep -Fxq "Address: $address" /tmp/answer

rm /tmp/check-ra.ready
check-ra wan &
observer=$!
sleep 1
[ -f /tmp/check-ra.ready ]
radvd -n -m stderr -C /wan-radvd -p /run/radvd.pid &
ra=$!
# Debian Kea confines control sockets to /run/kea.
chmod 750 /run/kea
sed 's|/var/run/kea/|/run/kea/|g' /wan-kea6 >/wan-kea6.debian
kea-dhcp6 -c /wan-kea6.debian &
kea6=$!
sleep 3
wait "$observer"
# BusyBox may skip the lease callback after a stateless exchange.
# Match the request and reply on the guest client interface itself.
check-ra dhcp6 &
observer=$!
sleep 1
[ -f /tmp/check-dhcp6.ready ]
udhcpc6 -i veth0 -l -r no -q -t 3 -T 2 -n -O 23 -s /bin/true
wait "$observer"
kill "$kea6" "$ra"
wait "$kea6"
wait "$ra"
control local_data_remove "$owner"
control list_local_data >/tmp/records
if grep -Fq "$owner" /tmp/records; then exit 1; fi
control stop
wait "$unb"
echo 'WAN Unbound AAAA add, query and removal passed'
echo 'GaoSense profile packet trial passed'
