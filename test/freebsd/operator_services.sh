#!/bin/sh
# Run only from the disposable FreeBSD appliance test. Give the sleeping
# stand-ins the exact process names inspected by the two service adapters.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "${1:-}" = --ephemeral-ci ] &&
    [ "$(sysctl -n kern.vm_guest)" != none ] && [ "$(id -u)" = 0 ] &&
    [ -f /var/run/gaosense-test-events ] || exit 64
portal=/usr/local/etc/rc.d/captiveportal
radvd=/usr/local/sbin/radvd
strong=/usr/local/etc/rc.d/strongswan
base=/usr/local/libexec/gaosense-test
for f in "$base" "$portal" "$radvd" "$strong" /var/run/lighttpd-api-dispatcher.pid /var/run/radvd.pid /var/etc/radvd.conf; do
    [ ! -e "$f" ] && [ ! -L "$f" ] || exit 1
done
if /bin/pgrep -x radvd >/dev/null; then exit 1; fi
mkdir -p "$base" /var/etc
install -m 0755 /bin/sleep "$base/lighttpd"
install -m 0755 /bin/sleep "$base/radvd"
echo 'fixture' >/var/etc/radvd.conf
chmod 0600 /var/etc/radvd.conf
cat >"$portal" <<'PORTAL'
#!/bin/sh
set -eu
pid=/var/run/lighttpd-api-dispatcher.pid
case "$1" in
    onestop|restart)
        /bin/pkill -TERM -x -F "$pid" lighttpd
        n=0
        while [ -e "$pid" ]; do
            n=$((n + 1))
            [ "$n" -lt 50 ] || exit 1
            sleep 0.1
        done
        [ "$1" = restart ] || exit 0
        ;;
    start) ;;
    *) exit 1 ;;
esac
/usr/sbin/daemon -f -p "$pid" /usr/local/libexec/gaosense-test/lighttpd 240
n=0
until [ -s "$pid" ] && [ "$(/bin/ps -p "$(cat "$pid")" -o ucomm= | tr -d ' ')" = lighttpd ]; do
    n=$((n + 1))
    [ "$n" -lt 50 ] || exit 1
    sleep 0.1
done
PORTAL
cat >"$radvd" <<'ROUTER'
#!/bin/sh
set -eu
case "$*" in
    '-c -C /var/etc/radvd.conf') grep -qx fixture /var/etc/radvd.conf ;;
    '-d1 -p /var/run/radvd.pid -C /var/etc/radvd.conf -m syslog')
        # daemon(8) may need another tick to reap the previous child.
        n=0
        while [ -e /var/run/radvd.pid ]; do
            n=$((n + 1))
            [ "$n" -lt 15 ] || exit 1
            sleep 0.1
        done
        /usr/sbin/daemon -f -p /var/run/radvd.pid /usr/local/libexec/gaosense-test/radvd 240 ;;
    *) exit 1 ;;
esac
ROUTER
# Map only the reviewed strongSwan rc.d verbs to the disposable child.
install -m 0755 test/freebsd/fixture_service.sh "$base/fixture"
cat >"$strong" <<'STRONG'
#!/bin/sh
case "$1" in
  onestatus|onestart|onestop|onereload)
    exec /usr/local/libexec/gaosense-test/fixture "${1#one}" ;;
  *) exit 64 ;;
esac
STRONG
chmod 0755 "$portal" "$radvd" "$strong"
for verb in start reload restart stop; do
    echo "Verifying ipsec $verb"
    /usr/local/sbin/gaosense-service ipsec "$verb"
done
test ! -e /var/run/gaosense-test-service.pid
rm "$strong" "$base/fixture"
for service in captiveportal radvd; do
    for verb in start restart stop; do
        echo "Verifying $service $verb"
        if ! /usr/local/sbin/gaosense-service "$service" "$verb"; then
            for file in /var/run/lighttpd-api-dispatcher.pid /var/run/radvd.pid; do
                if [ -s "$file" ]; then
                    stat -f '%N %u %Lp %z' "$file"
                    /bin/ps -p "$(cat "$file")" -o pid=,ucomm= || true
                fi
            done
            /bin/pgrep -x lighttpd || true
            /bin/pgrep -x radvd || true
            exit 1
        fi
    done
done
rm "$portal" "$radvd" "$base/radvd" "$base/lighttpd" /var/etc/radvd.conf
rmdir "$base"
