#!/bin/sh
# Only installed in an ephemeral FreeBSD VM. Exercise a real child without
# configuring DHCP, monitoring, firewall or other production services.
set -eu
pidfile=/var/run/gaosense-test-service.pid

start_fixture() {
    /usr/sbin/daemon -f -p "$pidfile" /bin/sleep 240
    tries=0
    until [ -s "$pidfile" ]; do
        tries=$((tries + 1))
        [ "$tries" -lt 30 ] || exit 1
        sleep 0.1
    done
    printf '%s\n' "${0##*/}" >> /var/run/gaosense-test-events
}

stop_fixture() {
    pid=$(cat "$pidfile")
    [ "$(ps -p "$pid" -o ucomm= | tr -d ' ')" = sleep ]
    kill -TERM "$pid"
    /bin/pwait -t 5 "$pid" || [ ! -e "$pidfile" ]
    rm -f "$pidfile"
}

case "$1" in
    start) start_fixture ;;
    stop) stop_fixture ;;
    restart) stop_fixture; start_fixture ;;
    reload) test -s "$pidfile" ;;
    status)
        if [ ! -s "$pidfile" ]; then echo 'fixture is not running'; exit 1; fi
        echo 'fixture is running'
        ;;
    *) exit 64 ;;
esac
