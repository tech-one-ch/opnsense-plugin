#!/bin/sh
# Proxy Policies: WPAD web server (second lighttpd instance serving only the PAC file).
# Usage: wpad.sh start|stop|restart|status. Started only when the plugin wrote its configuration.
CONF=/usr/local/etc/squid/proxypolicies/wpad-lighttpd.conf
PID=/var/run/proxypolicies-wpad.pid

running() {
    [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null
}

stop() {
    if running; then
        kill "$(cat "$PID")"
        for i in 1 2 3 4 5; do
            running || break
            sleep 1
        done
    fi
    rm -f "$PID"
}

start() {
    [ -f "$CONF" ] || { echo "not configured"; return 0; }
    running && { echo "running"; return 0; }
    /usr/local/sbin/lighttpd -t -f "$CONF" >/dev/null 2>&1 || { echo "configuration error"; return 1; }
    /usr/local/sbin/lighttpd -f "$CONF" && echo "started"
}

case "$1" in
start) start ;;
stop) stop; echo "stopped" ;;
restart) stop; start ;;
status) if running; then echo "running"; else echo "stopped"; fi ;;
*) echo "usage: $0 start|stop|restart|status"; exit 1 ;;
esac
