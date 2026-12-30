#!/bin/bash

# This is an implementation of a start-script for Vuurmuur.
#
# (c) 2004-2019 Victor Julien, released under GPL.

# Make RedHat happy:
#
# chkconfig: 345 91 9
# Description: Vuurmuur is a firewall.
#

# where do the executables reside? NOTE: no trailing slash
VUURMUUR_LOCATION=/usr/bin

PATH=/bin:/usr/bin:/sbin:/usr/sbin

pidfile_alive() {
    service=$1
    pidfile=$2
    [ -r "$pidfile" ] || return 1
    read -r pid rest < "$pidfile" || return 1
    case "$pid" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$pid" -gt 1 ] 2>/dev/null || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    if [ -r "/proc/$pid/comm" ]; then
        read -r proc_comm < "/proc/$pid/comm" || proc_comm=
        [ "$proc_comm" = "$service" ] && return 0
    fi
    proc_exe=$(readlink "/proc/$pid/exe" 2>/dev/null) || proc_exe=
    case "$proc_exe" in
        *" (deleted)") proc_exe=${proc_exe% (deleted)} ;;
    esac
    [ "${proc_exe##*/}" = "$service" ] && return 0
    [ -r "/proc/$pid/cmdline" ] || return 1
    for arg in $(tr '\0' '\n' 2>/dev/null < "/proc/$pid/cmdline"); do
        [ "${arg##*/}" = "$service" ] && return 0
    done
    return 1
}

clean_stale_pidfile() {
    service=$1
    pidfile=$2
    if [ -e "$pidfile" ] && ! pidfile_alive "$service" "$pidfile"; then
        rm -f "$pidfile"
    fi
}

service_pids() {
    service=$1
    pidfile=$2
    pids=$(pidof "$service" 2>/dev/null) || pids=
    if [ -z "$pids" ] && pidfile_alive "$service" "$pidfile"; then
        pids=$(cut -d' ' -f1 "$pidfile" 2>/dev/null)
    fi
    printf '%s' "$pids"
}

stop_one() {
    service=$1
    pidfile=$2

    pids=$(service_pids "$service" "$pidfile")
    if [ -z "$pids" ]; then
        clean_stale_pidfile "$service" "$pidfile"
        echo "not running."
        return 0
    fi

    if ! kill -s INT $pids 2>/dev/null; then
        echo "FAILED to signal pid $pids."
        return 1
    fi

    i=0
    while [ "$i" -lt 75 ]; do
        sleep 0.2
        pids=$(service_pids "$service" "$pidfile")
        [ -z "$pids" ] && break
        i=$((i + 1))
    done

    if [ -n "$pids" ]; then
        echo "FAILED: still running at pid $pids."
        return 1
    fi

    clean_stale_pidfile "$service" "$pidfile"
    echo "stopped."
    return 0
}


case "$1" in
    start)
        rc=0
        echo "Starting firewall: Vuurmuur:"

        # check if vuurmuur is configured; errors also go to stdout,
        # so trust the exit status before counting interfaces
        if ! INTERFACES=$("$VUURMUUR_LOCATION/vuurmuur_script" --list --interface any); then
            echo "FAILED: could not read the Vuurmuur configuration."
            exit 1
        fi
        IFNUM=$(printf '%s\n' "$INTERFACES" | grep -c .)
        if [ "$IFNUM" = "0" ]; then
            echo "FAILED: please configure Vuurmuur first by defining at least one interface."
            exit 1
        fi

        printf '\tLoading Vuurmuur:\t'
        # start vuurmuur
        pids=$(service_pids vuurmuur /var/run/vuurmuur.pid)
        if [ -z "$pids" ]; then
            clean_stale_pidfile vuurmuur /var/run/vuurmuur.pid
            $VUURMUUR_LOCATION/vuurmuur -D
            RESULT="$?"
            if [ "$RESULT" = "0" ]; then
                echo "ok."
            else
                echo "FAILED, please check /var/log/vuurmuur/error.log."
                rc=1
            fi
        else
            echo "FAILED: already running at pid $pids."
            rc=1
        fi

        printf '\tLoading Vuurmuur_log:\t'
        # start vuurmuur_log
        pids=$(service_pids vuurmuur_log /var/run/vuurmuur_log.pid)
        if [ -z "$pids" ]; then
            clean_stale_pidfile vuurmuur_log /var/run/vuurmuur_log.pid
            $VUURMUUR_LOCATION/vuurmuur_log
            RESULT="$?"
            if [ "$RESULT" = "0" ]; then
                echo "ok."
            else
                echo "FAILED."
                rc=1
            fi
        else
            echo "FAILED: already running at pid $pids."
            rc=1
        fi

        if [ "$rc" = "0" ]; then
            echo "Starting firewall: Vuurmuur: done"
        fi
        exit "$rc"
        ;;
    stop)
        rc=0
        echo "Stopping firewall Vuurmuur:"
        printf '\tVuurmuur:\t'
        stop_one vuurmuur /var/run/vuurmuur.pid || rc=1
        printf '\tVuurmuur_log:\t'
        stop_one vuurmuur_log /var/run/vuurmuur_log.pid || rc=1
        if [ "$rc" = "0" ]; then
            echo "Stopping firewall Vuurmuur: done."
        fi
        exit "$rc"
        ;;
    force-reload|restart)
        $0 stop || exit $?
        $0 start
        ;;
    *)
        echo "Usage: /etc/init.d/vuurmuur {start|stop|restart|force-reload}"
        exit 1
esac

exit 0
