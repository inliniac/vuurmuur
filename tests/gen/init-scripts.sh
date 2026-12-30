#!/bin/sh
# Init scripts: configured-interface guard, start/stop failure propagation and
# stopping multiple daemon PIDs. Stubbed daemons and pidof are used; the
# multi-PID stop case uses real renamed sleep processes so the shell sends
# real signals without touching a system daemon.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-init.XXXXXX")
BIN="${WORK}/bin"
PIDDIR="${WORK}/pids"
SPAWNED=""
cleanup() {
    for pid in ${SPAWNED}; do
        kill -9 "$pid" 2>/dev/null || true
    done
    rm -rf "${WORK}"
}
trap cleanup EXIT

mkdir -p "${BIN}" "${PIDDIR}"

cat > "${BIN}/vuurmuur_script" <<'STUB'
#!/bin/sh
case "${VRMR_VMS_MODE:-ok}" in
    error)
        echo "Error (-1): could not open configfile '/usr/local/etc/vuurmuur/config.conf': No such file or directory"
        echo "Initializing config failed."
        exit 1
        ;;
    empty)
        exit 0
        ;;
    *)
        echo "eth0 192.0.2.1 255.255.255.0 192.0.2.0 192.0.2.255"
        exit 0
        ;;
esac
STUB

for daemon in vuurmuur vuurmuur_log; do
    cat > "${BIN}/${daemon}" <<'STUB'
#!/bin/sh
echo "$0 $*" >> "${VRMR_DAEMON_LOG}"
exit "${VRMR_DAEMON_RC:-0}"
STUB
done

cat > "${BIN}/pidof" <<'STUB'
#!/bin/sh
case "${VRMR_PIDOF_MODE:-none}" in
    real)
        [ -r "${VRMR_PID_DIR}/$1" ] || exit 1
        out=""
        for pid in $(cat "${VRMR_PID_DIR}/$1"); do
            if kill -0 "${pid}" 2>/dev/null; then
                out="${out} ${pid}"
            fi
        done
        out=${out# }
        [ -n "${out}" ] || exit 1
        echo "${out}"
        exit 0
        ;;
    fake) echo "999991 999992"; exit 0 ;;
    *) exit 1 ;;
esac
STUB

chmod +x "${BIN}/vuurmuur_script" "${BIN}/vuurmuur" \
    "${BIN}/vuurmuur_log" "${BIN}/pidof"

write_defaults() {
    cat > "${WORK}/defaults" <<'DEFAULTS'
VUURMUUR_START=1
MODULES_TO_LOAD="none"
DEFAULTS
}

prepare_initd() {
    sed -e "s|^VUURMUUR_LOCATION=.*|VUURMUUR_LOCATION=${BIN}|" \
        -e "s|^PATH=.*|PATH=${BIN}:/bin:/usr/bin:/sbin:/usr/sbin|" \
        -e "s|/var/run/vuurmuur_log.pid|${WORK}/initd-vuurmuur_log.pid|g" \
        -e "s|/var/run/vuurmuur.pid|${WORK}/initd-vuurmuur.pid|g" \
        "${TOP}/scripts/vuurmuur-initd.sh" > "${WORK}/initd.sh"
    chmod +x "${WORK}/initd.sh"
}

prepare_rc() {
    sed -e "s|^VUURMUUR_LOCATION=.*|VUURMUUR_LOCATION=${BIN}|" \
        -e 's|^MODULES_TO_LOAD=.*|MODULES_TO_LOAD="none"|' \
        -e "s|/var/run/vuurmuur_log.pid|${WORK}/rc-vuurmuur_log.pid|g" \
        -e "s|/var/run/vuurmuur.pid|${WORK}/rc-vuurmuur.pid|g" \
        "${TOP}/scripts/rc.vuurmuur" > "${WORK}/rc.vuurmuur.sh"
    chmod +x "${WORK}/rc.vuurmuur.sh"
}

prepare_debian() {
    write_defaults
    sed -e "s|^VUURMUUR_LOCATION=.*|VUURMUUR_LOCATION=${BIN}|" \
        -e "s|^PATH=.*|PATH=${BIN}:/sbin:/usr/sbin:/bin:/usr/bin|" \
        -e 's|^\. /lib/lsb/init-functions|:|' \
        -e "s|/etc/default/vuurmuur|${WORK}/defaults|g" \
        -e 's|^MODULES_TO_LOAD=.*|MODULES_TO_LOAD="none"|' \
        -e "s|/var/run/vuurmuur_log.pid|${WORK}/debian-vuurmuur_log.pid|g" \
        -e "s|/var/run/vuurmuur.pid|${WORK}/debian-vuurmuur.pid|g" \
        "${TOP}/debian/vuurmuur.init" > "${WORK}/debian-vuurmuur.init"
    chmod +x "${WORK}/debian-vuurmuur.init"
}

prepare_initd
prepare_rc
prepare_debian

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

# run_init SCRIPT ACTION [env assignment ...]
run_init() {
    script=$1
    action=$2
    shift 2
    : > "${WORK}/daemon.log"
    if env PATH="${BIN}:/bin:/usr/bin:/sbin:/usr/sbin" \
            VRMR_DAEMON_LOG="${WORK}/daemon.log" \
            VRMR_PID_DIR="${PIDDIR}" "$@" \
            timeout 20 "${script}" "${action}" \
            > "${WORK}/out" 2> "${WORK}/err"; then
        RC=0
    else
        RC=$?
    fi
}

# spawn_two_daemons launches two vuurmuur and two vuurmuur_log processes that
# exit on SIGINT and records their PIDs for the pidof stub and cleanup.
spawn_two_daemons() {
    : > "${PIDDIR}/vuurmuur"
    : > "${PIDDIR}/vuurmuur_log"
    for i in 1 2; do
        env --default-signal=INT /bin/sh -c \
            'trap "exit 0" INT; while :; do sleep 1; done' &
        p1=$!
        echo "${p1}" >> "${PIDDIR}/vuurmuur"
        SPAWNED="${SPAWNED} ${p1}"
    done
    for i in 1 2; do
        env --default-signal=INT /bin/sh -c \
            'trap "exit 0" INT; while :; do sleep 1; done' &
        p1=$!
        echo "${p1}" >> "${PIDDIR}/vuurmuur_log"
        SPAWNED="${SPAWNED} ${p1}"
    done
    PIDS=$(cat "${PIDDIR}/vuurmuur" "${PIDDIR}/vuurmuur_log")
    sleep 0.3
}

reap_daemons() {
    for pid in ${PIDS}; do
        kill -9 "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
    done
    : > "${PIDDIR}/vuurmuur"
    : > "${PIDDIR}/vuurmuur_log"
    SPAWNED=""
}

echo "1..36"

scripts="initd rc.vuurmuur debian"
for name in ${scripts}; do
    case "${name}" in
        initd) script="${WORK}/initd.sh" ;;
        rc.vuurmuur) script="${WORK}/rc.vuurmuur.sh" ;;
        debian) script="${WORK}/debian-vuurmuur.init" ;;
    esac

    # 115: a vuurmuur_script failure whose errors land on stdout must fail
    # the start instead of being counted as configured interfaces.
    run_init "${script}" start VRMR_VMS_MODE=error VRMR_PIDOF_MODE=none
    check "${name}: start fails when vuurmuur_script fails" \
        test "${RC}" -ne 0
    check "${name}: a failed vuurmuur_script starts no daemon" \
        test ! -s "${WORK}/daemon.log"

    # A successful but empty interface list means unconfigured.
    run_init "${script}" start VRMR_VMS_MODE=empty VRMR_PIDOF_MODE=none
    check "${name}: start fails with no configured interfaces" \
        test "${RC}" -ne 0
    check "${name}: an unconfigured system starts no daemon" \
        test ! -s "${WORK}/daemon.log"

    # 115: failed daemon starts propagate as a non-zero exit.
    run_init "${script}" start VRMR_VMS_MODE=ok VRMR_DAEMON_RC=1 \
        VRMR_PIDOF_MODE=none
    check "${name}: a failed daemon start exits non-zero" \
        test "${RC}" -ne 0
    check "${name}: a failed daemon start still tries the daemons" \
        test -s "${WORK}/daemon.log"
    check "${name}: a failed daemon start does not report done" \
        sh -c '! grep -Fq "done" "$1"' sh "${WORK}/out"

    # 316: stop must signal every PID when pidof returns two PIDs.
    spawn_two_daemons
    run_init "${script}" stop VRMR_VMS_MODE=ok VRMR_PIDOF_MODE=real
    check "${name}: stop with multiple PIDs exits 0" test "${RC}" -eq 0
    check "${name}: stop with multiple PIDs has no unary test error" \
        sh -c '! grep -Fq "unary operator expected" "$1"' sh "${WORK}/err"
    remaining=0
    for pid in ${PIDS}; do
        if kill -0 "${pid}" 2>/dev/null; then remaining=1; fi
    done
    check "${name}: stop with multiple PIDs leaves no daemon running" \
        test "${remaining}" -eq 0
    reap_daemons

    # A stop that cannot signal the daemons propagates a failure.
    run_init "${script}" stop VRMR_VMS_MODE=ok VRMR_PIDOF_MODE=fake
    check "${name}: a failed stop signal exits non-zero" \
        test "${RC}" -ne 0
    check "${name}: a failed stop reports the signal failure" \
        grep -Fq "FAILED to signal pid" "${WORK}/out"
done

if [ "${n}" -ne 36 ]; then
    echo "# internal error: ran ${n} checks, plan said 36" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
