#!/bin/sh
# Option-order handling of vuurmuur(8) and vuurmuur_log(8): -c FILE with -v
# must print the config file name regardless of which option comes first.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

VUURMUUR_BIN="${VUURMUUR_BIN:-}"
VUURMUUR_LOG_BIN="${VUURMUUR_LOG_BIN:-}"
if [ ! -x "${VUURMUUR_BIN}" ] || [ ! -x "${VUURMUUR_LOG_BIN}" ]; then
    echo "1..1"
    echo "not ok 1 - VUURMUUR_BIN or VUURMUUR_LOG_BIN not set/executable"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-cli.XXXXXX")
cleanup() { rm -rf "${WORK}"; }
trap cleanup EXIT

CONF="${WORK}/missing.conf"
LINE="Using this configfile: ${CONF}"

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

run() {
    bin=$1
    shift
    OUT=$(timeout 10 "${bin}" "$@" 2>&1) || true
}

echo "1..10"

run "${VUURMUUR_BIN}" -v -c "${CONF}"
check "vuurmuur -v -c prints the configfile" \
    sh -c 'printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_BIN}" -c "${CONF}" -v
check "vuurmuur -c -v prints the configfile" \
    sh -c 'printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_BIN}" --verbose --configfile "${CONF}"
check "vuurmuur --verbose --configfile prints the configfile" \
    sh -c 'printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_BIN}" --configfile "${CONF}" --verbose
check "vuurmuur --configfile --verbose prints the configfile" \
    sh -c 'printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_BIN}" -c "${CONF}"
check "vuurmuur -c without -v stays quiet" \
    sh -c '! printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_BIN}" -c "${CONF}" -v
check "vuurmuur prints the configfile line once" \
    sh -c 'test "$(printf "%s\n" "$1" | grep -Fxc -- "$2")" -eq 1' \
    sh "${OUT}" "${LINE}"

run "${VUURMUUR_LOG_BIN}" -v -c "${CONF}"
check "vuurmuur_log -v -c prints the configfile" \
    sh -c 'printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_LOG_BIN}" -c "${CONF}" -v
check "vuurmuur_log -c -v prints the configfile" \
    sh -c 'printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_LOG_BIN}" --configfile "${CONF}" --verbose
check "vuurmuur_log --configfile --verbose prints the configfile" \
    sh -c 'printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

run "${VUURMUUR_LOG_BIN}" -c "${CONF}"
check "vuurmuur_log -c without -v stays quiet" \
    sh -c '! printf "%s\n" "$1" | grep -Fxq -- "$2"' sh "${OUT}" "${LINE}"

if [ "${n}" -ne 10 ]; then
    echo "# internal error: ran ${n} checks, plan said 10" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
