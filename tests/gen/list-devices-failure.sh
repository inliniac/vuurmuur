#!/bin/sh
# --list-devices has to fail with a non-zero status when the interface query
# fails, and keep the diagnostic on stderr so machine consumers of stdout do
# not see an "Error" line as a device name.

set -e

if [ -z "${VUURMUUR_SCRIPT_BIN}" ]; then
    echo "1..1"
    echo "not ok 1 - VUURMUUR_SCRIPT_BIN not set: run this through 'make check'"
    exit 1
fi

BIN="${VUURMUUR_SCRIPT_BIN}"
CC="${CC:-cc}"

TMP=$(mktemp -d) || exit 1
trap 'rm -rf "${TMP}"' EXIT INT TERM

cat > "${TMP}/nosock.c" <<'CEOF'
#include <errno.h>
int socket(int domain, int type, int protocol)
{
    (void)domain;
    (void)type;
    (void)protocol;
    errno = EACCES;
    return -1;
}
CEOF

cat > "${TMP}/iofail.c" <<'CEOF'
#include <errno.h>
#include <stdarg.h>
int ioctl(int fd, unsigned long request, ...)
{
    (void)fd;
    (void)request;
    errno = EPERM;
    return -1;
}

/* glibc time64 redirects ioctl() to __ioctl_time64 on 32-bit targets. */
int __ioctl_time64(int fd, unsigned long request, ...)
{
    (void)fd;
    (void)request;
    errno = EPERM;
    return -1;
}
CEOF

"${CC}" -shared -fPIC -O2 -o "${TMP}/nosock.so" "${TMP}/nosock.c"
"${CC}" -shared -fPIC -O2 -o "${TMP}/iofail.so" "${TMP}/iofail.c"

VUURMUUR_ALLOW_NONROOT=1
export VUURMUUR_ALLOW_NONROOT

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }

run_capture() {
    preload=$1
    out=${TMP}/out
    err=${TMP}/err
    # ASan requires its runtime to be first in LD_PRELOAD; permit the shim
    # to sit in front so sanitizer builds can still exercise the failure path.
    # shellcheck disable=SC2086
    ASAN_OPTIONS="${ASAN_OPTIONS:+${ASAN_OPTIONS}:}verify_asan_link_order=0" \
        LD_PRELOAD="${preload}" "${BIN}" --list-devices >"${out}" 2>"${err}"
    return $?
}

set +e
run_capture "${TMP}/nosock.so"
rc=$?
set -e
if [ "${rc}" -ne 0 ]; then
    pass "socket failure exits non-zero (${rc})"
else
    fail "socket failure exits non-zero"
fi
if [ ! -s "${TMP}/out" ]; then
    pass "socket failure leaves stdout empty"
else
    fail "socket failure leaves stdout empty"
fi
if grep -q "couldn't open socket" "${TMP}/err"; then
    pass "socket failure reports on stderr"
else
    fail "socket failure reports on stderr"
fi

set +e
run_capture "${TMP}/iofail.so"
rc=$?
set -e
if [ "${rc}" -ne 0 ]; then
    pass "ioctl failure exits non-zero (${rc})"
else
    fail "ioctl failure exits non-zero"
fi
if [ ! -s "${TMP}/out" ]; then
    pass "ioctl failure leaves stdout empty"
else
    fail "ioctl failure leaves stdout empty"
fi
if grep -q "ioctl(SIOCGIFCONF) failed" "${TMP}/err"; then
    pass "ioctl failure reports on stderr"
else
    fail "ioctl failure reports on stderr"
fi

out=$("${BIN}" --list-devices 2>"${TMP}/err")
if [ $? -eq 0 ] && printf '%s\n' "${out}" | grep -q '^lo '; then
    pass "normal --list-devices exits 0 and lists loopback"
else
    fail "normal --list-devices exits 0 and lists loopback"
fi

names=$(printf '%s\n' "${out}" | while read -r line; do
    dev=$(printf '%s' "${line}" | cut -d ' ' -f 1)
    [ "${dev}" != "lo" ] && printf '%s ' "${dev}"
done)
if ! printf '%s' "${names}" | grep -q 'Error'; then
    pass "wizard device parser sees no Error device token"
else
    fail "wizard device parser sees no Error device token"
fi

if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
