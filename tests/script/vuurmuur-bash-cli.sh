#!/bin/sh
# vuurmuur -b writes a shell script to stdout.  Every diagnostic emitted before
# or during option/config handling must be a shell comment after the shebang.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

BIN="${VUURMUUR_BIN:-}"
if [ ! -x "${BIN}" ]; then
    echo "1..1"
    echo "not ok 1 - vuurmuur binary not found at '${BIN}'"
    exit 1
fi

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }

check_script() {
    desc=$1
    out=$2
    first=$(printf '%s\n' "${out}" | head -n 1)
    bad=$(printf '%s\n' "${out}" | awk '
        NR == 1 { if ($0 != "#!/bin/sh") { print "line 1 is not #!/bin/sh: " $0; exit } next }
        /^[ \t]*$/ { next }
        /^#/ { next }
        { print "bare line: " $0; exit }
    ')
    if [ "${first}" = "#!/bin/sh" ] && [ -z "${bad}" ]; then
        pass "${desc}: shebang first and all other lines are comments"
    else
        fail "${desc}: shebang first and all other lines are comments (${bad})"
    fi
}

rc=0
out=$("${BIN}" -v -b 2>/dev/null) || rc=$?
check_script "-v -b" "${out}"
if printf '%s\n' "${out}" | grep -qx 'verbose output'; then
    fail "-v -b has no bare verbose diagnostic"
else
    pass "-v -b has no bare verbose diagnostic"
fi

rc=0
out=$("${BIN}" -b -v 2>/dev/null) || rc=$?
check_script "-b -v" "${out}"

rc=0
out=$("${BIN}" -b -d 1 2>/dev/null) || rc=$?
check_script "-b -d 1" "${out}"

rc=0
out=$("${BIN}" -b -C 2>/dev/null) || rc=$?
check_script "-b -C" "${out}"

rc=0
out=$("${BIN}" -b -F 2>/dev/null) || rc=$?
check_script "-b -F" "${out}"

rc=0
out=$("${BIN}" -b -k 2>/dev/null) || rc=$?
check_script "-b -k" "${out}"

rc=0
out=$(VUURMUUR_SYSCONFDIR=/nonexistent-vrmr-bash-test \
    "${BIN}" -b 2>/dev/null) || rc=$?
check_script "-b with pre-init warning" "${out}"
if printf '%s\n' "${out}" | grep -q '^# Warning:'; then
    pass "-b pre-init warning is a comment"
else
    fail "-b pre-init warning is a comment"
fi

echo "1..${n}"
[ "${fails}" -eq 0 ]
