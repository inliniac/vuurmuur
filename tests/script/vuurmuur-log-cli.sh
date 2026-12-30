#!/bin/sh
# vuurmuur_log CLI options: --killme takes no argument now, and getopt errors
# must abort in option parsing instead of continuing into config startup.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

BIN="${VUURMUUR_LOG_BIN:-}"
if [ ! -x "${BIN}" ]; then
    echo "1..1"
    echo "not ok 1 - vuurmuur_log binary not found at '${BIN}'"
    exit 1
fi

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }

run_case() {
    desc=$1
    shift
    rc=0
    out=$("${BIN}" "$@" 2>&1) || rc=$?
    case "${out}" in
        *"could not open configfile"*|*"initializing the config failed"*)
            fail "${desc}: continued into config startup (rc=${rc})"
            ;;
        *)
            if [ "${rc}" -ne 0 ]; then
                pass "${desc}: exits in option parsing"
            else
                fail "${desc}: returned success"
            fi
            ;;
    esac
}

rc=0
out=$("${BIN}" --killme 2>&1) || rc=$?
if [ "${rc}" -ne 0 ] &&
        ! printf '%s\n' "${out}" | grep -q "requires an argument" &&
        ! printf '%s\n' "${out}" | grep -q "could not open configfile" &&
        ! printf '%s\n' "${out}" | grep -q "initializing the config failed"; then
    pass "--killme is accepted without an argument"
else
    fail "--killme is accepted without an argument (rc=${rc}, out=${out})"
fi

rc=0
out=$("${BIN}" --killme=foo 2>&1) || rc=$?
if [ "${rc}" -ne 0 ] &&
        printf '%s\n' "${out}" | grep -q "doesn't allow an argument" &&
        ! printf '%s\n' "${out}" | grep -q "could not open configfile"; then
    pass "--killme=foo is rejected as an unexpected argument"
else
    fail "--killme=foo is rejected as an unexpected argument (rc=${rc}, out=${out})"
fi

run_case "--bogus rejected" --bogus
run_case "-K unchanged" -K

rc=0
out=$("${BIN}" --help 2>&1) || rc=$?
if [ "${rc}" -eq 0 ] && printf '%s\n' "${out}" | grep -q -- "--killme"; then
    pass "--help still works and advertises --killme"
else
    fail "--help still works and advertises --killme (rc=${rc})"
fi

echo "1..${n}"
[ "${fails}" -eq 0 ]
