#!/bin/sh
# vuurmuur-searchlog.sh: log file type detection, literal matching and safe
# path/option handling. No root, daemon or curses UI is needed.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

if ! command -v file >/dev/null 2>&1; then
    echo "1..1"
    echo "ok 1 - searchlog tests skipped: file command not available # SKIP"
    exit 0
fi

TOP="${abs_srcdir}/.."
SCRIPT="${TOP}/scripts/vuurmuur-searchlog.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-searchlog.XXXXXX")
cleanup() {
    rm -rf "${WORK}"
}
trap cleanup EXIT

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

# Run the search helper against ${WORK}/logs. RC is its exit status.
run_search() {
    logname=$1
    dir=$2
    pattern=$3
    if timeout 15 bash "${SCRIPT}" "${logname}" "${dir}" "${pattern}" \
            > "${WORK}/out" 2> "${WORK}/err"; then
        RC=0
    else
        RC=$?
    fi
}

DIR="${WORK}/logs"
mkdir -p "${DIR}"

printf 'hello world\n' > "${DIR}/ascii.log"
printf 'caf\303\251 hello world\n' > "${DIR}/utf8.log"
printf -- '-v literal\nbar\n' > "${DIR}/options.log"
printf '10.0.0.1 GET /\n10X0Y0Z1 GET /\n' > "${DIR}/regex.log"
gzip -c "${DIR}/ascii.log" > "${DIR}/compressed.log.gz"

echo "1..15"

# 200: plain UTF-8 logs used to be skipped because the type was not ASCII.
run_search utf8.log "${DIR}" hello
check "UTF-8 log search exits 0" test "${RC}" -eq 0
check "UTF-8 log search reports the matching line" \
    grep -Fq "café hello world" "${WORK}/out"
check "UTF-8 log search reports no error" \
    sh -c '! grep -q "^SL:ERROR:" "$1"' sh "${WORK}/out"

# ASCII and gzip logs keep working.
run_search ascii.log "${DIR}" hello
check "ASCII log search still matches" grep -Fq "hello world" "${WORK}/out"
run_search compressed.log.gz "${DIR}" hello
check "gzip log search still matches" grep -Fq "hello world" "${WORK}/out"

# 315: spacer in the directory must not break listing or search.
SPACED="${WORK}/search log dir"
mkdir -p "${SPACED}"
printf '10.0.0.1 GET /\n10X0Y0Z1 GET /\n' > "${SPACED}/connections.log"
run_search connections.log "${SPACED}" 10.0.0.1
check "a log directory with spaces search exits 0" test "${RC}" -eq 0
check "a log directory with spaces finds the literal line" \
    grep -Fq "10.0.0.1 GET /" "${WORK}/out"
check "a log directory with spaces produces no ls error" \
    sh -c '! grep -q "^ls:" "$1"' sh "${WORK}/err"

# 315: the search string is literal, not a regular expression.
check "dots in the search string are not regex wildcards" \
    sh -c '! grep -Fq "10X0Y0Z1" "$1"' sh "${WORK}/out"

# 315: leading dashes must be data, not grep options.
run_search options.log "${DIR}" -v
check "a leading-dash search string exits 0" test "${RC}" -eq 0
check "a leading-dash search string matches literally" \
    grep -Fq -- "-v literal" "${WORK}/out"
check "a leading-dash search string is not a grep usage error" \
    sh -c '! grep -Fq "Usage:" "$1"' sh "${WORK}/err"

# 315: filenames with spaces must survive the file list.
cp "${DIR}/ascii.log" "${DIR}/connections copy.log"
run_search "connections copy.log" "${DIR}" hello
check "a log name with spaces is searched" grep -Fq "hello world" "${WORK}/out"

# 315: rotated logs sort numerically from oldest to newest.
ROT="${WORK}/rotation"
mkdir -p "${ROT}"
printf 'M00 current\n' > "${ROT}/traffic.log"
printf 'M01 rot1\n' > "${ROT}/traffic.log.1"
printf 'M02 rot2\n' > "${ROT}/traffic.log.2"
printf 'M10 rot10\n' > "${ROT}/traffic.log.10"
run_search traffic.log "${ROT}" M
order=$(awk '/^M/ { printf "%s ", $0 }' "${WORK}/out")
check "rotated logs are searched oldest first" \
    test "${order}" = "M10 rot10 M02 rot2 M01 rot1 M00 current "

# A missing current log is an error instead of a successful empty result.
run_search absent.log "${DIR}" hello
check "a missing log file exits non-zero with SL:ERROR" \
    sh -c 'test "$1" -ne 0 && grep -q "^SL:ERROR:" "$2"' sh "${RC}" \
        "${WORK}/out"

if [ "${n}" -ne 15 ]; then
    echo "# internal error: ran ${n} checks, plan said 15" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
