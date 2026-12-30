#!/bin/sh
# Regressions for the tier-1 ruleset harness itself: an empty corpus must not
# look green, an orphan golden must still emit a numbered TAP plan, and the
# reverse-order pass must cover more than the old fixed 64-case cap.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

SRCDIR="${abs_srcdir}"
DRIVER="./gen/ruleset"
n=0
fails=0

pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }

T=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-ruleset-harness.XXXXXX")
cleanup() {
    rm -rf "${T}"
}
trap cleanup EXIT

mkdir -p "${T}/cases" "${T}/golden"

# 412: empty corpus through the shell driver fails with a numbered plan
rc=0
out=$(abs_srcdir="${T}" sh "${SRCDIR}/gen/ruleset.sh" 2>&1) || rc=$?
if [ "${rc}" -ne 0 ] &&
        printf '%s\n' "${out}" | grep -q '^1\.\.1$' &&
        printf '%s\n' "${out}" | grep -q '^not ok 1 - no cases under '; then
    pass "empty corpus fails with a numbered TAP assertion"
else
    fail "empty corpus fails with a numbered TAP assertion (rc=${rc}, out=${out})"
fi

# 412: the C driver itself refuses to run zero cases
rc=0
out=$("${DRIVER}" "${T}/cases" "${T}/golden" 2>&1) || rc=$?
if [ "${rc}" -ne 0 ] &&
        printf '%s\n' "${out}" | grep -q '^1\.\.1$' &&
        printf '%s\n' "${out}" | grep -q '^not ok 1 - no cases to run'; then
    pass "zero-case driver run fails with a numbered TAP assertion"
else
    fail "zero-case driver run fails with a numbered TAP assertion (rc=${rc})"
fi

# 414: an orphan golden emits a numbered assertion and a plan
printf 'orphan\n' > "${T}/golden/ghost.txt"
rc=0
out=$(abs_srcdir="${T}" sh "${SRCDIR}/gen/ruleset.sh" 2>&1) || rc=$?
if [ "${rc}" -ne 0 ] &&
        printf '%s\n' "${out}" | grep -q '^1\.\.1$' &&
        printf '%s\n' "${out}" | grep -q '^not ok 1 - golden ghost\.txt has no case under ' &&
        ! printf '%s\n' "${out}" | grep -q '^not ok - '; then
    pass "orphan golden emits a numbered assertion and TAP plan"
else
    fail "orphan golden emits a numbered assertion and TAP plan (rc=${rc}, out=${out})"
fi

# 413: every case above the old 64-case cap gets a reverse-order assertion
names=""
i=1
while [ "${i}" -le 65 ]; do
    names="${names} simple"
    i=$((i + 1))
done
rc=0
out=$("${DRIVER}" "${SRCDIR}/cases" "${SRCDIR}/golden" ${names} 2>&1) || rc=$?
count=$(printf '%s\n' "${out}" |
    grep -c 'a different corpus order gives the same bytes' || true)
if [ "${rc}" -eq 0 ] && [ "${count}" -eq 65 ]; then
    pass "65-case corpus runs 65 reverse-order assertions"
else
    fail "65-case corpus runs 65 reverse-order assertions (rc=${rc}, reverse=${count})"
fi

echo "1..${n}"
[ "${fails}" -eq 0 ]
