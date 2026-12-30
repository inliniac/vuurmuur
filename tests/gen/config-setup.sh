#!/bin/sh
# vuurmuur-config-setup.sh: directory/file permissions, sample service copy
# and path quoting. The root gate is satisfied by a stub id, no privileges
# are needed.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
SCRIPT="${TOP}/scripts/vuurmuur-config-setup.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-config-setup.XXXXXX")
cleanup() {
    chmod -R u+rwx "${WORK}" 2>/dev/null || true
    rm -rf "${WORK}"
}
trap cleanup EXIT

mkdir -p "${WORK}/bin" "${WORK}/services"
cat > "${WORK}/bin/id" <<'STUB'
#!/bin/sh
if [ "$1" = "-u" ]; then echo 0; exit 0; fi
exec /usr/bin/id "$@"
STUB
chmod +x "${WORK}/bin/id"
printf 'SAMPLE=1\n' > "${WORK}/config.sample"
printf 'http service\n' > "${WORK}/services/http"
printf 'dns service\n' > "${WORK}/services/dns"

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

# Run the setup script as a stub-root from the given working directory.
run_setup() {
    etcdir=$1
    services=$2
    cwd=${3:-${WORK}}
    if (cd "${cwd}" && PATH="${WORK}/bin:${PATH}" \
            timeout 15 bash "${SCRIPT}" "${etcdir}" "${WORK}/config.sample" \
            "${services}") > "${WORK}/out" 2>&1; then
        RC=0
    else
        RC=$?
    fi
}

echo "1..19"

# 201: the services directory must stay traversable (0700), while the copied
# service files are private (0600).
ETC1="${WORK}/etc1/vuurmuur"
run_setup "${ETC1}" "${WORK}/services"
check "a fresh setup exits 0" test "${RC}" -eq 0
check "config.conf is mode 0600" \
    test "$(stat -c '%a' "${ETC1}/config.conf")" = "600"
check "the services directory is mode 0700" \
    test "$(stat -c '%a' "${ETC1}/textdir/services")" = "700"
check "the copied service file is mode 0600" \
    test "$(stat -c '%a' "${ETC1}/textdir/services/http")" = "600"
check "the sample service content was copied" \
    grep -Fq "http service" "${ETC1}/textdir/services/http"

# 282: an existing empty services directory must still receive the samples.
ETC2="${WORK}/etc2/vuurmuur"
mkdir -p -m 700 "${ETC2}/textdir/services"
run_setup "${ETC2}" "${WORK}/services"
check "a setup with an existing empty services dir exits 0" test "${RC}" -eq 0
check "an existing empty services dir receives the sample services" \
    test -f "${ETC2}/textdir/services/http"

# Existing service files are user configuration and must not be overwritten.
ETC3="${WORK}/etc3/vuurmuur"
mkdir -p -m 700 "${ETC3}/textdir/services"
printf 'USER EDIT\n' > "${ETC3}/textdir/services/http"
run_setup "${ETC3}" "${WORK}/services"
check "a setup with an existing service exits 0" test "${RC}" -eq 0
check "an existing service file is not overwritten" \
    grep -Fq "USER EDIT" "${ETC3}/textdir/services/http"
check "existing service files are kept at mode 0600" \
    test "$(stat -c '%a' "${ETC3}/textdir/services/http")" = "600"
check "missing sibling services are still copied" \
    test -f "${ETC3}/textdir/services/dns"

# 282: paths with spaces must not split into relative directories.
CWD4="${WORK}/cwd4"
mkdir -p "${CWD4}"
ETC4="${WORK}/path with space/etc/vuurmuur"
run_setup "${ETC4}" "${WORK}/services" "${CWD4}"
check "a setup with spaces in ETCDIR exits 0" test "${RC}" -eq 0
check "a setup with spaces in ETCDIR creates the exact config" \
    test -f "${ETC4}/config.conf"
check "a setup with spaces in ETCDIR copies services" \
    test -f "${ETC4}/textdir/services/http"
check "a setup with spaces in ETCDIR leaves no stray cwd dirs" \
    test -z "$(ls -A "${CWD4}")"

FILL="${WORK}/services with space"
mkdir -p "${FILL}"
printf 'ssh service\n' > "${FILL}/ssh"
ETC5="${WORK}/etc5/vuurmuur"
run_setup "${ETC5}" "${FILL}"
check "a setup with spaces in SERVICES exits 0" test "${RC}" -eq 0
check "a setup with spaces in SERVICES copies the service" \
    test -f "${ETC5}/textdir/services/ssh"

# The sample services directory is validated even when the target exists.
ETC6="${WORK}/etc6/vuurmuur"
mkdir -p -m 700 "${ETC6}/textdir/services"
run_setup "${ETC6}" "${WORK}/no-services"
check "a missing sample services dir is an error" test "${RC}" -ne 0
check "a missing sample services dir reports the cause" \
    grep -Fq "sample services not found" "${WORK}/out"

if [ "${n}" -ne 19 ]; then
    echo "# internal error: ran ${n} checks, plan said 19" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
