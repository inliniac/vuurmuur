#!/bin/sh
# vuurmuur-wizard.sh: interface display fields, consent ordering, config
# directory creation, sample services and the uid root gate. Stubbed dialog,
# vuurmuur_script and id binaries keep the test unprivileged and hermetic.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
WIZARD="${TOP}/scripts/vuurmuur-wizard.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-wizard.XXXXXX")
cleanup() {
    chmod -R u+rwx "${WORK}" 2>/dev/null || true
    rm -rf "${WORK}"
}
trap cleanup EXIT

mkdir -p "${WORK}/bin"

cat > "${WORK}/bin/id" <<'STUB'
#!/bin/sh
case "$1" in
    -u) echo "${VRMR_ID_U:-0}" ;;
    -g) echo "${VRMR_ID_G:-0}" ;;
    *) echo 0 ;;
esac
STUB

cat > "${WORK}/bin/dialog" <<'STUB'
#!/bin/sh
echo "dialog $*" >> "${VRMR_DIALOG_LOG}"
case " $* " in
    *" --yesno "*)
        case "$*" in
            *"WELCOME"*) exit "${VRMR_WELCOME_ANSWER:-0}" ;;
            *) exit 1 ;;
        esac
        ;;
    *" --radiolist "*)
        case "$*" in
            *"INTERNET Interface"*) printf 'eth0' >&2 ;;
            *"LAN Interface"*) printf 'none' >&2 ;;
            *) printf 'none' >&2 ;;
        esac
        exit 0
        ;;
    *" --checklist "*)
        printf '"http"' >&2
        exit 0
        ;;
    *" --inputbox "*)
        printf 'eth0' >&2
        exit 0
        ;;
    *) exit 0 ;;
esac
STUB

cat > "${WORK}/bin/vuurmuur_script" <<'STUB'
#!/bin/sh
echo "$*" >> "${VRMR_VMS_LOG}"
if [ "$1" = "--list-paths" ]; then
    printf 'VUURMUURCONFDIR %s/etc/vuurmuur\n' "${VRMR_TEST_ROOT}"
    printf 'CONFIGFILE %s/etc/vuurmuur/config.conf\n' "${VRMR_TEST_ROOT}"
    printf 'DATADIR %s/datadir\n' "${VRMR_TEST_ROOT}"
    exit 0
fi
if [ "$1" = "--list-devices" ]; then
    printf 'lo 127.0.0.1 255.0.0.0 127.0.0.0 0.0.0.0\n'
    printf 'eth0 192.168.1.10 255.255.255.0 192.168.1.0 192.168.1.255\n'
    exit 0
fi
if [ "$1" = "-L" ]; then
    exit "${VRMR_SELFTEST_RC:-0}"
fi
exit 0
STUB

chmod +x "${WORK}/bin/id" "${WORK}/bin/dialog" \
    "${WORK}/bin/vuurmuur_script"

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

make_sandbox() {
    sandbox=$1
    rm -rf "${sandbox}"
    mkdir -p "${sandbox}/datadir/config" "${sandbox}/datadir/services"
    printf 'SAMPLE=1\n' > "${sandbox}/datadir/config/config.conf.sample"
    printf 'http service\n' > "${sandbox}/datadir/services/http"
    printf 'dns service\n' > "${sandbox}/datadir/services/dns"
}

# run_wizard SANDBOX [env assignment ...]
run_wizard() {
    sandbox=$1
    shift
    : > "${WORK}/dialog.log"
    : > "${WORK}/vms.log"
    if env PATH="${WORK}/bin:${PATH}" VRMR_TEST_ROOT="${sandbox}" \
            VRMR_DIALOG_LOG="${WORK}/dialog.log" \
            VRMR_VMS_LOG="${WORK}/vms.log" "$@" \
            timeout 20 bash "${WIZARD}" > "${WORK}/out" 2>&1; then
        RC=0
    else
        RC=$?
    fi
}

echo "1..32"

# 114: the interface selector must show the netmask (field 3), not the
# broadcast address (field 5).
extract_function() {
    awk -v start="function $1" '
        $0 == start { p = 1 }
        p { print }
        p && $0 == "}" { exit }
    ' "${WIZARD}"
}

for fn in SelectInternetInterfaceSetup SelectLanInterfaceSetup; do
    HARNESS="${WORK}/${fn}.sh"
    {
        printf '%s\n' 'stub_list_devices() {'
        printf '%s\n' '    printf "lo 127.0.0.1 255.0.0.0 127.0.0.0 0.0.0.0\n"'
        printf '%s\n' '    printf "eth0 192.168.1.10 255.255.255.0 192.168.1.0 192.168.1.255\n"'
        printf '%s\n' '}'
        printf '%s\n' 'VMS=stub_list_devices'
        printf '%s\n' 'BACKTITLE="test"'
        printf '%s\n' 'HEIGHT=16'
        printf '%s\n' 'WIDTH=74'
        printf 'TMPCMD="%s/tmpcmd"\n' "${WORK}"
        extract_function "${fn}"
        printf '%s\n' "${fn}"
        printf '%s\n' 'cat "${TMPCMD}"'
    } > "${HARNESS}"
    if timeout 10 bash "${HARNESS}" > "${WORK}/selector.out" 2>&1; then
        selector_rc=0
    else
        selector_rc=$?
    fi
    check "${fn} runs with the device list stub" test "${selector_rc}" -eq 0
    check "${fn} displays the netmask after the network" \
        grep -Fq "192.168.1.0/255.255.255.0" "${WORK}/selector.out"
    check "${fn} does not display the broadcast address as the netmask" \
        sh -c '! grep -Fq "192.168.1.0/192.168.1.255" "$1"' \
            sh "${WORK}/selector.out"
done

# 269: the root gate tests the user id, not the primary group id.
SB_GATE="${WORK}/gate"
make_sandbox "${SB_GATE}"
run_wizard "${SB_GATE}" VRMR_ID_U=1000 VRMR_ID_G=0 VRMR_WELCOME_ANSWER=1
check "a gid 0 user with a non-root uid is refused" test "${RC}" -ne 0
check "the refused gid 0 user sees the root error" \
    grep -Fq "requires to be run as user root" "${WORK}/out"
check "the refused gid 0 user never reaches the dialog" \
    test ! -s "${WORK}/dialog.log"

SB_INV="${WORK}/inverse"
make_sandbox "${SB_INV}"
run_wizard "${SB_INV}" VRMR_ID_U=0 VRMR_ID_G=1000 VRMR_WELCOME_ANSWER=1
check "uid 0 with a non-zero gid passes the root gate" test "${RC}" -eq 0
check "uid 0 with a non-zero gid reaches the welcome dialog" \
    grep -Fq "WELCOME" "${WORK}/dialog.log"

# 281: declining the welcome prompt must leave the config tree untouched and
# must not run CreateBasicConfig or the selftest first.
SB_NO="${WORK}/decline"
make_sandbox "${SB_NO}"
run_wizard "${SB_NO}" VRMR_WELCOME_ANSWER=1
check "declining the wizard exits 0" test "${RC}" -eq 0
check "declining the wizard creates no config directory" \
    test ! -e "${SB_NO}/etc/vuurmuur"
check "declining the wizard does not run vuurmuur_script" \
    test ! -s "${WORK}/vms.log"
check "declining the wizard shows only the consent prompt" \
    test "$(grep -c '^dialog ' "${WORK}/dialog.log")" -eq 1

# 281/310: accepting with a config dir present creates every backend dir and
# copies the sample services without touching the existing config.
SB_EXIST="${WORK}/existing"
make_sandbox "${SB_EXIST}"
mkdir -p "${SB_EXIST}/etc/vuurmuur"
printf 'PRESERVE=1\n' > "${SB_EXIST}/etc/vuurmuur/config.conf"
run_wizard "${SB_EXIST}"
ETC="${SB_EXIST}/etc/vuurmuur"
check "accepting the wizard with an existing ETCDIR exits 0" test "${RC}" -eq 0
for dir in zones services interfaces rules plugins; do
    check "the wizard creates the ${dir} directory" test -d "${ETC}/${dir}"
done
check "the wizard preserves the existing config.conf" \
    grep -Fq "PRESERVE=1" "${ETC}/config.conf"
check "the wizard copies the http sample service" \
    test -f "${ETC}/services/http"
check "the wizard copies the dns sample service" \
    test -f "${ETC}/services/dns"
check "copied sample services are mode 0600" \
    test "$(stat -c '%a' "${ETC}/services/http")" = "600"
check "the services directory is mode 0700" \
    test "$(stat -c '%a' "${ETC}/services")" = "700"
check "the wizard creates plugins/textdir.conf" \
    test -f "${ETC}/plugins/textdir.conf"
check "the wizard no longer prints the unset SRCFILE diagnostic" \
    sh -c '! grep -Fq "SRCFILE " "$1"' sh "${WORK}/out"
check "the generated rules refer to the copied sample service" \
    grep -Fq "accept service http" "${WORK}/vms.log"

# 310: a fresh ETCDIR is also bootstrapped with the sample services.
SB_FRESH="${WORK}/fresh"
make_sandbox "${SB_FRESH}"
run_wizard "${SB_FRESH}"
ETC="${SB_FRESH}/etc/vuurmuur"
check "accepting the wizard with an empty tree exits 0" test "${RC}" -eq 0
check "the fresh config receives the http sample service" \
    test -f "${ETC}/services/http"
check "the fresh services directory is mode 0700" \
    test "$(stat -c '%a' "${ETC}/services")" = "700"

if [ "${n}" -ne 32 ]; then
    echo "# internal error: ran ${n} checks, plan said 32" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
