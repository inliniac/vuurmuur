#!/bin/sh
# Installer command line and path handling.
#
# installer/install.sh runs against a scratch source tree with stub id, gcc,
# configure and make binaries. No root, no build and no files outside the
# scratch tree are used: the stubs record which commands the installer would
# run, and the fake make install stages the services the way automake does.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-installer.XXXXXX")
cleanup() {
    chmod -R u+w "${WORK}" 2>/dev/null || true
    rm -rf "${WORK}"
}
trap cleanup EXIT

TREE="${WORK}/tree"
BIN="${WORK}/bin"
OUT="${WORK}/out"
CMD_LOG="${WORK}/cmds.log"
MAKE_STAGE=1
HIDE_BINS="tc"

mkdir -p "${TREE}/installer" "${TREE}/config" "${TREE}/scripts" "${BIN}"
cp "${TOP}/installer/install.sh" "${TREE}/installer/install.sh"
cp -a "${TOP}/installer/zones" "${TREE}/installer/zones"
chmod -R u+w "${TREE}/installer/zones"
cp "${TOP}/config/config.conf.sample" "${TREE}/config/config.conf.sample"
cp "${TOP}/config/vuurmuur_conf.conf.sample" \
    "${TREE}/config/vuurmuur_conf.conf.sample"
cp -a "${TOP}/services" "${TREE}/services"
chmod -R u+w "${TREE}/services"
cp "${TOP}/scripts/vuurmuur-wizard.sh" "${TREE}/scripts/vuurmuur-wizard.sh"

cat > "${BIN}/id" <<'EOF'
#!/bin/sh
case "$1" in
    -u) echo "${VRMR_ID_U:-0}" ;;
    -g) echo "${VRMR_ID_G:-0}" ;;
    *) exec /usr/bin/id "$@" ;;
esac
EOF
cat > "${BIN}/gcc" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "${BIN}/make" <<'EOF'
#!/bin/sh
echo "make $*" >> "${VRMR_CMD_LOG}"
if [ "$1" = "install" ] && [ "${VRMR_MAKE_STAGE}" = "1" ]; then
    prefix=$(cat "${VRMR_CONFIGURE_LOG}")
    mkdir -p "${prefix}/share/vuurmuur/services" \
        "${prefix}/share/vuurmuur/scripts"
    cp "${VRMR_SRC}/services/"* "${prefix}/share/vuurmuur/services/"
    cp "${VRMR_SRC}/scripts/vuurmuur-wizard.sh" \
        "${prefix}/share/vuurmuur/scripts/"
fi
exit 0
EOF
cat > "${TREE}/configure" <<'EOF'
#!/bin/sh
echo "configure $*" >> "${VRMR_CMD_LOG}"
for arg in "$@"; do
    case "${arg}" in
        --prefix=*) printf '%s\n' "${arg#--prefix=}" > "${VRMR_CONFIGURE_LOG}" ;;
    esac
done
exit 0
EOF
# The installer's own which lookup is steered by VRMR_HIDE_BINS so the
# prerequisite checks can be exercised without depending on the host.
cat > "${BIN}/which" <<'EOF'
#!/bin/sh
status=0
for n in "$@"; do
    case ",${VRMR_HIDE_BINS:-}," in
        *",${n},"*) status=1; continue ;;
    esac
    p=$(command -v "$n") || { status=1; continue; }
    printf '%s\n' "$p"
done
exit "${status}"
EOF
for tool in aclocal automake autoconf autoheader libtoolize gettextize; do
    printf '#!/bin/sh\nexit 0\n' > "${BIN}/${tool}"
    chmod +x "${BIN}/${tool}"
done
printf '#!/bin/sh\nexit 0\n' > "${TREE}/autogen.sh"
chmod +x "${BIN}/id" "${BIN}/gcc" "${BIN}/make" "${BIN}/which" \
    "${TREE}/configure" "${TREE}/autogen.sh"

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

# Run the installer from the scratch source tree. RC is the installer's exit
# status; stdout and stderr land in ${OUT}.
run_installer() {
    : > "${CMD_LOG}"
    if (cd "${TREE}" && env PATH="${BIN}:${PATH}" GIT=/bin/true \
            VRMR_ID_U="${VRMR_ID_U:-0}" VRMR_ID_G="${VRMR_ID_G:-0}" \
            VRMR_CMD_LOG="${CMD_LOG}" VRMR_CONFIGURE_LOG="${WORK}/prefix" \
            VRMR_SRC="${TREE}" VRMR_MAKE_STAGE="${MAKE_STAGE}" \
            VRMR_HIDE_BINS="${HIDE_BINS}" \
            timeout 10 bash installer/install.sh "$@") > "${OUT}" 2>&1; then
        RC=0
    else
        RC=$?
    fi
}

echo "1..39"

# The only value-taking option must be documented.
run_installer
check "no action prints help" test "${RC}" -eq 0
check "help documents --prefix DIR" grep -Fq -- "--prefix DIR" "${OUT}"

# --prefix without a value used to spin forever printing the option.
run_installer --prefix
check "--prefix without a value exits non-zero" test "${RC}" -ne 0
check "--prefix without a value does not time out" test "${RC}" -ne 124
check "--prefix without a value reports the missing argument" \
    grep -Fq "requires a directory argument" "${OUT}"

# --prefix used to swallow the following option as its value.
run_installer --prefix --install
check "--prefix followed by an option exits non-zero" test "${RC}" -ne 0
check "--prefix followed by an option is not treated as help success" \
    sh -c '! grep -Fq "Help for Vuurmuur-installer." "$1"' sh "${OUT}"

# --dryrun is a modifier now, not a standalone action.
run_installer --dryrun
check "--dryrun alone exits non-zero" test "${RC}" -ne 0
check "--dryrun alone explains that an action is required" \
    grep -Fq -- "--dryrun needs --install, --upgrade or --uninstall." "${OUT}"

run_installer --dryrun --install --upgrade
check "--dryrun with two actions still exits non-zero" test "${RC}" -ne 0
check "--dryrun with two actions reports the conflict" \
    grep -Fq "please select only one main option" "${OUT}"

# A dry install reports the plan without invoking configure or make.
DRY_ROOT="${WORK}/dry"
run_installer --dryrun --install --defaults --prefix "${DRY_ROOT}"
check "--dryrun --install --prefix exits 0" test "${RC}" -eq 0
check "--dryrun reports the parsed prefix" \
    grep -Fq "installed into ${DRY_ROOT}/usr." "${OUT}"
check "--dryrun reports make install" \
    grep -Fq "DRYRUN: would run make install" "${OUT}"
check "--dryrun runs no configure or make" test ! -s "${CMD_LOG}"
check "--dryrun creates no config tree" \
    test ! -d "${DRY_ROOT}/etc/vuurmuur"

# Real install: SHAREDDIR has to follow the prefix or the service copy and the
# completion message point at host paths while make install staged elsewhere.
INST_ROOT="${WORK}/root"
MAKE_STAGE=1
run_installer --install --defaults --prefix "${INST_ROOT}"
check "--install --prefix exits 0" test "${RC}" -eq 0
check "configure receives the prefixed install dir" \
    grep -Fq -- "configure --prefix=${INST_ROOT}/usr" "${CMD_LOG}"
check "services are copied from the prefixed share dir" \
    test -f "${INST_ROOT}/etc/vuurmuur/services/http"
check "the ssh service is copied too" \
    test -f "${INST_ROOT}/etc/vuurmuur/services/ssh"
check "no service copy error is reported" \
    sh -c '! grep -Fq "cannot stat" "$1"' sh "${OUT}"
check "completion message names the prefixed scripts dir" \
    grep -Fq "'${INST_ROOT}/usr/share/vuurmuur/scripts'" "${OUT}"
check "completion message drops the unprefixed scripts dir" \
    sh -c '! grep -Fq "'"'"'/usr/share/vuurmuur/scripts'"'"'" "$1"' sh "${OUT}"
check "the temp log is cleaned up on exit" \
    sh -c '! ls "$1"/vm_tmplog.* >/dev/null 2>&1' sh "${TREE}"

# A missing tc is warned about and stays the empty sentinel that disables
# shaping, while services and zones get the private file and directory modes.
check "installer warns when tc is missing" \
    grep -Fq "could not find the location of the 'tc' command" "${OUT}"
check "missing tc leaves TC empty in config.conf" \
    grep -Fxq 'TC=""' "${INST_ROOT}/etc/vuurmuur/config.conf"
check "copied service files are 0600 under a 0700 directory" \
    sh -c 'test "$(stat -c %a "$1/etc/vuurmuur/services")" = 700 &&
           for f in "$1"/etc/vuurmuur/services/*; do
               [ -f "$f" ] || continue
               test "$(stat -c %a "$f")" = 600 || exit 1
           done' sh "${INST_ROOT}"
check "copied zone files are 0600 and zone dirs are 0700" \
    sh -c 'for d in $(find "$1/etc/vuurmuur/zones" -type d); do
               test "$(stat -c %a "$d")" = 700 || exit 1
           done
           for f in $(find "$1/etc/vuurmuur/zones" -type f); do
               test "$(stat -c %a "$f")" = 600 || exit 1
           done' sh "${INST_ROOT}"

# Build updates need the libtoolize autogen.sh runs, not gettextize.
BU_ROOT="${WORK}/bu"
HIDE_BINS="tc,gettextize"
run_installer --install --build-update --defaults --prefix "${BU_ROOT}"
check "build update does not require gettextize" test "${RC}" -eq 0
check "build update does not report missing gettextize" \
    sh -c '! grep -Fq "gettextize" "$1"' sh "${OUT}"

NO_LT_ROOT="${WORK}/nolt"
HIDE_BINS="tc,libtoolize"
run_installer --install --build-update --defaults --prefix "${NO_LT_ROOT}"
check "a missing libtoolize fails the installer precheck" test "${RC}" -ne 0
check "a missing libtoolize is reported before autogen" \
    grep -Fq "The command 'libtoolize' was not found in the PATH." "${OUT}"
HIDE_BINS="tc"

# A failed service copy must stop the install instead of reporting success.
FAIL_ROOT="${WORK}/fail"
MAKE_STAGE=0
run_installer --install --defaults --prefix "${FAIL_ROOT}"
check "a failed service copy exits non-zero" test "${RC}" -ne 0
check "a failed service copy does not report Installation Complete" \
    sh -c '! grep -Fq "Installation Complete" "$1"' sh "${OUT}"
check "a failed service copy reports the copy failure" \
    grep -Fq "copying service definitions" "${OUT}"

# The root gate has to test the user id, not the primary group id: a non-root
# user in group 0 must be refused and uid 0 in another group must pass.
VRMR_ID_U=1000 VRMR_ID_G=0 run_installer --dryrun --defaults
check "a gid 0 user with a non-root uid is refused" test "${RC}" -ne 0
check "the refused gid 0 user gets the root error" \
    grep -Fq "requires to be run as user root" "${OUT}"

VRMR_ID_U=0 VRMR_ID_G=1000 run_installer --dryrun --install --defaults \
    --prefix "${WORK}/gate"
check "uid 0 with a non-zero gid passes the root gate" test "${RC}" -eq 0
check "the uid 0 dry run reports the parsed prefix" \
    grep -Fq "installed into ${WORK}/gate/usr." "${OUT}"

if [ "${n}" -ne 39 ]; then
    echo "# internal error: ran ${n} checks, plan said 39" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
