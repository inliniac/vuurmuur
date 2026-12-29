#!/bin/sh
# installer/package/vuurmuur.SlackBuild targets the single-tree release.
#
# The script used to hardcode VERSION=0.6 and the split libvuurmuur/vuurmuur/
# vuurmuur_conf tarballs, removed configure options and a literal PKG chmod
# path. This runs it against a mock dist tarball and stub make/makepkg so the
# current layout and package contents are checked without makepkg or a build.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
SB="${TOP}/installer/package/vuurmuur.SlackBuild"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vrmr-slackbuild.XXXXXX")
trap 'rm -rf "${WORK}"' EXIT

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

echo "1..17"

version=$(sed -n 's/^VERSION=\([^ ]*\).*/\1/p' "${SB}" | head -1)
ac_version=$(sed -n 's/^AC_INIT(\[vuurmuur\],\[\([^]]*\)\])$/\1/p' \
    "${TOP}/configure.ac" | head -1)
check "SlackBuild VERSION matches AC_INIT (${ac_version})" \
    test -n "${version}" -a "${version}" = "${ac_version}"

# No stale split-tree paths or removed configure options.
check "SlackBuild no longer references the split-tree layout" \
    sh -c '! grep -Eq "libvuurmuur-\$VERSION|vuurmuur_conf-\$VERSION|src/\.libs|plugins/textdir/textdir\.so|zones/ext" "$1"' \
    sh "${SB}"
check "SlackBuild no longer passes removed --with-libvuurmuur options" \
    sh -c '! grep -Eq -- "--with-libvuurmuur-(includes|libraries)" "$1"' sh "${SB}"
check "SlackBuild has no literal PKG/ chmod typo" \
    sh -c '! grep -Eq "chmod [0-9]+ PKG/" "$1"' sh "${SB}"
check "SlackBuild installs through make install DESTDIR" \
    grep -Fq 'make install DESTDIR=$PKG' "${SB}"
check "SlackBuild has no hardcoded legacy service list" \
    sh -c '! grep -Fq "for file in \$LIST" "$1"' sh "${SB}"

# Every --with-* option passed to configure must exist in configure.ac.
missing_opts=""
for opt in $(grep -o -- '--with-[A-Za-z0-9_-]*' "${SB}" | sort -u); do
    name=${opt#--with-}
    if ! grep -Eq "AC_ARG_WITH\(\[?${name}" "${TOP}/configure.ac"; then
        missing_opts="${missing_opts} ${opt}"
    fi
done
check "every --with-* option in SlackBuild exists in configure.ac" \
    test -z "${missing_opts}"

# Build a mock dist tarball and a stub toolchain for a functional run.
BIN="${WORK}/bin"
SB_DIR="${WORK}/sb"
SRC="${WORK}/src/vuurmuur-${version}"
LOG="${WORK}/sb.log"
: > "${LOG}"
mkdir -p "${BIN}" "${SB_DIR}" "${SRC}/config" "${SRC}/scripts" \
    "${SRC}/installer/zones/lan"

cat > "${BIN}/chown" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "${BIN}/file" <<'EOF'
#!/bin/sh
for f in "$@"; do echo "${f}: POSIX shell script, ASCII text"; done
EOF
cat > "${BIN}/make" <<'EOF'
#!/bin/sh
echo "make $*" >> "${VRMR_SB_LOG}"
dest=""
for arg in "$@"; do
    case "${arg}" in
        DESTDIR=*) dest=${arg#DESTDIR=} ;;
    esac
done
if [ -n "${dest}" ]; then
    mkdir -p "${dest}/usr/bin" "${dest}/usr/share/vuurmuur/services" \
        "${dest}/usr/share/vuurmuur/scripts" \
        "${dest}/usr/share/vuurmuur/config" \
        "${dest}/usr/share/vuurmuur/help" "${dest}/usr/share/man/man8"
    for f in vuurmuur vuurmuur_log vuurmuur_script vuurmuur_conf; do
        printf '#!/bin/sh\n' > "${dest}/usr/bin/${f}"
        chmod 755 "${dest}/usr/bin/${f}"
    done
    for f in http ssh; do
        printf 'service\n' > "${dest}/usr/share/vuurmuur/services/${f}"
    done
    printf 'help\n' > "${dest}/usr/share/vuurmuur/help/vuurmuur.hlp"
    printf 'man\n' > "${dest}/usr/share/man/man8/vuurmuur.8"
fi
exit 0
EOF
cat > "${BIN}/makepkg" <<'EOF'
#!/bin/sh
echo "makepkg $*" >> "${VRMR_SB_LOG}"
for last in "$@"; do :; done
: > "${last}"
EOF
chmod +x "${BIN}/chown" "${BIN}/file" "${BIN}/make" "${BIN}/makepkg"

printf '#!/bin/sh\necho "configure $*" >> "${VRMR_SB_LOG}"\nexit 0\n' \
    > "${SRC}/configure"
chmod +x "${SRC}/configure"
printf 'SERVICES_BACKEND="textdir"\n' > "${SRC}/config/config.conf.sample"
printf 'ADVANCED_MODE="No"\n' > "${SRC}/config/vuurmuur_conf.conf.sample"
printf '#!/bin/sh\nVUURMUUR_LOCATION=/usr/local/bin\n' \
    > "${SRC}/scripts/rc.vuurmuur"
printf '/var/log/vuurmuur/*.log {\n}\n' > "${SRC}/scripts/vuurmuur-logrotate"
printf 'ACTIVE="Yes"\n' > "${SRC}/installer/zones/lan/zone.config"

( cd "${WORK}/src" && tar czf "${SB_DIR}/vuurmuur-${version}.tar.gz" \
    "vuurmuur-${version}" )
cp "${SB}" "${SB_DIR}/vuurmuur.SlackBuild"
cp "${TOP}/installer/package/slack-desc" "${SB_DIR}/slack-desc"

if ( cd "${SB_DIR}" && env PATH="${BIN}:${PATH}" ARCH=x86_64 BUILD=1 TAG="" \
        TMP="${WORK}/tmp" OUTPUT="${WORK}/out" VRMR_SB_LOG="${LOG}" \
        sh ./vuurmuur.SlackBuild ) > "${WORK}/sb.out" 2>&1; then
    SB_RC=0
else
    SB_RC=$?
fi
check "SlackBuild runs against a mock dist tarball" test "${SB_RC}" -eq 0
check "SlackBuild produced a package" \
    test -f "${WORK}/out/vuurmuur-${version}-x86_64-1.tgz"
check "configure received the single-tree install options" \
    grep -Fq -- "configure --prefix=/usr --libdir=/usr/lib64 --sysconfdir=/etc" \
    "${LOG}"
check "the binary is staged" \
    test -f "${WORK}/tmp/package-vuurmuur/usr/bin/vuurmuur"
check "config.conf is staged" \
    test -f "${WORK}/tmp/package-vuurmuur/etc/vuurmuur/config.conf"
check "services are staged into the textdir config" \
    test -f "${WORK}/tmp/package-vuurmuur/etc/vuurmuur/services/http"
check "the textdir plugin points at /etc/vuurmuur/" \
    grep -Fq 'LOCATION="/etc/vuurmuur/"' \
    "${WORK}/tmp/package-vuurmuur/etc/vuurmuur/plugins/textdir.conf"
check "zone templates are staged" \
    test -f "${WORK}/tmp/package-vuurmuur/etc/vuurmuur/zones/lan/zone.config"
check "the init script points at /usr/bin" \
    grep -Fq 'VUURMUUR_LOCATION=/usr/bin' \
    "${WORK}/tmp/package-vuurmuur/etc/rc.d/rc.vuurmuur"
check "logrotate configuration is staged" \
    test -f "${WORK}/tmp/package-vuurmuur/etc/logrotate.d/vuurmuur"

if [ "${n}" -ne 17 ]; then
    echo "# internal error: ran ${n} checks, plan said 17" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
