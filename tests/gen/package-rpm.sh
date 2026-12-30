#!/bin/sh
# Static checks of the shipped RPM spec and obsolete packaging inputs.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
SPEC="${TOP}/installer/package/vuurmuur.spec"

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@"; then pass "${desc}"; else fail "${desc}"; fi
}

echo "1..9"

# 203: %preun stops the init script the package really installs.
check "%preun stops /etc/init.d/%{name} and not vuurmuurin" \
    sh -c 'sed -n "/^%preun/,/^%postun/p" "$1" | grep -Fq "/etc/init.d/%{name} stop" &&
           ! grep -Fq "vuurmuurin" "$1"' sh "${SPEC}"

# 203: the bundled logrotate script is installed and packaged.
check "spec installs vuurmuur-logrotate as /etc/logrotate.d/vuurmuur" \
    sh -c 'grep -Fq "vuurmuur-logrotate" "$1" &&
           grep -Fq "%{conf_prefix}logrotate.d/vuurmuur" "$1"' sh "${SPEC}"
check "spec packages /etc/logrotate.d/vuurmuur as config" \
    sh -c 'sed -n "/^%files/,/^%changelog/p" "$1" |
           grep -Fq "/etc/logrotate.d/vuurmuur"' sh "${SPEC}"

# 285: %build needs its toolchain and development headers declared.
check "spec declares BuildRequires for the build toolchain and dev libraries" \
    sh -c 'br=$(awk "/^BuildRequires:/{f=1} f{print} f && !/\\\\$/{exit}" "$1");
           for p in gcc make autoconf automake libtool gettext-devel ncurses-devel libmnl-devel libnetfilter_conntrack-devel libnetfilter_log-devel; do
               printf "%s\n" "${br}" | grep -qw -- "${p}" || exit 1
           done' sh "${SPEC}"

# 285: the initial GUI settings file is staged and packaged.
check "spec creates /etc/vuurmuur/vuurmuur_conf.conf from the sample" \
    grep -Fq 'vuurmuur_conf.conf.sample %{conf_prefix}%{name}/vuurmuur_conf.conf' "${SPEC}"
check "spec packages vuurmuur_conf.conf as config(noreplace)" \
    sh -c 'sed -n "/^%files/,/^%changelog/p" "$1" |
           grep -Fq "%config(noreplace) %{conf_prefix_vm}%{name}/vuurmuur_conf.conf"' \
    sh "${SPEC}"

# 283: copied service and zone files are restricted to 0600.
check "spec sets service and zone files to 0600" \
    sh -c 'grep -Fq "find %{conf_prefix}%{name}/services %{conf_prefix}%{name}/zones -type f -exec chmod 0600" "$1"' \
    sh "${SPEC}"
check "spec sets config directories to 0700" \
    sh -c 'grep -Fq "chmod 0700 %{conf_prefix}%{name}" "$1"' sh "${SPEC}"

# 275: the split-tree 0.7 Gentoo ebuilds cannot build the unified tree.
check "no obsolete split-tree Gentoo ebuilds are shipped" \
    sh -c 'test -z "$(find "$1/installer/package" -maxdepth 1 -name "*.ebuild" -print)"' \
    sh "${TOP}"

if [ "${n}" -ne 9 ]; then
    echo "# internal error: ran ${n} checks, plan said 9" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
