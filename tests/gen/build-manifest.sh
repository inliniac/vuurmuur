#!/bin/sh
# Static checks that the files shipped in the release tarball are complete:
# every service and script is installed, wildcarded test fixtures survive a
# VPATH dist, and the po quotation-rule files are distributed with the tree.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
export TOP

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
check() {
    desc=$1
    shift
    if "$@" >/dev/null 2>&1; then
        pass "$desc"
    else
        fail "$desc"
    fi
}

echo "1..14"

# 106: all shipped service definitions are in services_DATA.
services_listed=$(awk '
    /^services_DATA = / { f = 1; sub(/^services_DATA = /, "") }
    f { print }
    /^EXTRA_DIST/ { f = 0 }
' "${TOP}/services/Makefile.am" | sed 's/EXTRA_DIST.*//' | tr ' \\\t' '\n' |
    grep -v '^$' | sort)
services_files=$(cd "${TOP}/services" && ls | grep -v '^Makefile' | sort)
check "services_DATA lists every shipped service definition" \
    test "${services_listed}" = "${services_files}"

# 107: the custom install target no longer overrides automake's install.
check "scripts/Makefile.am has no custom install target" \
    sh -c '! grep -q "^install:" "$TOP/scripts/Makefile.am"'
check "scripts/Makefile.am has the executable-mode install hook" \
    grep -q '^install-data-hook:' "${TOP}/scripts/Makefile.am"
scripts_listed=$(awk '
    /^scripts_DATA = / { f = 1; line = $0; sub(/^scripts_DATA = /, "", line) }
    /^vcscripts_DATA = / { f = 1; line = $0; sub(/^vcscripts_DATA = /, "", line) }
    f { print line; f = 0 }
' "${TOP}/scripts/Makefile.am" | tr ' \t' '\n' | grep -v '^$' | sort)
scripts_files=$(cd "${TOP}/scripts" && ls | grep -v '^Makefile' | sort)
check "scripts_DATA and vcscripts_DATA list every shipped script" \
    test "${scripts_listed}" = "${scripts_files}"

# 277: wildcarded EXTRA_DIST entries resolve in an out-of-tree dist.
bad_wildcards=$(grep -F '$(wildcard ' "${TOP}/tests/Makefile.am" |
    grep -Fv '$(wildcard $(srcdir)/' || true)
check "all tests/Makefile.am wildcard EXTRA_DIST entries use \$(srcdir)" \
    test -z "${bad_wildcards}"
check "autogen.sh is part of the root EXTRA_DIST" \
    sh -c 'grep -q "autogen.sh" "$TOP/Makefile.am"'

# 320: the gettext quotation rules and their support files are shipped.
check "po/Rules-quot is present" \
    test -f "${TOP}/po/Rules-quot"
check "po/Rules-quot lists the live support files and the tracked header template" \
    sh -c 'grep -q "^DISTFILES.common.extra1 = quot.sed boldquot.sed en@quot.header en@boldquot.header insert-header.sin Rules-quot$" "$TOP/po/Rules-quot" &&
           ! grep -q "insert-header.sed" "$TOP/po/Rules-quot"'
check "all po/Rules-quot support files exist" \
    sh -c 'for f in quot.sed boldquot.sed en@quot.header en@boldquot.header insert-header.sin Rules-quot; do
             test -f "$TOP/po/$f" || exit 1
           done'
check "obsolete po/remove-potcdate.sin is gone" \
    test ! -e "${TOP}/po/remove-potcdate.sin"
check "po support files are not listed in .gitignore when it is present" \
    sh -c '[ ! -f "$TOP/.gitignore" ] || ! grep -q "^po/Rules-quot$" "$TOP/.gitignore"'

# 193: a failed ncurses probe must not fall through a bare exit that reports
# configure's own success.
check "configure.ac has no bare exit statements" \
    sh -c '! grep -Eq "^[[:space:]]*exit[[:space:]]*$" "$TOP/configure.ac"'

# 194: the documented option is the standard --localedir, driving both po
# install and the compiled-in lookup path.
check "configure.ac drives VRMR_LOCALEDIR from the standard localedir" \
    sh -c 'grep -Eq "VRMR_LOCALEDIR=.*localedir" "$TOP/configure.ac" &&
           ! grep -q "tmplocaledir" "$TOP/configure.ac"'
check "configure --help exposes --localedir and no legacy --with-localedir" \
    sh -c 'test -x "$TOP/configure" &&
           "$TOP/configure" --help | grep -q -- "--localedir=" &&
           ! "$TOP/configure" --help | grep -Eq -- "--with-(tmp)?localedir"'

if [ "${n}" -ne 14 ]; then
    echo "# internal error: ran ${n} checks, plan said 14" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
