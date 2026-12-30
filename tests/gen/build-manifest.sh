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

echo "1..22"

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

# 270: --with-widec=yes has to check the plain ncurses.h header too, or the
# "ncurses.h header not found" diagnostic is unreachable.
check "configure.ac widec=yes branch checks plain and wide ncurses.h" \
    awk '
        /elif test "\$widec" = "yes"; then/ { inbranch = 1 }
        inbranch && /AC_CHECK_HEADERS\(ncurses\.h,, LCURS="no"\)/ { plain = 1 }
        inbranch && /AC_CHECK_HEADERS\(ncursesw\/ncurses\.h,, WCURS="no"\)/ {
            wide = 1
            exit !(plain && wide)
        }
        END { if (!wide) exit 1 }
    ' "${TOP}/configure.ac"

# 271: --with-shareddir drives both the install tree and the compiled-in path.
check "configure.ac substitutes shareddir" \
    sh -c 'grep -Eq "AC_SUBST\(\[?shareddir\]?\)" "$TOP/configure.ac"'
check "data Makefiles install under \$(shareddir)" \
    sh -c 'grep -Fq "\$(shareddir)/help" "$TOP/help/Makefile.am" &&
           grep -Fq "\$(shareddir)/scripts" "$TOP/scripts/Makefile.am" &&
           grep -Fq "\$(shareddir)/services" "$TOP/services/Makefile.am" &&
           grep -Fq "\$(shareddir)/config" "$TOP/config/Makefile.am" &&
           ! grep -Fq "\$(datadir)/vuurmuur/" "$TOP/help/Makefile.am" \
               "$TOP/scripts/Makefile.am" "$TOP/services/Makefile.am" \
               "$TOP/config/Makefile.am"'

# 279: the AC_ARG_WITH names match the options advertised in --help.
check "configure.ac accepts the documented --with-libncurses-* options" \
    sh -c 'grep -q "AC_ARG_WITH(libncurses_includes," "$TOP/configure.ac" &&
           grep -q "AC_ARG_WITH(libncurses_libraries," "$TOP/configure.ac" &&
           ! grep -Eq "AC_ARG_WITH\(ncurses_(includes|libraries)," "$TOP/configure.ac"'

# 287: textdir is a convenience library, so its Makefile has no stale plugin
# libdir placeholder.
check "lib/textdir/Makefile.am has no plugin libdir placeholder" \
    sh -c '! grep -q "VUURMUUR_PLUGIN_DIR" "$TOP/lib/textdir/Makefile.am"'
check "configured textdir Makefile has no plugin libdir placeholder" \
    sh -c 'for f in "$1/lib/textdir/Makefile" "$1/lib/textdir/Makefile.in"; do
             [ -f "$f" ] || continue
             grep -q "@VUURMUUR_PLUGIN_DIR@" "$f" && exit 1
           done
           exit 0' sh "${abs_top_builddir:-}"

# 289: the plugin split is gone, so neither the field nor --list-paths keeps it.
check "obsolete PLUGINDIR field and print are gone" \
    sh -c '! grep -Rq "plugdir\|PLUGINDIR" "$1/include/vuurmuur.h" \
               "$1/lib/config.c" "$1/vuurmuur_script/vuurmuur_script.c"' \
    sh "${TOP}"

# 284: installer build-update precheck tracks the tools autogen.sh runs.
check "installer precheck requires libtoolize and not gettextize" \
    sh -c 'grep -Fq "CheckBinary \$LIBTOOLIZE" "$1/installer/install.sh" &&
           ! grep -Fq "CheckBinary \$GETTEXTIZE" "$1/installer/install.sh"' \
    sh "${TOP}"

if [ "${n}" -ne 22 ]; then
    echo "# internal error: ran ${n} checks, plan said 22" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
