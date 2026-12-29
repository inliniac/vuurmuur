#!/bin/sh
# Translatable wide-character help files must be valid UTF-8 and shipped.
#
# In a widec/UTF-8 build print_help() opens the file named by
# gettext("vuurmuur.UTF-8.hlp") and reads it with fgetws(). fgetws() stops at
# the first invalid multibyte sequence, so a Latin-1 file registered there
# turns every French help section into "not found". The encoding of an
# existing named file is therefore part of the build contract.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
HELP="${TOP}/help"
PO="${TOP}/po"

if [ ! -d "${HELP}" ] || [ ! -d "${PO}" ]; then
    echo "1..1"
    echo "not ok 1 - cannot locate ${HELP} or ${PO}"
    exit 1
fi

# Every file a catalog maps vuurmuur.UTF-8.hlp to, plus every shipped
# *.UTF-8.hlp even if no catalog names it yet. A mapping to a missing file is
# a separate translation gap and intentionally falls back to the English file,
# so only existing files are encoding-checked here.
files=""
for po in "${PO}"/*.po; do
    [ -f "${po}" ] || continue
    file=$(awk '
        /^msgid "vuurmuur\.UTF-8\.hlp"$/ { want = 1; next }
        want && /^msgstr "/ {
            s = $0
            sub(/^msgstr "/, "", s)
            sub(/"$/, "", s)
            print s
            exit
        }
    ' "${po}")
    [ -n "${file}" ] || continue
    [ -f "${HELP}/${file}" ] || continue
    files="${files}${file}
"
done
for f in "${HELP}"/*.UTF-8.hlp; do
    [ -f "${f}" ] || continue
    files="${files}$(basename "${f}")
"
done
files=$(printf '%s' "${files}" | sort -u)

listed=$(awk '
    /^vuurmuur_help_DATA = / {
        f = 1
        line = $0
        sub(/^vuurmuur_help_DATA = /, "", line)
        print line
        next
    }
    f { print }
    /^EXTRA_DIST/ { f = 0 }
' "${HELP}/Makefile.am" | tr ' \\\t' '\n' | grep -v '^$' | sort)

count=$(printf '%s\n' "${files}" | grep -c . || true)
if [ "${count}" -eq 0 ]; then
    echo "1..1"
    echo "not ok 1 - no wide help files found to check"
    exit 1
fi

echo "1..$((count * 2))"

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }

for file in ${files}; do
    if iconv -f UTF-8 -t UTF-8 "${HELP}/${file}" >/dev/null 2>&1; then
        pass "${file} is valid UTF-8"
    else
        fail "${file} is not valid UTF-8"
    fi
    if printf '%s\n' "${listed}" | grep -qx -- "${file}"; then
        pass "${file} is in vuurmuur_help_DATA"
    else
        fail "${file} is not in vuurmuur_help_DATA"
    fi
done

if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
