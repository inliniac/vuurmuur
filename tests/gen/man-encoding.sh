#!/bin/sh
# The Russian man pages are UTF-8 and declare that encoding in a roff coding
# cookie, so man -l and preconv do not guess the wrong charset from a UTF-8
# locale and turn Cyrillic into replacement characters.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
DIR="${TOP}/man/ru"

if [ ! -d "${DIR}" ]; then
    echo "1..1"
    echo "not ok 1 - cannot locate ${DIR}"
    exit 1
fi

files=""
for f in "${DIR}"/*.8; do
    [ -f "${f}" ] || continue
    files="${files}$(basename "${f}")
"
done
count=$(printf '%s\n' "${files}" | grep -c . || true)
if [ "${count}" -eq 0 ]; then
    echo "1..1"
    echo "not ok 1 - no Russian man pages found to check"
    exit 1
fi

echo "1..$((count * 2))"
n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }

for file in ${files}; do
    if iconv -f UTF-8 -t UTF-8 "${DIR}/${file}" >/dev/null 2>&1; then
        pass "${file} is valid UTF-8"
    else
        fail "${file} is not valid UTF-8"
    fi
    if head -1 "${DIR}/${file}" | grep -Fq -- 'coding: UTF-8'; then
        pass "${file} declares its UTF-8 coding cookie on line 1"
    else
        fail "${file} lacks the UTF-8 coding cookie on line 1"
    fi
done

if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
