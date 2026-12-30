#!/bin/sh
# Every active translation must keep the printf conversion sequence of its
# msgid.  Translators adding a conversion to a conversion-free string (or
# changing %d to %s) breaks callers that use the translated string as a
# printf format.  Fuzzy and obsolete entries are not compiled into the shipped
# .mo files and are ignored here, as msgfmt ignores them.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

SRCDIR="${abs_srcdir}"
PODIR="${SRCDIR}/../po"

if [ ! -d "${PODIR}" ]; then
    echo "1..1"
    echo "not ok 1 - po directory not found at ${PODIR}"
    exit 1
fi

awk '
function unquote(line,   s) {
    s = line
    sub(/^[ \t]*"/, "", s)
    sub(/"[ \t\r]*$/, "", s)
    return s
}
function conv_seq(s,   i, c, lenpart, out) {
    out = ""
    i = 1
    while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\") {
            i += 2
            continue
        }
        if (c != "%") {
            i++
            continue
        }
        i++
        if (i > length(s)) {
            out = out "<bad>"
            break
        }
        c = substr(s, i, 1)
        if (c == "%") {
            i++
            continue
        }
        while (i <= length(s) && index("-+ #0", c) > 0) {
            i++
            c = substr(s, i, 1)
        }
        if (c == "*") {
            i++
            c = substr(s, i, 1)
        } else {
            while (i <= length(s) && c >= "0" && c <= "9") {
                i++
                c = substr(s, i, 1)
            }
        }
        if (c == ".") {
            i++
            c = substr(s, i, 1)
            if (c == "*") {
                i++
                c = substr(s, i, 1)
            } else {
                while (i <= length(s) && c >= "0" && c <= "9") {
                    i++
                    c = substr(s, i, 1)
                }
            }
        }
        lenpart = ""
        while (i <= length(s) && index("hlLjzt", c) > 0) {
            lenpart = lenpart c
            i++
            c = substr(s, i, 1)
        }
        if (i > length(s)) {
            out = out "<bad>"
            break
        }
        out = out lenpart c
        i++
    }
    return out
}
function check_entry() {
    if (cur_id == "" || cur_str == "" || cur_fuzzy)
        return
    a = conv_seq(cur_id)
    b = conv_seq(cur_str)
    if (a != b) {
        file_errors++
        printf "# %s:%d: conversion mismatch id=[%s] str=[%s]\n", \
                cur_file, cur_line, a, b
        printf "#   msgid:  %s\n#   msgstr: %s\n", cur_id, cur_str
    }
}
function finish_entry() {
    check_entry()
    cur_id = ""
    cur_str = ""
    state = ""
    cur_fuzzy = 0
}
function finish_file(   name) {
    finish_entry()
    if (cur_file == "")
        return
    name = cur_file
    sub(/.*\//, "", name)
    n++
    if (file_errors == 0) {
        printf "ok %d - %s keeps printf conversions\n", n, name
    } else {
        printf "not ok %d - %s changes printf conversions (%d)\n", \
                n, name, file_errors
        fails++
    }
}
BEGIN {
    cur_file = ""
    cur_id = ""
    cur_str = ""
    state = ""
    cur_fuzzy = 0
    pending_fuzzy = 0
    file_errors = 0
    n = 0
    fails = 0
}
FNR == 1 {
    finish_file()
    cur_file = FILENAME
    file_errors = 0
    pending_fuzzy = 0
    state = ""
}
/^#~/ {
    next
}
/^#,/ {
    if ($0 ~ /fuzzy/)
        pending_fuzzy = 1
    next
}
/^msgid / {
    finish_entry()
    cur_id = unquote(substr($0, 7))
    cur_str = ""
    state = "id"
    cur_line = FNR
    cur_fuzzy = pending_fuzzy
    pending_fuzzy = 0
    next
}
/^msgstr / {
    cur_str = unquote(substr($0, 8))
    state = "str"
    next
}
/^"/ {
    if (state == "id")
        cur_id = cur_id unquote($0)
    else if (state == "str")
        cur_str = cur_str unquote($0)
    next
}
END {
    finish_file()
    printf "1..%d\n", n
    if (fails > 0)
        exit 1
}
' "${PODIR}"/*.po
