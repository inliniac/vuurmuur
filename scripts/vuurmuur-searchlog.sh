#!/bin/bash

VERSION="0.8.2"

# needs: file, sort, cat, zcat, grep

LOGNAME="$1"
DIRNAME="$2"
SEARCHSTRING="$3"

CAT="`command -v cat`"
ZCAT="`command -v zcat`"
GREP="`command -v grep`"
SORT="`command -v sort`"
FILE="`command -v file`"

# check for cat
if [ ! -f "$CAT" ]; then
    echo "SL:ERROR: the command $CAT was not found."
    exit 1
fi

# check for zcat
if [ ! -f "$ZCAT" ]; then
    echo "SL:ERROR: the command $ZCAT was not found."
    exit 1
fi

# check for grep
if [ ! -f "$GREP" ]; then
    echo "SL:ERROR: the command $GREP was not found."
    exit 1
fi

# check for sort
if [ ! -f "$SORT" ]; then
    echo "SL:ERROR: the command $SORT was not found."
    exit 1
fi

# check for file
if [ ! -f "$FILE" ]; then
    echo "SL:ERROR: the command $FILE was not found."
    exit 1
fi

function GetFileType
{
    local CHECK_FILE="$1"
    file -b -- "$CHECK_FILE"
}

if [ ! -f "$DIRNAME/$LOGNAME" ]; then
    echo "SL:ERROR: The file \"$DIRNAME/$LOGNAME\" does not exist."
    exit 1
fi

# get the files and sort them from oldest to newest: rotated logs first, the
# current log last. Match the log name literally and keep names with spaces.
shopt -s nullglob
LOGFILES=("$DIRNAME"/*"$LOGNAME"*)

if [ "${#LOGFILES[@]}" -gt 0 ]; then
    while IFS= read -r -d '' LOGFILE; do
        if [ ! -r "$LOGFILE" ]; then
            echo "SL:ERROR: The file \"$LOGFILE\" is not readable."
            exit 1
        fi

        TYPE=`GetFileType "$LOGFILE"`

        case "$TYPE" in
            gzip*)
                "$ZCAT" -- "$LOGFILE" | "$GREP" -F -- "$SEARCHSTRING"
                ;;
            *)
                "$CAT" -- "$LOGFILE" | "$GREP" -F -- "$SEARCHSTRING"
                ;;
        esac
    done < <(printf '%s\0' "${LOGFILES[@]}" | "$SORT" -z -Vr)
fi

echo "SL:EOF: search done"
exit 0
