#!/bin/sh
# Static checks that shipped docs and help text describe the code that exists.
# These are the screens and man pages an operator reads, so stale claims are
# user-visible defects even though they do not break the build.

set -e

if [ -z "${abs_srcdir}" ]; then
    echo "1..1"
    echo "not ok 1 - abs_srcdir not set: run this through 'make check'"
    exit 1
fi

LC_ALL=C
export LC_ALL

TOP="${abs_srcdir}/.."
H_EN="${TOP}/help/vuurmuur.hlp"
H_FR="${TOP}/help/vuurmuur-fr.hlp"
H_FR8="${TOP}/help/vuurmuur-fr.UTF-8.hlp"
H_RU8="${TOP}/help/vuurmuur-ru.UTF-8.hlp"
H_RU="${TOP}/help/vuurmuur-ru.hlp"
M_SCRIPT="${TOP}/man/en/vuurmuur_script.8"
M_SCRIPT_RU="${TOP}/man/ru/vuurmuur_script.8"
M_VUURMUUR="${TOP}/man/en/vuurmuur.8"
M_VUURMUUR_RU="${TOP}/man/ru/vuurmuur.8"
M_CONF="${TOP}/man/en/vuurmuur_conf.8"
M_LOG="${TOP}/man/en/vuurmuur_log.8"

n=0
fails=0
pass() { n=$((n + 1)); echo "ok ${n} - $1"; }
fail() { n=$((n + 1)); fails=$((fails + 1)); echo "not ok ${n} - $1"; }
result() {
    if [ "$2" -eq 0 ]; then pass "$1"; else fail "$1"; fi
}

echo "1..41"

# 49: -V belongs to --variable, only --version prints the version.
if ! grep -Fq -- '\fB\-V\fR, \fB\-\-version\fR' "${M_SCRIPT}" &&
        grep -Fq -- '\fB\-\-version\fR' "${M_SCRIPT}"; then
    result "vuurmuur_script(8) does not document -V as --version" 0
else
    result "vuurmuur_script(8) does not document -V as --version" 1
fi
if grep -Fq -- '\fB\-V\fR, \fB\-\-variable\fR' "${M_SCRIPT}"; then
    result "vuurmuur_script(8) keeps -V for --variable" 0
else
    result "vuurmuur_script(8) keeps -V for --variable" 1
fi

# 50: --configfile is documented and now actually accepted.
if grep -Fq -- '{"configfile", required_argument, NULL, '\''c'\''}' \
        "${TOP}/vuurmuur_script/vuurmuur_script.c"; then
    result "vuurmuur_script accepts the documented --configfile option" 0
else
    result "vuurmuur_script accepts the documented --configfile option" 1
fi
if grep -Fq -- '\-\-configfile' "${M_SCRIPT}" &&
        grep -Fq -- '\-\-configfile' "${M_SCRIPT_RU}"; then
    result "both vuurmuur_script man pages document --configfile" 0
else
    result "both vuurmuur_script man pages document --configfile" 1
fi

# 51/52: the clear options state the tables and chains they really clear.
if ! grep -Fq "Remove the rules vuurmuur installed" "${M_VUURMUUR}" &&
        grep -Fq "raw tables" "${M_VUURMUUR}" &&
        grep -Fq "chains installed by other software" "${M_VUURMUUR}"; then
    result "vuurmuur(8) -C describes flushing third-party and built-in chains, including raw" 0
else
    result "vuurmuur(8) -C describes flushing third-party and built-in chains, including raw" 1
fi
if ! grep -Fq 'Flush \fIall\fR iptables' "${M_VUURMUUR}" &&
        grep -Fq "raw table and the IPv6 nat table are not touched" \
            "${M_VUURMUUR}"; then
    result "vuurmuur(8) -F names the touched tables and says raw is not touched" 0
else
    result "vuurmuur(8) -F names the touched tables and says raw is not touched" 1
fi
if ! grep -Fq "clear all iptables rules" "${TOP}/vuurmuur/vuurmuur.c" &&
        grep -Fq "raw is not" "${TOP}/vuurmuur/vuurmuur.c"; then
    result "vuurmuur --help no longer promises clear-all wipes raw or all rules" 0
else
    result "vuurmuur --help no longer promises clear-all wipes raw or all rules" 1
fi

# 53: SIGHUP on vuurmuur is not the log rotation hook.
if ! grep -Fq "hook the log rotation script uses" "${M_VUURMUUR}" &&
        grep -Fq "Log rotation scripts signal" "${M_VUURMUUR}"; then
    result "vuurmuur(8) does not call SIGHUP the log rotation hook" 0
else
    result "vuurmuur(8) does not call SIGHUP the log rotation hook" 1
fi

# 54: logging help describes NFLOG/NFGRP/LOGDIR, not syslog.
if ! grep -aqi -E 'syslog|/var/log/messages|loglevel' \
        "${H_EN}" "${H_FR}" "${H_RU8}" "${H_RU}"; then
    result "help files no longer describe syslog or /var/log/messages" 0
else
    result "help files no longer describe syslog or /var/log/messages" 1
fi
help_tokens=0
for f in "${H_EN}" "${H_FR}" "${H_RU8}" "${H_RU}"; do
    for k in NFLOG NFGRP LOGDIR; do
        grep -aq -- "${k}" "${f}" || help_tokens=1
    done
done
result "help files mention NFLOG, NFGRP and LOGDIR" "${help_tokens}"

# 56: there is no configurable Scripts location field.
if ! grep -aq "Scripts" "${H_EN}" &&
        ! grep -aq "Scripts location" "${H_FR}" &&
        ! grep -aq "Месторасположение сценариев" "${H_RU8}"; then
    result "help files no longer advertise a Scripts location field" 0
else
    result "help files no longer advertise a Scripts location field" 1
fi

# 55: QUEUE action and obsolete 20M mark ranges are gone.
if ! grep -aqE '20\.000\.000|29\.999\.999|9\.999\.999' \
        "${H_EN}" "${H_FR}" "${H_RU8}" "${H_RU}"; then
    result "help files no longer contain the obsolete 20M mark ranges" 0
else
    result "help files no longer contain the obsolete 20M mark ranges" 1
fi
help_actions=0
for f in "${H_EN}" "${H_FR}" "${H_RU8}" "${H_RU}"; do
    grep -aq "NFQueue" "${f}" && grep -aq "NFLog" "${f}" || help_actions=1
done
if ! grep -Fq "QUEUE	send traffic" "${H_EN}"; then :; else
    help_actions=1
fi
result "help actions document NFQueue and NFLog and drop the removed QUEUE action" "${help_actions}"
if ! grep -Fq "Use > 20.000.000" "${TOP}/vuurmuur_conf/rules_form.c" &&
        grep -Fq "NFQueue" "${TOP}/vuurmuur_conf/rules_form.c" &&
        grep -Fq "NFLog" "${TOP}/vuurmuur_conf/rules_form.c"; then
    result "rules form status no longer instructs the old 20M QUEUE mark" 0
else
    result "rules form status no longer instructs the old 20M QUEUE mark" 1
fi

# 57: MODULES_WAIT_TIME is documented in tenths of a second.
if grep -Fq "modules_wait_time * 100000" "${TOP}/lib/iptcap.c" &&
        ! grep -Eq 'modules_wait_time \* 10000([^0]|$)' "${TOP}/lib/iptcap.c"; then
    result "module wait sleep uses 100000 microseconds per tenth" 0
else
    result "module wait sleep uses 100000 microseconds per tenth" 1
fi

# 58: every key in the sample is read by the parser and stale keys are gone.
parser_keys=$(awk '
    /vrmr_ask_configfile\(/ {
        if ($0 ~ /^int vrmr_ask_configfile/) next
        collecting = 1
        buf = ""
    }
    collecting {
        buf = buf " " $0
        if ($0 ~ /;[[:space:]]*$/) {
            if (match(buf, /"[A-Z0-9_]+"/))
                print substr(buf, RSTART + 1, RLENGTH - 2)
            collecting = 0
        }
    }' "${TOP}/lib/config.c" | sort -u)
sample_keys=$(sed -n 's/^\([A-Z0-9_][A-Z0-9_]*\)=.*/\1/p' \
    "${TOP}/config/config.conf.sample" | sort -u)
parser_n=$(printf '%s\n' "${parser_keys}" | grep -c . || true)
if [ "${parser_n}" -ge 30 ]; then
    result "config parser keys were extracted" 0
else
    result "config parser keys were extracted" 1
fi
missing_keys=$(printf '%s\n' "${sample_keys}" | while IFS= read -r k; do
    [ -n "$k" ] || continue
    printf '%s\n' "${parser_keys}" | grep -qx -- "$k" || printf '%s\n' "$k"
done)
if [ -z "${missing_keys}" ]; then
    result "every config.conf.sample key is read by the parser" 0
else
    result "every config.conf.sample key is read by the parser" 1
fi
if ! grep -qE 'LOG_TCP_OPTIONS|RULE_NFLOG' \
        "${TOP}/config/config.conf.sample" "${TOP}/lib/config.c" \
        "${TOP}/include/vuurmuur.h"; then
    result "stale LOG_TCP_OPTIONS and RULE_NFLOG are gone from config and headers" 0
else
    result "stale LOG_TCP_OPTIONS and RULE_NFLOG are gone from config and headers" 1
fi

# 115: the Burst status describes a burst bucket, not a per-second rate.
if ! grep -Fq "Maximum new connections per second" \
        "${TOP}/vuurmuur_conf/rules_form.c" &&
        grep -Fq "Maximum initial burst of new " \
            "${TOP}/vuurmuur_conf/rules_form.c" &&
        grep -Fq "connections before Rule Limit applies (1-9999)." \
            "${TOP}/vuurmuur_conf/rules_form.c"; then
    result "the burst status describes the burst bucket and its 1-9999 range" 0
else
    result "the burst status describes the burst bucket and its 1-9999 range" 1
fi

# 269: the wizard root gate is documented as a user id, not a group id.
if grep -Fq "a user id of 0" "${TOP}/man/en/vuurmuur_conf.8" &&
        ! grep -Fq "group id of 0" "${TOP}/man/en/vuurmuur_conf.8"; then
    result "vuurmuur_conf(8) documents the wizard root gate as user id 0" 0
else
    result "vuurmuur_conf(8) documents the wizard root gate as user id 0" 1
fi

# 289: --list-paths no longer reports the obsolete PLUGINDIR field.
if ! grep -Fq "PLUGINDIR" "${M_SCRIPT}" &&
        ! grep -Fq "PLUGINDIR" "${M_SCRIPT_RU}" &&
        ! grep -Fq "leftover from before the backends" "${M_SCRIPT}"; then
    result "vuurmuur_script man pages no longer document a PLUGINDIR leftover" 0
else
    result "vuurmuur_script man pages no longer document a PLUGINDIR leftover" 1
fi


# 60: VUURMUUR_SYSCONFDIR relocates the plugin config, not the textdir tree.
env_object=0
for f in "${M_VUURMUUR}" "${M_CONF}" "${M_LOG}" "${M_SCRIPT}"; do
    grep -Fq "object tree moves with it" "$f" && env_object=1
    grep -Fq "LOCATION" "$f" || env_object=1
done
result "VUURMUUR_SYSCONFDIR man pages name LOCATION as the textdir root" "${env_object}"

# 61: --list requires an object type option.
if ! grep -Fq "Without an object option" "${M_SCRIPT}" &&
        grep -Fq "type option not set" \
            "${TOP}/vuurmuur_script/vuurmuur_script.c"; then
    result "vuurmuur_script(8) --list requires an object type" 0
else
    result "vuurmuur_script(8) --list requires an object type" 1
fi

# 62: the init scripts start the daemon with -D, not -b.
init_d=0
for f in scripts/vuurmuur-initd.sh scripts/rc.vuurmuur \
        debian/vuurmuur.init scripts/vuurmuur-initd.sh.suse; do
    grep -Fq -- "-D" "${TOP}/${f}" || init_d=1
done
if [ "${init_d}" -eq 0 ] &&
        ! grep -Fq "and the init scripts use for a single" "${M_VUURMUUR}"; then
    result "vuurmuur(8) says init scripts use -D and -b only emits a script" 0
else
    result "vuurmuur(8) says init scripts use -D and -b only emits a script" 1
fi

# 63: audit.log, config summary, --rule-numbers, RU synopsis, LC_MESSAGES.
logs_ok=0
grep -Fq "audit.log" "${M_VUURMUUR}" || logs_ok=1
grep -Fq "audit.log" "${M_LOG}" || logs_ok=1
grep -Fq "connections.log" "${H_EN}" || logs_ok=1
grep -Fq "connnew.log" "${H_EN}" || logs_ok=1
result "man pages list audit.log and GUI help lists connection logs" "${logs_ok}"

conf_summary=0
for k in ADVANCED_MODE MAINMENU_STATUS NEWRULE_LOG NEWRULE_LOGLIMIT \
        LOGVIEW_BUFSIZE BACKGROUND; do
    grep -Fq "${k}" "${M_CONF}" || conf_summary=1
done
grep -Fq "which log files to show" "${M_CONF}" && conf_summary=1
grep -Fq "iptraf" "${M_CONF}" && conf_summary=1
result "vuurmuur_conf(8) lists the real vuurmuur_conf.conf keys" "${conf_summary}"

if ! grep -Fq "and a rule delete need" "${M_SCRIPT}" &&
        grep -Fq "matches the exact rule text" "${M_SCRIPT}"; then
    result "vuurmuur_script(8) no longer claims --unblock or delete need rule numbers" 0
else
    result "vuurmuur_script(8) no longer claims --unblock or delete need rule numbers" 1
fi

if grep -Fq '[\-bCdDfFhKklnVtv]' "${M_VUURMUUR}" &&
        grep -Fq '[\-bCdDfFhKklnVtv]' "${M_VUURMUUR_RU}" &&
        ! grep -Fq '[\-bCcDfFhKklnVtv]' "${M_VUURMUUR_RU}"; then
    result "Russian vuurmuur(8) synopsis matches the English option letters" 0
else
    result "Russian vuurmuur(8) synopsis matches the English option letters" 1
fi

if grep -Fq "LC_MESSAGES" "${M_CONF}" &&
        grep -Fq "gettext" "${M_CONF}"; then
    result "vuurmuur_conf(8) documents LC_MESSAGES for help language selection" 0
else
    result "vuurmuur_conf(8) documents LC_MESSAGES for help language selection" 1
fi

# 84: the sample documents every key the parser reads.
undocumented_keys=$(printf '%s\n' "${parser_keys}" | while IFS= read -r k; do
    [ -n "$k" ] || continue
    printf '%s\n' "${sample_keys}" | grep -qx -- "$k" || printf '%s\n' "$k"
done)
if [ -z "${undocumented_keys}" ]; then
    result "every parser key is present in config.conf.sample" 0
else
    result "every parser key is present in config.conf.sample" 1
fi

# 85: Apply Changes is a shared-memory handshake, not a signal.
apply_ok=0
grep -Fq "This will send a" "${H_EN}" && apply_ok=1
grep -Fq "shared memory" "${H_EN}" || apply_ok=1
grep -Fq "60 seconds" "${H_EN}" || apply_ok=1
grep -Fq "enverra un signal" "${H_FR8}" && apply_ok=1
grep -Fq "mémoire partagée" "${H_FR8}" || apply_ok=1
grep -Fq "сигнал обновления" "${H_RU8}" && apply_ok=1
grep -Fq "разделяемую память" "${H_RU8}" || apply_ok=1
result "GUI help describes Apply Changes as a shared-memory handshake" "${apply_ok}"

# 86: every help file documents the Rules Backend field.
plugins_ok=0
for f in "${H_EN}" "${H_FR8}" "${H_RU8}"; do
    grep -Fq "RULES_BACKEND" "$f" || plugins_ok=1
done
result "Plugins help documents the RULES_BACKEND field in every help file" "${plugins_ok}"

# 111: connection killing uses libnetfilter_conntrack, not the conntrack CLI.
conntrack_ok=0
for f in "${H_EN}" "${H_FR8}" "${H_RU8}"; do
    grep -Fq "requires the 'conntrack' tool" "$f" && conntrack_ok=1
    grep -Fq "2.6.14" "$f" && conntrack_ok=1
    grep -Fq "libnetfilter_conntrack" "$f" || conntrack_ok=1
done
grep -Fq "check if the conntrack tool is set" \
    "${TOP}/vuurmuur_conf/statevent.c" && conntrack_ok=1
result "help describes libnetfilter_conntrack instead of the conntrack CLI tool" "${conntrack_ok}"

# 276: Connections help keys and the Class-E CIDR example.
connkeys_ok=0
for f in "${H_EN}" "${H_FR8}" "${H_RU8}"; do
    grep -Fq "m/M/k" "$f" || connkeys_ok=1
    if ! grep -Fq "p/space" "$f" && ! grep -Fq "p/Espace" "$f" &&
            ! grep -Fq "p/Пробел" "$f"; then
        connkeys_ok=1
    fi
    if ! grep -Fq "q/Q/ESC" "$f" && ! grep -Fq "q/Q/Échap" "$f"; then
        connkeys_ok=1
    fi
done
result "Connections help documents the pause, manage-alias and quit keys" "${connkeys_ok}"

classe_ok=0
for f in "${H_EN}" "${H_FR8}" "${H_RU8}"; do
    grep -Fq "240.0.0.0/4" "$f" || classe_ok=1
done
grep -A3 'strcasecmp(source, "class-e")' "${TOP}/lib/info.c" |
    grep -Fq '"240.0.0.0"' || classe_ok=1
result "Class-E uses 240.0.0.0/4 in help and in the danger source" "${classe_ok}"

# 404: translated Config General help explains permissions, not an old method.
oldmethod_ok=0
for f in "${H_FR8}" "${H_RU8}"; do
    grep -Fq "vieille méthode" "$f" && oldmethod_ok=1
    grep -Fq "старый метод" "$f" && oldmethod_ok=1
    grep -Fq "chmod(1)" "$f" || oldmethod_ok=1
done
result "translated Config General help drops the old-method text and explains permissions" "${oldmethod_ok}"

# 405: the removed markiptstate option is gone from every help file.
obsolete_ok=0
for f in "${H_EN}" "${H_FR8}" "${H_RU8}"; do
    grep -Eqi "Snort_inline|IptState|markiptstate" "$f" && obsolete_ok=1
done
result "help files no longer document the removed markiptstate option" "${obsolete_ok}"

# 407: Russian from-zone and to-zone warnings are distinct.
ru_from=$(awk '/^msgid "no from zone, please select one first\."$/ {
        getline; print; exit }' "${TOP}/po/ru.po")
ru_to=$(awk '/^msgid "no .to. zone, please select one first\."$/ {
        getline; print; exit }' "${TOP}/po/ru.po")
if [ -n "${ru_from}" ] && [ -n "${ru_to}" ] &&
        [ "${ru_from}" != "${ru_to}" ]; then
    result "Russian catalog distinguishes the from-zone and to-zone warnings" 0
else
    result "Russian catalog distinguishes the from-zone and to-zone warnings" 1
fi

# 408: French "details" is not translated as "delete failed".
fr_details=$(awk '/^msgid "details"$/ { getline; print; exit }' \
    "${TOP}/po/fr.po")
fr_delete=$(awk '/^msgid "delete failed"$/ { getline; print; exit }' \
    "${TOP}/po/fr.po")
if [ -n "${fr_details}" ] && [ -n "${fr_delete}" ] &&
        [ "${fr_details}" != "${fr_delete}" ] &&
        ! printf '%s\n' "${fr_details}" | grep -Fq "supprimer"; then
    result "French catalog translates details separately from delete failed" 0
else
    result "French catalog translates details separately from delete failed" 1
fi

# The Latin-1/KOI8-R help copies and the UTF-8 copies must stay in sync.
# Skip the comparison when the host's iconv lacks one of the legacy charsets.
if ! printf 'x' | iconv -f iso-8859-1 -t utf-8 >/dev/null 2>&1 ||
        ! printf 'x' | iconv -f koi8-r -t utf-8 >/dev/null 2>&1; then
    n=$((n + 1))
    echo "ok ${n} - legacy-encoded and UTF-8 help files carry the same text # SKIP iconv lacks legacy charset"
else
    sync_ok=0
    iconv -f iso-8859-1 -t utf-8 "${H_FR}" | cmp -s - "${H_FR8}" || sync_ok=1
    iconv -f koi8-r -t utf-8 "${H_RU}" | cmp -s - "${H_RU8}" || sync_ok=1
    result "legacy-encoded and UTF-8 help files carry the same text" "${sync_ok}"
fi

writer_keys=$(awk '
    /^int vrmr_write_configfile/ { f = 1; next }
    f && /^}/ { f = 0 }
    f && /fprintf\(fp, "/ {
        if (match($0, /"[A-Z0-9_]+=/))
            print substr($0, RSTART + 1, RLENGTH - 2)
    }' "${TOP}/lib/config.c" | sort -u)
if [ "${writer_keys}" = "${sample_keys}" ]; then
    result "vrmr_write_configfile() writes exactly the keys of config.conf.sample" 0
else
    result "vrmr_write_configfile() writes exactly the keys of config.conf.sample" 1
fi

if [ "${n}" -ne 41 ]; then
    echo "# internal error: ran ${n} checks, plan said 41" >&2
    exit 1
fi
if [ "${fails}" -gt 0 ]; then
    echo "# failed ${fails} of ${n}" >&2
    exit 1
fi
exit 0
