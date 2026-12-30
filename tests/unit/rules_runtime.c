/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,       *
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of        *
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         *
 *   GNU General Public License for more details.                          *
 *                                                                         *
 *   You should have received a copy of the GNU General Public License     *
 *   along with this program; if not, write to the                         *
 *   Free Software Foundation, Inc.,                                       *
 *   59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.             *
 ***************************************************************************/

/* Runtime properties of rule generation that a single restore-file golden does
 * not pin: load_ruleset() validates both address families before changing
 * kernel state, the legacy bash output preserves operator/user chains, and a
 * capability set without the CONNMARK target falls back to plain state rules
 * instead of emitting mark-guarded accepts that can never match. */

#include "config.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <limits.h>
#include <unistd.h>

#include "vuurmuur.h"
#include "main.h"

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/sandbox.h"
#include "../lib/vrmr_exec_priv.h"

static void t_ok(int cond, const char *fmt, ...)
{
    char msg[512];
    va_list args;

    va_start(args, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    tap_ok(cond, msg);
}

static int warning_calls;
static char warning_last[512];

static int capture_warning(const char *head, char *fmt, ...)
        ATTR_FMT_PRINTF(2, 3);
static int capture_warning(const char *head, char *fmt, ...)
{
    va_list ap;

    warning_calls++;
    va_start(ap, fmt);
    (void)vsnprintf(warning_last, sizeof(warning_last), fmt, ap);
    va_end(ap);
    (void)fprintf(stderr, "# lib %s: %s\n",
            head == NULL ? "Warning" : head, warning_last);
    return 0;
}

static const char *cases_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/cases", src != NULL ? src : ".");

    return buf;
}

static struct vrmr_ctx vctx;

static int setup_case(const char *name)
{
    char root[PATH_MAX];
    int result;

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), name) != 0) {
        t_ok(0, "%s: sandbox setup failed", name);
        return -1;
    }
    if (vrmr_test_setup_ctx(&vctx, "unit") != 0) {
        t_ok(0, "%s: context setup failed", name);
        return -1;
    }

    result = vrmr_init_config(&vctx.conf);
    if (result < VRMR_CNF_OK) {
        t_ok(0, "%s: config result %d", name, result);
        return -1;
    }

    (void)strlcpy(version_string, VUURMUUR_VERSION, sizeof(version_string));
    vctx.conf.vrmr_check_iptcaps = FALSE;

    if (vrmr_backends_load(&vctx.conf, &vctx) < 0 ||
            vrmr_services_load(&vctx, &vctx.services, &vctx.reg) < 0 ||
            vrmr_interfaces_load(&vctx, &vctx.interfaces) < 0 ||
            vrmr_zones_load(&vctx, &vctx.zones, &vctx.interfaces, &vctx.reg) <
                    0) {
        t_ok(0, "%s: object load failed", name);
        return -1;
    }

    (void)vrmr_blocklist_init_list(&vctx, &vctx.conf, &vctx.zones,
            &vctx.blocklist, /*load_ips*/ FALSE, /*no_refcnt*/ FALSE);
    if (vrmr_rules_init_list(&vctx, &vctx.conf, &vctx.rules, &vctx.reg) < 0) {
        t_ok(0, "%s: rules load failed", name);
        return -1;
    }

    return 0;
}

static void teardown_case(void)
{
    (void)vrmr_backends_unload(&vctx.conf, &vctx);
    (void)vrmr_list_cleanup(&vctx.blocklist.list);
    vrmr_rules_cleanup_list(&vctx.rules);
    vrmr_destroy_zonedatalist(&vctx.zones);
    vrmr_destroy_interfaceslist(&vctx.interfaces);
    vrmr_destroy_serviceslist(&vctx.services);
    vrmr_test_teardown_ctx(&vctx);
    vrmr_test_sandbox_teardown();
}

static int append_rule(const char *text)
{
    struct vrmr_rule *rule = NULL;
    char line[VRMR_MAX_RULE_LENGTH + 2] = "";

    if (strlcpy(line, text, sizeof(line)) >= sizeof(line))
        return -1;

    if ((rule = vrmr_rule_malloc()) == NULL)
        return -1;

    if (vrmr_rules_parse_line(line, rule, &vctx.reg) < 0) {
        free(rule);
        return -1;
    }

    if (vrmr_list_append(&vctx.rules.list, rule) == NULL) {
        vrmr_rules_free_options(rule->opt);
        free(rule);
        return -1;
    }

    return 0;
}

/* Redirect stdout around calls that emit the bash script comments. */
static int quiet_stdout_begin(FILE **tmp, int *saved)
{
    (void)fflush(stdout);
    *tmp = tmpfile();
    if (*tmp == NULL)
        return -1;
    *saved = dup(STDOUT_FILENO);
    if (*saved < 0 || dup2(fileno(*tmp), STDOUT_FILENO) < 0) {
        if (*saved >= 0)
            (void)close(*saved);
        (void)fclose(*tmp);
        return -1;
    }
    return 0;
}

static void quiet_stdout_end(FILE *tmp, int saved)
{
    (void)fflush(stdout);
    (void)dup2(saved, STDOUT_FILENO);
    (void)close(saved);
    (void)fclose(tmp);
}

static int render_artifact(char *buf, size_t size)
{
    int len = vrmr_test_render(buf, size);

    return len > 0 ? len : -1;
}

#define MAX_CMDS 512
#define CMD_LEN 1024
static char recorded[MAX_CMDS][CMD_LEN];
static int n_recorded;
static const char *fail_pipe_substr;
static const char *fail_read_substr;

static void record_cmd(const char *prefix, const char *command)
{
    if (n_recorded >= MAX_CMDS)
        return;
    (void)snprintf(recorded[n_recorded], CMD_LEN, "%s%s", prefix, command);
    n_recorded++;
}

static int runtime_pipe(struct vrmr_config *cnf ATTR_UNUSED,
        const char *command, char ignore ATTR_UNUSED)
{
    record_cmd("pipe: ", command);
    if (fail_pipe_substr != NULL &&
            strstr(command, fail_pipe_substr) != NULL)
        return -1;
    return 0;
}

static int runtime_exec(struct vrmr_config *cnf ATTR_UNUSED,
        const char *path ATTR_UNUSED, const char *argv[],
        char *output[] ATTR_UNUSED)
{
    char line[CMD_LEN] = "";

    for (int i = 1; argv != NULL && argv[i] != NULL; i++) {
        size_t n = strlen(line);

        (void)snprintf(line + n, sizeof(line) - n, " %s", argv[i]);
    }
    record_cmd("exec: ", line);
    return 0;
}

static int runtime_read(struct vrmr_config *cnf ATTR_UNUSED,
        const char *command, char *buf, size_t size)
{
    record_cmd("read: ", command);
    if (fail_read_substr != NULL &&
            strstr(command, fail_read_substr) != NULL)
        return -1;
    if (size > 0)
        buf[0] = '\0';
    return 0;
}

static const struct vrmr_exec_ops runtime_ops = {
        .pipe = runtime_pipe,
        .exec = runtime_exec,
        .read = runtime_read,
};

static void record_reset(const char *fail_substr)
{
    n_recorded = 0;
    fail_pipe_substr = fail_substr;
    fail_read_substr = NULL;
}

static int recorded_has(const char *needle)
{
    for (int i = 0; i < n_recorded; i++) {
        if (strstr(recorded[i], needle) != NULL)
            return 1;
    }
    return 0;
}

static int first_cmd(const char *needle, int skip_test)
{
    for (int i = 0; i < n_recorded; i++) {
        if (strstr(recorded[i], needle) == NULL)
            continue;
        if (skip_test && strstr(recorded[i], "--test") != NULL)
            continue;
        if (!skip_test && strstr(recorded[i], "--test") == NULL)
            continue;
        return i;
    }
    return -1;
}

static int first_state_command(void)
{
    for (int i = 0; i < n_recorded; i++) {
        if (strstr(recorded[i], "--test") != NULL)
            continue;
        if (strstr(recorded[i], "/bin/bash ") != NULL ||
                strstr(recorded[i], "/sbin/iptables-restore ") != NULL ||
                strstr(recorded[i], "/sbin/ip6tables-restore ") != NULL)
            return i;
    }
    return -1;
}

static void test_load_ruleset_atomic(void)
{
    int r;

    /* success: both families are validated before any restore or shaping */
    if (setup_case("simple") != 0)
        return;
    (void)analyze_all_rules(&vctx, &vctx.rules);
    vrmr_test_effects_reset();
    record_reset(NULL);
    vrmr_set_exec_ops(&runtime_ops);
    r = load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);
    t_ok(r == 0, "load_ruleset succeeds on the simple fixture");

    {
        int v4_test = first_cmd("/sbin/iptables-restore", 0);
#ifdef IPV6_ENABLED
        int v6_test = first_cmd("/sbin/ip6tables-restore", 0);
#endif
        int state = first_state_command();
        int shape = first_cmd("/bin/bash ", 1);
        int v4_apply = first_cmd("/sbin/iptables-restore", 1);
#ifdef IPV6_ENABLED
        int v6_apply = first_cmd("/sbin/ip6tables-restore", 1);

        t_ok(v4_test >= 0 && v6_test >= 0,
                "both restore files are passed to --test before applying");
        t_ok(state >= 0 && v4_test >= 0 && v6_test >= 0 && state > v4_test &&
                        state > v6_test,
                "both family checks precede the first state-changing command");
        t_ok(shape >= 0 && v4_apply >= 0 && v6_apply >= 0 &&
                        shape > v4_apply && shape > v6_apply,
                "shape script runs only after both restores applied");
#else
        t_ok(v4_test >= 0,
                "the IPv4 restore file is passed to --test before applying");
        t_ok(state >= 0 && v4_test >= 0 && state > v4_test,
                "the IPv4 check precedes the first state-changing command");
        t_ok(shape >= 0 && v4_apply >= 0 && shape > v4_apply,
                "shape script runs only after the IPv4 restore applied");
#endif
    }
    teardown_case();

#ifdef IPV6_ENABLED
    /* failing IPv6 validation leaves IPv4 and shaping untouched */
    if (setup_case("simple") != 0)
        return;
    (void)analyze_all_rules(&vctx, &vctx.rules);
    vrmr_test_effects_reset();
    record_reset("/sbin/ip6tables-restore");
    vrmr_set_exec_ops(&runtime_ops);
    r = load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);
    t_ok(r == -1, "load_ruleset reports an IPv6 validation failure");
    t_ok(first_state_command() < 0,
            "IPv6 failure applies neither IPv4 nor the shape script");
    teardown_case();
#endif

    /* failing IPv4 validation leaves IPv6 and shaping untouched */
    if (setup_case("simple") != 0)
        return;
    (void)analyze_all_rules(&vctx, &vctx.rules);
    vrmr_test_effects_reset();
    record_reset("/sbin/iptables-restore");
    vrmr_set_exec_ops(&runtime_ops);
    r = load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);
    t_ok(r == -1, "load_ruleset reports an IPv4 validation failure");
    t_ok(first_state_command() < 0,
            "IPv4 failure applies neither IPv6 nor the shape script");
    teardown_case();
}

static void set_caps_all_true(void);

/* Finding 329: with capability checking on, a missing optional table must not
 * abort chain collection; the ruleset generator skips that table. A failed
 * read of a present table (and of the required filter table) still fails. */
static void test_missing_optional_table_chains(void)
{
    int ar, lr;

    /* nat is absent on IPv4 and raw is absent on IPv6: neither may be listed */
    if (setup_case("simple") != 0)
        return;
    ar = analyze_all_rules(&vctx, &vctx.rules);
    set_caps_all_true();
    vctx.iptcaps.table_nat = FALSE;
    vctx.iptcaps.table_ip6_raw = FALSE;
    vrmr_test_effects_reset();
    record_reset(NULL);
    fail_read_substr = " -t nat -nL";
    vrmr_set_exec_ops(&runtime_ops);
    lr = load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);
    t_ok(ar == 0 && lr == 0,
            "missing optional table: ruleset generation succeeds (%d)", lr);
    t_ok(!recorded_has("ip6tables -t raw -nL"),
            "missing optional table: disabled IPv6 raw table is not listed");
    t_ok(!recorded_has("iptables -t nat -nL"),
            "missing optional table: disabled IPv4 nat table is not listed");
    teardown_case();

    /* a present nat table whose listing fails is still an error */
    if (setup_case("simple") != 0)
        return;
    ar = analyze_all_rules(&vctx, &vctx.rules);
    set_caps_all_true();
    vctx.iptcaps.table_nat = TRUE;
    vrmr_test_effects_reset();
    record_reset(NULL);
    fail_read_substr = " -t nat -nL";
    vrmr_set_exec_ops(&runtime_ops);
    lr = load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);
    t_ok(ar == 0 && lr == -1,
            "present optional table: listing failure still fails (%d)", lr);
    teardown_case();

    /* the filter table stays required even when caps name it present */
    if (setup_case("simple") != 0)
        return;
    ar = analyze_all_rules(&vctx, &vctx.rules);
    set_caps_all_true();
    vrmr_test_effects_reset();
    record_reset(NULL);
    fail_read_substr = " -t filter -nL";
    vrmr_set_exec_ops(&runtime_ops);
    lr = load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);
    t_ok(ar == 0 && lr == -1,
            "filter table: listing failure fails the load (%d)", lr);
    teardown_case();
}

static void test_bash_flush_preserves_chains(void)
{
    char *out = malloc(1024 * 1024);
    FILE *tmp = NULL;
    int saved = -1, len, bad_wide = 0, bad_prevrmr = 0, have_flush = 0;
    const char *p;

    if (out == NULL) {
        t_ok(0, "bash flush test out of memory");
        return;
    }
    if (setup_case("simple") != 0) {
        free(out);
        return;
    }

    vctx.conf.bash_out = TRUE;
    if (quiet_stdout_begin(&tmp, &saved) != 0) {
        t_ok(0, "bash flush test stdout capture failed");
        teardown_case();
        free(out);
        return;
    }
    vrmr_test_effects_reset();
    int ar = analyze_all_rules(&vctx, &vctx.rules);
    int cr = create_all_rules(&vctx, 1);
    quiet_stdout_end(tmp, saved);
    t_ok(ar == 0 && cr == 0, "bash mode generation completes");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "bash mode commands render");

    for (p = out; len > 0 && p != NULL && *p != '\0';) {
        const char *nl = strchr(p, '\n');
        const char *f = strstr(p, "--flush");

        if (f != NULL && (nl == NULL || f < nl)) {
            const char *after = f + strlen("--flush");

            have_flush = 1;
            if (after >= (nl != NULL ? nl : p + strlen(p)) ||
                    *after != ' ' || after[1] == '\0' || after[1] == '\n')
                bad_wide = 1;
            if (strstr(p, "--flush PRE-VRMR-") != NULL &&
                    (nl == NULL ||
                            strstr(p, "--flush PRE-VRMR-") < nl))
                bad_prevrmr = 1;
        }
        if (nl == NULL)
            break;
        p = nl + 1;
    }

    t_ok(have_flush, "bash output emits chain flush commands");
    t_ok(!bad_wide, "bash output flushes no table as a whole");
    t_ok(!bad_prevrmr, "bash output does not flush operator PRE-VRMR chains");

    teardown_case();
    free(out);
}

static void set_caps_all_true(void)
{
    memset(&vctx.iptcaps, 1, sizeof(vctx.iptcaps));
    vctx.conf.vrmr_check_iptcaps = TRUE;
}

static void test_connmark_without_target(void)
{
    char *out = malloc(1024 * 1024);
    FILE *tmp = NULL;
    int saved = -1, len;
    int ar, lr;

    if (out == NULL) {
        t_ok(0, "connmark test out of memory");
        return;
    }

    /* match says yes, but no mangle table / CONNMARK target to set mark 1 */
    if (setup_case("simple") != 0) {
        free(out);
        return;
    }
    set_caps_all_true();
    vctx.iptcaps.table_mangle = FALSE;
    vctx.iptcaps.table_ip6_mangle = FALSE;
    vctx.iptcaps.target_connmark = FALSE;
    vctx.iptcaps.target_ip6_connmark = FALSE;
    vctx.iptcaps.match_connmark = TRUE;
    vctx.iptcaps.match_ip6_connmark = TRUE;

    if (quiet_stdout_begin(&tmp, &saved) != 0) {
        t_ok(0, "connmark test stdout capture failed");
        teardown_case();
        free(out);
        return;
    }
    vrmr_test_effects_reset();
    ar = analyze_all_rules(&vctx, &vctx.rules);
    lr = load_ruleset(&vctx);
    quiet_stdout_end(tmp, saved);
    t_ok(ar == 0 && lr == 0, "mismatched capability set generates a ruleset");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "mismatched capability ruleset renders");
    t_ok(strstr(out, "-m connmark --mark 1") == NULL,
            "no mark-1 guard without a CONNMARK setter");
    t_ok(strstr(out, "CONNMARK --set-mark") == NULL,
            "no CONNMARK target is emitted when the mangle table is absent");
    t_ok(strstr(out, "-j NEWACCEPT") != NULL,
            "accepted traffic still reaches the NEWACCEPT chain");
    teardown_case();

    /* positive control: with all capabilities the mark scheme stays in use */
    if (setup_case("simple") != 0) {
        free(out);
        return;
    }
    set_caps_all_true();
    if (quiet_stdout_begin(&tmp, &saved) != 0) {
        t_ok(0, "connmark control stdout capture failed");
        teardown_case();
        free(out);
        return;
    }
    vrmr_test_effects_reset();
    ar = analyze_all_rules(&vctx, &vctx.rules);
    lr = load_ruleset(&vctx);
    quiet_stdout_end(tmp, saved);
    t_ok(ar == 0 && lr == 0, "full capability set generates a ruleset");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "full capability ruleset renders");
    t_ok(strstr(out, "-m connmark --mark 1") != NULL &&
                    strstr(out, "CONNMARK --set-mark 1") != NULL,
            "full capabilities keep the connmark state rules and setters");
    teardown_case();

    free(out);
}

/* Finding 07: IPV6ADDRESS="dynamic" is not a supported IPv6 address; it
 * must not set the shared dynamic flag, keep the literal, or derive /128. */
static void test_ipv6_dynamic_rejected(void)
{
    struct vrmr_interface *lan = NULL, *dmz = NULL;

    if (setup_case("ipv6dyn") != 0)
        return;

    lan = vrmr_search_interface(&vctx.interfaces, "lan");
    t_ok(lan != NULL, "ipv6 dynamic: lan interface loaded");
    if (lan != NULL) {
        t_ok(lan->dynamic == FALSE,
                "ipv6 dynamic: v6 does not set the shared dynamic flag");
        t_ok(strcmp(lan->ipv4.ipaddress, "10.0.0.1") == 0,
                "ipv6 dynamic: static IPv4 address is kept");
        t_ok(lan->ipv6.ip6[0] == '\0' && lan->ipv6.cidr6 == -1,
                "ipv6 dynamic: literal is cleared and cidr6 stays -1");
        t_ok(lan->active == FALSE,
                "ipv6 dynamic: interface is explicitly deactivated");
    }

    dmz = vrmr_search_interface(&vctx.interfaces, "dmz");
    t_ok(dmz != NULL, "ipv6 dynamic: dmz interface loaded");
    if (dmz != NULL) {
        t_ok(dmz->ipv6.ip6[0] == '\0' && dmz->ipv6.cidr6 == -1,
                "ipv6 dynamic: dynamic v4 interface clears the v6 literal");
        t_ok(dmz->active == FALSE,
                "ipv6 dynamic: dynamic v4/v6 interface is deactivated");
    }

    teardown_case();
}

/* Finding 134: a type-only ICMP service emits --icmp-type 3 (all codes)
 * while an explicit code 0 stays --icmp-type 3/0. */
static void test_icmp_type_only_generation(void)
{
    char *out = malloc(1024 * 1024);
    FILE *tmp = NULL;
    int saved = -1, len, ar, lr;

    if (out == NULL) {
        t_ok(0, "icmp type-only test out of memory");
        return;
    }
    if (setup_case("empty") != 0) {
        free(out);
        return;
    }

    if (append_rule("accept service icmp3 from lan to dmz\n") < 0 ||
            append_rule("accept service icmp3code0 from lan to dmz\n") < 0) {
        t_ok(0, "icmp type-only rules parse");
        teardown_case();
        free(out);
        return;
    }

    if (quiet_stdout_begin(&tmp, &saved) != 0) {
        t_ok(0, "icmp type-only stdout capture failed");
        teardown_case();
        free(out);
        return;
    }
    vrmr_test_effects_reset();
    ar = analyze_all_rules(&vctx, &vctx.rules);
    lr = load_ruleset(&vctx);
    quiet_stdout_end(tmp, saved);
    t_ok(ar == 0 && lr == 0, "icmp type-only ruleset generates");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "icmp type-only ruleset renders");
    t_ok(strstr(out, "--icmp-type 3 ") != NULL,
            "icmp type-only service emits --icmp-type 3");
    t_ok(strstr(out, "--icmp-type 3/0") != NULL,
            "explicit ICMP code 0 keeps --icmp-type 3/0");

    teardown_case();
    free(out);
}

/* Finding 09: on a state-only capability profile the NFQUEUE/NFLOG chain
 * builders must not be skipped just because match_conntrack is absent. */
static void test_nfqueue_nflog_state_only_caps(void)
{
    char *out = malloc(1024 * 1024);
    FILE *tmp = NULL;
    int saved = -1, len, ar, lr;

    if (out == NULL) {
        t_ok(0, "nfqueue state-only test out of memory");
        return;
    }
    if (setup_case("nflogaction") != 0) {
        free(out);
        return;
    }
    if (append_rule("nfqueue service http from lan to dmz\n") < 0) {
        t_ok(0, "nfqueue state-only rule parses");
        teardown_case();
        free(out);
        return;
    }

    set_caps_all_true();
    vctx.iptcaps.match_conntrack = FALSE;
    vctx.iptcaps.match_ip6_conntrack = FALSE;
    vctx.iptcaps.match_state = TRUE;
    vctx.iptcaps.match_ip6_state = TRUE;

    if (quiet_stdout_begin(&tmp, &saved) != 0) {
        t_ok(0, "nfqueue state-only stdout capture failed");
        teardown_case();
        free(out);
        return;
    }
    vrmr_test_effects_reset();
    ar = analyze_all_rules(&vctx, &vctx.rules);
    lr = load_ruleset(&vctx);
    quiet_stdout_end(tmp, saved);
    t_ok(ar == 0 && lr == 0, "state-only capability ruleset generates");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "state-only capability ruleset renders");
    t_ok(strstr(out, "-m conntrack") == NULL,
            "state-only profile emits no conntrack match");
    t_ok(strstr(out,
                  "-m state --state NEW,RELATED -j NFQUEUE --queue-num 0") !=
                    NULL,
            "state-only profile emits the NFQUEUE dispatch rule");
    t_ok(strstr(out,
                  "-m state --state ESTABLISHED -j NFQUEUE --queue-num 0") !=
                    NULL,
            "state-only profile emits the ESTRELNFQUEUE rule");
    t_ok(strstr(out,
                  "-m state --state NEW,RELATED -j NFLOG --nflog-group 0") !=
                    NULL,
            "state-only profile emits the NFLOG dispatch rule");
    t_ok(strstr(out,
                  "-m state --state ESTABLISHED -j NFLOG --nflog-group 0") !=
                    NULL,
            "state-only profile emits the ESTRELNFLOG rule");

    teardown_case();
    free(out);
}


/* REDIRECT supports TCP, UDP, DCCP and SCTP services. */
static void test_redirect_dccp_sctp_generation(void)
{
    char *out = malloc(1024 * 1024);
    FILE *tmp = NULL;
    int saved = -1, len, ar, lr;
    const char *p;
    int redirects = 0;

    if (out == NULL) {
        t_ok(0, "redirect protocol test out of memory");
        return;
    }
    if (setup_case("portfw_any") != 0) {
        free(out);
        return;
    }
    if (append_rule("redirect service dccp80 from lan to firewall "
                "options redirectport=8080\n") < 0 ||
            append_rule("redirect service sctp80 from lan to firewall "
                "options redirectport=8080\n") < 0) {
        t_ok(0, "DCCP/SCTP redirect rules parse");
        teardown_case();
        free(out);
        return;
    }
    set_caps_all_true();

    if (quiet_stdout_begin(&tmp, &saved) != 0) {
        t_ok(0, "redirect protocol stdout capture failed");
        teardown_case();
        free(out);
        return;
    }
    vrmr_test_effects_reset();
    ar = analyze_all_rules(&vctx, &vctx.rules);
    lr = load_ruleset(&vctx);
    quiet_stdout_end(tmp, saved);
    t_ok(ar == 0 && lr == 0, "DCCP/SCTP redirect ruleset generates");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "DCCP/SCTP redirect ruleset renders");
    t_ok(strstr(out, "-p dccp -m dccp") != NULL,
            "DCCP redirect rule emits the dccp protocol match");
    t_ok(strstr(out, "-p sctp -m sctp") != NULL,
            "SCTP redirect rule emits the sctp protocol match");
    for (p = out; (p = strstr(p, "-j REDIRECT --to-ports 8080")) != NULL;
            p += 1) {
        redirects++;
    }
    t_ok(redirects >= 2, "both DCCP and SCTP redirect rules are emitted");

    teardown_case();
    free(out);
}

/* Finding 147: an unknown interface bandwidth unit must be rejected at load
 * instead of silently converting to a 0kbit tc rate later. */
static void test_invalid_bw_unit(void)
{
    static const char *const what[] = {
        "BW_IN_UNIT",
        "BW_OUT_UNIT",
    };
    static const char *const bodies[] = {
        "ACTIVE=\"Yes\"\nIPADDRESS=\"10.0.0.1\"\n"
        "DEVICE=\"eth0\"\nVIRTUAL=\"No\"\nSHAPE=\"Yes\"\n"
        "BW_IN=\"100000\"\nBW_IN_UNIT=\"xyz\"\n"
        "BW_OUT=\"50000\"\nBW_OUT_UNIT=\"kbit\"\n"
        "RULE=\"\"\nCOMMENT=\"lan\"\n",
        "ACTIVE=\"Yes\"\nIPADDRESS=\"10.0.0.1\"\n"
        "DEVICE=\"eth0\"\nVIRTUAL=\"No\"\nSHAPE=\"Yes\"\n"
        "BW_IN=\"100000\"\nBW_IN_UNIT=\"kbit\"\n"
        "BW_OUT=\"50000\"\nBW_OUT_UNIT=\"xyz\"\n"
        "RULE=\"\"\nCOMMENT=\"lan\"\n",
    };
    char root[PATH_MAX];
    size_t i = 0;

    for (i = 0; i < sizeof(what) / sizeof(what[0]); i++) {
        char path[PATH_MAX];
        const char *sb = NULL;
        FILE *fp = NULL;
        int r = 0;

        if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)),
                    "simple") != 0) {
            t_ok(0, "bw unit: sandbox setup failed");
            continue;
        }
        sb = getenv("VUURMUUR_SYSCONFDIR");
        if (sb == NULL) {
            t_ok(0, "bw unit: sandbox root missing");
            vrmr_test_sandbox_teardown();
            continue;
        }
        (void)snprintf(path, sizeof(path), "%s/state/interfaces/lan.conf", sb);
        fp = fopen(path, "w");
        if (fp == NULL) {
            t_ok(0, "bw unit: cannot write lan.conf");
            vrmr_test_sandbox_teardown();
            continue;
        }
        (void)fputs(bodies[i], fp);
        (void)fclose(fp);
        (void)chmod(path, 0600);

        if (vrmr_test_setup_ctx(&vctx, "unit") != 0) {
            t_ok(0, "bw unit: context setup failed");
            vrmr_test_sandbox_teardown();
            continue;
        }
        if (vrmr_init_config(&vctx.conf) < VRMR_CNF_OK) {
            t_ok(0, "bw unit: config failed");
            vrmr_test_teardown_ctx(&vctx);
            vrmr_test_sandbox_teardown();
            continue;
        }
        (void)strlcpy(version_string, VUURMUUR_VERSION,
                sizeof(version_string));
        vctx.conf.vrmr_check_iptcaps = FALSE;

        if (vrmr_backends_load(&vctx.conf, &vctx) < 0 ||
                vrmr_services_load(&vctx, &vctx.services, &vctx.reg) < 0) {
            t_ok(0, "bw unit: backend or service load failed");
            (void)vrmr_backends_unload(&vctx.conf, &vctx);
            vrmr_test_teardown_ctx(&vctx);
            vrmr_test_sandbox_teardown();
            continue;
        }
        memset(&vctx.interfaces, 0, sizeof(vctx.interfaces));
        r = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        t_ok(r < 0, "invalid %s is rejected at interface load", what[i]);
        (void)vrmr_backends_unload(&vctx.conf, &vctx);
        vrmr_destroy_interfaceslist(&vctx.interfaces);
        vrmr_destroy_serviceslist(&vctx.services);
        vrmr_test_teardown_ctx(&vctx);
        vrmr_test_sandbox_teardown();
    }
}

static int line_has(const char *line, size_t len, const char *needle)
{
    size_t n = strlen(needle);
    size_t i;

    if (n == 0 || n > len)
        return 0;
    for (i = 0; i + n <= len; i++) {
        if (memcmp(line + i, needle, n) == 0)
            return 1;
    }
    return 0;
}

static const char *artifact_line_with(
        const char *text, const char *first, const char *second)
{
    const char *p = text;

    while (p != NULL && *p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = nl != NULL ? (size_t)(nl - p) : strlen(p);

        if (line_has(p, len, first) &&
                (second == NULL || line_has(p, len, second)))
            return p;
        if (nl == NULL)
            break;
        p = nl + 1;
    }
    return NULL;
}

static struct vrmr_interface *find_interface(const char *name)
{
    struct vrmr_list_node *node = NULL;

    for (node = vctx.interfaces.list.top; node != NULL; node = node->next) {
        struct vrmr_interface *iface = node->data;

        if (strcmp(iface->name, name) == 0)
            return iface;
    }
    return NULL;
}

static void test_bash_custom_chains_ipv6(void)
{
    char *out = malloc(1024 * 1024);
    FILE *tmp = NULL;
    int saved = -1, len, ar, cr;
    const char *v4_create = NULL, *v6_create = NULL, *v6_jump = NULL;

    if (out == NULL) {
        t_ok(0, "custom chain test out of memory");
        return;
    }
    if (setup_case("ipv6v4only") != 0) {
        free(out);
        return;
    }
    if (append_rule("chain service http from h6.home.lan to dmz "
                    "options chain=\"MYCHAIN\"\n") < 0) {
        t_ok(0, "custom chain rule could not be appended");
        teardown_case();
        free(out);
        return;
    }

    vctx.conf.bash_out = TRUE;
    if (quiet_stdout_begin(&tmp, &saved) != 0) {
        t_ok(0, "custom chain stdout capture failed");
        teardown_case();
        free(out);
        return;
    }
    vrmr_test_effects_reset();
    ar = analyze_all_rules(&vctx, &vctx.rules);
    cr = create_all_rules(&vctx, 1);
    quiet_stdout_end(tmp, saved);
    t_ok(ar == 0 && cr == 0, "bash mode custom chain generation completes");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "bash mode custom chain commands render");

    v4_create = artifact_line_with(out, "/sbin/iptables -N MYCHAIN", NULL);
#ifdef IPV6_ENABLED
    v6_create = artifact_line_with(out, "/sbin/ip6tables -N MYCHAIN", NULL);
    v6_jump = artifact_line_with(out, "/sbin/ip6tables", "-j MYCHAIN");

    t_ok(v4_create != NULL, "bash output creates the IPv4 custom chain");
    t_ok(v6_create != NULL, "bash output creates the IPv6 custom chain");
    t_ok(v6_create != NULL && v6_jump != NULL && v6_create < v6_jump,
            "bash output creates the IPv6 custom chain before its jump");
#else
    v6_create = artifact_line_with(out, "/sbin/ip6tables -N MYCHAIN", NULL);
    v6_jump = artifact_line_with(out, "/sbin/ip6tables", "-j MYCHAIN");

    t_ok(v4_create != NULL, "bash output creates the IPv4 custom chain");
    t_ok(v6_create == NULL && v6_jump == NULL,
            "IPv4-only bash output omits the IPv6 custom chain");
#endif

    teardown_case();
    free(out);
}

static void test_tcpreset_without_reject(void)
{
    char *out = malloc(1024 * 1024);
    int len, ar, lr;

    if (out == NULL) {
        t_ok(0, "tcpreset test out of memory");
        return;
    }
    if (setup_case("tcpreset") != 0) {
        free(out);
        return;
    }

    set_caps_all_true();
    vctx.iptcaps.target_reject = FALSE;
    vctx.iptcaps.target_ip6_reject = FALSE;

    ar = analyze_all_rules(&vctx, &vctx.rules);
    vrmr_test_effects_reset();
    lr = load_ruleset(&vctx);
    t_ok(ar == 0 && lr == 0,
            "ruleset with a tcp-reset rule generates without REJECT");

    len = render_artifact(out, 1024 * 1024);
    t_ok(len > 0, "capability-gated tcpreset ruleset renders");
    t_ok(strstr(out, "TCPRESET") == NULL,
            "no TCPRESET chain or jump without the REJECT target");
    t_ok(strstr(out, "-j REJECT") == NULL,
            "no REJECT target without REJECT capability");

    teardown_case();
    free(out);
}

static void test_shaping_rate_overflow(void)
{
    struct vrmr_interface *iface = NULL;
    struct vrmr_rule *rule = NULL;
    int r;

    /* interface bandwidth overflow must be rejected during analysis */
    if (setup_case("shaping") == 0) {
        iface = find_interface("lan");
        if (iface != NULL) {
            iface->bw_out = 4194304;
            (void)strlcpy(iface->bw_out_unit, "mbit",
                    sizeof(iface->bw_out_unit));
        }
        r = analyze_all_rules(&vctx, &vctx.rules);
        t_ok(iface != NULL && r < 0,
                "analysis rejects an overflowing interface bandwidth");
        teardown_case();
    }

    /* setup_roots must reject an overflowing rate before emitting tc rules */
    if (setup_case("shaping") == 0) {
        r = analyze_all_rules(&vctx, &vctx.rules);
        iface = find_interface("lan");
        if (r == 0 && iface != NULL) {
            iface->bw_out = 536870913;
            (void)strlcpy(iface->bw_out_unit, "kbps",
                    sizeof(iface->bw_out_unit));
        }
        vrmr_test_effects_reset();
        r = load_ruleset(&vctx);
        t_ok(iface != NULL && r < 0,
                "load_ruleset rejects an overflowing interface bandwidth");
        teardown_case();
    }

    /* a wrapping rule rate must fail the rule build, not fall back to 0 */
    if (setup_case("shaping") == 0) {
        r = analyze_all_rules(&vctx, &vctx.rules);
        if (r == 0 && vctx.rules.list.top != NULL) {
            rule = vctx.rules.list.top->data;
            rule->rulecache.option.bw_in_max = 536870912;
            (void)strlcpy(rule->rulecache.option.bw_in_max_unit, "kbps",
                    sizeof(rule->rulecache.option.bw_in_max_unit));
        }
        vrmr_test_effects_reset();
        r = load_ruleset(&vctx);
        t_ok(rule != NULL && r < 0,
                "load_ruleset rejects an overflowing shaping rule rate");
        teardown_case();
    }
}

/* Finding 183: a raw bandwidth value above UINT32_MAX must be rejected at
 * interface load instead of wrapping through atoi(). */
static void test_bw_overflow_load(void)
{
    static const char *const values[] = {
            "4294967296",
            "9999999999",
            "-1",
            "12abc",
    };
    static const char *const keys[] = {"BW_IN", "BW_OUT"};
    size_t k = 0, v = 0;

    for (k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        for (v = 0; v < sizeof(values) / sizeof(values[0]); v++) {
            char root[PATH_MAX], path[PATH_MAX];
            char body[512] = "";
            const char *sb = NULL;
            FILE *fp = NULL;
            int r = 0;

            if (vrmr_test_sandbox_setup(
                        cases_root(root, sizeof(root)), "simple") != 0) {
                t_ok(0, "bw overflow: sandbox setup failed");
                continue;
            }
            sb = getenv("VUURMUUR_SYSCONFDIR");
            if (sb == NULL) {
                t_ok(0, "bw overflow: sandbox root missing");
                vrmr_test_sandbox_teardown();
                continue;
            }
            (void)snprintf(path, sizeof(path),
                    "%s/state/interfaces/lan.conf", sb);
            (void)snprintf(body, sizeof(body),
                    "ACTIVE=\"Yes\"\nIPADDRESS=\"10.0.0.1\"\n"
                    "DEVICE=\"eth0\"\nVIRTUAL=\"No\"\nSHAPE=\"Yes\"\n"
                    "%s=\"%s\"\n%s_UNIT=\"kbit\"\nRULE=\"\"\n"
                    "COMMENT=\"lan\"\n",
                    keys[k], values[v], keys[k]);
            fp = fopen(path, "w");
            if (fp == NULL) {
                t_ok(0, "bw overflow: cannot write lan.conf");
                vrmr_test_sandbox_teardown();
                continue;
            }
            (void)fputs(body, fp);
            (void)fclose(fp);
            (void)chmod(path, 0600);

            if (vrmr_test_setup_ctx(&vctx, "unit") != 0) {
                t_ok(0, "bw overflow: context setup failed");
                vrmr_test_sandbox_teardown();
                continue;
            }
            if (vrmr_init_config(&vctx.conf) < VRMR_CNF_OK) {
                t_ok(0, "bw overflow: config failed");
                vrmr_test_teardown_ctx(&vctx);
                vrmr_test_sandbox_teardown();
                continue;
            }
            (void)strlcpy(version_string, VUURMUUR_VERSION,
                    sizeof(version_string));
            vctx.conf.vrmr_check_iptcaps = FALSE;

            if (vrmr_backends_load(&vctx.conf, &vctx) < 0 ||
                    vrmr_services_load(&vctx, &vctx.services, &vctx.reg) < 0) {
                t_ok(0, "bw overflow: backend or service load failed");
                (void)vrmr_backends_unload(&vctx.conf, &vctx);
                vrmr_test_teardown_ctx(&vctx);
                vrmr_test_sandbox_teardown();
                continue;
            }
            memset(&vctx.interfaces, 0, sizeof(vctx.interfaces));
            r = vrmr_interfaces_load(&vctx, &vctx.interfaces);
            {
                char what[128] = "";

                (void)snprintf(what, sizeof(what),
                        "bw overflow: %s=%s is rejected at load", keys[k],
                        values[v]);
                t_ok(r < 0, "%s", what);
            }
            (void)vrmr_backends_unload(&vctx.conf, &vctx);
            vrmr_destroy_interfaceslist(&vctx.interfaces);
            vrmr_destroy_serviceslist(&vctx.services);
            vrmr_test_teardown_ctx(&vctx);
            vrmr_test_sandbox_teardown();
        }
    }
}

/* Finding 130: a failed shaping ruleset must be preserved as .failed even for
 * the production-shaped tempfile path, and the other staged tempfiles must be
 * cleaned up on the failure path. */
static int count_tmp_files(const char *dir, char *failed, size_t failed_size)
{
    DIR *d = opendir(dir);
    struct dirent *de = NULL;
    int count = 0;

    if (failed != NULL && failed_size > 0)
        failed[0] = '\0';
    if (d == NULL)
        return -1;

    while ((de = readdir(d)) != NULL) {
        size_t n = strlen(de->d_name);

        if (strcmp(de->d_name, ".") == 0 ||
                strcmp(de->d_name, "..") == 0)
            continue;
        count++;
        if (failed != NULL && failed_size > 0 && n > 7 &&
                strcmp(de->d_name + n - 7, ".failed") == 0) {
            (void)strlcpy(failed, de->d_name, failed_size);
        }
    }
    (void)closedir(d);
    return count;
}

static void test_failed_shape_preserved_and_temps_cleaned(void)
{
    char tmpdir[PATH_MAX] = "";
    char failed[PATH_MAX] = "";
    const char *sb = NULL;
    int r = 0, n = 0;

    if (setup_case("simple") != 0)
        return;
    (void)analyze_all_rules(&vctx, &vctx.rules);

    sb = getenv("VUURMUUR_SYSCONFDIR");
    if (sb == NULL ||
            snprintf(tmpdir, sizeof(tmpdir), "%s/tmp", sb) >=
                    (int)sizeof(tmpdir)) {
        t_ok(0, "failed shape: sandbox tmpdir is available");
        teardown_case();
        return;
    }

    vrmr_test_effects_reset();
    record_reset("/bin/bash ");
    vrmr_set_exec_ops(&runtime_ops);
    r = load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);

    t_ok(r == -1, "failed shape: load_ruleset reports the failure (%d)", r);
    n = count_tmp_files(tmpdir, failed, sizeof(failed));
    t_ok(n == 1, "failed shape: no staged tempfile is left behind (%d)",
            n);
    t_ok(strstr(failed, "vuurmuur-shape-") != NULL &&
                    strstr(failed, ".failed") != NULL,
            "failed shape: the shape script is preserved as .failed ('%s')",
            failed);

    teardown_case();
}

/* Finding 382: creating an empty custom chain for a CHAIN rule must be
 * reported instead of being a silent no-op. */
static void test_empty_custom_chain_warning(void)
{
    int (*saved_warning)(const char *head, char *fmt, ...) = NULL;

    if (setup_case("simple") != 0)
        return;
    if (append_rule("chain service http from lan to dmz "
                    "options chain=\"MYCHAIN\"\n") < 0) {
        t_ok(0, "empty chain warning: chain rule could not be appended");
        teardown_case();
        return;
    }

    warning_calls = 0;
    warning_last[0] = '\0';
    saved_warning = vrprint.warning;
    vrprint.warning = capture_warning;
    (void)analyze_all_rules(&vctx, &vctx.rules);
    vrmr_test_effects_reset();
    record_reset(NULL);
    vrmr_set_exec_ops(&runtime_ops);
    (void)load_ruleset(&vctx);
    vrmr_set_exec_ops(NULL);
    vrprint.warning = saved_warning;

    t_ok(warning_calls > 0 &&
                    strstr(warning_last, "MYCHAIN") != NULL &&
                    strstr(warning_last, "created empty") != NULL,
            "loading an empty custom chain warns about it (%d calls: %s)",
            warning_calls, warning_last);
    teardown_case();
}

int main(void)
{
    if (vrmr_test_setup() != 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }
    vrmr_test_teardown();

    test_load_ruleset_atomic();
    test_missing_optional_table_chains();
    test_bash_flush_preserves_chains();
    test_connmark_without_target();
    test_bash_custom_chains_ipv6();
    test_tcpreset_without_reject();
    test_shaping_rate_overflow();
    test_ipv6_dynamic_rejected();
    test_icmp_type_only_generation();
    test_nfqueue_nflog_state_only_caps();
    test_redirect_dccp_sctp_generation();
    test_invalid_bw_unit();
    test_bw_overflow_load();
    test_failed_shape_preserved_and_temps_cleaned();
    test_empty_custom_chain_warning();

    return tap_finish();
}
