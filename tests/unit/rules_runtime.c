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
        const char *command ATTR_UNUSED, char *buf, size_t size)
{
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
        int v6_test = first_cmd("/sbin/ip6tables-restore", 0);
        int state = first_state_command();
        int shape = first_cmd("/bin/bash ", 1);
        int v4_apply = first_cmd("/sbin/iptables-restore", 1);
        int v6_apply = first_cmd("/sbin/ip6tables-restore", 1);

        t_ok(v4_test >= 0 && v6_test >= 0,
                "both restore files are passed to --test before applying");
        t_ok(state >= 0 && v4_test >= 0 && v6_test >= 0 && state > v4_test &&
                        state > v6_test,
                "both family checks precede the first state-changing command");
        t_ok(shape >= 0 && v4_apply >= 0 && v6_apply >= 0 &&
                        shape > v4_apply && shape > v6_apply,
                "shape script runs only after both restores applied");
    }
    teardown_case();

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

int main(void)
{
    if (vrmr_test_setup() != 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }
    vrmr_test_teardown();

    test_load_ruleset_atomic();
    test_bash_flush_preserves_chains();
    test_connmark_without_target();

    return tap_finish();
}
