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

/* Tier 0: iptables capability probing. The exec path and argv[0] must agree
 * for both iptables and ip6tables; a /proc match result must not be overwritten
 * by a failing fallback probe; the assume-yes fallback has to mark every
 * capability true; and a missing raw table must be reported like nat/mangle. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/vrmr_exec_priv.h"

static struct vrmr_ctx vctx;
static char proc_root[256];
static char proc_net[300];

static int exec_calls;
static int other_table_probes;
static int wrong_binary_calls;
static int rpfilter_execs;
static int fail_raw_table;
static int fail_rpfilter;
static int strict_path;

static int fake_pipe(struct vrmr_config *cnf ATTR_UNUSED,
        const char *command ATTR_UNUSED, char ignore ATTR_UNUSED)
{
    return 0;
}

static int argv_has(const char *argv[], const char *needle)
{
    for (int i = 0; argv != NULL && argv[i] != NULL; i++) {
        if (strcmp(argv[i], needle) == 0)
            return 1;
    }
    return 0;
}

static int fake_exec(struct vrmr_config *cnf ATTR_UNUSED, const char *path,
        const char *argv[], char *output[] ATTR_UNUSED)
{
    exec_calls++;

    if (argv == NULL || argv[0] == NULL) {
        wrong_binary_calls++;
        return -1;
    }

    if (strict_path && strcmp(path, argv[0]) != 0) {
        wrong_binary_calls++;
        return -1;
    }

    if (argv_has(argv, "VRMRIPTCAP") && !argv_has(argv, "mangle"))
        other_table_probes++;

    if (argv_has(argv, "rpfilter")) {
        rpfilter_execs++;
        if (fail_rpfilter)
            return -1;
    }

    if (fail_raw_table && argv_has(argv, "-t") && argv_has(argv, "raw") &&
            argv_has(argv, "-A"))
        return -1;

    return 0;
}

static int fake_read(struct vrmr_config *cnf ATTR_UNUSED,
        const char *command ATTR_UNUSED, char *buf, size_t size)
{
    if (size > 0)
        buf[0] = '\0';
    return 0;
}

static const struct vrmr_exec_ops fake_ops = {
        .pipe = fake_pipe,
        .exec = fake_exec,
        .read = fake_read,
};

static void reset_exec(void)
{
    exec_calls = 0;
    other_table_probes = 0;
    wrong_binary_calls = 0;
    rpfilter_execs = 0;
    fail_raw_table = 0;
    fail_rpfilter = 0;
    strict_path = 0;
}

static void remove_proc_files(void)
{
    static const char *const files[] = {
            "net/ip_tables_names",
            "net/ip_tables_matches",
            "net/ip_tables_targets",
            "net/ip6_tables_names",
            "net/ip6_tables_matches",
            "net/ip6_tables_targets",
            "net/netfilter/nfnetlink_queue",
    };
    char path[512];

    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        (void)snprintf(path, sizeof(path), "%s/%s", proc_root, files[i]);
        (void)unlink(path);
    }
}

static void write_proc(const char *rel, const char *content)
{
    char path[512];
    FILE *fp;

    (void)snprintf(path, sizeof(path), "%s/%s", proc_root, rel);
    fp = fopen(path, "w");
    if (fp == NULL) {
        (void)fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        return;
    }
    (void)fputs(content, fp);
    (void)fclose(fp);
}

static const char *v4_matches_all =
        "tcp\nudp\nicmp\nstate\nlength\nlimit\nmark\nmac\nhelper\nconnmark\n"
        "conntrack\nrpfilter\n";
static const char *v4_targets_all =
        "SNAT\nDNAT\nREDIRECT\nMASQUERADE\nREJECT\nNFLOG\nNFQUEUE\nTCPMSS\n"
        "MARK\nCONNMARK\nCLASSIFY\nCT\n";
static const char *v6_matches_all =
        "tcp\nudp\nicmp6\nstate\nlength\nlimit\nmark\nmac\nhelper\nconnmark\n"
        "conntrack\nrpfilter\n";
static const char *v6_targets_all =
        "REJECT\nNFLOG\nNFQUEUE\nTCPMSS\nMARK\nCONNMARK\nCLASSIFY\nCT\n";

static void write_v4_proc(const char *names, const char *matches,
        const char *targets)
{
    write_proc("net/ip_tables_names", names);
    write_proc("net/ip_tables_matches", matches);
    write_proc("net/ip_tables_targets", targets);
}

static void write_v6_proc(const char *names, const char *matches,
        const char *targets)
{
    write_proc("net/ip6_tables_names", names);
    write_proc("net/ip6_tables_matches", matches);
    write_proc("net/ip6_tables_targets", targets);
}

static char warnings[4096];
static int (*orig_warning)(const char *, char *, ...);
static int capture_warning(const char *head ATTR_UNUSED, char *fmt, ...)
        ATTR_FMT_PRINTF(2, 3);
static int capture_warning(const char *head ATTR_UNUSED, char *fmt, ...)
{
    char msg[1024] = "";
    va_list ap;
    size_t len = strlen(warnings);

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (len + strlen(msg) + 2 < sizeof(warnings))
        (void)snprintf(warnings + len, sizeof(warnings) - len, "%s\n", msg);
    return 0;
}

/* Finding 173: the IPv6 fallback probe must run the ip6tables binary, not the
 * IPv4 iptables path. */
static void test_ip6_fallback_uses_ip6tables(void)
{
    struct vrmr_iptcaps caps;

    remove_proc_files();
    write_v6_proc("mangle\nraw\n", v6_matches_all, v6_targets_all);
    reset_exec();
    strict_path = 1;

    memset(&caps, 0, sizeof(caps));
    (void)vrmr_load_ip6tcaps(&vctx.conf, &caps, false);

    (void)tap_int_eq("ip6 fallback: filter table probed with ip6tables",
            caps.table_ip6_filter, TRUE);
    (void)tap_int_eq("ip6 fallback: no exec with mismatched path/argv0",
            wrong_binary_calls, 0);
    (void)tap_ok(exec_calls > 0, "ip6 fallback: a probe was executed");
}

/* Finding 174: a /proc match result stays authoritative when the raw-table
 * probe command fails. */
static void test_rpfilter_proc_result_kept(void)
{
    struct vrmr_iptcaps caps;

    remove_proc_files();
    write_v4_proc("filter\nmangle\nnat\nraw\n", v4_matches_all,
            v4_targets_all);
    reset_exec();
    fail_rpfilter = 1;

    memset(&caps, 0, sizeof(caps));
    (void)vrmr_load_iptcaps(&vctx.conf, &caps, false);
    (void)tap_int_eq("v4 rpfilter: /proc match survives failing probe",
            caps.match_rpfilter, TRUE);
    (void)tap_int_eq("v4 rpfilter: probe not run when /proc lists it",
            rpfilter_execs, 0);

    remove_proc_files();
    write_v6_proc("filter\nmangle\nraw\n", v6_matches_all, v6_targets_all);
    reset_exec();
    fail_rpfilter = 1;

    memset(&caps, 0, sizeof(caps));
    (void)vrmr_load_ip6tcaps(&vctx.conf, &caps, false);
    (void)tap_int_eq("v6 rpfilter: /proc match survives failing probe",
            caps.match_ip6_rpfilter, TRUE);
    (void)tap_int_eq("v6 rpfilter: probe not run when /proc lists it",
            rpfilter_execs, 0);
}

/* Finding 175: without /proc capability files the assume-yes fallback has to
 * mark every capability true. */
static void test_assume_yes_complete(void)
{
    struct vrmr_iptcaps caps;

    remove_proc_files();
    reset_exec();

    memset(&caps, 0, sizeof(caps));
    (void)vrmr_load_iptcaps(&vctx.conf, &caps, false);
    (void)vrmr_load_ip6tcaps(&vctx.conf, &caps, false);

    (void)tap_int_eq("assume yes v4: match_conntrack", caps.match_conntrack,
            TRUE);
    (void)tap_int_eq("assume yes v4: target_nflog", caps.target_nflog, TRUE);
    (void)tap_int_eq("assume yes v4: target_tcpmss", caps.target_tcpmss, TRUE);
    (void)tap_int_eq("assume yes v4: target_nat_random", caps.target_nat_random,
            TRUE);
    (void)tap_int_eq("assume yes v6: match_ip6_conntrack",
            caps.match_ip6_conntrack, TRUE);
    (void)tap_int_eq("assume yes v6: target_ip6_nflog", caps.target_ip6_nflog,
            TRUE);
    (void)tap_int_eq("assume yes v6: target_ip6_tcpmss", caps.target_ip6_tcpmss,
            TRUE);
    (void)tap_int_eq("assume yes v6: target_ip6_ct", caps.target_ip6_ct, TRUE);
    (void)tap_int_eq("assume yes: no table/match fallback probes",
            other_table_probes, 0);
}

/* Finding 373: a missing raw table is reported like nat and mangle. */
static void test_missing_raw_reported(void)
{
    struct vrmr_iptcaps caps;

    remove_proc_files();
    write_v4_proc("filter\nmangle\nnat\n", v4_matches_all, v4_targets_all);
    reset_exec();
    fail_raw_table = 1;

    warnings[0] = '\0';
    vrprint.warning = capture_warning;
    memset(&caps, 0, sizeof(caps));
    (void)vrmr_check_iptcaps(&vctx.conf, &caps, false);
    vrprint.warning = orig_warning;
    (void)tap_int_eq("missing raw v4: table_raw marked absent", caps.table_raw,
            FALSE);
    (void)tap_ok(strstr(warnings, "raw table missing") != NULL,
            "missing raw v4: warning mentions the raw table");

    remove_proc_files();
    write_v6_proc("filter\nmangle\n", v6_matches_all, v6_targets_all);
    reset_exec();
    fail_raw_table = 1;

    warnings[0] = '\0';
    vrprint.warning = capture_warning;
    memset(&caps, 0, sizeof(caps));
    (void)vrmr_check_ip6tcaps(&vctx.conf, &caps, false);
    vrprint.warning = orig_warning;
    (void)tap_int_eq("missing raw v6: table_ip6_raw marked absent",
            caps.table_ip6_raw, FALSE);
    (void)tap_ok(strstr(warnings, "raw table missing") != NULL,
            "missing raw v6: warning mentions the raw table");
}

int main(void)
{
    if (vrmr_test_setup_ctx(&vctx, "unit") != 0) {
        (void)fprintf(stdout, "Bail out! context setup failed\n");
        return EXIT_FAILURE;
    }

    orig_warning = vrprint.warning;
    (void)strlcpy(vctx.conf.iptables_location, "/sbin/iptables",
            sizeof(vctx.conf.iptables_location));
    (void)strlcpy(vctx.conf.ip6tables_location, "/sbin/ip6tables",
            sizeof(vctx.conf.ip6tables_location));
    vctx.conf.vrmr_check_iptcaps = TRUE;

    (void)strlcpy(proc_root, "/tmp/vrmr-iptcap-XXXXXX", sizeof(proc_root));
    if (mkdtemp(proc_root) == NULL) {
        (void)fprintf(stdout, "Bail out! mkdtemp failed\n");
        vrmr_test_teardown_ctx(&vctx);
        return EXIT_FAILURE;
    }
    (void)snprintf(proc_net, sizeof(proc_net), "%s/net", proc_root);
    (void)mkdir(proc_net, 0700);
    (void)snprintf(proc_net, sizeof(proc_net), "%s/net/netfilter", proc_root);
    (void)mkdir(proc_net, 0700);

    vrmr_set_proc_prefix(proc_root);
    vrmr_set_exec_ops(&fake_ops);

    test_ip6_fallback_uses_ip6tables();
    test_rpfilter_proc_result_kept();
    test_assume_yes_complete();
    test_missing_raw_reported();

    vrmr_set_exec_ops(NULL);
    vrmr_set_proc_prefix(NULL);

    remove_proc_files();
    {
        char path[512];

        (void)snprintf(path, sizeof(path), "%s/net/netfilter", proc_root);
        (void)rmdir(path);
        (void)snprintf(path, sizeof(path), "%s/net", proc_root);
        (void)rmdir(path);
        (void)rmdir(proc_root);
    }

    vrmr_test_teardown_ctx(&vctx);
    return tap_finish();
}
