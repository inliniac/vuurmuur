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

/* Tier 0: vrmr_init_config() fatal errors. A warning for an unrelated missing
 * or invalid option must never overwrite an error, and an unusable LOGDIR is
 * a fatal configuration error rather than a warning that leaves empty log
 * paths. Also covers the CHECK_IPV6 setting and its default. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

static char root[PATH_MAX];
static char config_dir[PATH_MAX];
static char config_path[PATH_MAX];
static char logdir[PATH_MAX];
static char broken_logdir[PATH_MAX];
static struct vrmr_config base_conf;

static void write_config_ex(const char *services, const char *zones,
        const char *ifaces, const char *rules, int include_sysctl,
        const char *logdir_value, const char *check_ipv6,
        const char *wait_time)
{
    FILE *fp = NULL;

    (void)unlink(config_path);

    if ((fp = fopen(config_path, "w")) == NULL) {
        (void)fprintf(stderr, "Bail out! cannot write %s: %s\n", config_path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }

    (void)fputs("# vuurmuur config file for the config-init test\n", fp);
    (void)fprintf(fp, "SERVICES_BACKEND=\"%s\"\n", services);
    (void)fprintf(fp, "ZONES_BACKEND=\"%s\"\n", zones);
    (void)fprintf(fp, "INTERFACES_BACKEND=\"%s\"\n", ifaces);
    (void)fprintf(fp, "RULES_BACKEND=\"%s\"\n", rules);
    (void)fputs("DYN_INT_CHECK=\"No\"\n"
                "DYN_INT_INTERVAL=\"30\"\n"
                "DROP_INVALID=\"Yes\"\n"
                "CONNTRACK_ACCOUNTING=\"Yes\"\n"
                "LOG_BLOCKLIST=\"Yes\"\n"
                "LOG_INVALID=\"Yes\"\n"
                "LOG_NO_SYN=\"Yes\"\n"
                "LOG_PROBES=\"Yes\"\n"
                "LOG_FRAG=\"Yes\"\n"
                "USE_SYN_LIMIT=\"Yes\"\n"
                "SYN_LIMIT=\"10\"\n"
                "SYN_LIMIT_BURST=\"20\"\n"
                "USE_UDP_LIMIT=\"Yes\"\n"
                "UDP_LIMIT=\"15\"\n"
                "UDP_LIMIT_BURST=\"45\"\n"
                "LOG_POLICY=\"Yes\"\n"
                "NFGRP=\"8\"\n"
                "LOG_POLICY_LIMIT=\"30\"\n"
                "PROTECT_SYNCOOKIE=\"Yes\"\n"
                "PROTECT_ECHOBROADCAST=\"Yes\"\n"
                "IPTABLES=\"/sbin/iptables\"\n"
                "IPTABLES_RESTORE=\"/sbin/iptables-restore\"\n"
                "IP6TABLES=\"/sbin/ip6tables\"\n"
                "IP6TABLES_RESTORE=\"/sbin/ip6tables-restore\"\n"
                "TC=\"/sbin/tc\"\n"
                "MODPROBE=\"/sbin/modprobe\"\n"
                "LOAD_MODULES=\"Yes\"\n"
                "MAX_PERMISSION=\"0700\"\n",
            fp);
    (void)fprintf(fp, "MODULES_WAIT_TIME=\"%s\"\n", wait_time);
    if (include_sysctl)
        (void)fputs("SYSCTL=\"/sbin/sysctl\"\n", fp);
    (void)fprintf(fp, "LOGDIR=\"%s\"\n", logdir_value);
    if (check_ipv6 != NULL)
        (void)fprintf(fp, "CHECK_IPV6=\"%s\"\n", check_ipv6);
    (void)fclose(fp);

    if (chmod(config_path, 0600) < 0) {
        (void)fprintf(stderr, "Bail out! chmod %s: %s\n", config_path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
}

static int init_config_ex(const char *services, const char *zones,
        const char *ifaces, const char *rules, int include_sysctl,
        const char *logdir_value, const char *check_ipv6)
{
    write_config_ex(services, zones, ifaces, rules, include_sysctl,
            logdir_value, check_ipv6, "0");

    vrmr_test_ctx.conf = base_conf;
    (void)strlcpy(vrmr_test_ctx.conf.configfile, config_path,
            sizeof(vrmr_test_ctx.conf.configfile));

    return vrmr_init_config(&vrmr_test_ctx.conf);
}

static int init_config_wait(const char *wait_time)
{
    write_config_ex("textdir", "textdir", "textdir", "textdir", 1, logdir,
            NULL, wait_time);

    vrmr_test_ctx.conf = base_conf;
    (void)strlcpy(vrmr_test_ctx.conf.configfile, config_path,
            sizeof(vrmr_test_ctx.conf.configfile));

    return vrmr_init_config(&vrmr_test_ctx.conf);
}

static void test_valid_control(void)
{
    int r = init_config_ex(
            "textdir", "textdir", "textdir", "textdir", 1, logdir, NULL);

    (void)tap_int_eq("config-init: a complete config is accepted", r,
            VRMR_CNF_OK);
    (void)tap_ok(vrmr_test_ctx.conf.vuurmuurlog_location[0] != '\0',
            "config-init: the valid config sets the log paths");
    (void)tap_int_eq("config-init: CHECK_IPV6 defaults to enabled",
            vrmr_test_ctx.conf.check_ipv6, TRUE);
}

static void test_empty_backend_with_warning(void)
{
    static const char *const names[] = {"SERVICES_BACKEND", "ZONES_BACKEND",
            "INTERFACES_BACKEND", "RULES_BACKEND"};
    size_t i = 0;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        const char *services = "textdir";
        const char *zones = "textdir";
        const char *ifaces = "textdir";
        const char *rules = "textdir";
        char what[128] = "";
        int r = 0;

        switch (i) {
            case 0:
                services = "";
                break;
            case 1:
                zones = "";
                break;
            case 2:
                ifaces = "";
                break;
            default:
                rules = "";
                break;
        }

        /* SYSCTL is deliberately absent so a later missing-variable warning
         * would overwrite a recorded fatal error in the old scalar retval */
        r = init_config_ex(services, zones, ifaces, rules, 0, logdir, NULL);
        (void)snprintf(what, sizeof(what),
                "config-init: empty %s stays fatal despite a later warning",
                names[i]);
        (void)tap_int_eq(what, r, VRMR_CNF_E_MISSING_VAR);

        (void)snprintf(what, sizeof(what),
                "config-init: empty %s is not masked by a warning", names[i]);
        (void)tap_ok(r < VRMR_CNF_OK, what);
    }
}

static void test_empty_backend_reload(void)
{
    char saved_log[sizeof(vrmr_test_ctx.conf.vuurmuurlog_location)] = "";
    int r = 0;

    r = init_config_ex(
            "textdir", "textdir", "textdir", "textdir", 1, logdir, NULL);
    (void)tap_int_eq("config-init: reload setup config is accepted", r,
            VRMR_CNF_OK);
    (void)strlcpy(saved_log, vrmr_test_ctx.conf.vuurmuurlog_location,
            sizeof(saved_log));

    write_config_ex("", "textdir", "textdir", "textdir", 0, logdir, NULL,
            "0");
    r = vrmr_reload_config(&vrmr_test_ctx.conf);
    (void)tap_ok(r < VRMR_CNF_OK,
            "config-init: reload rejects an empty backend name");
    (void)tap_str_eq("config-init: failed reload keeps the old backend",
            vrmr_test_ctx.conf.serv_backend_name, "textdir");
    (void)tap_str_eq("config-init: failed reload keeps the old log paths",
            vrmr_test_ctx.conf.vuurmuurlog_location, saved_log);
}

static void test_modules_wait_time_parsing(void)
{
    static const char *const valid[] = {"0", "1", "3600"};
    static const long valid_values[] = {0, 1, 3600};
    static const char *const invalid[] = {"-1", "3601", "429496", "500000",
            "2147483648", "99999999999", "12abc", ""};
    size_t i = 0;

    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        int r = init_config_wait(valid[i]);
        char what[128] = "";

        (void)snprintf(what, sizeof(what),
                "config-init: MODULES_WAIT_TIME=%s is accepted", valid[i]);
        (void)tap_int_eq(what, r, VRMR_CNF_OK);
        (void)snprintf(what, sizeof(what),
                "config-init: MODULES_WAIT_TIME=%s keeps its value", valid[i]);
        (void)tap_int_eq(what, (long)vrmr_test_ctx.conf.modules_wait_time,
                valid_values[i]);
    }

    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        int r = init_config_wait(invalid[i]);
        char what[128] = "";

        (void)snprintf(what, sizeof(what),
                "config-init: invalid MODULES_WAIT_TIME %s is a warning",
                invalid[i]);
        (void)tap_int_eq(what, r, VRMR_CNF_W_ILLEGAL_VAR);
        (void)snprintf(what, sizeof(what),
                "config-init: invalid MODULES_WAIT_TIME %s uses the default",
                invalid[i]);
        (void)tap_int_eq(what, (long)vrmr_test_ctx.conf.modules_wait_time,
                VRMR_DEFAULT_MODULES_WAITTIME);
    }

    (void)tap_int_eq("modules wait: 0 tenths is 0 us",
            (long)vrmr_modules_wait_microseconds(0), 0);
    (void)tap_int_eq("modules wait: 1 tenth is 100000 us",
            (long)vrmr_modules_wait_microseconds(1), 100000);
    (void)tap_int_eq("modules wait: max does not wrap",
            (long)vrmr_modules_wait_microseconds(VRMR_MAX_MODULES_WAITTIME),
            (long)VRMR_MAX_MODULES_WAITTIME * 100000);
    (void)tap_int_eq("modules wait: an out-of-range field is clamped",
            (long)vrmr_modules_wait_microseconds(500000),
            (long)VRMR_MAX_MODULES_WAITTIME * 100000);
}

static void test_backends_load_empty_name(void)
{
    struct vrmr_config cfg;
    struct vrmr_ctx ctx;
    int r = 0;

    memset(&cfg, 0, sizeof(cfg));
    memset(&ctx, 0, sizeof(ctx));

    /* the old assert(strlen(plugin_name) > 0) in load_plugin() aborted here */
    r = vrmr_backends_load(&cfg, &ctx);
    (void)tap_int_eq("config-init: an empty backend name fails to load", r,
            -1);
}

static void test_broken_logdir(void)
{
    int r = 0;
    char saved_log[sizeof(vrmr_test_ctx.conf.vuurmuurlog_location)] = "";

    (void)unlink(broken_logdir);
    int fd = open(broken_logdir, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        (void)tap_ok(0, "config-init: cannot create the regular-file LOGDIR");
        return;
    }
    (void)close(fd);

    /* a valid control first, to prove the fixture and log paths are good */
    r = init_config_ex(
            "textdir", "textdir", "textdir", "textdir", 1, logdir, NULL);
    (void)tap_int_eq("config-init: valid LOGDIR is accepted", r, VRMR_CNF_OK);
    (void)tap_ok(vrmr_test_ctx.conf.vuurmuurlog_location[0] != '\0',
            "config-init: valid LOGDIR populates the log paths");
    (void)strlcpy(saved_log, vrmr_test_ctx.conf.vuurmuurlog_location,
            sizeof(saved_log));

    r = init_config_ex("textdir", "textdir", "textdir", "textdir", 1,
            broken_logdir, NULL);
    (void)tap_int_eq("config-init: a broken LOGDIR is fatal", r,
            VRMR_CNF_E_ILLEGAL_VAR);
    (void)tap_ok(r < VRMR_CNF_OK,
            "config-init: a broken LOGDIR is not accepted as a warning");
    (void)tap_str_eq("config-init: broken LOGDIR leaves its log paths unset",
            vrmr_test_ctx.conf.vuurmuurlog_location, "");

    /* reload with the broken LOGDIR keeps the previous working config */
    r = init_config_ex(
            "textdir", "textdir", "textdir", "textdir", 1, logdir, NULL);
    (void)tap_int_eq("config-init: reload LOGDIR setup config is accepted", r,
            VRMR_CNF_OK);
    (void)strlcpy(saved_log, vrmr_test_ctx.conf.vuurmuurlog_location,
            sizeof(saved_log));

    write_config_ex("textdir", "textdir", "textdir", "textdir", 1,
            broken_logdir, NULL, "0");
    r = vrmr_reload_config(&vrmr_test_ctx.conf);
    (void)tap_ok(r < VRMR_CNF_OK,
            "config-init: reload rejects a broken LOGDIR");
    (void)tap_str_eq("config-init: failed LOGDIR reload keeps the old paths",
            vrmr_test_ctx.conf.vuurmuurlog_location, saved_log);

    /* a missing parent makes mkdir() fail too */
    char missing[PATH_MAX] = "";
    if (snprintf(missing, sizeof(missing), "%s/missing/child", root) >=
            (int)sizeof(missing)) {
        (void)tap_ok(0, "config-init: missing logdir path too long");
    } else {
        r = init_config_ex("textdir", "textdir", "textdir", "textdir", 1,
                missing, NULL);
        (void)tap_int_eq("config-init: an uncreatable LOGDIR is fatal", r,
                VRMR_CNF_E_ILLEGAL_VAR);
    }
}

static void test_check_ipv6_parsing(void)
{
    int r = 0;

    r = init_config_ex(
            "textdir", "textdir", "textdir", "textdir", 1, logdir, "No");
    (void)tap_int_eq("config-init: CHECK_IPV6=No is accepted", r,
            VRMR_CNF_OK);
    (void)tap_int_eq("config-init: CHECK_IPV6=No disables the check",
            vrmr_test_ctx.conf.check_ipv6, FALSE);

    r = init_config_ex(
            "textdir", "textdir", "textdir", "textdir", 1, logdir, "Yes");
    (void)tap_int_eq("config-init: CHECK_IPV6=Yes is accepted", r,
            VRMR_CNF_OK);
    (void)tap_int_eq("config-init: CHECK_IPV6=Yes enables the check",
            vrmr_test_ctx.conf.check_ipv6, TRUE);

    r = init_config_ex(
            "textdir", "textdir", "textdir", "textdir", 1, logdir, "maybe");
    (void)tap_int_eq("config-init: an invalid CHECK_IPV6 is a warning", r,
            VRMR_CNF_W_ILLEGAL_VAR);
    (void)tap_int_eq("config-init: an invalid CHECK_IPV6 uses the default",
            vrmr_test_ctx.conf.check_ipv6, VRMR_DEFAULT_CHECK_IPV6);
}

static void cleanup_temp_tree(void)
{
    static const char *const logs[] = {"vuurmuur.log", "traffic.log",
            "connnew.log", "connections.log", "debug.log", "error.log",
            "audit.log"};
    char file[PATH_MAX];
    size_t i = 0;

    (void)chmod(config_path, 0600);
    (void)unlink(config_path);
    (void)unlink(broken_logdir);
    for (i = 0; i < sizeof(logs) / sizeof(logs[0]); i++) {
        if (snprintf(file, sizeof(file), "%s/%s", logdir, logs[i]) <
                (int)sizeof(file))
            (void)unlink(file);
    }
    (void)rmdir(logdir);
    (void)rmdir(config_dir);
    (void)rmdir(root);
}

int main(void)
{
    const char *tmpdir = getenv("TMPDIR");

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";

    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-configinit-XXXXXX",
                tmpdir) >= (int)sizeof(root) || mkdtemp(root) == NULL) {
        (void)fprintf(stderr, "Bail out! mkdtemp in %s failed: %s\n", tmpdir,
                strerror(errno));
        return EXIT_FAILURE;
    }

    if (snprintf(config_dir, sizeof(config_dir), "%s/vuurmuur", root) >=
                    (int)sizeof(config_dir) ||
            mkdir(config_dir, 0700) < 0) {
        (void)fprintf(stderr, "Bail out! mkdir %s failed: %s\n", config_dir,
                strerror(errno));
        return EXIT_FAILURE;
    }

    if (snprintf(logdir, sizeof(logdir), "%s/log", root) >=
                    (int)sizeof(logdir) ||
            mkdir(logdir, 0700) < 0) {
        (void)fprintf(stderr, "Bail out! mkdir %s failed: %s\n", logdir,
                strerror(errno));
        return EXIT_FAILURE;
    }

    if (snprintf(broken_logdir, sizeof(broken_logdir), "%s/logfile", root) >=
            (int)sizeof(broken_logdir)) {
        (void)fprintf(stderr, "Bail out! broken logdir path too long\n");
        return EXIT_FAILURE;
    }

    if (snprintf(config_path, sizeof(config_path), "%s/config.conf",
                config_dir) >= (int)sizeof(config_path)) {
        (void)fprintf(stderr, "Bail out! config path too long\n");
        return EXIT_FAILURE;
    }

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    vrmr_set_trusted_owner(geteuid(), getegid());
    base_conf = vrmr_test_ctx.conf;

    test_valid_control();
    test_empty_backend_with_warning();
    test_empty_backend_reload();
    test_broken_logdir();
    test_check_ipv6_parsing();
    test_modules_wait_time_parsing();
    test_backends_load_empty_name();

    vrmr_test_teardown();
    cleanup_temp_tree();

    return tap_finish();
}
