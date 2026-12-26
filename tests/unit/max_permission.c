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

/* Tier 0: MAX_PERMISSION parsing in vrmr_init_config(). The value is a file
 * permission cap, so anything outside a plain 0..0777 octal mode must be
 * rejected with the default rather than becoming VRMR_ANY_PERMISSION (which
 * disables vrmr_stat_ok()) or carrying setuid bits into chmod(). */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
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
static struct vrmr_config base_conf;
static int max_permission_warnings;

static int capture_warning(const char *head, char *fmt, ...)
        ATTR_FMT_PRINTF(2, 3);
static int capture_warning(const char *head, char *fmt, ...)
{
    char msg[2048] = "";
    va_list ap;

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (strstr(msg, "Invalid MAX_PERMISSION setting") != NULL)
        max_permission_warnings++;

    (void)fprintf(stderr, "# lib %s: %s\n", head == NULL ? "Warning" : head,
            msg);

    return 0;
}

static void write_config(const char *max_permission)
{
    FILE *fp = NULL;

    /* a previous case may have left the file unreadable */
    (void)unlink(config_path);

    if ((fp = fopen(config_path, "w")) == NULL) {
        (void)fprintf(stderr, "Bail out! cannot write %s: %s\n", config_path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }

    (void)fputs("SERVICES_BACKEND=\"textdir\"\n"
                "ZONES_BACKEND=\"textdir\"\n"
                "INTERFACES_BACKEND=\"textdir\"\n"
                "RULES_BACKEND=\"textdir\"\n"
                "DYN_INT_CHECK=\"No\"\n"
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
                "SYSCTL=\"/sbin/sysctl\"\n"
                "IPTABLES=\"/sbin/iptables\"\n"
                "IPTABLES_RESTORE=\"/sbin/iptables-restore\"\n"
                "IP6TABLES=\"/sbin/ip6tables\"\n"
                "IP6TABLES_RESTORE=\"/sbin/ip6tables-restore\"\n"
                "TC=\"/sbin/tc\"\n"
                "MODPROBE=\"/sbin/modprobe\"\n"
                "LOAD_MODULES=\"Yes\"\n"
                "MODULES_WAIT_TIME=\"0\"\n",
            fp);
    (void)fprintf(fp, "MAX_PERMISSION=\"%s\"\n", max_permission);
    (void)fprintf(fp, "LOGDIR=\"%s\"\n", logdir);
    (void)fclose(fp);

    /* start every case with a mode the default 0700 must repair */
    if (chmod(config_path, 0666) < 0) {
        (void)fprintf(stderr, "Bail out! chmod %s: %s\n", config_path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
}

static mode_t config_mode(void)
{
    struct stat st;

    if (stat(config_path, &st) < 0) {
        (void)fprintf(stderr, "Bail out! stat %s: %s\n", config_path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }

    return st.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO | S_ISUID | S_ISGID |
                                S_ISVTX);
}

static void check_valid(const char *value)
{
    char what[256] = "";
    int r = 0;

    write_config(value);
    vrmr_test_ctx.conf = base_conf;
    (void)strlcpy(vrmr_test_ctx.conf.configfile, config_path,
            sizeof(vrmr_test_ctx.conf.configfile));
    max_permission_warnings = 0;

    r = vrmr_init_config(&vrmr_test_ctx.conf);

    (void)snprintf(what, sizeof(what), "MAX_PERMISSION=%s: accepted", value);
    tap_int_eq(what, r, VRMR_CNF_OK);

    (void)snprintf(what, sizeof(what), "MAX_PERMISSION=%s: no warning", value);
    tap_int_eq(what, max_permission_warnings, 0);

    (void)snprintf(what, sizeof(what), "MAX_PERMISSION=%s: value kept", value);
    tap_int_eq(what, (long)vrmr_test_ctx.conf.max_permission,
            (long)strtol(value, NULL, 8));

    (void)snprintf(what, sizeof(what),
            "MAX_PERMISSION=%s: not the ANY sentinel", value);
    tap_ok(vrmr_test_ctx.conf.max_permission != VRMR_ANY_PERMISSION, what);
}

static void check_rejected(const char *value)
{
    char what[256] = "";
    int r = 0;

    write_config(value);
    vrmr_test_ctx.conf = base_conf;
    (void)strlcpy(vrmr_test_ctx.conf.configfile, config_path,
            sizeof(vrmr_test_ctx.conf.configfile));
    max_permission_warnings = 0;

    r = vrmr_init_config(&vrmr_test_ctx.conf);

    (void)snprintf(what, sizeof(what),
            "MAX_PERMISSION=%s: rejected with the illegal-value warning", value);
    tap_int_eq(what, r, VRMR_CNF_W_ILLEGAL_VAR);

    (void)snprintf(what, sizeof(what),
            "MAX_PERMISSION=%s: MAX_PERMISSION warning emitted", value);
    tap_int_eq(what, max_permission_warnings, 1);

    (void)snprintf(what, sizeof(what),
            "MAX_PERMISSION=%s: falls back to default 0700", value);
    tap_int_eq(what, (long)vrmr_test_ctx.conf.max_permission,
            VRMR_DEFAULT_MAX_PERMISSION);

    (void)snprintf(what, sizeof(what),
            "MAX_PERMISSION=%s: not the ANY sentinel", value);
    tap_ok(vrmr_test_ctx.conf.max_permission != VRMR_ANY_PERMISSION, what);

    (void)snprintf(what, sizeof(what),
            "MAX_PERMISSION=%s: config file repaired to 0600", value);
    tap_int_eq(what, (long)config_mode(), 0600);
}

/* the 0700 control also proves a 0666 config file is repaired to owner-only */
static void check_valid_repairs_config(void)
{
    write_config("0700");
    vrmr_test_ctx.conf = base_conf;
    (void)strlcpy(vrmr_test_ctx.conf.configfile, config_path,
            sizeof(vrmr_test_ctx.conf.configfile));
    max_permission_warnings = 0;

    (void)tap_int_eq("MAX_PERMISSION=0700: config file starts 0666",
            (long)config_mode(), 0666);
    (void)tap_int_eq("MAX_PERMISSION=0700: accepted",
            vrmr_init_config(&vrmr_test_ctx.conf), VRMR_CNF_OK);
    (void)tap_int_eq("MAX_PERMISSION=0700: value kept",
            (long)vrmr_test_ctx.conf.max_permission, 0700);
    (void)tap_int_eq("MAX_PERMISSION=0700: no warning",
            max_permission_warnings, 0);
    (void)tap_int_eq("MAX_PERMISSION=0700: config file repaired to 0600",
            (long)config_mode(), 0600);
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

    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-maxperm-XXXXXX",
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

    if (snprintf(config_path, sizeof(config_path), "%s/config.conf",
                config_dir) >= (int)sizeof(config_path)) {
        (void)fprintf(stderr, "Bail out! config path too long\n");
        return EXIT_FAILURE;
    }

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    /* the files we write are owned by us, not by root */
    vrmr_set_trusted_owner(geteuid(), getegid());
    vrprint.warning = capture_warning;
    base_conf = vrmr_test_ctx.conf;

    check_valid_repairs_config();
    check_valid("0777");
    check_rejected("-1");
    check_rejected("-01");
    check_rejected("-777");
    check_rejected("4755");
    check_rejected("07777");
    check_rejected("7777777777777777777777");
    check_rejected(" -1");
    check_rejected("+0700");
    check_rejected(" 0700");

    vrmr_test_teardown();
    cleanup_temp_tree();

    return tap_finish();
}
