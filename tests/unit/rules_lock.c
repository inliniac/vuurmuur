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

/* Tier 1: vrmr_rules_file_open() creates <path>.LOCK before opening the rules
 * file. When the open is refused (a symlink fails vrmr_stat_ok(), a missing
 * file fails fopen()) the lock it just created has to be removed, otherwise
 * the next call waits 60 seconds for a crash that never happened. */

#include "config.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "vuurmuur.h"

#include "../lib/sandbox.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static void t_ok(int cond, const char *fmt, ...) ATTR_FMT_PRINTF(2, 3);
static void t_ok(int cond, const char *fmt, ...)
{
    char msg[512] = "";
    va_list ap;

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    tap_ok(cond, msg);
}

static const char *cases_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/cases", src != NULL ? src : ".");
    return buf;
}

static int path_exists(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0;
}

int main(void)
{
    char root[PATH_MAX];
    char path[PATH_MAX], real_path[PATH_MAX], lock_path[PATH_MAX + 16];
    char missing_path[PATH_MAX], missing_lock[PATH_MAX + 16];
    const char *sb = NULL;
    struct vrmr_ctx ctx;
    FILE *fp = NULL;

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), "counters") !=
            0) {
        t_ok(0, "rules-lock: sandbox setup failed");
        return tap_finish();
    }

    sb = getenv("VUURMUUR_SYSCONFDIR");
    (void)snprintf(path, sizeof(path), "%s/state/rules/rules.conf", sb);
    (void)snprintf(real_path, sizeof(real_path),
            "%s/state/rules/rules.conf.real", sb);
    (void)snprintf(lock_path, sizeof(lock_path), "%s.LOCK", path);
    (void)snprintf(missing_path, sizeof(missing_path),
            "%s/state/rules/missing.conf", sb);
    (void)snprintf(missing_lock, sizeof(missing_lock), "%s.LOCK",
            missing_path);

    memset(&ctx, 0, sizeof(ctx));
    if (vrmr_test_setup_ctx(&ctx, "vuurmuur") != 0) {
        t_ok(0, "rules-lock: context setup failed");
        vrmr_test_sandbox_teardown();
        return tap_finish();
    }
    if (vrmr_init_config(&ctx.conf) < VRMR_CNF_OK) {
        t_ok(0, "rules-lock: config load failed");
        vrmr_test_teardown_ctx(&ctx);
        vrmr_test_sandbox_teardown();
        return tap_finish();
    }

    (void)unlink(lock_path);
    if (rename(path, real_path) != 0 || symlink("rules.conf.real", path) != 0) {
        t_ok(0, "rules-lock: could not create the symlink fixture");
        goto out;
    }

    errno = 0;
    fp = vrmr_rules_file_open(&ctx.conf, path, "r", 12345);
    t_ok(fp == NULL, "rules-lock: refused symlink returns NULL");
    t_ok(!path_exists(lock_path),
            "rules-lock: failed open leaves no lock file behind");

    (void)unlink(path);
    (void)rename(real_path, path);
    fp = vrmr_rules_file_open(&ctx.conf, path, "r", 12346);
    t_ok(fp != NULL, "rules-lock: next open succeeds without waiting");
    t_ok(path_exists(lock_path),
            "rules-lock: a successful open holds the lock file");
    if (fp != NULL)
        t_ok(vrmr_rules_file_close(fp, path) == 0 && !path_exists(lock_path),
                "rules-lock: closing releases the lock file");

    fp = vrmr_rules_file_open(&ctx.conf, missing_path, "r", 12347);
    t_ok(fp == NULL, "rules-lock: a missing rules file returns NULL");
    t_ok(!path_exists(missing_lock),
            "rules-lock: a missing rules file leaves no lock file behind");

out:
    vrmr_test_teardown_ctx(&ctx);
    vrmr_test_sandbox_teardown();

    return tap_finish();
}
