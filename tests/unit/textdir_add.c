/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by   *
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

/* Tier 0: add_textdir() failure cleanup. A write fault after the exclusive
 * create left a zero-byte or partial object file and newly created
 * directories behind, so the next create failed "already exists". A failed
 * add must remove its file and the directories this call created, leaving
 * pre-existing directories alone and allowing a retry. */

#include "config.h"
#include "vuurmuur.h"
#include "textdir/textdir_plugin.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

static char root[PATH_MAX];
static char zones_dir[PATH_MAX];
static char target_dir[PATH_MAX];
static char target_file[PATH_MAX];
static struct textdir_backend tb;
static struct rlimit saved_fsize;
static void (*saved_sigxfsz)(int);
static int limit_is_set;

static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
        ATTR_FMT_PRINTF(3, 4);
static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
{
    return 0;
}

static int begin_write_limit(rlim_t limit)
{
    struct rlimit rl;

    (void)fflush(stdout);
    (void)fflush(stderr);
    if (getrlimit(RLIMIT_FSIZE, &saved_fsize) != 0)
        return -1;

    rl.rlim_cur = limit;
    rl.rlim_max = saved_fsize.rlim_max;
    if (rl.rlim_cur > rl.rlim_max)
        rl.rlim_cur = rl.rlim_max;

    saved_sigxfsz = signal(SIGXFSZ, SIG_IGN);
    if (saved_sigxfsz == SIG_ERR)
        return -1;
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) {
        (void)signal(SIGXFSZ, saved_sigxfsz);
        return -1;
    }
    limit_is_set = 1;
    return 0;
}

static void end_write_limit(void)
{
    if (!limit_is_set)
        return;
    (void)setrlimit(RLIMIT_FSIZE, &saved_fsize);
    (void)signal(SIGXFSZ, saved_sigxfsz);
    limit_is_set = 0;
    (void)fflush(stdout);
    (void)fflush(stderr);
}

static int path_exists(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0;
}

static void remove_tree(const char *path)
{
    struct stat st;

    if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);

        if (d != NULL) {
            struct dirent *entry = NULL;

            while ((entry = readdir(d)) != NULL) {
                char child[PATH_MAX];

                if (strcmp(entry->d_name, ".") == 0 ||
                        strcmp(entry->d_name, "..") == 0)
                    continue;
                if (snprintf(child, sizeof(child), "%s/%s", path,
                            entry->d_name) < (int)sizeof(child))
                    remove_tree(child);
            }
            (void)closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void join_path(char *dst, size_t size, const char *dir,
        const char *name)
{
    (void)strlcpy(dst, dir, size);
    (void)strlcat(dst, "/", size);
    (void)strlcat(dst, name, size);
}

static void set_target(const char *name)
{
    join_path(target_dir, sizeof(target_dir), zones_dir, name);
    join_path(target_file, sizeof(target_file), target_dir, "zone.config");
}

static void test_failed_add_cleans_up(void)
{
    char networks[PATH_MAX];
    int r = 0;

    set_target("zz");
    join_path(networks, sizeof(networks), target_dir, "networks");

    if (begin_write_limit(0) != 0) {
        (void)tap_ok(0, "textdir-add: RLIMIT_FSIZE can be lowered");
        return;
    }
    r = add_textdir(&tb, "zz", VRMR_TYPE_ZONE);
    end_write_limit();

    (void)tap_int_eq("textdir-add: a failed write returns -1", r, -1);
    (void)tap_ok(!path_exists(target_file),
            "textdir-add: the failed add leaves no object file");
    (void)tap_ok(!path_exists(target_dir),
            "textdir-add: the failed add removes its new zone directory");
    (void)tap_ok(path_exists(zones_dir),
            "textdir-add: the pre-existing zones directory survives");

    /* retry without the fault now succeeds */
    r = add_textdir(&tb, "zz", VRMR_TYPE_ZONE);
    (void)tap_int_eq("textdir-add: retrying the create succeeds", r, 0);
    (void)tap_ok(path_exists(target_file),
            "textdir-add: the retried create writes the object file");
    (void)tap_ok(path_exists(networks),
            "textdir-add: the retried create keeps its directories");
    (void)tap_int_eq("textdir-add: creating the same zone again fails",
            add_textdir(&tb, "zz", VRMR_TYPE_ZONE), -1);
}

static void test_partial_write_cleans_up(void)
{
    char networks[PATH_MAX];
    int r = 0;

    set_target("zz2");
    join_path(networks, sizeof(networks), target_dir, "networks");

    if (begin_write_limit(10) != 0) {
        (void)tap_ok(0, "textdir-add: RLIMIT_FSIZE can be lowered");
        return;
    }
    r = add_textdir(&tb, "zz2", VRMR_TYPE_ZONE);
    end_write_limit();

    (void)tap_int_eq("textdir-add: a partial write returns -1", r, -1);
    (void)tap_ok(!path_exists(target_file),
            "textdir-add: a partial object file is removed");
    (void)tap_ok(!path_exists(target_dir) && !path_exists(networks),
            "textdir-add: a partial write removes its new directories");
}

int main(void)
{
    const char *tmpdir = getenv("TMPDIR");
    struct vrmr_config cfg;

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }
    vrmr_set_trusted_owner(geteuid(), getegid());
    vrprint.error = capture_error;

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";
    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-textdiradd-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL) {
        (void)fprintf(stdout, "Bail out! mkdtemp failed\n");
        vrmr_test_teardown();
        return EXIT_FAILURE;
    }
    join_path(zones_dir, sizeof(zones_dir), root, "zones");

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.max_permission = VRMR_ANY_PERMISSION;
    (void)memset(&tb, 0, sizeof(tb));
    tb.cfg = &cfg;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));

    if (open_textdir(&tb, 0, VRMR_BT_ZONES) != 0) {
        (void)tap_ok(0, "textdir-add: backend opens");
    } else {
        (void)tap_ok(path_exists(zones_dir),
                "textdir-add: open creates the zones directory");
        test_failed_add_cleans_up();
        test_partial_write_cleans_up();
        (void)close_textdir(&tb, VRMR_BT_ZONES);
    }

    end_write_limit();
    remove_tree(root);
    vrmr_test_teardown();
    return tap_finish();
}
