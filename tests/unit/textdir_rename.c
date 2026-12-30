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

/* Tier 0: rename_textdir() uses the same large path buffers as the rest of
 * the textdir backend, so a valid long LOCATION can rename zones and networks
 * too. */

#include "config.h"
#include "vuurmuur.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "textdir/textdir_plugin.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/vrmr_exec_priv.h"

static char base[PATH_MAX];
static char longpath[PATH_MAX];

static int join_path(
        char *dst, size_t size, const char *first, const char *second)
{
    size_t a = strlen(first), b = strlen(second);

    if (a + b + 1 > size)
        return -1;
    memcpy(dst, first, a);
    memcpy(dst + a, second, b + 1);
    return 0;
}

static void remove_tree(const char *path)
{
    struct stat st;

    if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *de;

        if (d != NULL) {
            while ((de = readdir(d)) != NULL) {
                char child[PATH_MAX];

                if (strcmp(de->d_name, ".") == 0 ||
                        strcmp(de->d_name, "..") == 0)
                    continue;
                if (snprintf(child, sizeof(child), "%s/%s", path,
                            de->d_name) < (int)sizeof(child))
                    remove_tree(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
        return;
    }

    (void)unlink(path);
}

static int make_long_dir(void)
{
    const char *tmp = getenv("TMPDIR");
    char component[256] = "";
    size_t base_len = 0, comp_len = 0;
    const size_t target = 249;

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";
    if (snprintf(base, sizeof(base), "%s/vrmr266-XXXXXX", tmp) >=
                    (int)sizeof(base) ||
            mkdtemp(base) == NULL)
        return -1;

    base_len = strlen(base);
    if (base_len + 2 >= target)
        return -1;
    comp_len = target - base_len - 1;
    if (comp_len >= sizeof(component))
        return -1;
    memset(component, 'a', comp_len);
    component[comp_len] = '\0';
    if (strlen(base) + 1 + comp_len + 1 > sizeof(longpath))
        return -1;
    (void)memcpy(longpath, base, base_len);
    longpath[base_len] = '/';
    (void)memcpy(longpath + base_len + 1, component, comp_len + 1);

    return mkdir(longpath, 0700);
}

static void test_long_location_rename(void)
{
    struct vrmr_config cfg;
    struct textdir_backend tb;
    char old_zone[PATH_MAX], new_zone[PATH_MAX];
    char old_net[PATH_MAX], new_net[PATH_MAX];
    int r = 0;

    (void)memset(&cfg, 0, sizeof(cfg));
    (void)memset(&tb, 0, sizeof(tb));
    cfg.max_permission = VRMR_ANY_PERMISSION;
    (void)strlcpy(tb.textdirlocation, longpath, sizeof(tb.textdirlocation));
    tb.cfg = &cfg;

    (void)tap_int_eq("textdir-rename: backend opens at a 249-char location",
            open_textdir(&tb, 0, VRMR_BT_ZONES), 0);
    (void)tap_int_eq("textdir-rename: zone is created",
            add_textdir(&tb, "lan", VRMR_TYPE_ZONE), 0);
    (void)tap_int_eq("textdir-rename: network is created",
            add_textdir(&tb, "home.lan", VRMR_TYPE_NETWORK), 0);

    if (join_path(old_zone, sizeof(old_zone), longpath, "/zones/lan") != 0 ||
            join_path(new_zone, sizeof(new_zone), longpath,
                    "/zones/lan2") != 0 ||
            join_path(old_net, sizeof(old_net), longpath,
                    "/zones/lan/networks/home") != 0 ||
            join_path(new_net, sizeof(new_net), longpath,
                    "/zones/lan/networks/work") != 0) {
        (void)tap_ok(0, "textdir-rename: test paths fit");
        (void)close_textdir(&tb, VRMR_BT_ZONES);
        return;
    }

    r = rename_textdir(&tb, "home.lan", "work.lan", VRMR_TYPE_NETWORK);
    (void)tap_int_eq("textdir-rename: a long-location network rename succeeds",
            r, 0);
    (void)tap_ok(access(old_net, F_OK) != 0 && access(new_net, F_OK) == 0,
            "textdir-rename: the network directory was renamed");

    r = rename_textdir(&tb, "lan", "lan2", VRMR_TYPE_ZONE);
    (void)tap_int_eq("textdir-rename: a long-location zone rename succeeds", r,
            0);
    (void)tap_ok(access(old_zone, F_OK) != 0 && access(new_zone, F_OK) == 0,
            "textdir-rename: the zone directory was renamed");

    (void)tap_int_eq("textdir-rename: backend closes",
            close_textdir(&tb, VRMR_BT_ZONES), 0);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }
    vrmr_set_trusted_owner(geteuid(), getegid());

    if (make_long_dir() != 0) {
        tap_ok(0, "textdir-rename: long temporary location can be created");
    } else {
        test_long_location_rename();
        remove_tree(base);
    }

    vrmr_test_teardown();
    return tap_finish();
}
