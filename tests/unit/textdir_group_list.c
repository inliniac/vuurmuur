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

/* Tier 0: group names at the end of the 32-character host part limit.
 *
 * Group files are named "<name>.group", a 6-byte suffix. A group listing
 * that uses the 5-byte ".host" suffix length skips valid 32-character
 * groups, and one that skips the suffix check can report a file with a
 * different suffix as a second copy of an existing group. The tree is a
 * throwaway tempdir, so no system textdir, root or firewall is needed. */

#include "config.h"
#include "vuurmuur.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "textdir/textdir_plugin.h"
#include "vrmr_exec_priv.h"

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

#define MAX_LISTING 32

struct listing_entry {
    char name[VRMR_MAX_HOST_NET_ZONE];
    int type;
};

struct listing {
    struct listing_entry entries[MAX_LISTING];
    int count;
};

static char root[PATH_MAX];

static int mkdir_p(const char *path)
{
    char dir[PATH_MAX];
    char *p;

    if (snprintf(dir, sizeof(dir), "%s", path) >= (int)sizeof(dir))
        return -1;

    for (p = dir + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(dir, 0700) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }

    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;

    return 0;
}

static int write_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL)
        return -1;

    if (fputs(content, fp) == EOF) {
        (void)fclose(fp);
        return -1;
    }

    if (fclose(fp) != 0)
        return -1;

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

static int make_group(const char *part, const char *suffix)
{
    char path[PATH_MAX];

    if (snprintf(path, sizeof(path),
                "%s/zones/lan/networks/home/groups/%s%s", root, part,
                suffix) >= (int)sizeof(path))
        return -1;

    return write_file(path, "ACTIVE=\"Yes\"\n");
}

static void make_name(char *part, char *full, size_t full_size, int len,
        char ch)
{
    (void)memset(part, ch, (size_t)len);
    part[len] = '\0';
    (void)snprintf(full, full_size, "%s.home.lan", part);
}

static void collect_listing(struct textdir_backend *tb, struct listing *list)
{
    char name[VRMR_MAX_HOST_NET_ZONE] = "";
    int type = 0;
    char *entry = NULL;

    (void)memset(list, 0, sizeof(*list));

    while ((entry = list_textdir(tb, name, &type, VRMR_BT_ZONES)) != NULL) {
        if (list->count >= MAX_LISTING) {
            tap_ok(0, "listing fits in the test buffer");
            break;
        }

        (void)strlcpy(list->entries[list->count].name, entry,
                sizeof(list->entries[list->count].name));
        list->entries[list->count].type = type;
        list->count++;
    }
}

static int count_entry(const struct listing *list, const char *name, int type)
{
    int i, count = 0;

    for (i = 0; i < list->count; i++) {
        if (strcmp(list->entries[i].name, name) == 0 &&
                list->entries[i].type == type)
            count++;
    }

    return count;
}

static int count_any(const struct listing *list, const char *name)
{
    int i, count = 0;

    for (i = 0; i < list->count; i++) {
        if (strcmp(list->entries[i].name, name) == 0)
            count++;
    }

    return count;
}

static void test_group_listing(void)
{
    struct vrmr_config cfg;
    struct textdir_backend tb;
    struct listing list;
    char path[PATH_MAX];
    char part30[64], full30[128];
    char part31[64], full31[128];
    char part32[64], full32[128];
    char part33[64];
    int rc = 0;

    if (snprintf(path, sizeof(path), "%s/zones/lan", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path), "%s/zones/lan/zone.config", root) >=
                    (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0 ||
            snprintf(path, sizeof(path), "%s/zones/lan/networks/home", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/lan/networks/home/network.config", root) >=
                    (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0) {
        tap_ok(0, "temporary textdir tree can be created");
        return;
    }

    (void)memset(&cfg, 0, sizeof(cfg));
    (void)memset(&tb, 0, sizeof(tb));
    cfg.max_permission = VRMR_ANY_PERMISSION;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));
    tb.cfg = &cfg;

    tap_int_eq("textdir group: backend opens", open_textdir(&tb, 0,
            VRMR_BT_ZONES), 0);

    make_name(part30, full30, sizeof(full30), 30, 'a');
    make_name(part31, full31, sizeof(full31), 31, 'b');
    make_name(part32, full32, sizeof(full32), 32, 'c');

    tap_int_eq("textdir group: 30-char group is accepted", add_textdir(&tb,
            full30, VRMR_TYPE_GROUP), 0);
    tap_int_eq("textdir group: 31-char group is accepted", add_textdir(&tb,
            full31, VRMR_TYPE_GROUP), 0);
    tap_int_eq("textdir group: 32-char group is accepted", add_textdir(&tb,
            full32, VRMR_TYPE_GROUP), 0);

    /* A file with a different suffix must not turn into a second listing of
     * the group whose stem it shares. */
    tap_int_eq("textdir group: wrong-suffix sibling file is created",
            make_group(part30, ".other"), 0);

    /* One character over the maximum is not a valid name and must be
     * skipped before any copy into the 33-byte host field. */
    (void)memset(part33, 'd', 33);
    part33[33] = '\0';
    tap_int_eq("textdir group: 33-char group file is created",
            make_group(part33, ".group"), 0);

    collect_listing(&tb, &list);

    tap_int_eq("textdir group: 30-char group is listed once",
            count_entry(&list, full30, VRMR_TYPE_GROUP), 1);
    tap_int_eq("textdir group: 31-char group is listed once",
            count_entry(&list, full31, VRMR_TYPE_GROUP), 1);
    tap_int_eq("textdir group: 32-char group is listed once",
            count_entry(&list, full32, VRMR_TYPE_GROUP), 1);

    /* The two non-group files never produce a listing. */
    {
        char overlong[128];

        (void)snprintf(overlong, sizeof(overlong), "%s.home.lan", part33);
        tap_int_eq("textdir group: 33-char name is not listed",
                count_any(&list, overlong), 0);
    }

    tap_int_eq("textdir group: zone is still listed",
            count_entry(&list, "lan", VRMR_TYPE_ZONE), 1);
    tap_int_eq("textdir group: network is still listed",
            count_entry(&list, "home.lan", VRMR_TYPE_NETWORK), 1);

    rc = close_textdir(&tb, VRMR_BT_ZONES);
    tap_int_eq("textdir group: backend closes", rc, 0);
}

/* Finding 339: a network whose network.config is missing is skipped, but its
 * hosts must not be listed as children of a parent that is not in the
 * listing. The same applies to a zone whose zone.config is missing. */
static void test_phantom_children_not_listed(void)
{
    struct vrmr_config cfg;
    struct textdir_backend tb;
    struct listing list;
    char path[PATH_MAX];

    if (snprintf(path, sizeof(path), "%s/zones/okzone", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path), "%s/zones/okzone/zone.config",
                    root) >= (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/okzone/networks/good", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/okzone/networks/good/network.config", root) >=
                    (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/okzone/networks/good/hosts", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/okzone/networks/good/hosts/h.host", root) >=
                    (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/okzone/networks/bad", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/okzone/networks/bad/hosts", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/okzone/networks/bad/hosts/h.host", root) >=
                    (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0 ||
            snprintf(path, sizeof(path), "%s/zones/brokenzone", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/brokenzone/networks/amp", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/brokenzone/networks/amp/network.config",
                    root) >= (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/brokenzone/networks/amp/hosts", root) >=
                    (int)sizeof(path) ||
            mkdir_p(path) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/zones/brokenzone/networks/amp/hosts/x.host", root) >=
                    (int)sizeof(path) ||
            write_file(path, "ACTIVE=\"Yes\"\n") != 0) {
        tap_ok(0, "textdir zones: temporary phantom tree can be created");
        return;
    }

    (void)memset(&cfg, 0, sizeof(cfg));
    (void)memset(&tb, 0, sizeof(tb));
    cfg.max_permission = VRMR_ANY_PERMISSION;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));
    tb.cfg = &cfg;

    tap_int_eq("textdir zones: backend opens", open_textdir(&tb, 0,
            VRMR_BT_ZONES), 0);
    collect_listing(&tb, &list);

    tap_int_eq("textdir zones: valid zone is listed",
            count_entry(&list, "okzone", VRMR_TYPE_ZONE), 1);
    tap_int_eq("textdir zones: valid network is listed",
            count_entry(&list, "good.okzone", VRMR_TYPE_NETWORK), 1);
    tap_int_eq("textdir zones: valid host is listed",
            count_entry(&list, "h.good.okzone", VRMR_TYPE_HOST), 1);
    tap_int_eq("textdir zones: network with missing config is not listed",
            count_any(&list, "bad.okzone"), 0);
    tap_int_eq("textdir zones: child of missing network is not listed",
            count_any(&list, "h.bad.okzone"), 0);
    tap_int_eq("textdir zones: zone with missing config is not listed",
            count_any(&list, "brokenzone"), 0);
    tap_int_eq("textdir zones: network of missing zone is not listed",
            count_any(&list, "amp.brokenzone"), 0);
    tap_int_eq("textdir zones: host of missing zone is not listed",
            count_any(&list, "x.amp.brokenzone"), 0);

    tap_int_eq("textdir zones: backend closes", close_textdir(&tb,
            VRMR_BT_ZONES), 0);
}

int main(void)
{
    const char *tmp = getenv("TMPDIR");

    if (snprintf(root, sizeof(root), "%s/vuurmuur-group-list-XXXXXX",
                tmp != NULL && tmp[0] != '\0' ? tmp : "/tmp") >=
            (int)sizeof(root) ||
            mkdtemp(root) == NULL) {
        (void)fprintf(stdout,
                "Bail out! cannot create a temporary textdir root\n");
        return EXIT_FAILURE;
    }

    vrmr_set_trusted_owner(geteuid(), getegid());

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        remove_tree(root);
        return EXIT_FAILURE;
    }

    test_group_listing();
    test_phantom_children_not_listed();

    vrmr_test_teardown();
    vrmr_set_trusted_owner(0, 0);
    remove_tree(root);

    return tap_finish();
}
