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

/* Tier 0: the service and interface name length contract. Their buffers are
 * 32 bytes, so only 31 name characters fit; both validators and the textdir
 * listing must agree, otherwise a 32-character name is created on disk and
 * then truncated or skipped by every listing-driven operation. */

#include "config.h"
#include "vuurmuur.h"
#include "textdir/textdir_plugin.h"

#include <dirent.h>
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
static struct textdir_backend tb;
static int errors_seen;

static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
        ATTR_FMT_PRINTF(3, 4);
static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
{
    errors_seen++;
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
    return fclose(fp) == 0 ? 0 : -1;
}

static void fill_name(char *dst, size_t len, char c)
{
    memset(dst, c, len);
    dst[len] = '\0';
}

static void join_path(char *dst, size_t size, const char *dir,
        const char *name)
{
    (void)strlcpy(dst, dir, size);
    (void)strlcat(dst, "/", size);
    (void)strlcat(dst, name, size);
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

struct list_result {
    int count;
    int found31;
    int found32;
    int found_orphan;
};

static void collect_listing(enum vrmr_backend_types backend_type,
        const char *name31, const char *name32, const char *orphan,
        struct list_result *result)
{
    char name[128] = "";
    int type = 0;

    (void)memset(result, 0, sizeof(*result));
    while (list_textdir(&tb, name, &type, backend_type) != NULL) {
        result->count++;
        if (strcmp(name, name31) == 0)
            result->found31++;
        if (strcmp(name, name32) == 0)
            result->found32++;
        if (strcmp(name, orphan) == 0)
            result->found_orphan++;
    }
}

static void test_services(void)
{
    char name31[33], name32[33], orphan[33];
    char dir[PATH_MAX], path[PATH_MAX];
    struct list_result result;

    fill_name(name31, 31, 's');
    fill_name(name32, 32, 't');
    fill_name(orphan, 32, 'o');

    (void)tap_int_eq("textdir-names: services backend opens",
            open_textdir(&tb, 0, VRMR_BT_SERVICES), 0);

    errors_seen = 0;
    (void)tap_int_eq("textdir-names: a 31-char service is accepted",
            add_textdir(&tb, name31, VRMR_TYPE_SERVICE), 0);
    (void)tap_int_eq("textdir-names: a 32-char service is rejected",
            add_textdir(&tb, name32, VRMR_TYPE_SERVICE), -1);

    join_path(dir, sizeof(dir), root, "services");
    join_path(path, sizeof(path), dir, name32);
    (void)tap_ok(access(path, F_OK) != 0,
            "textdir-names: the rejected 32-char service has no file");

    /* an orphan from an older version must be skipped without truncating it
     * into a different valid name */
    join_path(dir, sizeof(dir), root, "services");
    join_path(path, sizeof(path), dir, orphan);
    (void)tap_int_eq("textdir-names: the orphan fixture is written",
            write_file(path, "ACTIVE=\"\"\n"), 0);

    errors_seen = 0;
    collect_listing(VRMR_BT_SERVICES, name31, name32, orphan, &result);
    (void)tap_int_eq("textdir-names: the 31-char service is listed once",
            result.found31, 1);
    (void)tap_int_eq("textdir-names: the 32-char service is not listed",
            result.found32, 0);
    (void)tap_int_eq("textdir-names: the 32-char orphan is not listed",
            result.found_orphan, 0);
    (void)tap_int_eq("textdir-names: listing the orphan reports no error",
            errors_seen, 0);

    (void)close_textdir(&tb, VRMR_BT_SERVICES);
}

static void test_interfaces(void)
{
    char name31[33], name32[33], orphan[33];
    char dir[PATH_MAX], path[PATH_MAX];
    struct list_result result;

    fill_name(name31, 31, 'i');
    fill_name(name32, 32, 'j');
    fill_name(orphan, 32, 'k');

    (void)tap_int_eq("textdir-names: interfaces backend opens",
            open_textdir(&tb, 0, VRMR_BT_INTERFACES), 0);

    errors_seen = 0;
    (void)tap_int_eq("textdir-names: a 31-char interface is accepted",
            add_textdir(&tb, name31, VRMR_TYPE_INTERFACE), 0);
    (void)tap_int_eq("textdir-names: a 32-char interface is rejected",
            add_textdir(&tb, name32, VRMR_TYPE_INTERFACE), -1);

    join_path(dir, sizeof(dir), root, "interfaces");
    join_path(path, sizeof(path), dir, name32);
    (void)strlcat(path, ".conf", sizeof(path));
    (void)tap_ok(access(path, F_OK) != 0,
            "textdir-names: the rejected 32-char interface has no file");

    join_path(dir, sizeof(dir), root, "interfaces");
    join_path(path, sizeof(path), dir, orphan);
    (void)strlcat(path, ".conf", sizeof(path));
    (void)tap_int_eq("textdir-names: the interface orphan fixture is written",
            write_file(path, "ACTIVE=\"\"\n"), 0);

    errors_seen = 0;
    collect_listing(VRMR_BT_INTERFACES, name31, name32, orphan, &result);
    (void)tap_int_eq("textdir-names: the 31-char interface is listed once",
            result.found31, 1);
    (void)tap_int_eq("textdir-names: the 32-char interface is not listed",
            result.found32, 0);
    (void)tap_int_eq("textdir-names: the 32-char interface orphan is not "
                     "listed",
            result.found_orphan, 0);
    (void)tap_int_eq("textdir-names: listing the interface orphan reports no "
                     "error",
            errors_seen, 0);

    (void)close_textdir(&tb, VRMR_BT_INTERFACES);
}

static void test_validators(void)
{
    char name31[33], name32[33];

    fill_name(name31, 31, 'v');
    fill_name(name32, 32, 'w');

    (void)tap_int_eq("textdir-names: validator accepts 31-char service",
            vrmr_validate_servicename(name31,
                    vrmr_test_ctx.reg.servicename),
            0);
    (void)tap_int_eq("textdir-names: validator rejects 32-char service",
            vrmr_validate_servicename(name32,
                    vrmr_test_ctx.reg.servicename),
            -1);
    (void)tap_int_eq("textdir-names: validator accepts 31-char interface",
            vrmr_validate_interfacename(name31,
                    vrmr_test_ctx.reg.interfacename),
            0);
    (void)tap_int_eq("textdir-names: validator rejects 32-char interface",
            vrmr_validate_interfacename(name32,
                    vrmr_test_ctx.reg.interfacename),
            -1);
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
    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-textdirnames-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL) {
        (void)fprintf(stdout, "Bail out! mkdtemp failed\n");
        vrmr_test_teardown();
        return EXIT_FAILURE;
    }

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.max_permission = VRMR_ANY_PERMISSION;
    (void)memset(&tb, 0, sizeof(tb));
    tb.cfg = &cfg;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));

    test_validators();
    test_services();
    test_interfaces();

    remove_tree(root);
    vrmr_test_teardown();
    return tap_finish();
}
