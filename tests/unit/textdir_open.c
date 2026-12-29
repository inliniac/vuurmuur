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

/* Tier 0: open_textdir() failure state. A failed directory open left the
 * backend marked open and leaked the compiled name regex, so retrying failed
 * with "already open". An unusable directory must leave no regex and a
 * closed backend, and the retry after fixing the tree must succeed. */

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

static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
        ATTR_FMT_PRINTF(3, 4);
static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
{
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

static void test_open_retry(enum vrmr_backend_types backend_type,
        const char *subdir)
{
    struct vrmr_config cfg;
    struct textdir_backend tb;
    regex_t **regp = NULL;
    char bad_path[PATH_MAX];

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.max_permission = VRMR_ANY_PERMISSION;
    (void)memset(&tb, 0, sizeof(tb));
    tb.cfg = &cfg;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));

    if (backend_type == VRMR_BT_SERVICES)
        regp = &tb.servicename_reg;
    else if (backend_type == VRMR_BT_INTERFACES)
        regp = &tb.interfacename_reg;
    else
        regp = &tb.zonename_reg;

    if (strlcpy(bad_path, root, sizeof(bad_path)) >= sizeof(bad_path) ||
            strlcat(bad_path, "/", sizeof(bad_path)) >= sizeof(bad_path) ||
            strlcat(bad_path, subdir, sizeof(bad_path)) >= sizeof(bad_path) ||
            write_file(bad_path, "not a directory\n") != 0) {
        (void)tap_ok(0, "textdir-open: the bad directory fixture is written");
        return;
    }

    (void)tap_int_eq("textdir-open: a regular file at the object dir fails "
                     "open",
            open_textdir(&tb, 0, backend_type), -1);
    (void)tap_int_eq("textdir-open: failed open leaves backend_open clear",
            tb.backend_open, 0);
    (void)tap_ok(*regp == NULL,
            "textdir-open: failed open leaves no regex allocated");

    (void)unlink(bad_path);
    (void)tap_int_eq("textdir-open: retry after fixing the tree succeeds",
            open_textdir(&tb, 0, backend_type), 0);
    (void)tap_int_eq("textdir-open: retry marks the backend open",
            tb.backend_open, 1);
    (void)tap_ok(*regp != NULL, "textdir-open: retry allocates its regex");
    (void)close_textdir(&tb, backend_type);
    (void)tap_int_eq("textdir-open: close clears backend_open",
            tb.backend_open, 0);
    (void)tap_ok(*regp == NULL, "textdir-open: close releases the regex");
    (void)strlcpy(bad_path, root, sizeof(bad_path));
    (void)strlcat(bad_path, "/", sizeof(bad_path));
    (void)strlcat(bad_path, subdir, sizeof(bad_path));
    remove_tree(bad_path);
}

static void test_unknown_type(void)
{
    struct vrmr_config cfg;
    struct textdir_backend tb;

    (void)memset(&cfg, 0, sizeof(cfg));
    cfg.max_permission = VRMR_ANY_PERMISSION;
    (void)memset(&tb, 0, sizeof(tb));
    tb.cfg = &cfg;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));

    (void)tap_int_eq("textdir-open: unknown type fails open",
            open_textdir(&tb, 0, (enum vrmr_backend_types)99), -1);
    (void)tap_int_eq(
            "textdir-open: unknown type does not leave backend_open set",
            tb.backend_open, 0);
    (void)tap_ok(tb.zonename_reg == NULL && tb.servicename_reg == NULL &&
                         tb.interfacename_reg == NULL,
            "textdir-open: unknown type leaves all regex pointers clear");
}

int main(void)
{
    const char *tmpdir = getenv("TMPDIR");

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }
    vrmr_set_trusted_owner(geteuid(), getegid());
    vrprint.error = capture_error;

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";
    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-textdiro-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL) {
        (void)fprintf(stdout, "Bail out! mkdtemp failed\n");
        vrmr_test_teardown();
        return EXIT_FAILURE;
    }

    test_open_retry(VRMR_BT_SERVICES, "services");
    test_open_retry(VRMR_BT_INTERFACES, "interfaces");
    test_open_retry(VRMR_BT_ZONES, "zones");
    test_unknown_type();

    remove_tree(root);
    vrmr_test_teardown();
    return tap_finish();
}
