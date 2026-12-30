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

/* Tier 0: open_logfile()/open_vuurmuurlog()/reopen_vuurmuurlog() creating
 * the traffic log. The traffic log records every connection, so a file that
 * does not exist yet (e.g. rotated away before open or before a failed
 * reload) must be created 0600 like check_logfile() does, not with the
 * umask-derived mode fopen() would pick. Existing files still go through
 * vrmr_stat_ok()'s owner and MAX_PERMISSION checks. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../vuurmuur_log/logfile.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

static char root[PATH_MAX];
static char traffic_path[PATH_MAX];
static struct vrmr_config cnf;

static mode_t path_mode(void)
{
    struct stat st;

    if (stat(traffic_path, &st) < 0)
        return (mode_t)-1;

    return st.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO);
}

static void read_file(const char *path, char *buf, size_t size)
{
    FILE *fp = NULL;
    size_t n = 0;

    if (size == 0)
        return;

    buf[0] = '\0';
    if ((fp = fopen(path, "r")) == NULL)
        return;

    n = fread(buf, 1, size - 1, fp);
    buf[n] = '\0';
    (void)fclose(fp);
}

static void test_missing_log_created_0600(void)
{
    FILE *fp = NULL;
    char contents[128] = "";

    (void)unlink(traffic_path);

    (void)tap_int_eq("traffic log: opening a missing file succeeds",
            open_vuurmuurlog(&cnf, &fp), 0);
    (void)tap_non_null("traffic log: handle returned for a missing file", fp);
    (void)tap_int_eq("traffic log: newly created file is 0600",
            (long)path_mode(), 0600);

    if (fp != NULL) {
        (void)fputs("connection data\n", fp);
        (void)fflush(fp);
        (void)fclose(fp);
        fp = NULL;
    }

    read_file(traffic_path, contents, sizeof(contents));
    (void)tap_str_eq("traffic log: new file can be written", contents,
            "connection data\n");
}

static void test_existing_log_kept_and_repaired(void)
{
    FILE *fp = NULL;
    char contents[128] = "";

    (void)unlink(traffic_path);
    if ((fp = fopen(traffic_path, "w")) == NULL) {
        (void)tap_ok(0, "traffic log: existing file fixture could be created");
        return;
    }
    (void)fputs("old line\n", fp);
    (void)fclose(fp);
    if (chmod(traffic_path, 0644) < 0)
        (void)fprintf(stderr, "# chmod %s: %s\n", traffic_path,
                strerror(errno));

    (void)tap_int_eq("traffic log: existing fixture starts 0644",
            (long)path_mode(), 0644);

    fp = NULL;
    (void)tap_int_eq("traffic log: opening an existing file succeeds",
            open_vuurmuurlog(&cnf, &fp), 0);
    (void)tap_non_null("traffic log: handle returned for an existing file",
            fp);
    (void)tap_int_eq("traffic log: existing 0644 file is repaired to 0600",
            (long)path_mode(), 0600);

    if (fp != NULL) {
        (void)fputs("new line\n", fp);
        (void)fflush(fp);
        (void)fclose(fp);
        fp = NULL;
    }

    read_file(traffic_path, contents, sizeof(contents));
    (void)tap_str_eq("traffic log: existing content is kept and appended to",
            contents, "old line\nnew line\n");
}

static void test_reopen_after_rotation_creates_0600(void)
{
    FILE *fp = NULL;
    char contents[128] = "";

    (void)unlink(traffic_path);
    (void)tap_int_eq("traffic log: initial open before rotation succeeds",
            open_vuurmuurlog(&cnf, &fp), 0);
    if (fp != NULL) {
        (void)fputs("before rotation\n", fp);
        (void)fflush(fp);
    }
    (void)tap_int_eq("traffic log: rotated-away file is removed",
            unlink(traffic_path), 0);

    (void)tap_int_eq("traffic log: reopen after rotation succeeds",
            reopen_vuurmuurlog(&cnf, &fp), 0);
    (void)tap_non_null("traffic log: reopened handle returned", fp);
    (void)tap_int_eq("traffic log: rotated file recreated 0600",
            (long)path_mode(), 0600);

    if (fp != NULL) {
        (void)fputs("after rotation\n", fp);
        (void)fflush(fp);
        (void)fclose(fp);
        fp = NULL;
    }

    read_file(traffic_path, contents, sizeof(contents));
    (void)tap_str_eq("traffic log: writes go to the recreated file", contents,
            "after rotation\n");
}

static void test_creation_does_not_rely_on_umask(void)
{
    FILE *fp = NULL;

    (void)unlink(traffic_path);
    (void)umask(0000);
    (void)tap_int_eq("traffic log: open succeeds under umask 0000",
            open_vuurmuurlog(&cnf, &fp), 0);
    (void)tap_int_eq("traffic log: owner-only even under umask 0000",
            (long)path_mode(), 0600);
    if (fp != NULL)
        (void)fclose(fp);
    (void)umask(0022);
}

static void test_symlink_rejected(void)
{
    char target[PATH_MAX];
    char contents[128] = "";
    FILE *fp = (FILE *)1;

    if (snprintf(target, sizeof(target), "%s/secret-target", root) >=
            (int)sizeof(target)) {
        (void)tap_ok(0, "traffic log: symlink target path fits");
        return;
    }
    (void)unlink(target);
    if ((fp = fopen(target, "w")) == NULL) {
        (void)tap_ok(0, "traffic log: symlink target can be created");
        return;
    }
    (void)fputs("secret\n", fp);
    (void)fclose(fp);
    if (chmod(target, 0600) < 0)
        (void)fprintf(stderr, "# chmod %s: %s\n", target, strerror(errno));

    (void)unlink(traffic_path);
    if (symlink(target, traffic_path) != 0) {
        (void)tap_ok(0, "traffic log: symlink fixture can be created");
        (void)unlink(target);
        return;
    }

    fp = (FILE *)1;
    (void)tap_int_eq("traffic log: symlink is rejected",
            open_vuurmuurlog(&cnf, &fp), -1);
    (void)tap_is_null("traffic log: rejected symlink leaves no handle", fp);
    read_file(target, contents, sizeof(contents));
    (void)tap_str_eq("traffic log: symlink target is untouched", contents,
            "secret\n");

    (void)unlink(traffic_path);
    (void)unlink(target);
}

static void test_missing_directory_fails(void)
{
    struct vrmr_config bad = cnf;
    FILE *fp = (FILE *)1;
    char path[PATH_MAX] = "";

    if (snprintf(path, sizeof(path), "%s/no-such-dir/traffic.log", root) >=
            (int)sizeof(path)) {
        (void)tap_ok(0, "traffic log: missing directory path fits");
        return;
    }
    (void)strlcpy(bad.trafficlog_location, path,
            sizeof(bad.trafficlog_location));

    (void)tap_int_eq("traffic log: missing directory is an error",
            open_vuurmuurlog(&bad, &fp), -1);
    (void)tap_is_null("traffic log: failed open leaves no handle", fp);
}

int main(void)
{
    const char *tmpdir = getenv("TMPDIR");
    mode_t old_umask = 0;

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";

    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-logfile-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL) {
        (void)fprintf(stderr, "Bail out! mkdtemp in %s failed: %s\n", tmpdir,
                strerror(errno));
        return EXIT_FAILURE;
    }

    if (snprintf(traffic_path, sizeof(traffic_path), "%s/traffic.log", root) >=
            (int)sizeof(traffic_path)) {
        (void)fprintf(stderr, "Bail out! traffic log path too long\n");
        (void)rmdir(root);
        return EXIT_FAILURE;
    }

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        (void)rmdir(root);
        return EXIT_FAILURE;
    }

    /* the files we write are owned by us, not by root */
    vrmr_set_trusted_owner(geteuid(), getegid());
    cnf = vrmr_test_ctx.conf;
    cnf.max_permission = VRMR_DEFAULT_MAX_PERMISSION;
    if (strlcpy(cnf.trafficlog_location, traffic_path,
                sizeof(cnf.trafficlog_location)) >=
            sizeof(cnf.trafficlog_location)) {
        (void)fprintf(stdout, "Bail out! traffic log path too long\n");
        vrmr_test_teardown();
        (void)rmdir(root);
        return EXIT_FAILURE;
    }

    /* match the usual system umask, under which fopen() gave 0644 */
    old_umask = umask(0022);

    test_missing_log_created_0600();
    test_existing_log_kept_and_repaired();
    test_reopen_after_rotation_creates_0600();
    test_creation_does_not_rely_on_umask();
    test_symlink_rejected();
    test_missing_directory_fails();

    (void)umask(old_umask);
    vrmr_test_teardown();
    (void)unlink(traffic_path);
    (void)rmdir(root);

    return tap_finish();
}
