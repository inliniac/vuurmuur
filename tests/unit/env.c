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

/* Test-only startup environment seams used by the TUI/review harness:
 * VUURMUUR_DATADIR and VUURMUUR_TRUSTED_UID=auto. Defaults must stay
 * untouched when neither is set. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "vrmr_exec_priv.h"

/* vrmr_init() prints its env warnings through the default stdout printer;
 * keep stdout for TAP by sending those lines to stderr while it runs. */
static int init_ctx_quiet(struct vrmr_ctx *ctx)
{
    int saved = dup(STDOUT_FILENO);
    int r = -1;

    if (saved < 0)
        return -1;
    if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
        close(saved);
        return -1;
    }

    r = vrmr_init(ctx, "unit");

    (void)dup2(saved, STDOUT_FILENO);
    close(saved);
    return r;
}

int main(void)
{
    struct vrmr_ctx ctx;
    char override[PATH_MAX] = "";
    char path[PATH_MAX] = "";
    int fd = -1;
    int r = 0;
    int expected = 0;
    const char *tmp = getenv("TMPDIR");

    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";

    /* isolate from the caller's environment */
    unsetenv("VUURMUUR_DATADIR");
    unsetenv("VUURMUUR_TRUSTED_UID");
    unsetenv("VUURMUUR_SYSCONFDIR");
    unsetenv("VUURMUUR_RUNDIR");
    unsetenv("VUURMUUR_TEST_USERNAME");

    /* default: compiled-in datadir, root-owned files only */
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: vrmr_init succeeds with no overrides", r, 0);
    (void)tap_int_eq("env: default datadir is the compiled-in one",
            strcmp(ctx.conf.datadir, xstr(DATADIR)) == 0, 1);
    (void)tap_int_eq("env: default trusted owner is root:root",
            vrmr_trusted_owner_ok(0, 0), 1);
    vrmr_deinit(&ctx);

    /* VUURMUUR_DATADIR */
    if (snprintf(override, sizeof(override), "%s/vuurmuur-tui-data-XXXXXX",
                tmp) >= (int)sizeof(override)) {
        (void)fprintf(stdout, "Bail out! temp path too long\n");
        return EXIT_FAILURE;
    }
    if (mkdtemp(override) == NULL) {
        (void)fprintf(stdout, "Bail out! mkdtemp failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    setenv("VUURMUUR_DATADIR", override, 1);

    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: VUURMUUR_DATADIR init succeeds", r, 0);
    (void)tap_str_eq("env: VUURMUUR_DATADIR overrides datadir",
            ctx.conf.datadir, override);
    vrmr_deinit(&ctx);
    unsetenv("VUURMUUR_DATADIR");
    rmdir(override);

    /* VUURMUUR_TRUSTED_UID=auto */
    if (snprintf(path, sizeof(path), "%s/vuurmuur-tui-owner-XXXXXX", tmp) >=
            (int)sizeof(path)) {
        (void)fprintf(stdout, "Bail out! temp path too long\n");
        return EXIT_FAILURE;
    }
    fd = mkstemp(path);
    if (fd < 0) {
        (void)fprintf(stdout, "Bail out! mkstemp failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    if (write(fd, "x\n", 2) != 2) {
        (void)fprintf(stdout, "Bail out! write failed: %s\n",
                strerror(errno));
        (void)close(fd);
        (void)unlink(path);
        return EXIT_FAILURE;
    }
    (void)close(fd);
    (void)chmod(path, 0600);

    /* default policy rejects a file owned by the test user when not root */
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    expected = (geteuid() == 0 && getegid() == 0) ? 1 : 0;
    (void)tap_int_eq("env: default owner policy accepts only root-owned files",
            vrmr_stat_ok(&ctx.conf, path, VRMR_STATOK_WANT_FILE,
                    VRMR_STATOK_QUIET, VRMR_STATOK_MUST_EXIST),
            expected);
    vrmr_deinit(&ctx);

    /* auto trusts the current euid:egid */
    vrmr_set_trusted_owner(0, 0);
    setenv("VUURMUUR_TRUSTED_UID", "auto", 1);
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: VUURMUUR_TRUSTED_UID=auto init succeeds", r, 0);
    (void)tap_int_eq("env: auto trusts the caller's euid/gid",
            vrmr_trusted_owner_ok(geteuid(), getegid()), 1);
    (void)tap_int_eq("env: auto makes the caller-owned file readable",
            vrmr_stat_ok(&ctx.conf, path, VRMR_STATOK_WANT_FILE,
                    VRMR_STATOK_QUIET, VRMR_STATOK_MUST_EXIST),
            1);
    vrmr_deinit(&ctx);

    /* any other value is ignored, leaving the default owner policy */
    vrmr_set_trusted_owner(0, 0);
    setenv("VUURMUUR_TRUSTED_UID", "123", 1);
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: unsupported trusted-uid value still inits", r, 0);
    (void)tap_int_eq("env: unsupported trusted-uid value leaves root:root",
            vrmr_trusted_owner_ok(0, 0), 1);
    vrmr_deinit(&ctx);

    unsetenv("VUURMUUR_TRUSTED_UID");
    (void)unlink(path);

    /* VUURMUUR_RUNDIR redirects pidfile lookups away from /var/run */
    {
        char run_dir[PATH_MAX] = "";
        char pid_path[PATH_MAX] = "";
        struct vrmr_user u;
        int shmid = 0;
        pid_t pid = -1;

        if (snprintf(run_dir, sizeof(run_dir), "%s/vuurmuur-tui-run-XXXXXX",
                    tmp) >= (int)sizeof(run_dir) ||
                mkdtemp(run_dir) == NULL) {
            (void)tap_int_eq("env: run-dir fixture setup", 1, 0);
        } else {
            if (snprintf(pid_path, sizeof(pid_path), "%s/vuurmuur.pid",
                        run_dir) < (int)sizeof(pid_path)) {
                FILE *fp = fopen(pid_path, "w");
                if (fp != NULL) {
                    (void)fprintf(fp, "%ld 77\n", (long)getpid());
                    (void)fclose(fp);
                    (void)chmod(pid_path, 0600);
                }
            }
            setenv("VUURMUUR_RUNDIR", run_dir, 1);
            pid = get_vuurmuur_pid("/var/run/vuurmuur.pid", &shmid);
            (void)tap_int_eq("env: VUURMUUR_RUNDIR redirects pidfile lookup",
                    pid == getpid(), 1);
            (void)tap_int_eq("env: VUURMUUR_RUNDIR preserves shmid parse",
                    shmid, 77);
            unsetenv("VUURMUUR_RUNDIR");
            (void)unlink(pid_path);
            (void)rmdir(run_dir);
        }

        setenv("VUURMUUR_TEST_USERNAME", "tui-user", 1);
        memset(&u, 0, sizeof(u));
        (void)tap_int_eq("env: VUURMUUR_TEST_USERNAME returns success",
                vrmr_user_get_info(&u), 0);
        (void)tap_str_eq("env: VUURMUUR_TEST_USERNAME sets username",
                u.username, "tui-user");
        (void)tap_str_eq("env: VUURMUUR_TEST_USERNAME sets realusername",
                u.realusername, "tui-user");
        unsetenv("VUURMUUR_TEST_USERNAME");
    }

    return tap_finish();
}
