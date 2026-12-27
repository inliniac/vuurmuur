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

/* Test-only startup environment seams used by the TUI/review harness. Defaults
 * must stay untouched when unset, and every active override has to warn. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "vrmr_exec_priv.h"

/* vrmr_init() and the pid/username helpers print warnings and errors through
 * the default stdout printer; capture them so TAP output stays clean and the
 * messages can be asserted on. */
static char warn_buf[8192];

static int capture_begin(FILE **fp_out, int *saved_out)
{
    FILE *fp = tmpfile();

    if (fp == NULL)
        return -1;
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    if (saved < 0) {
        fclose(fp);
        return -1;
    }
    if (dup2(fileno(fp), STDOUT_FILENO) < 0) {
        close(saved);
        fclose(fp);
        return -1;
    }
    *fp_out = fp;
    *saved_out = saved;
    return 0;
}

static void capture_end(FILE *fp, int saved)
{
    fflush(stdout);
    (void)dup2(saved, STDOUT_FILENO);
    close(saved);
    rewind(fp);
    size_t n = fread(warn_buf, 1, sizeof(warn_buf) - 1, fp);
    warn_buf[n] = '\0';
    fclose(fp);
}

static int warn_has(const char *needle)
{
    return strstr(warn_buf, needle) != NULL;
}

static int init_ctx_quiet(struct vrmr_ctx *ctx)
{
    FILE *fp = NULL;
    int saved = -1;
    int r;

    if (capture_begin(&fp, &saved) < 0)
        return -1;
    r = vrmr_init(ctx, "unit");
    capture_end(fp, saved);
    return r;
}

static int user_info_quiet(struct vrmr_user *u)
{
    FILE *fp = NULL;
    int saved = -1;
    int r;

    if (capture_begin(&fp, &saved) < 0)
        return -1;
    r = vrmr_user_get_info(u);
    capture_end(fp, saved);
    return r;
}

static pid_t get_pid_quiet(const char *pidfile, int *shmid)
{
    FILE *fp = NULL;
    int saved = -1;
    pid_t pid;

    if (capture_begin(&fp, &saved) < 0)
        return -1;
    pid = get_vuurmuur_pid((char *)pidfile, shmid);
    capture_end(fp, saved);
    return pid;
}

static int create_shm(size_t size)
{
    int id = shmget(IPC_PRIVATE, size, IPC_CREAT | 0600);

    for (int i = 0; i < 3 && id == 0; i++) {
        (void)shmctl(id, IPC_RMID, NULL);
        id = shmget(IPC_PRIVATE, size, IPC_CREAT | 0600);
    }
    return id;
}

static int write_pidfile(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL)
        return -1;
    int r = fprintf(fp, "%s", content) < 0 ? -1 : 0;
    if (fclose(fp) != 0)
        r = -1;
    (void)chmod(path, 0600);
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
    unsetenv("VUURMUUR_TRAFFIC_DIR");
    unsetenv("VUURMUUR_TEST_USERNAME");
    unsetenv("VUURMUUR_CONNTRACK_FIXTURE");
    unsetenv("VUURMUUR_ALLOW_NONROOT");
    unsetenv("SUDO_USER");
    unsetenv("SUDO_UID");

    /* default: compiled-in datadir, root-owned files only */
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: vrmr_init succeeds with no overrides", r, 0);
    (void)tap_int_eq("env: default datadir is the compiled-in one",
            strcmp(ctx.conf.datadir, xstr(DATADIR)) == 0, 1);
    (void)tap_int_eq("env: default traffic dir is the compiled-in one",
            strcmp(ctx.conf.traffic_dir, VRMR_DEFAULT_TRAFFIC_DIR) == 0, 1);
    (void)tap_int_eq("env: default trusted owner is root:root",
            vrmr_trusted_owner_ok(0, 0), 1);
    (void)tap_int_eq("env: defaults emit no override warnings",
            warn_has("VUURMUUR_"), 0);
    (void)tap_int_eq("env: unprivileged opt-in is off by default",
            vrmr_allow_unprivileged(), 0);
    vrmr_deinit(&ctx);

    /* VUURMUUR_ALLOW_NONROOT=1 allows the non-root gate and warns */
    setenv("VUURMUUR_ALLOW_NONROOT", "1", 1);
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: VUURMUUR_ALLOW_NONROOT=1 init succeeds", r, 0);
    (void)tap_int_eq("env: VUURMUUR_ALLOW_NONROOT=1 enables the opt-in",
            vrmr_allow_unprivileged(), 1);
    (void)tap_int_eq("env: VUURMUUR_ALLOW_NONROOT=1 warns",
            warn_has("VUURMUUR_ALLOW_NONROOT=1"), 1);
    vrmr_deinit(&ctx);

    /* any other value is ignored, leaving the gate closed */
    setenv("VUURMUUR_ALLOW_NONROOT", "yes", 1);
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: unknown allow-nonroot value still inits", r, 0);
    (void)tap_int_eq("env: unknown allow-nonroot value keeps opt-in off",
            vrmr_allow_unprivileged(), 0);
    (void)tap_int_eq("env: unknown allow-nonroot value warns",
            warn_has("ignoring unknown VUURMUUR_ALLOW_NONROOT='yes'"), 1);
    vrmr_deinit(&ctx);
    unsetenv("VUURMUUR_ALLOW_NONROOT");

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
    (void)tap_int_eq("env: VUURMUUR_DATADIR warns about the override",
            warn_has("VUURMUUR_DATADIR") && warn_has(override), 1);
    vrmr_deinit(&ctx);
    unsetenv("VUURMUUR_DATADIR");
    rmdir(override);

    /* VUURMUUR_TRAFFIC_DIR */
    if (snprintf(override, sizeof(override),
                "%s/vuurmuur-tui-traffic-XXXXXX", tmp) >=
            (int)sizeof(override)) {
        (void)fprintf(stdout, "Bail out! temp path too long\n");
        return EXIT_FAILURE;
    }
    if (mkdtemp(override) == NULL) {
        (void)fprintf(stdout, "Bail out! mkdtemp failed: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    setenv("VUURMUUR_TRAFFIC_DIR", override, 1);
    memset(&ctx, 0, sizeof(ctx));
    r = init_ctx_quiet(&ctx);
    (void)tap_int_eq("env: VUURMUUR_TRAFFIC_DIR init succeeds", r, 0);
    (void)tap_str_eq("env: VUURMUUR_TRAFFIC_DIR overrides traffic_dir",
            ctx.conf.traffic_dir, override);
    (void)tap_int_eq("env: VUURMUUR_TRAFFIC_DIR warns about the override",
            warn_has("VUURMUUR_TRAFFIC_DIR") && warn_has(override), 1);
    vrmr_deinit(&ctx);
    unsetenv("VUURMUUR_TRAFFIC_DIR");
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
    {
        struct stat st;
        expected = (stat(path, &st) == 0 && st.st_uid == 0 &&
                           st.st_gid == 0)
                ? 1
                : 0;
    }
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
    (void)tap_int_eq("env: VUURMUUR_TRUSTED_UID=auto warns",
            warn_has("VUURMUUR_TRUSTED_UID=auto") &&
                    warn_has("invoking user"),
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
    (void)tap_int_eq("env: unsupported trusted-uid value warns",
            warn_has("ignoring unknown VUURMUUR_TRUSTED_UID='123'"), 1);
    vrmr_deinit(&ctx);

    unsetenv("VUURMUUR_TRUSTED_UID");
    (void)unlink(path);

    /* VUURMUUR_RUNDIR redirects pidfile lookups away from /var/run and the
     * pidfile must point at a valid, caller-owned shared memory segment */
    {
        char run_dir[PATH_MAX] = "";
        char pid_path[PATH_MAX] = "";
        struct vrmr_user u;
        int shmid = 0;
        pid_t pid = -1;
        int seg = -1;
        int tiny = -1;

        if (snprintf(run_dir, sizeof(run_dir), "%s/vuurmuur-tui-run-XXXXXX",
                    tmp) >= (int)sizeof(run_dir) ||
                mkdtemp(run_dir) == NULL ||
                snprintf(pid_path, sizeof(pid_path), "%s/vuurmuur.pid",
                        run_dir) >= (int)sizeof(pid_path)) {
            (void)tap_int_eq("env: run-dir fixture setup", 1, 0);
        } else {
            char line[64] = "";
            setenv("VUURMUUR_RUNDIR", run_dir, 1);
            memset(&ctx, 0, sizeof(ctx));
            r = init_ctx_quiet(&ctx);
            (void)tap_int_eq("env: VUURMUUR_RUNDIR init succeeds", r, 0);
            (void)tap_int_eq("env: VUURMUUR_RUNDIR warns about override",
                    warn_has("VUURMUUR_RUNDIR") && warn_has(run_dir), 1);
            vrmr_deinit(&ctx);

            (void)tap_int_eq("env: shmid owner accepts matching uid/cuid",
                    vrmr_shmid_owner_ok(1000, 1000, 1000), 1);
            (void)tap_int_eq("env: shmid owner rejects mutable uid spoof",
                    vrmr_shmid_owner_ok(0, 1000, 1000), 0);
            (void)tap_int_eq("env: shmid owner rejects other creator uid",
                    vrmr_shmid_owner_ok(1000, 0, 1000), 0);

            seg = create_shm(sizeof(struct vrmr_shm_table));
            tiny = create_shm(1);
            if (seg > 0) {
                (void)snprintf(line, sizeof(line), "%ld %d\n",
                        (long)getpid(), seg);
                if (write_pidfile(pid_path, line) == 0) {
                    pid = get_pid_quiet("/var/run/vuurmuur.pid", &shmid);
                    (void)tap_int_eq("env: VUURMUUR_RUNDIR redirects pidfile "
                                     "lookup",
                            pid == getpid(), 1);
                    (void)tap_int_eq("env: valid shmid is returned", shmid,
                            seg);

                    /* the pid token has to match the segment creator */
                    (void)snprintf(line, sizeof(line), "%ld %d\n",
                            (long)(getpid() == 1 ? 2 : 1), seg);
                    (void)write_pidfile(pid_path, line);
                    shmid = 0;
                    pid = get_pid_quiet("/var/run/vuurmuur.pid", &shmid);
                    (void)tap_int_eq("env: pid/shm creator mismatch rejected",
                            pid, -1);
                    (void)tap_int_eq("env: pid/shm mismatch reported",
                            warn_has("created by pid") && shmid <= 0, 1);
                }

                /* creator can spoof the mutable uid via IPC_SET; the
                 * immutable cuid must still reject the segment */
                {
                    int spoof = create_shm(sizeof(struct vrmr_shm_table));
                    if (spoof > 0) {
                        struct shmid_ds ds;
                        int set_ok = 0;
                        if (shmctl(spoof, IPC_STAT, &ds) == 0) {
                            ds.shm_perm.uid = (geteuid() == 0) ? 1 : 0;
                            if (shmctl(spoof, IPC_SET, &ds) == 0)
                                set_ok = 1;
                        }
                        if (set_ok) {
                            (void)snprintf(line, sizeof(line), "%ld %d\n",
                                    (long)getpid(), spoof);
                            (void)write_pidfile(pid_path, line);
                            shmid = 0;
                            pid = get_pid_quiet(
                                    "/var/run/vuurmuur.pid", &shmid);
                            (void)tap_int_eq(
                                    "env: IPC_SET uid spoof rejected", pid,
                                    -1);
                            (void)tap_int_eq(
                                    "env: spoofed owner reported",
                                    warn_has("owned by uid") && shmid <= 0, 1);
                        } else {
                            tap_note("IPC_SET spoof not permitted; skipped");
                        }
                        (void)shmctl(spoof, IPC_RMID, NULL);
                    } else {
                        tap_note("SysV shm unavailable; skipping spoof case");
                    }
                }
            } else {
                tap_note("SysV shm unavailable; skipping valid shmid case");
            }

            if (tiny > 0) {
                (void)snprintf(
                        line, sizeof(line), "%ld %d\n", (long)getpid(), tiny);
                (void)write_pidfile(pid_path, line);
                shmid = 0;
                pid = get_pid_quiet("/var/run/vuurmuur.pid", &shmid);
                (void)tap_int_eq("env: too-small shmid is rejected", pid, -1);
                (void)tap_int_eq("env: too-small shmid rejected with warning",
                        warn_has("too small") && shmid <= 0, 1);
            }

            /* a missing segment is rejected before shmat; the error names
             * the redirected pidfile path */
            (void)write_pidfile(pid_path, "123 2147483647\n");
            shmid = 0;
            pid = get_pid_quiet("/var/run/vuurmuur.pid", &shmid);
            (void)tap_int_eq("env: missing shmid is rejected", pid, -1);
            (void)tap_int_eq("env: missing shmid rejected with warning",
                    warn_has("cannot access shmid") && warn_has(run_dir) &&
                            shmid <= 0,
                    1);

            /* pid zero is not a valid target for kill() */
            (void)snprintf(line, sizeof(line), "0 %d\n",
                    seg > 0 ? seg : 1);
            (void)write_pidfile(pid_path, line);
            shmid = 0;
            pid = get_pid_quiet("/var/run/vuurmuur.pid", &shmid);
            (void)tap_int_eq("env: pid zero is rejected", pid, -1);
            (void)tap_int_eq("env: pid zero error names the pid",
                    warn_has("pid string '0'"), 1);

            (void)write_pidfile(pid_path, "123\n");
            shmid = 0;
            pid = get_pid_quiet("/var/run/vuurmuur.pid", &shmid);
            (void)tap_int_eq("env: missing shmid token is rejected", pid, -1);
            (void)tap_int_eq("env: missing token is malformed",
                    warn_has("malformed pid file"), 1);

            unsetenv("VUURMUUR_RUNDIR");
            (void)unlink(pid_path);
            (void)rmdir(run_dir);
            if (seg > 0)
                (void)shmctl(seg, IPC_RMID, NULL);
            if (tiny > 0)
                (void)shmctl(tiny, IPC_RMID, NULL);
        }

        setenv("VUURMUUR_TEST_USERNAME", "tui-user", 1);
        memset(&u, 0, sizeof(u));
        (void)tap_int_eq("env: VUURMUUR_TEST_USERNAME returns success",
                user_info_quiet(&u), 0);
        (void)tap_str_eq("env: VUURMUUR_TEST_USERNAME sets username",
                u.username, "tui-user");
        (void)tap_str_eq("env: VUURMUUR_TEST_USERNAME sets realusername",
                u.realusername, "tui-user");
        (void)tap_int_eq("env: VUURMUUR_TEST_USERNAME warns about override",
                warn_has("VUURMUUR_TEST_USERNAME") && warn_has("tui-user"), 1);

        setenv("VUURMUUR_TEST_USERNAME", "", 1);
        memset(&u, 0, sizeof(u));
        (void)user_info_quiet(&u);
        (void)tap_int_eq("env: empty VUURMUUR_TEST_USERNAME is not applied",
                strcmp(u.username, "tui-user") != 0, 1);
        (void)tap_int_eq("env: empty VUURMUUR_TEST_USERNAME still warns",
                warn_has("VUURMUUR_TEST_USERNAME"), 1);
        unsetenv("VUURMUUR_TEST_USERNAME");
    }

    /* SUDO_USER/SUDO_UID identify the original user when sudo allocated a
     * root-owned pty; both must agree with the password database. */
    {
        struct vrmr_user u;
        struct passwd *self = getpwuid(getuid());
        struct passwd *entry = NULL;
        char self_name[64] = "";
        char other_name[64] = "";
        char uid_buf[32] = "";
        uid_t self_uid = getuid();
        uid_t other_uid = self_uid;
        int other_found = 0;

        if (self != NULL)
            (void)strlcpy(self_name, self->pw_name, sizeof(self_name));

        setpwent();
        while ((entry = getpwent()) != NULL) {
            if (entry->pw_name == NULL || entry->pw_name[0] == '\0' ||
                    entry->pw_uid == self_uid || entry->pw_uid == 0)
                continue;
            other_uid = entry->pw_uid;
            (void)strlcpy(other_name, entry->pw_name,
                    sizeof(other_name));
            other_found = 1;
            break;
        }
        endpwent();

        if (other_found) {
            (void)snprintf(uid_buf, sizeof(uid_buf), "%lu",
                    (unsigned long)other_uid);
            setenv("SUDO_USER", other_name, 1);
            setenv("SUDO_UID", uid_buf, 1);
            memset(&u, 0, sizeof(u));
            (void)tap_int_eq("env: SUDO_USER/SUDO_UID returns success",
                    user_info_quiet(&u), 0);
            (void)tap_str_eq("env: SUDO_USER sets realusername",
                    u.realusername, other_name);
            (void)tap_int_eq("env: SUDO_UID sets realuser",
                    (unsigned long)u.realuser,
                    (unsigned long)other_uid);
            if (self_name[0] != '\0') {
                (void)tap_str_eq("env: SUDO_USER keeps effective username",
                        u.username, self_name);
            }

            /* malformed SUDO_UID is ignored */
            setenv("SUDO_UID", "not-a-uid", 1);
            memset(&u, 0, sizeof(u));
            (void)user_info_quiet(&u);
            (void)tap_int_eq("env: malformed SUDO_UID is ignored",
                    !(u.realuser == other_uid &&
                            strcmp(u.realusername, other_name) == 0),
                    1);

            /* mismatched SUDO_USER/SUDO_UID is ignored */
            (void)snprintf(uid_buf, sizeof(uid_buf), "%lu",
                    (unsigned long)other_uid + 1);
            setenv("SUDO_UID", uid_buf, 1);
            memset(&u, 0, sizeof(u));
            (void)user_info_quiet(&u);
            (void)tap_int_eq("env: mismatched SUDO_UID is ignored",
                    !(u.realuser == other_uid &&
                            strcmp(u.realusername, other_name) == 0),
                    1);

            /* non-existent SUDO_USER is ignored */
            (void)snprintf(uid_buf, sizeof(uid_buf), "%lu",
                    (unsigned long)other_uid);
            setenv("SUDO_UID", uid_buf, 1);
            setenv("SUDO_USER", "vuurmuur-no-such-sudo-user", 1);
            memset(&u, 0, sizeof(u));
            (void)user_info_quiet(&u);
            (void)tap_int_eq("env: unknown SUDO_USER is ignored",
                    !(u.realuser == other_uid &&
                            strcmp(u.realusername, other_name) == 0),
                    1);
        }
        unsetenv("SUDO_USER");
        unsetenv("SUDO_UID");
    }

    /* VUURMUUR_CONNTRACK_FIXTURE feeds connection data and warnings */
    {
        char fix_path[PATH_MAX] = "";
        int fd2 = -1;
        uint32_t tcp = 0, udp = 0, other = 0;

        if (snprintf(fix_path, sizeof(fix_path),
                    "%s/vuurmuur-tui-conn-XXXXXX", tmp) >=
                (int)sizeof(fix_path)) {
            (void)tap_int_eq("env: conntrack fixture path too long", 1, 0);
        } else {
            fd2 = mkstemp(fix_path);
            if (fd2 < 0) {
                (void)tap_int_eq("env: conntrack fixture setup", 1, 0);
            } else {
                const char *fixture =
                        "# test fixture\n"
                        "tcp 10.0.0.5 40000 10.1.0.10 443 established "
                        "2 100 1 50 helper1\n"
                        "udp 10.0.0.5 5353 10.1.0.10 53 established "
                        "1 20 1 10\n"
                        "icmp 10.0.0.5 0 10.1.0.10 8 established "
                        "1 10 1 10\n";
                if (write(fd2, fixture, strlen(fixture)) !=
                        (ssize_t)strlen(fixture)) {
                    (void)tap_int_eq("env: conntrack fixture write", 1, 0);
                }
                (void)close(fd2);

                setenv("VUURMUUR_CONNTRACK_FIXTURE", fix_path, 1);
                memset(&ctx, 0, sizeof(ctx));
                r = init_ctx_quiet(&ctx);
                (void)tap_int_eq("env: conntrack fixture init succeeds", r, 0);
                (void)tap_int_eq("env: conntrack fixture warns",
                        warn_has("VUURMUUR_CONNTRACK_FIXTURE") &&
                                warn_has(fix_path),
                        1);
                vrmr_deinit(&ctx);

                r = vrmr_conn_count_connections_api(&tcp, &udp, &other);
                (void)tap_int_eq("env: conntrack count succeeds", r, 0);
                (void)tap_int_eq("env: conntrack fixture tcp count", tcp, 1);
                (void)tap_int_eq("env: conntrack fixture udp count", udp, 1);
                (void)tap_int_eq("env: conntrack fixture other count", other,
                        1);

                /* malformed line must fail the count and name the line */
                fd2 = open(fix_path, O_WRONLY | O_TRUNC);
                if (fd2 >= 0) {
                    const char *bad = "tcp not-an-ip 1 10.0.0.1 2 established "
                                      "1 1 1 1\n";
                    if (write(fd2, bad, strlen(bad)) !=
                            (ssize_t)strlen(bad)) {
                        (void)tap_int_eq("env: conntrack fixture rewrite", 1,
                                0);
                    }
                    (void)close(fd2);
                }
                {
                    FILE *fp = NULL;
                    int saved = -1;
                    if (capture_begin(&fp, &saved) == 0) {
                        r = vrmr_conn_count_connections_api(&tcp, &udp,
                                &other);
                        capture_end(fp, saved);
                    }
                }
                (void)tap_int_eq("env: malformed conntrack fixture rejected",
                        r, -1);
                (void)tap_int_eq("env: malformed conntrack fixture error",
                        warn_has("invalid conntrack fixture line 1"), 1);

                unsetenv("VUURMUUR_CONNTRACK_FIXTURE");
                (void)unlink(fix_path);
            }
        }
    }

    return tap_finish();
}
