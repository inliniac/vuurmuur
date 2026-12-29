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

/* Tier 0: textdir mutations are serialized across processes. While one
 * process holds the backend lock, a concurrent tell or ask must wait instead
 * of reading/rewriting the object in parallel; releasing the lock lets the
 * waiting operation finish. */

#include "config.h"
#include "vuurmuur.h"
#include "textdir/textdir_plugin.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

static const char fixture[] = "ACTIVE=\"Yes\"\n"
                              "MEMBER=\"pc1\"\n";

static char root[PATH_MAX];
static char rules_dir[PATH_MAX];
static char target_path[PATH_MAX];
static struct textdir_backend tb;

static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
        ATTR_FMT_PRINTF(3, 4);
static int capture_error(int errorcode ATTR_UNUSED,
        const char *head ATTR_UNUSED, char *fmt ATTR_UNUSED, ...)
{
    return 0;
}

static int write_target(void)
{
    FILE *fp = NULL;

    (void)unlink(target_path);
    fp = fopen(target_path, "w");
    if (fp == NULL)
        return -1;
    if (fwrite(fixture, 1, strlen(fixture), fp) != strlen(fixture)) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0)
        return -1;
    return chmod(target_path, 0600);
}

static size_t read_target(char *buf, size_t size)
{
    FILE *fp = fopen(target_path, "r");
    size_t n = 0;

    if (fp == NULL)
        return 0;
    if (size > 0) {
        n = fread(buf, 1, size - 1, fp);
        buf[n] = '\0';
    }
    (void)fclose(fp);
    return n;
}

static int wait_for_bytes(int fd, void *buf, size_t len, int timeout_ms)
{
    struct pollfd pfd;
    ssize_t got = 0;
    size_t total = 0;

    pfd.fd = fd;
    pfd.events = POLLIN;
    while (total < len) {
        int pr = poll(&pfd, 1, timeout_ms);

        if (pr <= 0)
            return -1;
        got = read(fd, (char *)buf + total, len - total);
        if (got <= 0)
            return -1;
        total += (size_t)got;
    }
    return 0;
}

static void test_tell_waits_for_lock(void)
{
    struct {
        int r;
    } msg;
    int lock_fd = -1;
    int pipefd[2] = {-1, -1};
    pid_t pid = -1;
    struct pollfd pfd;
    int pr = 0;
    char after[256] = "";
    int status = 0;

    if (write_target() != 0 || pipe(pipefd) != 0) {
        (void)tap_ok(0, "textdir-lock: tell fixture and pipe are ready");
        return;
    }
    lock_fd = open(root, O_RDONLY | O_DIRECTORY);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX) != 0) {
        (void)tap_ok(0, "textdir-lock: the test can lock the backend root");
        if (lock_fd >= 0)
            (void)close(lock_fd);
        (void)close(pipefd[0]);
        (void)close(pipefd[1]);
        return;
    }

    pid = fork();
    if (pid == 0) {
        int r = 0;

        (void)close(pipefd[0]);
        (void)close(lock_fd);
        vrprint.error = capture_error;
        r = tell_textdir(&tb, "rules", "MEMBER", "pc2", 0, VRMR_TYPE_RULE);
        {
            ssize_t n = write(pipefd[1], &r, sizeof(r));

            (void)n;
        }
        _exit(0);
    }
    (void)close(pipefd[1]);
    if (pid < 0) {
        (void)tap_ok(0, "textdir-lock: fork for tell test succeeded");
        (void)flock(lock_fd, LOCK_UN);
        (void)close(lock_fd);
        (void)close(pipefd[0]);
        return;
    }

    pfd.fd = pipefd[0];
    pfd.events = POLLIN;
    pr = poll(&pfd, 1, 200);
    (void)tap_int_eq("textdir-lock: an exclusive holder blocks tell", pr, 0);

    (void)flock(lock_fd, LOCK_UN);
    (void)close(lock_fd);
    (void)memset(&msg, 0, sizeof(msg));
    (void)tap_int_eq("textdir-lock: tell completes after the lock is released",
            wait_for_bytes(pipefd[0], &msg, sizeof(msg), 2000), 0);
    (void)close(pipefd[0]);
    (void)waitpid(pid, &status, 0);
    (void)tap_int_eq("textdir-lock: the unblocked tell succeeds", msg.r, 0);
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("textdir-lock: the unblocked tell wrote the update", after,
            "ACTIVE=\"Yes\"\nMEMBER=\"pc1\"\nMEMBER=\"pc2\"\n");
}

static void test_ask_waits_for_lock(void)
{
    struct {
        int r;
        char answer[64];
    } msg;
    int lock_fd = -1;
    int pipefd[2] = {-1, -1};
    pid_t pid = -1;
    struct pollfd pfd;
    int pr = 0;
    int status = 0;

    if (write_target() != 0 || pipe(pipefd) != 0) {
        (void)tap_ok(0, "textdir-lock: ask fixture and pipe are ready");
        return;
    }
    lock_fd = open(root, O_RDONLY | O_DIRECTORY);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX) != 0) {
        (void)tap_ok(0, "textdir-lock: the test can lock the backend root");
        if (lock_fd >= 0)
            (void)close(lock_fd);
        (void)close(pipefd[0]);
        (void)close(pipefd[1]);
        return;
    }

    pid = fork();
    if (pid == 0) {
        int r = 0;

        (void)close(pipefd[0]);
        (void)close(lock_fd);
        vrprint.error = capture_error;
        memset(&msg, 0, sizeof(msg));
        r = ask_textdir(&tb, "rules", "MEMBER", msg.answer,
                sizeof(msg.answer), VRMR_TYPE_RULE, 0);
        msg.r = r;
        {
            ssize_t n = write(pipefd[1], &msg, sizeof(msg));

            (void)n;
        }
        _exit(0);
    }
    (void)close(pipefd[1]);
    if (pid < 0) {
        (void)tap_ok(0, "textdir-lock: fork for ask test succeeded");
        (void)flock(lock_fd, LOCK_UN);
        (void)close(lock_fd);
        (void)close(pipefd[0]);
        return;
    }

    pfd.fd = pipefd[0];
    pfd.events = POLLIN;
    pr = poll(&pfd, 1, 200);
    (void)tap_int_eq("textdir-lock: an exclusive holder blocks ask", pr, 0);

    (void)flock(lock_fd, LOCK_UN);
    (void)close(lock_fd);
    (void)memset(&msg, 0, sizeof(msg));
    (void)tap_int_eq("textdir-lock: ask completes after the lock is released",
            wait_for_bytes(pipefd[0], &msg, sizeof(msg), 2000), 0);
    (void)close(pipefd[0]);
    (void)waitpid(pid, &status, 0);
    (void)tap_int_eq("textdir-lock: the unblocked ask succeeds", msg.r, 1);
    (void)tap_str_eq("textdir-lock: the unblocked ask reads the value",
            msg.answer, "pc1");
}

static void cleanup_tree(void)
{
    (void)unlink(target_path);
    (void)rmdir(rules_dir);
    (void)rmdir(root);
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
    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-textdirlock-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL) {
        (void)fprintf(stdout, "Bail out! setup failed\n");
        vrmr_test_teardown();
        return EXIT_FAILURE;
    }
    (void)strlcpy(rules_dir, root, sizeof(rules_dir));
    (void)strlcat(rules_dir, "/rules", sizeof(rules_dir));
    (void)strlcpy(target_path, rules_dir, sizeof(target_path));
    (void)strlcat(target_path, "/rules.conf", sizeof(target_path));
    if (mkdir(rules_dir, 0700) < 0) {
        (void)fprintf(stdout, "Bail out! rules dir setup failed\n");
        vrmr_test_teardown();
        return EXIT_FAILURE;
    }
    (void)memset(&tb, 0, sizeof(tb));
    tb.backend_open = true;
    tb.cfg = &vrmr_test_ctx.conf;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));

    test_tell_waits_for_lock();
    test_ask_waits_for_lock();

    cleanup_tree();
    vrmr_test_teardown();
    return tap_finish();
}
