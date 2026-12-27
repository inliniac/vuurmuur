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

/* Tier 0: vrmr_check_pidfile() parses the pidfile contents strictly. A PID
 * of 0 or -1 is not a process to signal: kill(0, ...) hits the caller's
 * process group and kill(-1, ...) hits every signalable process, so garbage
 * in the pidfile must read as a stale/invalid pidfile, never as a live one.
 */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static char path[PATH_MAX];

static void write_pidfile(const char *content)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL) {
        (void)fprintf(stderr, "Bail out! cannot write %s: %s\n", path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
    (void)fputs(content, fp);
    (void)fclose(fp);
}

static int file_exists(void)
{
    return access(path, F_OK) == 0;
}

static void test_pidfile_cases(void)
{
    static const char *const invalid[] = {
            "\n",
            "   \n",
            "abc\n",
            "0\n",
            "-1\n",
            "+1\n",
            "12abc\n",
            "4294967297\n",
            "9999999999999999\n",
            NULL,
    };
    pid_t pid = -2;
    int r = 0, i;
    char content[64];
    pid_t dead;

    if (snprintf(path, sizeof(path), "%s/vuurmuur-pidfile-test-XXXXXX",
                getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp") >=
            (int)sizeof(path)) {
        (void)fprintf(stderr, "Bail out! temp path too long\n");
        exit(EXIT_FAILURE);
    }
    int fd = mkstemp(path);
    if (fd < 0) {
        (void)fprintf(stderr, "Bail out! mkstemp: %s\n", strerror(errno));
        exit(EXIT_FAILURE);
    }
    close(fd);

    /* missing file is not a running daemon */
    (void)unlink(path);
    (void)tap_int_eq("pidfile: a missing file is not running",
            vrmr_check_pidfile(path, &pid), 0);

    /* our own PID is running */
    (void)snprintf(content, sizeof(content), "%ld\n", (long)getpid());
    write_pidfile(content);
    pid = -2;
    r = vrmr_check_pidfile(path, &pid);
    (void)tap_int_eq("pidfile: the live pid is reported", r, -1);
    (void)tap_int_eq(
            "pidfile: the live pid is returned", (long)pid, (long)getpid());

    /* whitespace around a valid pid is tolerated */
    (void)snprintf(content, sizeof(content), "  %ld  \n", (long)getpid());
    write_pidfile(content);
    pid = -2;
    r = vrmr_check_pidfile(path, &pid);
    (void)tap_int_eq("pidfile: a live pid with whitespace is reported", r, -1);
    (void)tap_int_eq(
            "pidfile: that pid is returned", (long)pid, (long)getpid());

    /* a pid of a process that already exited is stale and gets unlinked */
    dead = fork();
    if (dead == 0)
        _exit(0);
    if (dead > 0) {
        int status;
        (void)waitpid(dead, &status, 0);
        (void)snprintf(content, sizeof(content), "%ld\n", (long)dead);
        write_pidfile(content);
        pid = -2;
        r = vrmr_check_pidfile(path, &pid);
        (void)tap_int_eq("pidfile: a dead pid is stale", r, 0);
        (void)tap_ok(!file_exists(), "pidfile: the stale pidfile is removed");
    }

    /* garbage can never hand kill() a target <= 1 */
    for (i = 0; invalid[i] != NULL; i++) {
        char what[128];

        write_pidfile(invalid[i]);
        pid = -2;
        r = vrmr_check_pidfile(path, &pid);
        (void)snprintf(what, sizeof(what),
                "pidfile: malformed case %d is not a live process", i);
        (void)tap_int_eq(what, r, 0);
        (void)snprintf(what, sizeof(what),
                "pidfile: malformed case %d is unlinked", i);
        (void)tap_ok(!file_exists(), what);
        (void)unlink(path);
    }

    (void)unlink(path);
}

int main(void)
{
    (void)vrmr_test_setup();
    test_pidfile_cases();
    (void)vrmr_test_teardown();

    return tap_finish();
}
