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

/* Tier 0: how libvuurmuur_exec_command() maps a child's wait status. Every
 * caller in the tree tests the result against 0, so a command that died from a
 * signal must come back non-zero. No root, no firewall: plain /bin/sh. */

#include "config.h"
#include "vuurmuur.h"

#include <signal.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/vrmr_exec_priv.h"

/* Interpose waitpid() so the stop-flag race between the precheck and the
 * wait can be forced deterministically: arm the flag, then set the shared
 * stop request on the first waitpid() call from libvuurmuur. */
static int waitpid_race_arm = 0;
static int waitpid_race_hit = 0;

pid_t waitpid(pid_t pid, int *status, int options)
{
    if (waitpid_race_arm && !waitpid_race_hit) {
        waitpid_race_hit = 1;
        vrmr_stop_requested = 1;
    }
    return (pid_t)syscall(SYS_wait4, pid, status, options, NULL);
}

static int run(const char *script)
{
    const char *path = "/bin/sh";
    const char *argv[] = {path, "-c", script, NULL};

    /* the implementation ignores cnf */
    return libvuurmuur_exec_command(&vrmr_test_ctx.conf, path, argv, NULL);
}

/* the other way this tree runs a command: popen, read to EOF, close. The status
 * of the child only exists at the close, and one caller (the system chain
 * listing that decides what gets flushed) acts on it. */
static int read_status(const char *script)
{
    struct vrmr_cmdout co;
    char line[128] = "";

    if (vrmr_cmdout_open(&co, &vrmr_test_ctx.conf, script) != 0)
        return (-42);

    while (vrmr_cmdout_nextline(&co, line, sizeof(line)) != NULL) {
        ;
    }

    return vrmr_cmdout_close(&co);
}

static void stop_alarm(int sig ATTR_UNUSED)
{
    vrmr_stop_requested = 1;
}

static long elapsed_ms(const struct timeval *start, const struct timeval *end)
{
    return (long)(end->tv_sec - start->tv_sec) * 1000L +
           (long)(end->tv_usec - start->tv_usec) / 1000L;
}

static void test_stop_interrupts_command_wait(void)
{
    struct sigaction sa, old_sa;
    struct itimerval timer;
    struct timeval start, end;
    int rc;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &old_sa) != 0) {
        tap_ok(0, "stop: install SIGALRM handler");
        return;
    }

    vrmr_stop_requested = 0;
    memset(&timer, 0, sizeof(timer));
    timer.it_value.tv_usec = 150000;
    (void)setitimer(ITIMER_REAL, &timer, NULL);
    (void)gettimeofday(&start, NULL);

    rc = run("exec sleep 30");

    (void)gettimeofday(&end, NULL);
    memset(&timer, 0, sizeof(timer));
    (void)setitimer(ITIMER_REAL, &timer, NULL);
    (void)sigaction(SIGALRM, &old_sa, NULL);

    tap_int_eq("stop: interrupted command wait reports failure", rc, -1);
    tap_ok(elapsed_ms(&start, &end) < 3000,
            "stop: interrupted command wait returns promptly");
    vrmr_stop_requested = 0;

    vrmr_stop_requested = 1;
    tap_int_eq("stop: pending stop skips a new command", run("exit 0"), -1);
    vrmr_stop_requested = 0;
}

static int run_pipe(const char *script)
{
    char command[256];

    (void)snprintf(command, sizeof(command), "%s", script);
    return vrmr_pipe_command(&vrmr_test_ctx.conf, command, VRMR_PIPE_QUIET);
}

static void test_stop_interrupts_pipe_command(void)
{
    struct sigaction sa, old_sa;
    struct itimerval timer;
    struct timeval start, end;
    int rc;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &old_sa) != 0) {
        tap_ok(0, "stop: install SIGALRM handler for pipe command");
        return;
    }

    vrmr_stop_requested = 0;
    memset(&timer, 0, sizeof(timer));
    timer.it_value.tv_usec = 150000;
    (void)setitimer(ITIMER_REAL, &timer, NULL);
    (void)gettimeofday(&start, NULL);

    rc = run_pipe("sleep 3");

    (void)gettimeofday(&end, NULL);
    memset(&timer, 0, sizeof(timer));
    (void)setitimer(ITIMER_REAL, &timer, NULL);
    (void)sigaction(SIGALRM, &old_sa, NULL);

    tap_int_eq("stop: interrupted pipe command reports failure", rc, -1);
    tap_ok(elapsed_ms(&start, &end) < 2000,
            "stop: interrupted pipe command returns promptly");
    vrmr_stop_requested = 0;
}

static void test_stop_interrupts_cmdout(void)
{
    struct sigaction sa, old_sa;
    struct itimerval timer;
    struct timeval start, end;
    struct vrmr_cmdout co;
    char line[128] = "";
    int close_rc = 0;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &old_sa) != 0) {
        tap_ok(0, "stop: install SIGALRM handler for cmdout");
        return;
    }

    vrmr_stop_requested = 0;
    if (vrmr_cmdout_open(&co, &vrmr_test_ctx.conf, "sleep 3") != 0) {
        tap_ok(0, "stop: cmdout open");
        (void)sigaction(SIGALRM, &old_sa, NULL);
        return;
    }

    memset(&timer, 0, sizeof(timer));
    timer.it_value.tv_usec = 150000;
    (void)setitimer(ITIMER_REAL, &timer, NULL);
    (void)gettimeofday(&start, NULL);

    tap_ok(vrmr_cmdout_nextline(&co, line, sizeof(line)) == NULL,
            "stop: interrupted cmdout read ends");
    close_rc = vrmr_cmdout_close(&co);

    (void)gettimeofday(&end, NULL);
    memset(&timer, 0, sizeof(timer));
    (void)setitimer(ITIMER_REAL, &timer, NULL);
    (void)sigaction(SIGALRM, &old_sa, NULL);

    tap_int_eq("stop: interrupted cmdout close reports failure", close_rc,
            -1);
    tap_ok(elapsed_ms(&start, &end) < 2000,
            "stop: interrupted cmdout returns promptly");
    vrmr_stop_requested = 0;
}

static void test_stop_precheck_waitpid_race(void)
{
    struct timeval start, end;
    int rc;

    vrmr_stop_requested = 0;
    waitpid_race_hit = 0;
    waitpid_race_arm = 1;
    (void)gettimeofday(&start, NULL);

    rc = run("exec sleep 3");

    (void)gettimeofday(&end, NULL);
    waitpid_race_arm = 0;

    tap_ok(waitpid_race_hit == 1, "stop: waitpid race hook fired");
    tap_int_eq("stop: stop request before waitpid fails", rc, -1);
    tap_ok(elapsed_ms(&start, &end) < 2000,
            "stop: stop request before waitpid returns promptly");
    vrmr_stop_requested = 0;
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    (void)tap_int_eq("exit 0 reads as success", run("exit 0"), 0);
    (void)tap_int_eq("exit code is passed through", run("exit 3"), 3);

    (void)tap_int_eq("SIGTERM death is 128+signal", run("kill -TERM $$"),
            128 + SIGTERM);
    (void)tap_int_eq("SIGKILL death is 128+signal", run("kill -KILL $$"),
            128 + SIGKILL);

    (void)tap_int_eq("cmdout: a read that ran closes at 0",
            read_status("echo one"), 0);
    (void)tap_int_eq("cmdout: the exit code of a reader command",
            read_status("exit 4"), 4);
    (void)tap_int_eq("cmdout: a killed reader is not a good answer",
            read_status("kill -TERM $$"), 128 + SIGTERM);

    (void)tap_int_eq("pipe: exit 0 reads as success", run_pipe("exit 0"), 0);
    (void)tap_int_eq("pipe: nonzero exit is failure", run_pipe("exit 3"), -1);

    test_stop_interrupts_command_wait();
    test_stop_interrupts_pipe_command();
    test_stop_interrupts_cmdout();
    test_stop_precheck_waitpid_race();

    /* the child execs a binary that cannot start: exit(127) from the child */
    const char *missing = "/nonexistent/vuurmuur-test-binary";
    const char *argv[] = {missing, NULL};
    (void)tap_int_eq("a binary that will not exec is not success",
            libvuurmuur_exec_command(&vrmr_test_ctx.conf, missing, argv, NULL),
            127);

    vrmr_test_teardown();

    return tap_finish();
}
