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

/* Tier 0: vuurmuur_log's ipc_sync() ACK wait has to stop when shutdown is
 * requested instead of waiting out the full timeout. */

#include "config.h"
#include "vuurmuur.h"

#include <signal.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <sys/time.h>
#include <unistd.h>

#include "../../vuurmuur_log/vuurmuur_log.h"
#include "../../vuurmuur_log/vuurmuur_ipc.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static void stop_alarm(int sig ATTR_UNUSED)
{
    vrmr_stop_requested = 1;
}

static long elapsed_ms(const struct timeval *start, const struct timeval *end)
{
    return (long)(end->tv_sec - start->tv_sec) * 1000L +
           (long)(end->tv_usec - start->tv_usec) / 1000L;
}

static int make_sem(void)
{
    union semun arg;
    unsigned short init[2] = {1, 0};
    int id = semget(IPC_PRIVATE, 2, 0600);

    if (id < 0)
        return -1;

    arg.array = init;
    if (semctl(id, 0, SETALL, arg) == -1) {
        arg.val = 0;
        (void)semctl(id, 0, IPC_RMID, arg);
        return -1;
    }

    return id;
}

int main(void)
{
    struct vrmr_shm_table shm;
    struct sigaction sa, old_sa;
    struct itimerval timer;
    struct timeval start, end;
    union semun arg;
    int result, reload, rc;

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    sem_id = make_sem();
    if (sem_id < 0) {
        (void)tap_ok(0, "ipc_sync: cannot create semaphore");
        vrmr_test_teardown();
        return tap_finish();
    }

    memset(&shm, 0, sizeof(shm));
    shm.sem_id = sem_id;

    /* an already requested stop must skip the ACK wait entirely */
    vrmr_stop_requested = 1;
    result = 0;
    reload = 1;
    (void)gettimeofday(&start, NULL);
    rc = ipc_sync(30, &result, &shm, &reload);
    (void)gettimeofday(&end, NULL);
    (void)tap_int_eq("ipc_sync: pending stop returns without an ACK", rc, 0);
    (void)tap_int_eq("ipc_sync: pending stop clears the reload flag",
            reload, 0);
    (void)tap_ok(elapsed_ms(&start, &end) < 1000,
            "ipc_sync: pending stop returns promptly");
    vrmr_stop_requested = 0;

    /* a signal during the wait has to break out, not sleep 30 seconds */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &old_sa) != 0) {
        (void)tap_ok(0, "ipc_sync: install SIGALRM handler");
    } else {
        memset(&timer, 0, sizeof(timer));
        timer.it_value.tv_usec = 150000;
        (void)setitimer(ITIMER_REAL, &timer, NULL);

        result = 0;
        reload = 1;
        (void)gettimeofday(&start, NULL);
        rc = ipc_sync(30, &result, &shm, &reload);
        (void)gettimeofday(&end, NULL);

        memset(&timer, 0, sizeof(timer));
        (void)setitimer(ITIMER_REAL, &timer, NULL);
        (void)sigaction(SIGALRM, &old_sa, NULL);

        (void)tap_int_eq("ipc_sync: signalled wait returns without an ACK",
                rc, 0);
        (void)tap_int_eq("ipc_sync: signalled wait clears the reload flag",
                reload, 0);
        (void)tap_ok(elapsed_ms(&start, &end) < 3000,
                "ipc_sync: signalled wait returns promptly");
    }
    vrmr_stop_requested = 0;

    arg.val = 0;
    (void)semctl(sem_id, 0, IPC_RMID, arg);
    vrmr_test_teardown();

    return tap_finish();
}
