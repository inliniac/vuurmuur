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

/* injects a first (wrong-epoch) ACK and then a correct-epoch ACK into the
 * shared table to exercise the reload request correlation */
static struct vrmr_shm_table *ack_shm;
static unsigned int ack_wrong_epoch;
static unsigned int ack_right_epoch;
static int ack_stage;

static void ack_alarm(int sig ATTR_UNUSED)
{
    struct itimerval timer;

    if (ack_shm == NULL)
        return;
    if (ack_stage == 0) {
        ack_shm->reload_result = VRMR_RR_RESULT_ACK;
        ack_shm->reload_result_epoch = ack_wrong_epoch;
        ack_stage = 1;

        memset(&timer, 0, sizeof(timer));
        timer.it_value.tv_usec = 200000;
        (void)setitimer(ITIMER_REAL, &timer, NULL);
    } else {
        ack_shm->reload_result = VRMR_RR_RESULT_ACK;
        ack_shm->reload_result_epoch = ack_right_epoch;
    }
}

struct drain_ctx {
    struct vrmr_shm_table *shm;
    unsigned int epoch;
    int calls;
};

static void drain_sets_ack(void *arg)
{
    struct drain_ctx *ctx = arg;

    ctx->calls++;
    if (ctx->calls == 2) {
        ctx->shm->reload_result = VRMR_RR_RESULT_ACK;
        ctx->shm->reload_result_epoch = ctx->epoch;
    }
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
    unsigned int epoch = 0;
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
    rc = ipc_sync(30, &result, &shm, &reload, 0);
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
        rc = ipc_sync(30, &result, &shm, &reload, 0);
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

    /* the reload request epoch is captured together with the request and
       tagged onto the result, invalidating any earlier result */
    memset(&shm, 0, sizeof(shm));
    shm.sem_id = sem_id;
    shm.backend_changed = 1;
    shm.reload_request_epoch = 7;
    shm.reload_result = VRMR_RR_SUCCES;
    shm.reload_result_epoch = 3;
    shm.reload_progress = 100;
    rc = ipc_check_reload(&shm, &epoch);
    (void)tap_int_eq("ipc_check_reload: detects the request", rc, 1);
    (void)tap_int_eq("ipc_check_reload: captures the request epoch",
            (long)epoch, 7);
    (void)tap_int_eq("ipc_check_reload: clears backend_changed",
            shm.backend_changed, 0);
    (void)tap_int_eq("ipc_check_reload: tags the new result epoch",
            (long)shm.reload_result_epoch, 7);
    (void)tap_int_eq("ipc_check_reload: resets result to ready",
            shm.reload_result, VRMR_RR_READY);
    (void)tap_int_eq("ipc_check_reload: resets progress",
            shm.reload_progress, 0);

    /* an ACK carrying an older epoch must be ignored, while the matching one
       ends the wait */
    memset(&shm, 0, sizeof(shm));
    shm.sem_id = sem_id;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = ack_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &old_sa) != 0) {
        (void)tap_ok(0, "ipc_sync: install ACK SIGALRM handler");
    } else {
        ack_shm = &shm;
        ack_wrong_epoch = 6;
        ack_right_epoch = 7;
        ack_stage = 0;
        memset(&timer, 0, sizeof(timer));
        timer.it_value.tv_usec = 100000;
        (void)setitimer(ITIMER_REAL, &timer, NULL);

        result = 0;
        reload = 1;
        rc = ipc_sync(3, &result, &shm, &reload, 7);

        memset(&timer, 0, sizeof(timer));
        (void)setitimer(ITIMER_REAL, &timer, NULL);
        (void)sigaction(SIGALRM, &old_sa, NULL);
        ack_shm = NULL;

        (void)tap_int_eq("ipc_sync: matching-epoch ACK ends the wait", rc, 1);
        (void)tap_int_eq("ipc_sync: matching ACK resets result",
                shm.reload_result, VRMR_RR_READY);
        (void)tap_int_eq("ipc_sync: matching ACK resets progress",
                shm.reload_progress, 0);
    }

    /* only a stale-epoch ACK arrives: the wait times out and resets */
    memset(&shm, 0, sizeof(shm));
    shm.sem_id = sem_id;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = ack_alarm;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGALRM, &sa, &old_sa) != 0) {
        (void)tap_ok(0, "ipc_sync: install stale ACK handler");
    } else {
        ack_shm = &shm;
        ack_wrong_epoch = 6;
        ack_right_epoch = 6;
        ack_stage = 0;
        memset(&timer, 0, sizeof(timer));
        timer.it_value.tv_usec = 100000;
        (void)setitimer(ITIMER_REAL, &timer, NULL);

        result = 0;
        reload = 1;
        rc = ipc_sync(2, &result, &shm, &reload, 7);

        memset(&timer, 0, sizeof(timer));
        (void)setitimer(ITIMER_REAL, &timer, NULL);
        (void)sigaction(SIGALRM, &old_sa, NULL);
        ack_shm = NULL;

        (void)tap_int_eq("ipc_sync: stale-epoch ACK does not finish", rc, 0);
        (void)tap_int_eq("ipc_sync: timeout resets result",
                shm.reload_result, VRMR_RR_READY);
        (void)tap_int_eq("ipc_sync: timeout invalidates result epoch",
                shm.reload_result_epoch, 0);
    }

    /* ipc_sync_drain() keeps draining the event streams while it waits */
    memset(&shm, 0, sizeof(shm));
    shm.sem_id = sem_id;
    {
        struct drain_ctx dctx;
        struct timeval start, end;

        dctx.shm = &shm;
        dctx.epoch = 7;
        dctx.calls = 0;
        result = 0;
        reload = 1;
        (void)gettimeofday(&start, NULL);
        rc = ipc_sync_drain(2, &result, &shm, &reload, 7, drain_sets_ack,
                &dctx);
        (void)gettimeofday(&end, NULL);

        (void)tap_int_eq("ipc_sync_drain: ACK set from the drain ends the wait",
                rc, 1);
        (void)tap_int_eq("ipc_sync_drain: drain runs on each wait tick",
                dctx.calls, 2);
        (void)tap_int_eq("ipc_sync_drain: matching ACK resets result",
                shm.reload_result, VRMR_RR_READY);
        (void)tap_int_eq("ipc_sync_drain: matching ACK resets progress",
                shm.reload_progress, 0);
        (void)tap_ok(elapsed_ms(&start, &end) < 1500,
                "ipc_sync_drain: acknowledged wait returns promptly");
    }

    arg.val = 0;
    (void)semctl(sem_id, 0, IPC_RMID, arg);
    vrmr_test_teardown();

    return tap_finish();
}
