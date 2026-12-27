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

/* Tier 0: vrmr_shm_lock() owns the SysV IPC semaphore that guards the shared
 * memory. Two failures used to wedge every client:
 *  - no SEM_UNDO on lock/unlock, so a killed holder left semval at 0 forever;
 *  - semop() retried EINTR indefinitely, so SIGTERM could not break a waiter.
 */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../lib/tap.h"

static int make_sem(void)
{
    union semun {
        int val;
        struct semid_ds *buf;
        unsigned short *array;
    } arg;
    unsigned short init[2] = {1, 0};
    int sem_id = semget(IPC_PRIVATE, 2, 0600);

    if (sem_id < 0)
        return -1;

    arg.array = init;
    if (semctl(sem_id, 0, SETALL, arg) == -1) {
        (void)semctl(sem_id, 0, IPC_RMID, arg);
        return -1;
    }

    return sem_id;
}

static void drop_sem(int sem_id)
{
    union semun {
        int val;
        struct semid_ds *buf;
        unsigned short *array;
    } arg;

    arg.val = 0;
    (void)semctl(sem_id, 0, IPC_RMID, arg);
}

static int sem_value(int sem_id)
{
    union semun {
        int val;
        struct semid_ds *buf;
        unsigned short *array;
    } arg;

    arg.val = 0;
    return semctl(sem_id, 0, GETVAL, arg);
}

static void on_alarm(int sig ATTR_UNUSED)
{
    _exit(2);
}

/* Fork a holder that takes the lock and is SIGKILLed without unlocking. The
 * kernel has to restore the count via SEM_UNDO so the next lock succeeds. */
static int undo_scenario(int sem_id)
{
    int pfd[2];
    pid_t holder;
    char ch;
    int r = 0;

    if (pipe(pfd) != 0)
        return 1;

    holder = fork();
    if (holder < 0)
        return 1;

    if (holder == 0) {
        close(pfd[0]);
        if (!vrmr_lock(sem_id))
            _exit(3);
        if (write(pfd[1], "L", 1) != 1)
            _exit(3);
        for (;;)
            pause();
    }

    close(pfd[1]);
    if (read(pfd[0], &ch, 1) != 1) {
        close(pfd[0]);
        kill(holder, SIGKILL);
        (void)waitpid(holder, NULL, 0);
        return 1;
    }
    close(pfd[0]);

    kill(holder, SIGKILL);
    (void)waitpid(holder, NULL, 0);

    /* must not block: the killed holder's SEM_UNDO restored the count */
    if (!vrmr_lock(sem_id)) {
        r = 1;
    } else {
        vrmr_unlock(sem_id);
    }

    return r;
}

/* A waiter blocked in vrmr_lock() has to return (failure) when SIGTERM is
 * delivered instead of retrying EINTR forever. */
static void term_handler(int sig ATTR_UNUSED)
{
    /* return and let semop() report EINTR */
}

static int eintr_scenario(int sem_id)
{
    pid_t waiter;
    int status = 0;
    struct sigaction sa;

    if (!vrmr_lock(sem_id))
        return 1;

    waiter = fork();
    if (waiter < 0) {
        vrmr_unlock(sem_id);
        return 1;
    }

    if (waiter == 0) {
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = term_handler;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGTERM, &sa, NULL) != 0)
            _exit(3);

        /* blocked because the parent holds the semaphore */
        int got = vrmr_lock(sem_id);
        if (got)
            vrmr_unlock(sem_id);
        _exit(got == 0 ? 0 : 4);
    }

    /* give the waiter time to enter semop() */
    usleep(200000);
    kill(waiter, SIGTERM);

    if (waitpid(waiter, &status, 0) < 0) {
        vrmr_unlock(sem_id);
        return 1;
    }

    vrmr_unlock(sem_id);

    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}

static void run_scenario(const char *name, int (*scenario)(int))
{
    int sem_id;
    pid_t worker;
    int status = 0;
    char what[128];

    sem_id = make_sem();
    if (sem_id < 0) {
        (void)snprintf(what, sizeof(what), "%s: cannot create semaphore", name);
        tap_ok(0, what);
        return;
    }

    worker = fork();
    if (worker < 0) {
        (void)snprintf(what, sizeof(what), "%s: fork failed", name);
        tap_ok(0, what);
        drop_sem(sem_id);
        return;
    }

    if (worker == 0) {
        signal(SIGALRM, on_alarm);
        alarm(5);
        _exit(scenario(sem_id));
    }

    (void)waitpid(worker, &status, 0);
    (void)snprintf(what, sizeof(what), "%s: vrmr_shm_lock recovers", name);
    tap_ok(WIFEXITED(status) && WEXITSTATUS(status) == 0, what);

    if (strcmp(name, "holder killed") == 0) {
        (void)snprintf(what, sizeof(what),
                "%s: unlock balances SEM_UNDO (semval intact)", name);
        (void)tap_int_eq(what, sem_value(sem_id), 1);
    }

    drop_sem(sem_id);
}

int main(void)
{
    run_scenario("holder killed", undo_scenario);
    run_scenario("SIGTERM waiter", eintr_scenario);

    return tap_finish();
}
