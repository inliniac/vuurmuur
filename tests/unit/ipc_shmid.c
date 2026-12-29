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

/* Tier 0: vuurmuur_log's ipc_setup(). A SysV shared-memory id of 0 is valid;
 * treating it as an error slept 3 seconds, created and leaked a second segment
 * and could return success with a NULL table. The shm calls are wrapped so the
 * test can deterministically hand out id 0 without depending on the host's
 * next IPC id. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/shm.h>
#include <sys/time.h>

#include "../../vuurmuur_log/vuurmuur_ipc.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static struct vrmr_shm_table fake_table;
static int shmget_calls;
static int shmat_calls;
static int shmctl_rmid_calls;
static int shmget_fail;
static int shmat_fail;

int __real_shmget(key_t key, size_t size, int shmflg);
int __wrap_shmget(key_t key, size_t size, int shmflg)
{
    (void)key;
    (void)size;
    (void)shmflg;

    shmget_calls++;
    if (shmget_fail) {
        errno = ENOMEM;
        return -1;
    }
    return 0;
}

void *__real_shmat(int shmid, const void *shmaddr, int shmflg);
void *__wrap_shmat(int shmid, const void *shmaddr, int shmflg)
{
    (void)shmaddr;
    (void)shmflg;

    shmat_calls++;
    if (shmat_fail || shmid != 0) {
        errno = EINVAL;
        return (void *)-1;
    }
    return &fake_table;
}

int __real_shmctl(int shmid, int cmd, struct shmid_ds *buf);
int __wrap_shmctl(int shmid, int cmd, struct shmid_ds *buf)
{
    (void)buf;

    if (cmd == IPC_RMID && shmid == 0) {
        shmctl_rmid_calls++;
        return 0;
    }
    errno = EINVAL;
    return -1;
}

/* On 32-bit targets with 64-bit time_t, sys/shm.h redirects shmctl to
 * __shmctl64, so the linker wrap must intercept that symbol as well. */
int __real___shmctl64(int shmid, int cmd, struct shmid_ds *buf);
int __wrap___shmctl64(int shmid, int cmd, struct shmid_ds *buf)
{
    return __wrap_shmctl(shmid, cmd, buf);
}

static long elapsed_ms(const struct timeval *start, const struct timeval *end)
{
    return (long)(end->tv_sec - start->tv_sec) * 1000L +
           (long)(end->tv_usec - start->tv_usec) / 1000L;
}

static void reset_state(void)
{
    memset(&fake_table, 0, sizeof(fake_table));
    shmget_calls = 0;
    shmat_calls = 0;
    shmctl_rmid_calls = 0;
    shmget_fail = 0;
    shmat_fail = 0;
}

static void test_shmid_zero_is_valid(void)
{
    struct timeval start, end;
    struct vrmr_shm_table *table = NULL;
    int shmid = -1;
    int rc = 0;

    reset_state();

    (void)gettimeofday(&start, NULL);
    rc = ipc_setup(&shmid, &table);
    (void)gettimeofday(&end, NULL);

    (void)tap_int_eq("ipc-shmid: id 0 is accepted", rc, 0);
    (void)tap_int_eq("ipc-shmid: the created id is 0", shmid, 0);
    (void)tap_ok(table == &fake_table,
            "ipc-shmid: id 0 is attached, not skipped");
    (void)tap_int_eq("ipc-shmid: shmget is called once, with no retry",
            shmget_calls, 1);
    (void)tap_int_eq("ipc-shmid: shmat is called once", shmat_calls, 1);
    (void)tap_ok(elapsed_ms(&start, &end) < 1000,
            "ipc-shmid: id 0 does not trigger the 3 second retry sleep");
    (void)tap_int_eq("ipc-shmid: the shared table is initialized",
            fake_table.sem_id != 0, 1);

    if (rc == 0 && shmid == 0 && table == &fake_table) {
        rc = ipc_destroy(shmid);
        (void)tap_int_eq("ipc-shmid: destroy accepts id 0", rc, 0);
        (void)tap_int_eq("ipc-shmid: destroy removes segment 0",
                shmctl_rmid_calls, 1);
    }
}

static void test_shmget_failure(void)
{
    struct vrmr_shm_table *table = (struct vrmr_shm_table *)&fake_table;
    int shmid = 42;
    int rc = 0;

    reset_state();
    shmget_fail = 1;

    rc = ipc_setup(&shmid, &table);
    (void)tap_int_eq("ipc-shmid: a failed shmget returns -1", rc, -1);
    (void)tap_int_eq("ipc-shmid: a failed shmget sets the id to -1", shmid, -1);
    (void)tap_ok(table == NULL,
            "ipc-shmid: a failed shmget leaves no shared table");
    (void)tap_int_eq("ipc-shmid: a failed shmget does not attach", shmat_calls,
            0);
    (void)tap_int_eq("ipc-shmid: a failed shmget is not retried", shmget_calls,
            1);
}

static void test_shmat_failure_cleans_up(void)
{
    struct vrmr_shm_table *table = (struct vrmr_shm_table *)&fake_table;
    int shmid = -1;
    int rc = 0;

    reset_state();
    shmat_fail = 1;

    rc = ipc_setup(&shmid, &table);
    (void)tap_int_eq("ipc-shmid: a failed attach returns -1", rc, -1);
    (void)tap_ok(table == NULL,
            "ipc-shmid: a failed attach leaves no shared table");
    (void)tap_int_eq("ipc-shmid: a failed attach removes the segment",
            shmctl_rmid_calls, 1);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_shmid_zero_is_valid();
    test_shmget_failure();
    test_shmat_failure_cleans_up();

    vrmr_test_teardown();
    return tap_finish();
}
