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

/* Tier 0: script_apply()'s wait for vuurmuur and vuurmuur_log. A daemon
 * that is still below 100% on the first poll must not mark the reload
 * failed; the successful/unchanged result is acknowledged; a real daemon
 * error and a missing vuurmuur fail, while a missing vuurmuur_log does not. */

#include "config.h"
#include "vuurmuur.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/shm.h>
#include <unistd.h>

#include "../vuurmuur_script/vuurmuur_script.h"
#include "../lib/tap.h"

#define FAKE_VUURMUUR_SHM 101
#define FAKE_LOG_SHM 102

enum scenario {
    SCEN_SUCCESS = 0,
    SCEN_NOCHANGES,
    SCEN_ERROR,
    SCEN_NO_CONNECTION,
};

char version_string[128] = "test (using libvuurmuur test)";

static struct vrmr_shm_table vuurmuur_table;
static struct vrmr_shm_table log_table;
static enum scenario vuurmuur_scenario;
static enum scenario log_scenario;
static int vuurmuur_locks;
static int log_locks;

size_t strlcpy(char *dst, const char *src, size_t size)
{
    size_t len = strlen(src);

    if (size > 0) {
        size_t copy = len >= size ? size - 1 : len;
        (void)memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return len;
}

pid_t get_vuurmuur_pid(char *pidfile, int *shmid)
{
    if (strstr(pidfile, "vuurmuur_log") != NULL)
        *shmid = log_scenario == SCEN_NO_CONNECTION ? 0 : FAKE_LOG_SHM;
    else
        *shmid = vuurmuur_scenario == SCEN_NO_CONNECTION ? 0 :
                                                           FAKE_VUURMUUR_SHM;
    return 1000;
}

void *shmat(int shmid, const void *addr, int flag)
{
    (void)addr;
    (void)flag;

    if (shmid == FAKE_VUURMUUR_SHM)
        return &vuurmuur_table;
    if (shmid == FAKE_LOG_SHM)
        return &log_table;
    return (void *)-1;
}

int shmdt(const void *addr)
{
    (void)addr;
    return 0;
}

static void advance(struct vrmr_shm_table *table, enum scenario scenario,
        int *locks)
{
    (*locks)++;
    if (scenario == SCEN_NO_CONNECTION)
        return;
    /* once the daemon is done the script acknowledges the result; later
     * locks (detaching the configtool) must not overwrite that */
    if (table->reload_progress >= 100)
        return;

    /* lock 1 connects the configtool, lock 2 is the backend_changed
     * handshake where the script bumps the request epoch; the next polls
     * stay below 100% for a couple of rounds before completing */
    if (*locks >= 3 && *locks < 5) {
        table->reload_progress = 25;
        table->reload_result_epoch = table->reload_request_epoch;
    } else if (*locks >= 5) {
        table->reload_progress = 100;
        if (scenario == SCEN_SUCCESS)
            table->reload_result = VRMR_RR_SUCCES;
        else if (scenario == SCEN_NOCHANGES)
            table->reload_result = VRMR_RR_NOCHANGES;
        else if (scenario == SCEN_ERROR)
            table->reload_result = VRMR_RR_ERROR;
        table->reload_result_epoch = table->reload_request_epoch;
    }
}

int __wrap_vrmr_shm_lock(int lock, int sem_id)
{
    if (lock == 1) {
        if (sem_id == FAKE_VUURMUUR_SHM)
            advance(&vuurmuur_table, vuurmuur_scenario, &vuurmuur_locks);
        else if (sem_id == FAKE_LOG_SHM)
            advance(&log_table, log_scenario, &log_locks);
    }
    return 1;
}

static int stub_error(int errorcode, const char *head, char *fmt, ...)
{
    (void)errorcode;
    (void)head;
    (void)fmt;
    return 0;
}

static int stub_warning(const char *head, char *fmt, ...)
{
    (void)head;
    (void)fmt;
    return 0;
}

static void setup(struct vuurmuur_script *vr, enum scenario v,
        enum scenario l)
{
    (void)memset(vr, 0, sizeof(*vr));
    (void)strlcpy(vr->vctx.user_data.realusername, "tester",
            sizeof(vr->vctx.user_data.realusername));

    (void)memset(&vuurmuur_table, 0, sizeof(vuurmuur_table));
    (void)memset(&log_table, 0, sizeof(log_table));
    vuurmuur_table.sem_id = FAKE_VUURMUUR_SHM;
    log_table.sem_id = FAKE_LOG_SHM;
    vuurmuur_scenario = v;
    log_scenario = l;
    vuurmuur_locks = 0;
    log_locks = 0;
}

int main(void)
{
    struct vuurmuur_script vr;
    int rc;

    vrprint.error = stub_error;
    vrprint.warning = stub_warning;

    setup(&vr, SCEN_SUCCESS, SCEN_SUCCESS);
    rc = script_apply(&vr);
    (void)tap_int_eq("successful reload after slow first poll returns 0", rc,
            VRS_SUCCESS);
    (void)tap_int_eq("vuurmuur success result is acknowledged",
            vuurmuur_table.reload_result, VRMR_RR_RESULT_ACK);
    (void)tap_int_eq("vuurmuur_log success result is acknowledged",
            log_table.reload_result, VRMR_RR_RESULT_ACK);
    (void)tap_int_eq("vuurmuur progress reached 100",
            vuurmuur_table.reload_progress, 100);
    (void)tap_int_eq("vuurmuur_log progress reached 100",
            log_table.reload_progress, 100);

    setup(&vr, SCEN_NOCHANGES, SCEN_NOCHANGES);
    rc = script_apply(&vr);
    (void)tap_int_eq("reload with no changes returns 0", rc, VRS_SUCCESS);

    setup(&vr, SCEN_ERROR, SCEN_SUCCESS);
    rc = script_apply(&vr);
    (void)tap_int_eq("a vuurmuur error fails the apply", rc,
            VRS_ERR_COMMAND_FAILED);

    setup(&vr, SCEN_SUCCESS, SCEN_ERROR);
    rc = script_apply(&vr);
    (void)tap_int_eq("a vuurmuur_log error fails the apply", rc,
            VRS_ERR_COMMAND_FAILED);

    setup(&vr, SCEN_SUCCESS, SCEN_NO_CONNECTION);
    rc = script_apply(&vr);
    (void)tap_int_eq("a missing vuurmuur_log does not fail the apply", rc,
            VRS_SUCCESS);
    (void)tap_int_eq("vuurmuur still acknowledges without vuurmuur_log",
            vuurmuur_table.reload_result, VRMR_RR_RESULT_ACK);
    (void)tap_int_eq("missing vuurmuur_log does not acknowledge anything",
            log_table.reload_result, 0);

    setup(&vr, SCEN_NO_CONNECTION, SCEN_SUCCESS);
    rc = script_apply(&vr);
    (void)tap_int_eq("a missing vuurmuur fails the apply", rc,
            VRS_ERR_COMMAND_FAILED);
    (void)tap_int_eq("vuurmuur_log still acknowledges without vuurmuur",
            log_table.reload_result, VRMR_RR_RESULT_ACK);

    return tap_finish();
}
