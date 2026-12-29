/***************************************************************************
 *   Copyright (C) 2003-2019 by Victor Julien                              *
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

/**
 *  \file
 *  \brief Implements functions to communicate through IPC with other
 *         vuurmuur programs.
 */

#include "vuurmuur_log.h"
#include "vuurmuur_ipc.h"

static union semun semarg;
static ushort seminit[] = {1, 0};
/* semaphore id */
int sem_id;

/* release the shm segment and semaphore created so far when setup fails */
static void ipc_setup_cleanup(int *shm_id, struct vrmr_shm_table **shm_table,
        int created_sem)
{
    if (created_sem >= 0) {
        union semun arg;

        memset(&arg, 0, sizeof(arg));
        (void)semctl(created_sem, 0, IPC_RMID, arg);
        sem_id = -1;
    }
    if (*shm_table != NULL) {
        (void)shmdt(*shm_table);
        *shm_table = NULL;
    }
    if (*shm_id >= 0) {
        (void)shmctl(*shm_id, IPC_RMID, NULL);
        *shm_id = -1;
    }
}

int ipc_setup(int *shm_id, struct vrmr_shm_table **shm_table)
{
    *shm_table = NULL;
    *shm_id = -1;
    sem_id = -1;

    /* create shared memory segment: a SysV id of 0 is a valid segment */
    *shm_id = shmget(IPC_PRIVATE, sizeof(**shm_table), 0600);
    if (*shm_id < 0) {
        vrmr_error(-1, "Error", "unable to create shared memory: %s.",
                strerror(errno));
        return (-1);
    }

    vrmr_debug(NONE, "Creating shared memory successfull: shm_id: %d.",
            *shm_id);

    /* now attach to the shared mem */
    char *shmp = shmat(*shm_id, 0, 0);
    if (shmp == (char *)(-1)) {
        vrmr_error(-1, "Error", "unable to attach to shared memory: %s.",
                strerror(errno));
        (void)shmctl(*shm_id, IPC_RMID, NULL);
        *shm_id = -1;
        return (-1);
    }
    *shm_table = (struct vrmr_shm_table *)shmp;
    vrmr_info("Info", "Attaching to shared memory successfull.");

    /* if all went well we create a semaphore */
    if (*shm_table) {
        sem_id = semget(IPC_PRIVATE, 2, 0600);
        if (sem_id == -1) {
            vrmr_error(-1, "Error", "Unable to create semaphore: %s.",
                    strerror(errno));
            ipc_setup_cleanup(shm_id, shm_table, -1);
            return (-1);
        } else {
            vrmr_info("Info", "Creating a semaphore success: %d", sem_id);
        }

        semarg.array = seminit;
        if (semctl(sem_id, 0, SETALL, semarg) == -1) {
            vrmr_error(-1, "Error", "Unable to initialize semaphore: %s.",
                    strerror(errno));
            ipc_setup_cleanup(shm_id, shm_table, sem_id);
            return (-1);
        } else {
            vrmr_info("Info", "Initializing the semaphore successfull.");
        }

        /* now initialize the shared mem */
        if (vrmr_lock(sem_id)) {
            (*shm_table)->sem_id = sem_id;
            (*shm_table)->backend_changed = 0;
            (*shm_table)->reload_result = VRMR_RR_READY;
            (*shm_table)->reload_progress = 0;
            (*shm_table)->reload_request_epoch = 0;
            (*shm_table)->reload_result_epoch = 0;

            vrmr_unlock(sem_id);
        }
    }
    return (0);
}

int ipc_destroy(int shm_id)
{
    int retval = 0;

    /* destroy shm */
    vrmr_info("Info", "Destroying shared memory...");

    if (shmctl(shm_id, IPC_RMID, NULL) < 0) {
        vrmr_error(-1, "Error", "destroying shared memory failed: %s.",
                strerror(errno));
        retval = -1;
    } else {
        vrmr_debug(LOW, "shared memory destroyed.");
    }

    /* always attempt the semaphore too: failing to remove the segment must not
       leak the semaphore as well */
    if (semctl(sem_id, 0, IPC_RMID, semarg) == -1) {
        vrmr_error(-1, "Error", "failed to remove semaphore.");
        retval = -1;
    }

    return (retval);
}

/**
 *  \retval 1 reload
 *  \retval 0 don't reload
 */
int ipc_check_reload(struct vrmr_shm_table *shm_table, unsigned int *epoch)
{
    int retval = 0;

    /* check the shm for changes */
    if (vrmr_lock(sem_id)) {
        if (shm_table->configtool.connected == 1) {
            vrmr_info("Info", "Configtool connected: %s.",
                    shm_table->configtool.name);
            shm_table->configtool.connected = 2;
        } else if (shm_table->configtool.connected == 3) {
            vrmr_info("Info", "Configtool disconnected: %s.",
                    shm_table->configtool.name);
            shm_table->configtool.connected = 0;
        }

        if (shm_table->backend_changed == 1) {
            vrmr_audit("IPC-SHM: backend changed: reload (user: %s).",
                    shm_table->configtool.username);
            retval = 1;
            shm_table->backend_changed = 0;
            if (epoch != NULL)
                *epoch = shm_table->reload_request_epoch;
            shm_table->reload_result = VRMR_RR_READY;
            shm_table->reload_result_epoch = shm_table->reload_request_epoch;

            /* start at 0% */
            shm_table->reload_progress = 0;
        }

        vrmr_unlock(sem_id);
    }
    return (retval);
}

int ipc_sync_drain(int wait_time, int *result, struct vrmr_shm_table *shm_table,
        int *reload, unsigned int epoch, ipc_drain_cb drain, void *drain_arg)
{
    if (vrmr_lock(sem_id)) {
        /* finished so 100% */
        shm_table->reload_progress = 100;

        /* tell the caller about the reload result */
        if (*result < 0) {
            shm_table->reload_result = VRMR_RR_ERROR;
        } else {
            shm_table->reload_result = VRMR_RR_SUCCES;
        }
        shm_table->reload_result_epoch = epoch;
        vrmr_unlock(sem_id);
    }
    *reload = 0;

    vrmr_info("Info", "Waiting for an VRMR_RR_RESULT_ACK");

    *result = 0;
    int waited_ms = 0;
    const int max_ms = wait_time * 1000;
    /* Wait for the ACK in short ticks so the netlink stream can keep being
     * drained while a client is slow or has crashed. */
    while (*result == 0 && waited_ms < max_ms && !vrmr_stop_requested) {
        if (vrmr_lock(sem_id)) {
            /* ah, we got one for this request */
            if (shm_table->reload_result == VRMR_RR_RESULT_ACK &&
                    shm_table->reload_result_epoch == epoch) {
                shm_table->reload_result = VRMR_RR_READY;
                shm_table->reload_progress = 0;
                shm_table->reload_result_epoch = 0;
                *result = 1;

                vrmr_info("Info", "We got an VRMR_RR_RESULT_ACK!");
            }
            vrmr_unlock(sem_id);
        }

        if (*result != 0 || vrmr_stop_requested)
            break;

        if (drain != NULL)
            drain(drain_arg);
        if (!vrmr_stop_requested)
            usleep(100000);
        waited_ms += 100;
    }
    if (*result == 0 && !vrmr_stop_requested) {
        vrmr_info("Info",
                "We've waited for %d seconds for an VRMR_RR_RESULT_ACK, but "
                "got none. Setting to VRMR_RR_READY",
                wait_time);
        if (vrmr_lock(sem_id)) {
            shm_table->reload_result = VRMR_RR_READY;
            shm_table->reload_progress = 0;
            shm_table->reload_result_epoch = 0;
            vrmr_unlock(sem_id);
        } else {
            vrmr_info("Info",
                    "Hmmmm, failed to set to ready. Did the client crash?");
        }
    }
    return *result;
}

int ipc_sync(int wait_time, int *result, struct vrmr_shm_table *shm_table,
        int *reload, unsigned int epoch)
{
    return ipc_sync_drain(
            wait_time, result, shm_table, reload, epoch, NULL, NULL);
}
