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
#ifndef __VUURMUURIPC_H__
#define __VUURMUURIPC_H__

typedef void (*ipc_drain_cb)(void *arg);

int ipc_setup(int *, struct vrmr_shm_table **);
int ipc_destroy(int);
int ipc_check_reload(struct vrmr_shm_table *, unsigned int *epoch);
int ipc_sync(int, int *, struct vrmr_shm_table *, int *, unsigned int epoch);
int ipc_sync_drain(int, int *, struct vrmr_shm_table *, int *, unsigned int epoch,
        ipc_drain_cb drain, void *drain_arg);

#endif
