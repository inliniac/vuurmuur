/***************************************************************************
 *   Copyright (C) 2026 by Victor Julien                                   *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,        *
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of        *
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         *
 *   GNU General Public License for more details.                          *
 *                                                                         *
 *   You should have received a copy of the GNU General Public License     *
 *   along with this program; if not, write to the                         *
 *   Free Software Foundation, Inc.,                                       *
 *   59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.             *
 ***************************************************************************/

#ifndef VRMR_TOPOLOGY_LOG_H
#define VRMR_TOPOLOGY_LOG_H

#include "main.h"

/* Ordered by display priority. */
enum topology_action
{
    TOPOLOGY_ACCEPT,
    TOPOLOGY_QUEUE,
    TOPOLOGY_DROP,
};

struct topology_event {
    enum topology_action kind;
    struct log_record record;
    char in[VRMR_MAX_INTERFACE_DEVICE], out[VRMR_MAX_INTERFACE_DEVICE];
};

struct topology_log {
    const char *path;
    int fd;
    dev_t dev;
    ino_t ino;
    off_t offset;
    bool skip_line;
    size_t used;
    char line[1024];
};

void topology_log_start(struct topology_log *, const char *path);
void topology_log_poll(struct topology_log *,
        void (*on_event)(const struct topology_event *, void *), void *);
void topology_log_close(struct topology_log *);

#endif
