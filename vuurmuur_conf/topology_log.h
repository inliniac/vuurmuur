/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef VRMR_TOPOLOGY_LOG_H
#define VRMR_TOPOLOGY_LOG_H

#include <vuurmuur.h>

/* Ordered by display priority. */
enum topology_action
{
    TOPOLOGY_ACCEPT,
    TOPOLOGY_QUEUE,
    TOPOLOGY_DROP,
};

struct topology_event {
    enum topology_action kind;
    char action[16];
    char from[VRMR_MAX_HOST_NET_ZONE], to[VRMR_MAX_HOST_NET_ZONE];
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
