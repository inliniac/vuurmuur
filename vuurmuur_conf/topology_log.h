/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef VRMR_TOPOLOGY_LOG_H
#define VRMR_TOPOLOGY_LOG_H

#include <vuurmuur.h>

struct topology_drop {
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
bool topology_log_poll(struct topology_log *, struct topology_drop *);
void topology_log_close(struct topology_log *);

#endif
