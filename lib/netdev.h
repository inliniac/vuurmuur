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

#ifndef __VRMR_NETDEV_H__
#define __VRMR_NETDEV_H__

#include <vuurmuur.h>

/* One parsed /proc/net/dev device line. The device buffer is larger than the
 * kernel's IFNAMSIZ limit on purpose: the parser keeps the existing
 * vrmr_get_iface_stats() behaviour for names it can compare, and the traffic
 * store separately rejects anything that cannot be a kernel device name. */
#define VRMR_NETDEV_NAME_MAX 64

struct vrmr_netdev_entry {
    char device[VRMR_NETDEV_NAME_MAX];
    uint64_t recv_bytes;
    uint64_t recv_packets;
    uint64_t trans_bytes;
    uint64_t trans_packets;
};

/* Parse one /proc/net/dev line. Returns 0 on success and fills `entry';
 * returns 1 for headers, blank lines, and lines that do not carry all the
 * counters (including the old fused `eth0:999` format with a missing tail). */
int vrmr_netdev_parse_line(const char *line, struct vrmr_netdev_entry *entry);

#endif /* __VRMR_NETDEV_H__ */
