/***************************************************************************
 *   Copyright (C) 2026 by Victor Julien                                   *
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

#ifndef VRMR_CONN_RATE_H
#define VRMR_CONN_RATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct vrmr_conn_rate_table;

struct vrmr_conn_rate_table *vrmr_conn_rate_setup(void);
void vrmr_conn_rate_cleanup(struct vrmr_conn_rate_table *table);
void vrmr_conn_rate_reset(struct vrmr_conn_rate_table *table);
void vrmr_conn_rate_begin(struct vrmr_conn_rate_table *table);
void vrmr_conn_rate_prune(struct vrmr_conn_rate_table *table);
unsigned int vrmr_conn_rate_count(const struct vrmr_conn_rate_table *table);
int vrmr_conn_rate_update(struct vrmr_conn_rate_table *table, const char *key,
        uint64_t src_packets, uint64_t src_bytes, uint64_t dst_packets,
        uint64_t dst_bytes, uint64_t now_ns, bool sample, uint64_t *src_bps,
        uint64_t *dst_bps, uint64_t *src_pps, uint64_t *dst_pps,
        bool *src_changed, bool *dst_changed, bool *src_pps_changed,
        bool *dst_pps_changed);
void vrmr_conn_rate_format_bps(uint64_t value, char *buf, size_t size);
void vrmr_conn_rate_format_pps(uint64_t value, char *buf, size_t size);

#endif /* VRMR_CONN_RATE_H */
