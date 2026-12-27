/***************************************************************************
 *   Copyright (C) 2002-2019 by Victor Julien                              *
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

#ifndef __LIB_CONNTRACK_H__
#define __LIB_CONNTRACK_H__

#include <stdint.h>

struct nf_conntrack;

struct vrmr_conntrack_api_entry {
    uint32_t status;
    uint8_t family;
    uint8_t protocol;
    uint16_t sp;
    uint16_t alt_sp;
    uint16_t dp;
    uint16_t alt_dp;
    uint32_t nfmark;
    uint32_t age_s; /**< age in seconds */

    uint8_t tcp_state;
    uint8_t tcp_flags_ts;
    uint8_t tcp_flags_tc;

    char src_ip[46];
    char dst_ip[46];
    char orig_dst_ip[46];

    uint64_t toserver_packets;
    uint64_t toserver_bytes;
    uint64_t toclient_packets;
    uint64_t toclient_bytes;

    char helper[30];
};

int vrmr_conntrack_ct2ae(uint32_t type, struct nf_conntrack *ct,
        struct vrmr_conntrack_api_entry *lr);

/*
    UNDEFINED=0,
    TCP_ESTABLISHED,
    UDP_ESTABLISHED,
    SYN_SENT,
    SYN_RECV,
    FIN_WAIT,
    TIME_WAIT,
    CLOSE,
    CLOSE_WAIT,
    UNREPLIED,
    NONE,
*/

extern char *conn_status[];

#endif
