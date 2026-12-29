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

#ifndef __CONNTRACK_H__
#define __CONNTRACK_H__

#define CONNTRACK_READ_BATCH_MAX 64

/* conntrack_read() status: events were written to the connection log, the
 * socket had nothing pending, or a datagram could not be read/decoded */
#define CONNTRACK_READ_IDLE 0
#define CONNTRACK_READ_DATA 1
#define CONNTRACK_READ_ERROR (-1)

int conntrack_subscribe(struct vrmr_log_record *);
int conntrack_disconnect(void);
int conntrack_read(struct vrmr_log_record *);
int vrmr_log_conntrack_record_cb(const struct nlmsghdr *nlh, void *data);

#endif /* __CONNTRACK_H__ */
