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

/* Tier 0: conntrack_read() must drain a batch of pending netlink datagrams
 * instead of one per main-loop pass, report idle vs data vs error distinctly,
 * and surface a kernel ENOBUFS instead of silently discarding it. The real
 * vuurmuur_log/conntrack.c is compiled with the mnl socket API stubbed out. */

#include "config.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <libmnl/libmnl.h>

#include "vuurmuur.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../../vuurmuur_log/vuurmuur_log.h"
#include "../../vuurmuur_log/conntrack.h"

/* globals vuurmuur_log/conntrack.c expects from vuurmuur_log.c */
struct vrmr_hash_table zone_htbl;
struct vrmr_hash_table service_htbl;
FILE *g_connections_log_fp;
FILE *g_conn_new_log_fp;

static int queued;
static int enobufs_pending;
static int recv_calls;
static int cb_calls;
static int sock_fd = -1;
static int mnl_setsockopt_calls;

struct mnl_socket {
    int dummy;
};
static struct mnl_socket fake_sock;

struct mnl_socket *mnl_socket_open(int bus ATTR_UNUSED)
{
    return &fake_sock;
}

int mnl_socket_bind(struct mnl_socket *nl ATTR_UNUSED,
        unsigned int groups ATTR_UNUSED, pid_t pid ATTR_UNUSED)
{
    return 0;
}

int mnl_socket_close(struct mnl_socket *nl ATTR_UNUSED)
{
    return 0;
}

int mnl_socket_get_fd(const struct mnl_socket *nl ATTR_UNUSED)
{
    return sock_fd;
}

int mnl_socket_setsockopt(const struct mnl_socket *nl ATTR_UNUSED,
        int type ATTR_UNUSED, void *buf ATTR_UNUSED, socklen_t len ATTR_UNUSED)
{
    mnl_setsockopt_calls++;
    return 0;
}

ssize_t mnl_socket_recvfrom(const struct mnl_socket *nl ATTR_UNUSED, void *buf,
        size_t size ATTR_UNUSED)
{
    recv_calls++;

    if (enobufs_pending > 0) {
        enobufs_pending--;
        errno = ENOBUFS;
        return -1;
    }
    if (queued <= 0) {
        errno = EAGAIN;
        return -1;
    }

    queued--;
    memset(buf, 0, sizeof(struct nlmsghdr));
    return sizeof(struct nlmsghdr);
}

int mnl_cb_run(const void *buf ATTR_UNUSED, size_t numbytes ATTR_UNUSED,
        unsigned int seq ATTR_UNUSED, unsigned int portid ATTR_UNUSED,
        mnl_cb_t cb ATTR_UNUSED, void *data ATTR_UNUSED)
{
    cb_calls++;
    return 0;
}

/* the real conntrack reader, with the mnl API stubbed above */
#include "../../vuurmuur_log/conntrack.c"

static void reset_mock(int events)
{
    queued = events;
    enobufs_pending = 0;
    recv_calls = 0;
    cb_calls = 0;
}

int main(void)
{
    struct vrmr_log_record lr;
    int rc;

    if (vrmr_test_setup() != 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&lr, 0, sizeof(lr));

    reset_mock(0);
    mnl_setsockopt_calls = 0;
    if (conntrack_subscribe(&lr) != 0) {
        (void)tap_ok(0, "conntrack-drain: subscribe failed");
        vrmr_test_teardown();
        return tap_finish();
    }
    (void)tap_int_eq("conntrack-drain: no mnl SOL_NETLINK setsockopt call",
            mnl_setsockopt_calls, 0);
    {
        struct timeval tv;
        socklen_t tvlen = sizeof(tv);

        (void)tap_int_eq("conntrack-drain: raw SO_RCVTIMEO query succeeds",
                getsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &tvlen), 0);
        {
            long long timeout_us = (long long)tv.tv_sec * 1000000LL +
                                   (long long)tv.tv_usec;

            /* Kernels round socket timeouts to timer ticks; accept the
             * requested 1 ms plus jiffy granularity up to 100 ms. */
            (void)tap_ok(timeout_us >= 1000 && timeout_us <= 100000,
                    "conntrack-drain: SO_RCVTIMEO is set to a short timeout");
        }
    }

    /* an empty socket reports idle */
    reset_mock(0);
    rc = conntrack_read(&lr);
    (void)tap_int_eq("conntrack-drain: empty socket is idle", rc,
            CONNTRACK_READ_IDLE);
    (void)tap_int_eq("conntrack-drain: empty socket parses nothing", cb_calls,
            0);

    /* a burst below the batch cap is drained in one call */
    reset_mock(50);
    rc = conntrack_read(&lr);
    (void)tap_int_eq("conntrack-drain: a burst reports data",
            rc == CONNTRACK_READ_DATA, 1);
    (void)tap_int_eq("conntrack-drain: all queued events parsed in one call",
            cb_calls, 50);
    (void)tap_int_eq("conntrack-drain: queue is empty after the drain", queued,
            0);

    /* a burst above the cap is bounded per call and continues next call */
    reset_mock(CONNTRACK_READ_BATCH_MAX + 20);
    rc = conntrack_read(&lr);
    (void)tap_int_eq("conntrack-drain: large burst reports data",
            rc == CONNTRACK_READ_DATA, 1);
    (void)tap_int_eq("conntrack-drain: batch is capped",
            cb_calls, CONNTRACK_READ_BATCH_MAX);
    (void)tap_int_eq("conntrack-drain: remainder stays queued", queued, 20);
    reset_mock(0);
    queued = 20;
    cb_calls = 0;
    rc = conntrack_read(&lr);
    (void)tap_int_eq("conntrack-drain: remainder drained on next call", cb_calls,
            20);
    (void)tap_int_eq("conntrack-drain: remainder reports data",
            rc == CONNTRACK_READ_DATA, 1);

    /* ENOBUFS is surfaced, not reported as idle, and draining continues */
    reset_mock(5);
    enobufs_pending = 1;
    rc = conntrack_read(&lr);
    (void)tap_int_eq("conntrack-drain: ENOBUFS returns the error status", rc,
            CONNTRACK_READ_ERROR);
    (void)tap_int_eq("conntrack-drain: draining continues after ENOBUFS",
            cb_calls, 5);

    conntrack_disconnect();
    if (sock_fd >= 0)
        (void)close(sock_fd);
    vrmr_test_teardown();
    return tap_finish();
}
