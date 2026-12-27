/*
 * vuurmuur - linux firewall management tool
 *
 * The readnflog() receive path in vuurmuur_log/nflog.c. The kernel is asked
 * to copy up to 0xffff bytes per NFLOG record, so the receive buffer must
 * cover that payload plus netlink/attribute headroom, and a datagram that
 * still does not fit has to be reported rather than silently dropped.
 * ENOBUFS under socket pressure and EINTR from a signal are recoverable, so
 * they must not stop the daemon, while genuine socket errors stay fatal.
 *
 * The real nflog.c is compiled with the nflog API and recv() stubbed out;
 * no netlink socket, root privileges or network are needed.
 *
 * (c) Victor Julien <victor@vuurmuur.org>
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <libnetfilter_log/libnetfilter_log.h>

#include "vuurmuur.h"

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

#include "../../vuurmuur_log/vuurmuur_log.h"
#include "../../vuurmuur_log/nflog.h"

/* the real nflog.c code under test, with the nflog API and recv stubbed below */
#include "../../vuurmuur_log/nflog.c"

/* stubs for the nflog API readnflog() does not exercise */
struct nflog_handle *nflog_open(void)
{
    return NULL;
}

int nflog_bind_pf(struct nflog_handle *handle, uint16_t pf)
{
    (void)handle;
    (void)pf;
    return -1;
}

struct nflog_g_handle *nflog_bind_group(struct nflog_handle *handle,
        uint16_t num)
{
    (void)handle;
    (void)num;
    return NULL;
}

int nflog_set_mode(struct nflog_g_handle *gh, uint8_t mode, unsigned int len)
{
    (void)gh;
    (void)mode;
    (void)len;
    return -1;
}

int nflog_callback_register(
        struct nflog_g_handle *gh, nflog_callback *cb, void *data)
{
    (void)gh;
    (void)cb;
    (void)data;
    return -1;
}

int nflog_fd(struct nflog_handle *handle)
{
    (void)handle;
    return -1;
}

static int packet_ret;
static int packet_calls;
static int packet_last_len;
static unsigned char packet_last_byte;

int nflog_handle_packet(struct nflog_handle *handle, char *buf, int len)
{
    (void)handle;
    packet_calls++;
    packet_last_len = len;
    packet_last_byte = len > 0 ? (unsigned char)buf[len - 1] : 0;
    return packet_ret;
}

char *nflog_get_prefix(struct nflog_data *nfad)
{
    (void)nfad;
    return NULL;
}

struct nfulnl_msg_packet_hdr *nflog_get_msg_packet_hdr(struct nflog_data *nfad)
{
    (void)nfad;
    return NULL;
}

uint16_t nflog_get_msg_packet_hwhdrlen(struct nflog_data *nfad)
{
    (void)nfad;
    return 0;
}

char *nflog_get_msg_packet_hwhdr(struct nflog_data *nfad)
{
    (void)nfad;
    return NULL;
}

int nflog_get_timestamp(struct nflog_data *nfad, struct timeval *tv)
{
    (void)nfad;
    (void)tv;
    return -1;
}

uint32_t nflog_get_indev(struct nflog_data *nfad)
{
    (void)nfad;
    return 0;
}

uint32_t nflog_get_outdev(struct nflog_data *nfad)
{
    (void)nfad;
    return 0;
}

int nflog_get_payload(struct nflog_data *nfad, char **data)
{
    (void)nfad;
    *data = NULL;
    return -1;
}

int process_logrecord(struct vrmr_log_record *log_record)
{
    (void)log_record;
    return 0;
}

enum mock_recv_mode {
    RECV_DATA,
    RECV_ERROR,
    RECV_OVERSIZE,
};

static enum mock_recv_mode recv_mode = RECV_ERROR;
static int recv_errno_value = EAGAIN;
static int recv_data_len;
static unsigned char recv_data[8192];
static int recv_calls;
static size_t recv_buf_len;
static int recv_flags;

/* Fake recv(): RECV_DATA behaves like the kernel for a datagram that fits
 * (or is truncated to the buffer), RECV_ERROR returns -1 with the requested
 * errno, and RECV_OVERSIZE always returns one byte more than the buffer when
 * MSG_TRUNC asks for the real length, mimicking an oversized datagram. */
ssize_t recv(int sockfd, void *buf, size_t len, int flags)
{
    size_t copy;

    (void)sockfd;
    recv_calls++;
    recv_buf_len = len;
    recv_flags = flags;

    if (recv_mode == RECV_ERROR) {
        errno = recv_errno_value;
        return -1;
    }

    if (recv_mode == RECV_OVERSIZE) {
        if (len > 0)
            memset(buf, 0x5a, len);
        return (flags & MSG_TRUNC) ? (ssize_t)len + 1 : (ssize_t)len;
    }

    copy = (size_t)recv_data_len < len ? (size_t)recv_data_len : len;
    if (copy > 0)
        memcpy(buf, recv_data, copy);
    if ((size_t)recv_data_len > len)
        return (flags & MSG_TRUNC) ? recv_data_len : (ssize_t)len;
    return recv_data_len;
}

static void reset_mock(void)
{
    recv_mode = RECV_ERROR;
    recv_errno_value = EAGAIN;
    recv_data_len = 0;
    recv_calls = 0;
    recv_buf_len = 0;
    recv_flags = 0;
    packet_ret = 0;
    packet_calls = 0;
    packet_last_len = 0;
    packet_last_byte = 0;
    errno = 0;
}

static void test_recv_errors(void)
{
    int rc;

    reset_mock();
    recv_mode = RECV_ERROR;
    recv_errno_value = EAGAIN;
    rc = readnflog();
    tap_int_eq("readnflog EAGAIN returns 0", rc, 0);

    reset_mock();
    recv_mode = RECV_ERROR;
    recv_errno_value = ENOBUFS;
    rc = readnflog();
    tap_int_eq("readnflog ENOBUFS is recoverable", rc, 0);
    tap_int_eq("readnflog ENOBUFS does not parse a packet", packet_calls, 0);

    reset_mock();
    recv_mode = RECV_ERROR;
    recv_errno_value = EINTR;
    rc = readnflog();
    tap_int_eq("readnflog EINTR is recoverable", rc, 0);
    tap_int_eq("readnflog EINTR does not parse a packet", packet_calls, 0);

    reset_mock();
    recv_mode = RECV_ERROR;
    recv_errno_value = EBADF;
    rc = readnflog();
    tap_int_eq("readnflog unrecoverable socket error returns -1", rc, -1);
    tap_int_eq("readnflog socket error does not parse a packet", packet_calls,
            0);
}

static void test_recv_buffer_covers_snaplen(void)
{
    int rc;

    reset_mock();
    recv_mode = RECV_DATA;
    recv_data_len = 1;
    recv_data[0] = 0x11;
    packet_ret = 0;
    rc = readnflog();

    tap_int_eq("readnflog small packet returns 1", rc, 1);
    tap_int_eq("readnflog calls recv once", recv_calls, 1);
    tap_ok(recv_buf_len >= 0xffff + 256,
            "readnflog receive buffer covers the 0xffff snaplen with headroom");
    tap_ok((recv_flags & MSG_DONTWAIT) != 0,
            "readnflog recv stays non-blocking");
    tap_ok((recv_flags & MSG_TRUNC) != 0,
            "readnflog recv asks for the real datagram length");
}

static void test_large_record(void)
{
    int rc;

    reset_mock();
    recv_mode = RECV_DATA;
    recv_data_len = 5000;
    memset(recv_data, 0, sizeof(recv_data));
    recv_data[0] = 0xaa;
    recv_data[recv_data_len - 1] = 0xbb;
    packet_ret = 0;
    rc = readnflog();

    tap_int_eq("readnflog 5000-byte record returns 1", rc, 1);
    tap_int_eq("nflog_handle_packet receives the full record length",
            packet_last_len, 5000);
    tap_int_eq("nflog_handle_packet receives the last payload byte",
            packet_last_byte, 0xbb);
}

static void test_oversize_record_reported(void)
{
    int rc;

    reset_mock();
    recv_mode = RECV_OVERSIZE;
    packet_ret = 0;
    rc = readnflog();

    tap_int_eq("readnflog oversized record returns 2", rc, 2);
    tap_int_eq("readnflog oversized record is not handed to the parser",
            packet_calls, 0);
}

static void test_parse_results(void)
{
    int rc;

    reset_mock();
    recv_mode = RECV_DATA;
    recv_data_len = 1;
    recv_data[0] = 0x22;
    packet_ret = 0;
    rc = readnflog();
    tap_int_eq("readnflog valid record returns 1", rc, 1);
    tap_int_eq("readnflog valid record calls the parser once", packet_calls,
            1);

    reset_mock();
    recv_mode = RECV_DATA;
    recv_data_len = 1;
    recv_data[0] = 0x22;
    packet_ret = -1;
    rc = readnflog();
    tap_int_eq("readnflog parser failure returns 2", rc, 2);
}

int main(void)
{
    if (vrmr_test_setup() != 0) {
        (void)fprintf(stderr, "vrmr_test_setup failed\n");
        return (1);
    }

    test_recv_errors();
    test_recv_buffer_covers_snaplen();
    test_large_record();
    test_oversize_record_reported();
    test_parse_results();

    vrmr_test_teardown();

    return (tap_finish());
}
