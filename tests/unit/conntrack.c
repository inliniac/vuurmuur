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

/* Tier 0: vrmr_conn_hash_name(), the string hash behind conn_hash_conntrackdata().
 * The hash buckets connections by service, source and destination name; the
 * lookup still compares the full names, so collisions are correctness-neutral,
 * but skipping a character turns every pair that differs only there into a
 * collision. This pins the byte range the function promises to hash.
 *
 * Also the conntrack-to-log conversions: ct2lr()/ct2ae() must skip records
 * without a usable L3PROTO instead of aborting, and a missing stop timestamp
 * must not underflow the age. record_cb() has to skip those records and the
 * loopback skip without handing an empty record to the formatter.
 *
 * ICMP/ICMPv6 type and code, IPv6 DNAT reply translation, missing reply
 * tuples, per-direction counters, and the IPv6 kill query's address attributes
 * are pinned with crafted conntrack objects and netlink messages. The kill and
 * connection-dump tests interpose nfct_query() (and the dump open/register
 * calls) in the executable, which libvuurmuur's shared object resolves through
 * the PLT. */

#include "config.h"
#include "vuurmuur.h"

#include <arpa/inet.h>
#include <endian.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../../lib/conntrack.h"
#include "../../vuurmuur_log/conntrack.h"

/* globals vuurmuur_log/conntrack.c expects from vuurmuur_log.c */
struct vrmr_hash_table zone_htbl;
struct vrmr_hash_table service_htbl;
FILE *g_connections_log_fp;
FILE *g_conn_new_log_fp;

#define TEST_CONNTRACK_MSG_MAX 512

struct test_conntrack_msg {
    uint8_t cmd;
    uint16_t flags;
    int with_tuple;
    int with_reply;
    int zero_reply;
    int with_start;
    uint64_t ts_start;
    int with_stop;
    uint64_t ts_stop;
    int with_orig_ctrs;
    uint64_t orig_packets;
    uint64_t orig_bytes;
    int with_repl_ctrs;
    uint64_t repl_packets;
    uint64_t repl_bytes;
    uint32_t src;
    uint32_t dst;
    uint16_t sp;
    uint16_t dp;
    uint8_t proto;
    uint8_t icmp_type;
    uint8_t icmp_code;
};

static void put_ipv4_tuple(struct nlmsghdr *nlh, uint16_t type, uint32_t src,
        uint32_t dst, uint16_t sp, uint16_t dp, uint8_t l4proto,
        uint8_t icmp_type, uint8_t icmp_code)
{
    struct nlattr *tuple = mnl_attr_nest_start(nlh, type);
    struct nlattr *ip = mnl_attr_nest_start(nlh, CTA_TUPLE_IP);

    mnl_attr_put_u32(nlh, CTA_IP_V4_SRC, htonl(src));
    mnl_attr_put_u32(nlh, CTA_IP_V4_DST, htonl(dst));
    mnl_attr_nest_end(nlh, ip);

    struct nlattr *proto = mnl_attr_nest_start(nlh, CTA_TUPLE_PROTO);
    mnl_attr_put_u8(nlh, CTA_PROTO_NUM, l4proto);
    if (l4proto == IPPROTO_ICMP) {
        mnl_attr_put_u8(nlh, CTA_PROTO_ICMP_TYPE, icmp_type);
        mnl_attr_put_u8(nlh, CTA_PROTO_ICMP_CODE, icmp_code);
    } else {
        mnl_attr_put_u16(nlh, CTA_PROTO_SRC_PORT, htons(sp));
        mnl_attr_put_u16(nlh, CTA_PROTO_DST_PORT, htons(dp));
    }
    mnl_attr_nest_end(nlh, proto);

    mnl_attr_nest_end(nlh, tuple);
}

static struct nlmsghdr *build_conntrack_msg(char *buf, size_t size,
        const struct test_conntrack_msg *msg)
{
    memset(buf, 0, size);

    struct nlmsghdr *nlh = mnl_nlmsg_put_header(buf);
    nlh->nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | msg->cmd;
    nlh->nlmsg_flags = NLM_F_REQUEST | msg->flags;
    nlh->nlmsg_seq = 1;

    struct nfgenmsg *nfg = mnl_nlmsg_put_extra_header(nlh, sizeof(*nfg));
    nfg->nfgen_family = AF_INET;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(0);

    if (msg->with_tuple) {
        uint8_t l4proto = msg->proto ? msg->proto : IPPROTO_TCP;

        put_ipv4_tuple(nlh, CTA_TUPLE_ORIG, msg->src, msg->dst, msg->sp,
                msg->dp, l4proto, msg->icmp_type, msg->icmp_code);
        if (msg->with_reply) {
            if (msg->zero_reply)
                put_ipv4_tuple(nlh, CTA_TUPLE_REPLY, 0, 0, 0, 0, l4proto,
                        msg->icmp_type, msg->icmp_code);
            else
                put_ipv4_tuple(nlh, CTA_TUPLE_REPLY, msg->dst, msg->src,
                        msg->dp, msg->sp, l4proto, msg->icmp_type,
                        msg->icmp_code);
        }
    }

    if (msg->with_start || msg->with_stop) {
        struct nlattr *ts = mnl_attr_nest_start(nlh, CTA_TIMESTAMP);
        if (msg->with_start)
            mnl_attr_put_u64(
                    nlh, CTA_TIMESTAMP_START, htobe64(msg->ts_start));
        if (msg->with_stop)
            mnl_attr_put_u64(nlh, CTA_TIMESTAMP_STOP, htobe64(msg->ts_stop));
        mnl_attr_nest_end(nlh, ts);
    }

    if (msg->with_orig_ctrs) {
        struct nlattr *ctrs = mnl_attr_nest_start(nlh, CTA_COUNTERS_ORIG);
        mnl_attr_put_u64(
                nlh, CTA_COUNTERS_PACKETS, htobe64(msg->orig_packets));
        mnl_attr_put_u64(nlh, CTA_COUNTERS_BYTES, htobe64(msg->orig_bytes));
        mnl_attr_nest_end(nlh, ctrs);
    }
    if (msg->with_repl_ctrs) {
        struct nlattr *ctrs = mnl_attr_nest_start(nlh, CTA_COUNTERS_REPLY);
        mnl_attr_put_u64(
                nlh, CTA_COUNTERS_PACKETS, htobe64(msg->repl_packets));
        mnl_attr_put_u64(nlh, CTA_COUNTERS_BYTES, htobe64(msg->repl_bytes));
        mnl_attr_nest_end(nlh, ctrs);
    }

    return nlh;
}

static struct nf_conntrack *parse_conntrack_msg(
        char *buf, size_t size, const struct test_conntrack_msg *msg,
        const char *what)
{
    struct nlmsghdr *nlh = build_conntrack_msg(buf, size, msg);
    struct nf_conntrack *ct = nfct_new();

    if (ct == NULL) {
        tap_ok(0, what);
        return NULL;
    }

    int ret = nfct_nlmsg_parse(nlh, ct);
    if (ret < 0) {
        nfct_destroy(ct);
        tap_int_eq(what, ret, 0);
        return NULL;
    }
    (void)tap_int_eq(what, ret, 0);

    return ct;
}

static struct nf_conntrack *new_ipv4_ct(
        uint8_t l3proto, uint32_t src, uint32_t dst)
{
    struct nf_conntrack *ct = nfct_new();

    if (ct == NULL)
        return NULL;

    nfct_set_attr_u8(ct, ATTR_L3PROTO, l3proto);
    nfct_set_attr_u8(ct, ATTR_L4PROTO, IPPROTO_TCP);
    nfct_set_attr_u32(ct, ATTR_IPV4_SRC, htonl(src));
    nfct_set_attr_u32(ct, ATTR_IPV4_DST, htonl(dst));
    nfct_set_attr_u32(ct, ATTR_REPL_IPV4_SRC, htonl(dst));
    nfct_set_attr_u32(ct, ATTR_REPL_IPV4_DST, htonl(src));
    nfct_set_attr_u16(ct, ATTR_PORT_SRC, htons(12345));
    nfct_set_attr_u16(ct, ATTR_PORT_DST, htons(80));

    return ct;
}

static struct nf_conntrack *new_icmp_ct(
        uint8_t l4proto, uint8_t icmp_type, uint8_t icmp_code)
{
    struct nf_conntrack *ct = nfct_new();

    if (ct == NULL)
        return NULL;

    if (l4proto == IPPROTO_ICMPV6) {
        struct in6_addr src, dst;

        if (inet_pton(AF_INET6, "2001:db8::1", &src) != 1 ||
                inet_pton(AF_INET6, "2001:db8::2", &dst) != 1) {
            nfct_destroy(ct);
            return NULL;
        }
        nfct_set_attr_u8(ct, ATTR_L3PROTO, AF_INET6);
        nfct_set_attr(ct, ATTR_IPV6_SRC, &src);
        nfct_set_attr(ct, ATTR_IPV6_DST, &dst);
        nfct_set_attr(ct, ATTR_REPL_IPV6_SRC, &dst);
        nfct_set_attr(ct, ATTR_REPL_IPV6_DST, &src);
    } else {
        nfct_set_attr_u8(ct, ATTR_L3PROTO, AF_INET);
        nfct_set_attr_u32(
                ct, ATTR_IPV4_SRC, inet_addr("192.0.2.1"));
        nfct_set_attr_u32(
                ct, ATTR_IPV4_DST, inet_addr("198.51.100.2"));
        nfct_set_attr_u32(
                ct, ATTR_REPL_IPV4_SRC, inet_addr("198.51.100.2"));
        nfct_set_attr_u32(
                ct, ATTR_REPL_IPV4_DST, inet_addr("192.0.2.1"));
    }
    nfct_set_attr_u8(ct, ATTR_L4PROTO, l4proto);
    nfct_set_attr_u8(ct, ATTR_ICMP_TYPE, icmp_type);
    nfct_set_attr_u8(ct, ATTR_ICMP_CODE, icmp_code);
    return ct;
}

static struct nf_conntrack *new_ipv4_dnat_ct(void)
{
    struct nf_conntrack *ct = nfct_new();

    if (ct == NULL)
        return NULL;

    nfct_set_attr_u8(ct, ATTR_L3PROTO, AF_INET);
    nfct_set_attr_u32(ct, ATTR_IPV4_SRC, inet_addr("192.0.2.1"));
    nfct_set_attr_u32(ct, ATTR_IPV4_DST, inet_addr("198.51.100.2"));
    nfct_set_attr_u32(ct, ATTR_REPL_IPV4_SRC, inet_addr("10.0.0.10"));
    nfct_set_attr_u32(ct, ATTR_REPL_IPV4_DST, inet_addr("192.0.2.1"));
    nfct_set_attr_u8(ct, ATTR_L4PROTO, IPPROTO_TCP);
    nfct_set_attr_u16(ct, ATTR_PORT_SRC, htons(40000));
    nfct_set_attr_u16(ct, ATTR_PORT_DST, htons(80));
    nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, htons(8080));
    nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, htons(40000));
    return ct;
}

static struct nf_conntrack *new_ipv6_ct(const char *src, const char *dst,
        const char *repl_src, const char *repl_dst)
{
    struct nf_conntrack *ct = nfct_new();
    struct in6_addr s, d, rs, rd;

    if (ct == NULL)
        return NULL;
    if (inet_pton(AF_INET6, src, &s) != 1 ||
            inet_pton(AF_INET6, dst, &d) != 1 ||
            inet_pton(AF_INET6, repl_src, &rs) != 1 ||
            inet_pton(AF_INET6, repl_dst, &rd) != 1) {
        nfct_destroy(ct);
        return NULL;
    }

    nfct_set_attr_u8(ct, ATTR_L3PROTO, AF_INET6);
    nfct_set_attr(ct, ATTR_IPV6_SRC, &s);
    nfct_set_attr(ct, ATTR_IPV6_DST, &d);
    nfct_set_attr(ct, ATTR_REPL_IPV6_SRC, &rs);
    nfct_set_attr(ct, ATTR_REPL_IPV6_DST, &rd);
    nfct_set_attr_u8(ct, ATTR_L4PROTO, IPPROTO_TCP);
    nfct_set_attr_u16(ct, ATTR_PORT_SRC, htons(40000));
    nfct_set_attr_u16(ct, ATTR_PORT_DST, htons(80));
    nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, htons(8080));
    nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, htons(40000));
    return ct;
}

/* captured by the nfct_query() interposer below */
struct test_kill_query {
    int calls;
    enum nf_conntrack_query type;
    uint8_t l3proto;
    uint8_t l4proto;
    uint16_t sp;
    uint16_t dp;
    uint32_t v4_src;
    uint32_t v4_dst;
    int has_v6_src;
    int has_v6_dst;
    struct in6_addr v6_src;
    struct in6_addr v6_dst;
};

static struct test_kill_query kill_query;

/* synthetic conntrack dump entries fed to the registered callback */
#define TEST_DUMP_MAX 8
static struct nf_conntrack *dump_entries[TEST_DUMP_MAX];
static size_t dump_entry_count;
static int (*dump_cb_fn)(enum nf_conntrack_msg_type, struct nf_conntrack *,
        void *);
static void *dump_cb_data;
static int dump_handle_storage;
/* when >= 0, deliver that many entries and then fail the dump query */
static int dump_fail_after = -1;

static void reset_dump_entries(void)
{
    dump_entry_count = 0;
    dump_cb_fn = NULL;
    dump_cb_data = NULL;
    dump_fail_after = -1;
}

/* Defining these here interposes the symbols for libvuurmuur.so, so the
 * connection dump and destroy tuple stay in this executable instead of using
 * the kernel netlink socket. */
struct nfct_handle *nfct_open(uint8_t subsys, unsigned int flags)
{
    (void)subsys;
    (void)flags;
    return (struct nfct_handle *)&dump_handle_storage;
}

int nfct_close(struct nfct_handle *h)
{
    (void)h;
    return 0;
}

int nfct_callback_register(struct nfct_handle *h,
        enum nf_conntrack_msg_type type,
        int (*cb)(enum nf_conntrack_msg_type type, struct nf_conntrack *ct,
                void *data),
        void *data)
{
    (void)h;
    (void)type;
    dump_cb_fn = cb;
    dump_cb_data = data;
    return 0;
}

int nfct_query(struct nfct_handle *h, const enum nf_conntrack_query type,
        const void *data)
{
    const struct nf_conntrack *ct = data;
    const void *v6src;
    const void *v6dst;

    (void)h;
    if (type == NFCT_Q_DUMP) {
        size_t limit = dump_entry_count;

        if (dump_fail_after >= 0 && (size_t)dump_fail_after < limit)
            limit = (size_t)dump_fail_after;
        if (dump_cb_fn != NULL) {
            for (size_t i = 0; i < limit; i++)
                (void)dump_cb_fn(
                        NFCT_T_NEW, dump_entries[i], dump_cb_data);
        }
        return dump_fail_after >= 0 ? -1 : 0;
    }

    kill_query.calls++;
    kill_query.type = type;
    kill_query.l3proto = nfct_get_attr_u8(ct, ATTR_L3PROTO);
    kill_query.l4proto = nfct_get_attr_u8(ct, ATTR_L4PROTO);
    kill_query.sp = ntohs(nfct_get_attr_u16(ct, ATTR_PORT_SRC));
    kill_query.dp = ntohs(nfct_get_attr_u16(ct, ATTR_PORT_DST));
    kill_query.v4_src = nfct_get_attr_u32(ct, ATTR_IPV4_SRC);
    kill_query.v4_dst = nfct_get_attr_u32(ct, ATTR_IPV4_DST);
    v6src = nfct_get_attr(ct, ATTR_IPV6_SRC);
    v6dst = nfct_get_attr(ct, ATTR_IPV6_DST);
    kill_query.has_v6_src = (v6src != NULL);
    kill_query.has_v6_dst = (v6dst != NULL);
    if (v6src != NULL)
        memcpy(&kill_query.v6_src, v6src, sizeof(kill_query.v6_src));
    if (v6dst != NULL)
        memcpy(&kill_query.v6_dst, v6dst, sizeof(kill_query.v6_dst));
    return 0;
}

static const uint64_t ts_start_ns = 1750000000ULL * 1000000000ULL;

static void test_ct2lr_timestamps(void)
{
    struct vrmr_log_record lr;
    char buf[TEST_CONNTRACK_MSG_MAX];

    struct test_conntrack_msg msg = {
        .cmd = IPCTNL_MSG_CT_DELETE,
        .with_tuple = 1,
        .with_reply = 1,
        .with_start = 1,
        .ts_start = ts_start_ns,
        .src = 0x0a000001,
        .dst = 0x08080808,
        .sp = 12345,
        .dp = 80,
    };

    struct nf_conntrack *ct =
            parse_conntrack_msg(buf, sizeof(buf), &msg,
                    "ct2lr: DESTROY with only START parses");
    if (ct != NULL) {
        memset(&lr, 0, sizeof(lr));
        (void)tap_int_eq("ct2lr: DESTROY with only START is kept",
                vrmr_conntrack_ct2lr(NFCT_T_DESTROY, ct, &lr), 1);
        (void)tap_int_eq("ct2lr: missing STOP timestamp yields age 0",
                (long)lr.conn_rec.age_s, 0);
        (void)tap_str_eq("ct2lr: parsed src_ip", lr.src_ip, "10.0.0.1");
        (void)tap_str_eq("ct2lr: parsed dst_ip", lr.dst_ip, "8.8.8.8");
        (void)tap_int_eq("ct2lr: parsed protocol", lr.protocol, IPPROTO_TCP);
        (void)tap_int_eq("ct2lr: parsed src_port", lr.src_port, 12345);
        (void)tap_int_eq("ct2lr: parsed dst_port", lr.dst_port, 80);
        nfct_destroy(ct);
    }

    msg.with_stop = 1;
    msg.ts_stop = ts_start_ns + 5ULL * 1000000000ULL;
    ct = parse_conntrack_msg(buf, sizeof(buf), &msg,
            "ct2lr: DESTROY with START and STOP parses");
    if (ct != NULL) {
        memset(&lr, 0, sizeof(lr));
        (void)tap_int_eq("ct2lr: DESTROY with START and STOP is kept",
                vrmr_conntrack_ct2lr(NFCT_T_DESTROY, ct, &lr), 1);
        (void)tap_int_eq("ct2lr: STOP minus START is the age",
                (long)lr.conn_rec.age_s, 5);
        nfct_destroy(ct);
    }
}

static void test_ct2ae_timestamps(void)
{
    struct vrmr_conntrack_api_entry ae;
    char buf[TEST_CONNTRACK_MSG_MAX];

    struct test_conntrack_msg msg = {
        .cmd = IPCTNL_MSG_CT_NEW,
        .flags = NLM_F_CREATE | NLM_F_EXCL,
        .with_tuple = 1,
        .with_reply = 1,
        .with_start = 1,
        .ts_start = ts_start_ns,
        .src = 0x0a000001,
        .dst = 0x08080808,
        .sp = 12345,
        .dp = 80,
    };

    struct nf_conntrack *ct =
            parse_conntrack_msg(buf, sizeof(buf), &msg,
                    "ct2ae: event with only START parses");
    if (ct != NULL) {
        memset(&ae, 0, sizeof(ae));
        (void)tap_int_eq("ct2ae: event with only START is kept",
                vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
        (void)tap_int_eq("ct2ae: missing STOP timestamp yields age 0",
                (long)ae.age_s, 0);
        nfct_destroy(ct);
    }

    msg.with_stop = 1;
    msg.ts_stop = ts_start_ns + 5ULL * 1000000000ULL;
    ct = parse_conntrack_msg(buf, sizeof(buf), &msg,
            "ct2ae: event with START and STOP parses");
    if (ct != NULL) {
        memset(&ae, 0, sizeof(ae));
        (void)tap_int_eq("ct2ae: event with START and STOP is kept",
                vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
        (void)tap_int_eq("ct2ae: STOP minus START is the age",
                (long)ae.age_s, 5);
        nfct_destroy(ct);
    }
}

static void test_missing_and_unknown_l3proto(void)
{
    struct vrmr_log_record lr;
    struct vrmr_conntrack_api_entry ae;
    struct nf_conntrack *ct;

    ct = nfct_new();
    if (ct == NULL) {
        tap_ok(0, "ct2lr: allocate empty conntrack");
        return;
    }
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("ct2lr: missing L3PROTO is skipped, not aborted",
            vrmr_conntrack_ct2lr(NFCT_T_DESTROY, ct, &lr), 0);
    (void)tap_int_eq("ct2lr: missing L3PROTO yields age 0",
            (long)lr.conn_rec.age_s, 0);
    nfct_destroy(ct);

    ct = new_ipv4_ct(99, 0x0a000001, 0x08080808);
    if (ct == NULL) {
        tap_ok(0, "ct2lr: allocate unknown-L3PROTO conntrack");
        return;
    }
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("ct2lr: unknown L3PROTO is skipped, not aborted",
            vrmr_conntrack_ct2lr(NFCT_T_DESTROY, ct, &lr), 0);
    nfct_destroy(ct);

    ct = nfct_new();
    if (ct == NULL) {
        tap_ok(0, "ct2ae: allocate empty conntrack");
        return;
    }
    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("ct2ae: missing L3PROTO is skipped, not aborted",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 0);
    nfct_destroy(ct);

    ct = new_ipv4_ct(99, 0x0a000001, 0x08080808);
    if (ct == NULL) {
        tap_ok(0, "ct2ae: allocate unknown-L3PROTO conntrack");
        return;
    }
    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("ct2ae: unknown L3PROTO is skipped, not aborted",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 0);
    nfct_destroy(ct);
}

static void test_valid_ipv4_conversions(void)
{
    struct vrmr_log_record lr;
    struct vrmr_conntrack_api_entry ae;
    struct nf_conntrack *ct = new_ipv4_ct(AF_INET, 0x0a000001, 0x08080808);

    if (ct == NULL) {
        tap_ok(0, "conversions: allocate valid IPv4 conntrack");
        return;
    }

    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("ct2lr: valid IPv4 NEW event is kept",
            vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
    (void)tap_int_eq("ct2lr: NEW event type",
            (long)lr.conn_rec.type, VRMR_LOG_CONN_NEW);
    (void)tap_str_eq("ct2lr: valid src_ip", lr.src_ip, "10.0.0.1");
    (void)tap_str_eq("ct2lr: valid dst_ip", lr.dst_ip, "8.8.8.8");
    (void)tap_int_eq("ct2lr: valid protocol", lr.protocol, IPPROTO_TCP);
    (void)tap_int_eq("ct2lr: valid src_port", lr.src_port, 12345);
    (void)tap_int_eq("ct2lr: valid dst_port", lr.dst_port, 80);

    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("ct2ae: valid IPv4 event is kept",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
    (void)tap_int_eq("ct2ae: valid family", ae.family, AF_INET);
    (void)tap_str_eq("ct2ae: valid src_ip", ae.src_ip, "10.0.0.1");
    (void)tap_str_eq("ct2ae: valid dst_ip", ae.dst_ip, "8.8.8.8");
    (void)tap_int_eq("ct2ae: valid protocol", ae.protocol, IPPROTO_TCP);
    (void)tap_int_eq("ct2ae: valid sp", ae.sp, 12345);
    (void)tap_int_eq("ct2ae: valid dp", ae.dp, 80);

    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("ct2lr: UPDATE event is skipped",
            vrmr_conntrack_ct2lr(NFCT_T_UPDATE, ct, &lr), 0);

    nfct_destroy(ct);

    /* loopback is skipped before the record reaches the log */
    ct = new_ipv4_ct(AF_INET, 0x7f000001, 0x08080808);
    if (ct == NULL) {
        tap_ok(0, "ct2lr: allocate loopback conntrack");
        return;
    }
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("ct2lr: loopback event is skipped",
            vrmr_conntrack_ct2lr(NFCT_T_DESTROY, ct, &lr), 0);
    nfct_destroy(ct);
}

static void test_icmp_conversions(void)
{
    struct vrmr_log_record lr;
    struct vrmr_conntrack_api_entry ae;
    struct nf_conntrack *ct;

    ct = new_icmp_ct(IPPROTO_ICMP, 8, 0);
    if (ct == NULL) {
        tap_ok(0, "icmp: allocate echo request conntrack");
        return;
    }
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("icmp: ct2lr keeps echo request",
            vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
    (void)tap_int_eq("icmp: ct2lr protocol", lr.protocol, IPPROTO_ICMP);
    (void)tap_int_eq("icmp: ct2lr echoes type 8", lr.icmp_type, 8);
    (void)tap_int_eq("icmp: ct2lr echoes code 0", lr.icmp_code, 0);
    (void)tap_int_eq("icmp: get_names resolves echo request",
            vrmr_log_record_get_names(&lr, &zone_htbl, &service_htbl), 1);
    (void)tap_str_eq("icmp: 8:0 is named echo, not echo-reply", lr.ser_name,
            "echo");

    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("icmp: ct2ae keeps echo request",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
    (void)tap_int_eq("icmp: ct2ae protocol", ae.protocol, IPPROTO_ICMP);
    (void)tap_int_eq("icmp: ct2ae type as sp", ae.sp, 8);
    (void)tap_int_eq("icmp: ct2ae code as dp", ae.dp, 0);
    nfct_destroy(ct);

    ct = new_icmp_ct(IPPROTO_ICMP, 3, 3);
    if (ct == NULL) {
        tap_ok(0, "icmp: allocate dest-unreach conntrack");
        return;
    }
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("icmp: ct2lr keeps dest-unreach",
            vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
    (void)tap_int_eq("icmp: dest-unreach type 3", lr.icmp_type, 3);
    (void)tap_int_eq("icmp: dest-unreach code 3", lr.icmp_code, 3);
    (void)tap_int_eq("icmp: get_names resolves dest-unreach",
            vrmr_log_record_get_names(&lr, &zone_htbl, &service_htbl), 1);
    (void)tap_str_eq("icmp: 3:3 is named dest-unreach(port)",
            lr.ser_name, "dest-unreach(port)");

    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("icmp: ct2ae keeps dest-unreach",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
    (void)tap_int_eq("icmp: ct2ae type 3 as sp", ae.sp, 3);
    (void)tap_int_eq("icmp: ct2ae code 3 as dp", ae.dp, 3);
    nfct_destroy(ct);

    ct = new_icmp_ct(IPPROTO_ICMPV6, 128, 0);
    if (ct == NULL) {
        tap_ok(0, "icmpv6: allocate echo request conntrack");
        return;
    }
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("icmpv6: ct2lr keeps echo request",
            vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
    (void)tap_int_eq("icmpv6: ct2lr protocol", lr.protocol, IPPROTO_ICMPV6);
    (void)tap_int_eq("icmpv6: ct2lr marks ipv6", lr.ipv6, TRUE);
    (void)tap_int_eq("icmpv6: ct2lr echoes type 128", lr.icmp_type, 128);
    (void)tap_int_eq("icmpv6: ct2lr echoes code 0", lr.icmp_code, 0);
    (void)tap_int_eq("icmpv6: get_names resolves echo request",
            vrmr_log_record_get_names(&lr, &zone_htbl, &service_htbl), 1);
#ifdef IPV6_ENABLED
    (void)tap_str_eq("icmpv6: 128:0 is named echo-request", lr.ser_name,
            "echo-request");
#endif

    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("icmpv6: ct2ae keeps echo request",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
    (void)tap_int_eq("icmpv6: ct2ae family", ae.family, AF_INET6);
    (void)tap_int_eq("icmpv6: ct2ae type as sp", ae.sp, 128);
    (void)tap_int_eq("icmpv6: ct2ae code as dp", ae.dp, 0);
    nfct_destroy(ct);
}

static void test_connection_view_icmp(void)
{
    struct vrmr_config cnf;
    struct vrmr_hash_table icmp_services;
    struct vrmr_service *svc = NULL;
    struct vrmr_portdata *pd = NULL;
    struct vrmr_list conn_list;
    struct vrmr_conntrack_request req;
    struct vrmr_conntrack_stats stats;
    char path[] = "/tmp/vrmr-ct-fixture-XXXXXX";
    int fd = -1;
    int ret = -1;

    if (vrmr_hash_setup(&icmp_services, 16, vrmr_hash_port, vrmr_compare_ports,
                NULL) != 0) {
        tap_ok(0, "view: service hash setup");
        return;
    }
    svc = vrmr_service_malloc();
    pd = malloc(sizeof(*pd));
    if (svc == NULL || pd == NULL) {
        tap_ok(0, "view: allocate ICMP service");
        goto cleanup;
    }
    memset(pd, 0, sizeof(*pd));
    (void)snprintf(svc->name, sizeof(svc->name), "%s",
            "icmp-port-unreachable");
    svc->vrmr_hash_port = 3;
    pd->protocol = IPPROTO_ICMP;
    pd->dst_low = 3;
    pd->dst_high = 3;
    if (vrmr_list_append(&svc->PortrangeList, pd) == NULL ||
            vrmr_hash_insert(&icmp_services, svc) != 0) {
        tap_ok(0, "view: insert ICMP service");
        goto cleanup;
    }

    fd = mkstemp(path);
    if (fd < 0) {
        tap_ok(0, "view: create fixture file");
        goto cleanup;
    }
    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        (void)close(fd);
        fd = -1;
        tap_ok(0, "view: open fixture stream");
        goto cleanup;
    }
    fd = -1;
    (void)fputs("icmp 192.0.2.1 3 198.51.100.2 3 established 1 100 1 100\n", fp);
    (void)fputs("icmp 192.0.2.1 5 198.51.100.2 1 established 1 100 1 100\n", fp);
    (void)fclose(fp);

    memset(&cnf, 0, sizeof(cnf));
    memset(&req, 0, sizeof(req));
    memset(&stats, 0, sizeof(stats));
    vrmr_list_setup(&conn_list, NULL);
    if (setenv("VUURMUUR_CONNTRACK_FIXTURE", path, 1) != 0) {
        tap_ok(0, "view: set fixture path");
        (void)unlink(path);
        goto cleanup;
    }
    ret = vrmr_conn_get_connections(&cnf, 0, &icmp_services, &zone_htbl,
            &conn_list, NULL, &req, &stats);
    (void)unsetenv("VUURMUUR_CONNTRACK_FIXTURE");
    (void)unlink(path);

    (void)tap_int_eq("view: fixture connections load", ret, 0);
    (void)tap_int_eq("view: two ICMP connections", (long)conn_list.len, 2);
    if (conn_list.len == 2) {
        struct vrmr_conntrack_entry *ce1 = conn_list.top->data;
        struct vrmr_conntrack_entry *ce2 = conn_list.top->next->data;

        (void)tap_str_eq("view: ICMP service resolved by type/code",
                ce1->sername, "icmp-port-unreachable");
        (void)tap_int_eq("view: ICMP type kept as src_port", ce1->src_port, 3);
        (void)tap_int_eq("view: ICMP code kept as dst_port", ce1->dst_port, 3);
        (void)tap_str_eq("view: unknown ICMP keeps type:code in service",
                ce2->sername, "5:1");
        (void)tap_int_eq("view: unknown ICMP type in src_port", ce2->src_port,
                5);
        (void)tap_int_eq("view: unknown ICMP code in dst_port", ce2->dst_port,
                1);
    }
    vrmr_conn_list_cleanup(&conn_list);

cleanup:
    vrmr_hash_cleanup(&icmp_services);
    if (svc != NULL) {
        free(pd);
        (void)vrmr_list_cleanup(&svc->PortrangeList);
        free(svc);
    } else {
        free(pd);
    }
}

static void test_ipv6_dnat_conversions(void)
{
    struct vrmr_log_record lr;
    struct vrmr_conntrack_api_entry ae;
    struct nf_conntrack *ct;

    ct = new_ipv4_dnat_ct();
    if (ct == NULL) {
        tap_ok(0, "dnat: allocate IPv4 DNAT conntrack");
        return;
    }
    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("dnat: IPv4 ct2ae is kept",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
    (void)tap_str_eq("dnat: IPv4 ct2ae source", ae.src_ip, "192.0.2.1");
    (void)tap_str_eq("dnat: IPv4 ct2ae translated destination", ae.dst_ip,
            "10.0.0.10");
    (void)tap_str_eq("dnat: IPv4 ct2ae original destination", ae.orig_dst_ip,
            "198.51.100.2");
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("dnat: IPv4 ct2lr is kept",
            vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
    (void)tap_str_eq("dnat: IPv4 ct2lr translated destination", lr.dst_ip,
            "10.0.0.10");
    nfct_destroy(ct);

    ct = new_ipv6_ct("2001:db8::1", "2001:db8::2", "2001:db8:1::10",
            "2001:db8::1");
    if (ct == NULL) {
        tap_ok(0, "dnat: allocate IPv6 DNAT conntrack");
        return;
    }
    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("dnat: IPv6 ct2ae is kept",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
    (void)tap_int_eq("dnat: IPv6 ct2ae family", ae.family, AF_INET6);
    (void)tap_str_eq("dnat: IPv6 ct2ae source", ae.src_ip, "2001:db8::1");
    (void)tap_str_eq("dnat: IPv6 ct2ae translated destination", ae.dst_ip,
            "2001:db8:1::10");
    (void)tap_str_eq("dnat: IPv6 ct2ae original destination", ae.orig_dst_ip,
            "2001:db8::2");
    (void)tap_int_eq("dnat: IPv6 ct2ae sp", ae.sp, 40000);
    (void)tap_int_eq("dnat: IPv6 ct2ae dp", ae.dp, 80);
    (void)tap_int_eq("dnat: IPv6 ct2ae alt_sp", ae.alt_sp, 8080);

    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("dnat: IPv6 ct2lr is kept",
            vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
    (void)tap_int_eq("dnat: IPv6 ct2lr marks ipv6", lr.ipv6, TRUE);
    (void)tap_str_eq("dnat: IPv6 ct2lr source", lr.src_ip, "2001:db8::1");
    (void)tap_str_eq("dnat: IPv6 ct2lr translated destination", lr.dst_ip,
            "2001:db8:1::10");
    (void)tap_int_eq("dnat: IPv6 ct2lr get_names succeeds",
            vrmr_log_record_get_names(&lr, &zone_htbl, &service_htbl), 1);
    (void)tap_str_eq("dnat: IPv6 log destination name is translated",
            lr.to_name, "2001:db8:1::10");
    nfct_destroy(ct);

    ct = new_ipv6_ct("2001:db8::1", "2001:db8::2", "2001:db8::2",
            "2001:db8::1");
    if (ct == NULL) {
        tap_ok(0, "dnat: allocate plain IPv6 conntrack");
        return;
    }
    memset(&ae, 0, sizeof(ae));
    (void)tap_int_eq("dnat: plain IPv6 ct2ae is kept",
            vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
    (void)tap_str_eq("dnat: plain IPv6 keeps destination", ae.dst_ip,
            "2001:db8::2");
    (void)tap_str_eq("dnat: plain IPv6 leaves orig_dst empty", ae.orig_dst_ip,
            "");
    memset(&lr, 0, sizeof(lr));
    (void)tap_int_eq("dnat: plain IPv6 ct2lr is kept",
            vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
    (void)tap_str_eq("dnat: plain IPv6 ct2lr keeps destination", lr.dst_ip,
            "2001:db8::2");
    nfct_destroy(ct);
}

static void test_ct_counters(void)
{
    struct vrmr_log_record lr;
    struct vrmr_conntrack_api_entry ae;
    char buf[TEST_CONNTRACK_MSG_MAX];
    struct nf_conntrack *ct;

    struct test_conntrack_msg msg = {
        .cmd = IPCTNL_MSG_CT_DELETE,
        .with_tuple = 1,
        .with_reply = 1,
        .with_orig_ctrs = 1,
        .orig_packets = 7,
        .orig_bytes = 700,
        .src = 0x0a000001,
        .dst = 0x08080808,
        .sp = 12345,
        .dp = 80,
    };

    ct = parse_conntrack_msg(
            buf, sizeof(buf), &msg, "counters: ORIG-only message parses");
    if (ct != NULL) {
        memset(&lr, 0, sizeof(lr));
        (void)tap_int_eq("counters: ct2lr keeps ORIG-only DESTROY",
                vrmr_conntrack_ct2lr(NFCT_T_DESTROY, ct, &lr), 1);
        (void)tap_int_eq("counters: ct2lr origin packets",
                (long)lr.conn_rec.toserver_packets, 7);
        (void)tap_int_eq("counters: ct2lr origin bytes",
                (long)lr.conn_rec.toserver_bytes, 700);
        (void)tap_int_eq(
                "counters: ct2lr missing REPLY does not duplicate packets",
                (long)lr.conn_rec.toclient_packets, 0);
        (void)tap_int_eq(
                "counters: ct2lr missing REPLY does not duplicate bytes",
                (long)lr.conn_rec.toclient_bytes, 0);

        memset(&ae, 0, sizeof(ae));
        (void)tap_int_eq("counters: ct2ae keeps ORIG-only event",
                vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
        (void)tap_int_eq(
                "counters: ct2ae origin packets", (long)ae.toserver_packets, 7);
        (void)tap_int_eq(
                "counters: ct2ae origin bytes", (long)ae.toserver_bytes, 700);
        (void)tap_int_eq(
                "counters: ct2ae missing REPLY yields zero packets",
                (long)ae.toclient_packets, 0);
        (void)tap_int_eq("counters: ct2ae missing REPLY yields zero bytes",
                (long)ae.toclient_bytes, 0);
        nfct_destroy(ct);
    }

    msg.with_repl_ctrs = 1;
    msg.repl_packets = 3;
    msg.repl_bytes = 333;
    ct = parse_conntrack_msg(buf, sizeof(buf), &msg,
            "counters: ORIG and REPLY message parses");
    if (ct != NULL) {
        memset(&lr, 0, sizeof(lr));
        (void)tap_int_eq("counters: ct2lr keeps complete DESTROY",
                vrmr_conntrack_ct2lr(NFCT_T_DESTROY, ct, &lr), 1);
        (void)tap_int_eq("counters: ct2lr reply packets",
                (long)lr.conn_rec.toclient_packets, 3);
        (void)tap_int_eq("counters: ct2lr reply bytes",
                (long)lr.conn_rec.toclient_bytes, 333);

        memset(&ae, 0, sizeof(ae));
        (void)tap_int_eq("counters: ct2ae keeps complete event",
                vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
        (void)tap_int_eq(
                "counters: ct2ae reply packets", (long)ae.toclient_packets, 3);
        (void)tap_int_eq(
                "counters: ct2ae reply bytes", (long)ae.toclient_bytes, 333);
        nfct_destroy(ct);
    }
}

static void test_missing_reply_tuple(void)
{
    struct vrmr_log_record lr;
    struct vrmr_conntrack_api_entry ae;
    char buf[TEST_CONNTRACK_MSG_MAX];
    struct nf_conntrack *ct;

    struct test_conntrack_msg msg = {
        .cmd = IPCTNL_MSG_CT_NEW,
        .flags = NLM_F_CREATE | NLM_F_EXCL,
        .with_tuple = 1,
        .with_reply = 0,
        .src = 0x0a000001,
        .dst = 0x0a000002,
        .sp = 40000,
        .dp = 80,
    };

    ct = parse_conntrack_msg(
            buf, sizeof(buf), &msg, "reply: message without tuples parses");
    if (ct != NULL) {
        memset(&lr, 0, sizeof(lr));
        (void)tap_int_eq("reply: absent tuple ct2lr is kept",
                vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
        (void)tap_str_eq("reply: absent tuple ct2lr keeps destination",
                lr.dst_ip, "10.0.0.2");

        memset(&ae, 0, sizeof(ae));
        (void)tap_int_eq("reply: absent tuple ct2ae is kept",
                vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
        (void)tap_str_eq("reply: absent tuple keeps destination", ae.dst_ip,
                "10.0.0.2");
        (void)tap_str_eq("reply: absent tuple leaves orig_dst empty",
                ae.orig_dst_ip, "");
        (void)tap_int_eq("reply: absent tuple reports unknown reply src port",
                ae.alt_sp, 0);
        (void)tap_int_eq("reply: absent tuple reports unknown reply dst port",
                ae.alt_dp, 0);
        nfct_destroy(ct);
    }

    msg.with_reply = 1;
    msg.zero_reply = 1;
    ct = parse_conntrack_msg(
            buf, sizeof(buf), &msg, "reply: zeroed reply tuple parses");
    if (ct != NULL) {
        memset(&lr, 0, sizeof(lr));
        (void)tap_int_eq("reply: zeroed tuple ct2lr is kept",
                vrmr_conntrack_ct2lr(NFCT_T_NEW, ct, &lr), 1);
        (void)tap_str_eq("reply: zeroed tuple ct2lr keeps destination",
                lr.dst_ip, "10.0.0.2");

        memset(&ae, 0, sizeof(ae));
        (void)tap_int_eq("reply: zeroed tuple ct2ae is kept",
                vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
        (void)tap_str_eq("reply: zeroed tuple keeps destination", ae.dst_ip,
                "10.0.0.2");
        (void)tap_str_eq("reply: zeroed tuple leaves orig_dst empty",
                ae.orig_dst_ip, "");
        (void)tap_int_eq("reply: zeroed tuple reports unknown reply src port",
                ae.alt_sp, 0);
        nfct_destroy(ct);
    }

    msg.with_reply = 1;
    msg.zero_reply = 0;
    ct = parse_conntrack_msg(
            buf, sizeof(buf), &msg, "reply: complete reply tuple parses");
    if (ct != NULL) {
        memset(&ae, 0, sizeof(ae));
        (void)tap_int_eq("reply: complete tuple ct2ae is kept",
                vrmr_conntrack_ct2ae(NFCT_T_NEW, ct, &ae), 1);
        (void)tap_str_eq("reply: complete tuple keeps destination", ae.dst_ip,
                "10.0.0.2");
        (void)tap_str_eq("reply: complete tuple leaves orig_dst empty",
                ae.orig_dst_ip, "");
        (void)tap_int_eq("reply: complete tuple reports reply src port",
                ae.alt_sp, 80);
        (void)tap_int_eq("reply: complete tuple reports reply dst port",
                ae.alt_dp, 40000);
        nfct_destroy(ct);
    }
}

static void test_missing_reply_view(void)
{
    struct vrmr_config cnf;
    struct vrmr_list conn_list, empty_zones;
    struct vrmr_hash_table empty_zone_hash;
    struct vrmr_conntrack_request req;
    struct vrmr_conntrack_stats stats;
    char buf[TEST_CONNTRACK_MSG_MAX];
    struct test_conntrack_msg msg = {
        .cmd = IPCTNL_MSG_CT_NEW,
        .flags = NLM_F_CREATE | NLM_F_EXCL,
        .with_tuple = 1,
        .with_reply = 0,
        .src = 0x0a000001,
        .dst = 0x0a000002,
        .sp = 12345,
        .dp = 80,
    };
    struct nf_conntrack *ct;
    int ret = -1;

    reset_dump_entries();
    (void)unsetenv("VUURMUUR_CONNTRACK_FIXTURE");
    vrmr_list_setup(&empty_zones, NULL);
    if (vrmr_init_zonedata_hashtable(10, &empty_zones, vrmr_hash_ipaddress,
                vrmr_compare_ipaddress, &empty_zone_hash) != 0) {
        tap_ok(0, "reply view: empty zone hash setup");
        vrmr_list_cleanup(&empty_zones);
        return;
    }

    ct = parse_conntrack_msg(
            buf, sizeof(buf), &msg, "reply view: message without reply parses");
    if (ct == NULL) {
        vrmr_hash_cleanup(&empty_zone_hash);
        vrmr_list_cleanup(&empty_zones);
        return;
    }
    dump_entries[0] = ct;
    dump_entry_count = 1;

    memset(&cnf, 0, sizeof(cnf));
    memset(&req, 0, sizeof(req));
    memset(&stats, 0, sizeof(stats));
    vrmr_list_setup(&conn_list, NULL);
    ret = vrmr_conn_get_connections(&cnf, 0, &service_htbl, &empty_zone_hash,
            &conn_list, NULL, &req, &stats);

    (void)tap_int_eq("reply view: connections load", ret, 0);
    (void)tap_int_eq("reply view: one connection", (long)conn_list.len, 1);
    if (conn_list.len == 1) {
        struct vrmr_conntrack_entry *ce = conn_list.top->data;

        (void)tap_str_eq(
                "reply view: destination stays the original address", ce->dst_ip,
                "10.0.0.2");
        (void)tap_str_eq("reply view: orig destination stays empty",
                ce->orig_dst_ip, "");
        (void)tap_int_eq("reply view: destination port stays the original port",
                ce->dst_port, 80);
    }
    vrmr_conn_list_cleanup(&conn_list);
    vrmr_hash_cleanup(&empty_zone_hash);
    vrmr_list_cleanup(&empty_zones);
    reset_dump_entries();
    nfct_destroy(ct);
}

static void test_connection_view_ipv6_direction(void)
{
    struct vrmr_config cnf;
    struct vrmr_interface wan0;
    struct vrmr_list iface_list, zone_list, network_list, conn_list;
    struct vrmr_hash_table zones_hash;
    struct vrmr_zone *host6 = NULL;
    struct vrmr_zone *fw_zone = NULL;
    struct vrmr_zone *found = NULL;
    struct vrmr_conntrack_request req;
    struct vrmr_conntrack_stats stats;
    struct nf_conntrack *ct_in = NULL;
    struct nf_conntrack *ct_out = NULL;
    struct nf_conntrack *ct_fw = NULL;
    int ret = -1;

    memset(&wan0, 0, sizeof(wan0));
    (void)snprintf(wan0.name, sizeof(wan0.name), "wan0");
    (void)snprintf(wan0.ipv4.ipaddress, sizeof(wan0.ipv4.ipaddress),
            "192.0.2.10");
    (void)snprintf(wan0.ipv6.ip6, sizeof(wan0.ipv6.ip6), "2001:db8::10");

    vrmr_list_setup(&iface_list, NULL);
    vrmr_list_setup(&zone_list, NULL);
    vrmr_list_setup(&network_list, NULL);
    (void)vrmr_list_append(&iface_list, &wan0);

    host6 = vrmr_zone_malloc();
    if (host6 == NULL) {
        tap_ok(0, "view6: allocate host zone");
        goto cleanup;
    }
    (void)snprintf(host6->name, sizeof(host6->name), "lan6");
    (void)snprintf(host6->ipv6.ip6, sizeof(host6->ipv6.ip6), "2001:db8:1::1");
    host6->type = VRMR_TYPE_HOST;
    (void)vrmr_list_append(&zone_list, host6);

    (void)tap_int_eq("view6: interface zone inserted",
            vrmr_ins_iface_into_zonelist(&iface_list, &zone_list), 0);
    (void)tap_int_eq("view6: zone list has host and firewall", (long)zone_list.len,
            2);
    if (zone_list.top != NULL && zone_list.top->next != NULL)
        fw_zone = zone_list.top->next->data;
    if (fw_zone != NULL) {
        (void)tap_str_eq("view6: firewall zone name", fw_zone->name,
                "firewall(wan0)");
        (void)tap_str_eq("view6: firewall zone keeps IPv4 address",
                fw_zone->ipv4.ipaddress, "192.0.2.10");
        (void)tap_str_eq("view6: firewall zone keeps IPv6 address",
                fw_zone->ipv6.ip6, "2001:db8::10");
    } else {
        tap_ok(0, "view6: firewall zone present");
    }

    if (vrmr_init_zonedata_hashtable(zone_list.len * 3, &zone_list,
                vrmr_hash_ipaddress, vrmr_compare_ipaddress,
                &zones_hash) != 0) {
        tap_ok(0, "view6: zone hash setup");
        goto cleanup;
    }

    found = vrmr_search_zone_in_hash_with_ipv6("2001:db8::10", &zones_hash);
    (void)tap_ok(found == fw_zone, "view6: IPv6 lookup finds firewall zone");
    found = vrmr_search_zone_in_hash_with_ipv6("2001:db8:1::1", &zones_hash);
    (void)tap_ok(found == host6, "view6: IPv6 lookup finds host zone");
    found = vrmr_search_zone_in_hash_with_ipv6(
            "2001:0db8:0000:0000:0000:0000:0000:0010", &zones_hash);
    (void)tap_ok(found == fw_zone,
            "view6: IPv6 lookup compares parsed addresses");
    found = vrmr_search_zone_in_hash_with_ipv6("2001:db8:ffff::1", &zones_hash);
    (void)tap_ok(found == NULL, "view6: IPv6 lookup rejects unknown address");

    reset_dump_entries();
    (void)unsetenv("VUURMUUR_CONNTRACK_FIXTURE");
    ct_in = new_ipv6_ct("2001:db8:1::1", "2001:db8::10", "2001:db8::10",
            "2001:db8:1::1");
    ct_out = new_ipv6_ct("2001:db8::10", "2001:db8:1::1", "2001:db8:1::1",
            "2001:db8::10");
    ct_fw = new_ipv6_ct("2001:db8:2::1", "2001:db8:2::2", "2001:db8:2::2",
            "2001:db8:2::1");
    if (ct_in == NULL || ct_out == NULL || ct_fw == NULL) {
        tap_ok(0, "view6: allocate dump entries");
        goto cleanup_hash;
    }
    dump_entries[0] = ct_in;
    dump_entries[1] = ct_out;
    dump_entries[2] = ct_fw;
    dump_entry_count = 3;

    memset(&cnf, 0, sizeof(cnf));
    memset(&req, 0, sizeof(req));
    memset(&stats, 0, sizeof(stats));
    req.unknown_ip_as_net = TRUE;
    vrmr_list_setup(&conn_list, NULL);
    ret = vrmr_conn_get_connections(&cnf, 0, &service_htbl, &zones_hash,
            &conn_list, &network_list, &req, &stats);

    (void)tap_int_eq("view6: connections load", ret, 0);
    (void)tap_int_eq("view6: three connections", (long)conn_list.len, 3);
    (void)tap_int_eq("view6: total counted", (long)stats.conn_total, 3);
    (void)tap_int_eq("view6: incoming counted", (long)stats.conn_in, 1);
    (void)tap_int_eq("view6: outgoing counted", (long)stats.conn_out, 1);
    (void)tap_int_eq("view6: forwarding counted", (long)stats.conn_fw, 1);
    if (conn_list.len == 3) {
        struct vrmr_list_node *n1 = conn_list.top;
        struct vrmr_list_node *n2 = n1->next;
        struct vrmr_list_node *n3 = n2->next;
        struct vrmr_conntrack_entry *ce_in = n1->data;
        struct vrmr_conntrack_entry *ce_out = n2->data;
        struct vrmr_conntrack_entry *ce_fw = n3->data;

        (void)tap_int_eq("view6: host->firewall is IN",
                ce_in->direction_status, VRMR_CONN_IN);
        (void)tap_str_eq("view6: host->firewall source name",
                ce_in->fromname, "lan6");
        (void)tap_str_eq("view6: host->firewall dest name", ce_in->toname,
                "firewall(wan0)");
        (void)tap_ok(ce_in->from == host6 && ce_in->to == fw_zone,
                "view6: host->firewall resolves both zones");

        (void)tap_int_eq("view6: firewall->host is OUT",
                ce_out->direction_status, VRMR_CONN_OUT);
        (void)tap_str_eq("view6: firewall->host source name",
                ce_out->fromname, "firewall(wan0)");
        (void)tap_str_eq("view6: firewall->host dest name", ce_out->toname,
                "lan6");

        (void)tap_int_eq("view6: unknown pair stays forwarding",
                ce_fw->direction_status, VRMR_CONN_FW);
        (void)tap_str_eq("view6: unknown source keeps address",
                ce_fw->fromname, "2001:db8:2::1");
        (void)tap_str_eq("view6: unknown dest keeps address", ce_fw->toname,
                "2001:db8:2::2");
    }
    vrmr_conn_list_cleanup(&conn_list);

cleanup_hash:
    vrmr_hash_cleanup(&zones_hash);
cleanup:
    if (ct_in != NULL)
        nfct_destroy(ct_in);
    if (ct_out != NULL)
        nfct_destroy(ct_out);
    if (ct_fw != NULL)
        nfct_destroy(ct_fw);
    reset_dump_entries();
    if (zone_list.top != NULL) {
        struct vrmr_list_node *d_node = NULL;

        for (d_node = zone_list.top; d_node; d_node = d_node->next)
            vrmr_zone_free(d_node->data);
    }
    vrmr_list_cleanup(&zone_list);
    vrmr_list_cleanup(&iface_list);
    vrmr_list_cleanup(&network_list);
}

static void test_conntrack_probe(void)
{
    int expected = (access("/proc/sys/net/netfilter/nf_conntrack_count", F_OK) ==
                            0 ||
                    access("/proc/net/nf_conntrack", F_OK) == 0);

    memset(&kill_query, 0, sizeof(kill_query));
    tap_int_eq("probe: matches kernel conntrack proc/sysctl presence",
            vrmr_conn_check_api() ? 1 : 0, expected);
    tap_int_eq("probe: does not issue a conntrack netlink query",
            kill_query.calls, 0);
}

static void test_kill_connection_api(void)
{
    struct in6_addr want_src, want_dst;
    int ret;

    if (inet_pton(AF_INET6, "2001:db8::1", &want_src) != 1 ||
            inet_pton(AF_INET6, "2001:db8::2", &want_dst) != 1) {
        tap_ok(0, "kill: parse expected IPv6 addresses");
        return;
    }
    memset(&kill_query, 0, sizeof(kill_query));
    ret = vrmr_conn_kill_connection_api(AF_INET6, "2001:db8::1",
            "2001:db8::2", 4444, 80, IPPROTO_TCP);
    (void)tap_int_eq("kill: IPv6 destroy query returns success", ret, 0);
    (void)tap_int_eq("kill: IPv6 issues one query", kill_query.calls, 1);
    (void)tap_int_eq("kill: IPv6 query is DESTROY",
            (long)kill_query.type, NFCT_Q_DESTROY);
    (void)tap_int_eq("kill: IPv6 L3PROTO", kill_query.l3proto, AF_INET6);
    (void)tap_int_eq("kill: IPv6 L4PROTO", kill_query.l4proto, IPPROTO_TCP);
    (void)tap_int_eq("kill: IPv6 source port", kill_query.sp, 4444);
    (void)tap_int_eq("kill: IPv6 destination port", kill_query.dp, 80);
    (void)tap_ok(kill_query.has_v6_src, "kill: IPv6 sets source address");
    (void)tap_ok(kill_query.has_v6_dst, "kill: IPv6 sets destination address");
    (void)tap_ok(memcmp(&kill_query.v6_src, &want_src, sizeof(want_src)) == 0,
            "kill: IPv6 source address matches");
    (void)tap_ok(memcmp(&kill_query.v6_dst, &want_dst, sizeof(want_dst)) == 0,
            "kill: IPv6 destination address matches");

    memset(&kill_query, 0, sizeof(kill_query));
    ret = vrmr_conn_kill_connection_api(AF_INET, "192.0.2.1",
            "198.51.100.2", 4444, 80, IPPROTO_TCP);
    (void)tap_int_eq("kill: IPv4 destroy query returns success", ret, 0);
    (void)tap_int_eq("kill: IPv4 issues one query", kill_query.calls, 1);
    (void)tap_int_eq("kill: IPv4 L3PROTO", kill_query.l3proto, AF_INET);
    (void)tap_int_eq("kill: IPv4 source port", kill_query.sp, 4444);
    (void)tap_int_eq("kill: IPv4 destination port", kill_query.dp, 80);
    (void)tap_int_eq("kill: IPv4 source address",
            (long)(kill_query.v4_src == inet_addr("192.0.2.1")), 1);
    (void)tap_int_eq("kill: IPv4 destination address",
            (long)(kill_query.v4_dst == inet_addr("198.51.100.2")), 1);

    /* an unparseable IPv6 address must fail before the destroy query */
    memset(&kill_query, 0, sizeof(kill_query));
    ret = vrmr_conn_kill_connection_api(AF_INET6, "not-an-ipv6-address",
            "2001:db8::2", 4444, 80, IPPROTO_TCP);
    (void)tap_int_eq("kill: invalid IPv6 source fails", ret, -1);
    (void)tap_int_eq("kill: invalid IPv6 source issues no query",
            kill_query.calls, 0);

    memset(&kill_query, 0, sizeof(kill_query));
    ret = vrmr_conn_kill_connection_api(AF_INET6, "2001:db8::1",
            "not-an-ipv6-address", 4444, 80, IPPROTO_TCP);
    (void)tap_int_eq("kill: invalid IPv6 destination fails", ret, -1);
    (void)tap_int_eq("kill: invalid IPv6 destination issues no query",
            kill_query.calls, 0);
}

static int open_log_files(void)
{
    g_connections_log_fp = tmpfile();
    g_conn_new_log_fp = tmpfile();

    if (g_connections_log_fp == NULL || g_conn_new_log_fp == NULL) {
        if (g_connections_log_fp != NULL)
            (void)fclose(g_connections_log_fp);
        if (g_conn_new_log_fp != NULL)
            (void)fclose(g_conn_new_log_fp);
        g_connections_log_fp = NULL;
        g_conn_new_log_fp = NULL;
        return -1;
    }

    return 0;
}

static void close_log_files(void)
{
    if (g_connections_log_fp != NULL)
        (void)fclose(g_connections_log_fp);
    if (g_conn_new_log_fp != NULL)
        (void)fclose(g_conn_new_log_fp);
    g_connections_log_fp = NULL;
    g_conn_new_log_fp = NULL;
}

static void test_dump_failure_clears_list(void)
{
    struct vrmr_config cnf;
    struct vrmr_conntrack_request req;
    struct vrmr_conntrack_stats stats;
    struct vrmr_list conn_list;
    struct nf_conntrack *ct1 = new_ipv4_ct(AF_INET, 0x0a000001, 0x08080808);
    struct nf_conntrack *ct2 = new_ipv4_ct(AF_INET, 0x0a000002, 0x08080808);
    int ret;

    if (ct1 == NULL || ct2 == NULL) {
        tap_ok(0, "dump failure: allocate conntrack entries");
        nfct_destroy(ct1);
        nfct_destroy(ct2);
        return;
    }

    reset_dump_entries();
    (void)unsetenv("VUURMUUR_CONNTRACK_FIXTURE");
    dump_entries[0] = ct1;
    dump_entries[1] = ct2;
    dump_entry_count = 2;
    dump_fail_after = 1;

    memset(&cnf, 0, sizeof(cnf));
    memset(&req, 0, sizeof(req));
    memset(&stats, 0, sizeof(stats));
    vrmr_list_setup(&conn_list, NULL);

    ret = vrmr_conn_get_connections(&cnf, 0, &service_htbl, &zone_htbl,
            &conn_list, NULL, &req, &stats);
    (void)tap_int_eq("dump failure: partial dump returns error", ret, -1);
    (void)tap_int_eq("dump failure: no partial entries remain in the list",
            (long)conn_list.len, 0);

    vrmr_conn_list_cleanup(&conn_list);
    reset_dump_entries();
    nfct_destroy(ct1);
    nfct_destroy(ct2);
}

static void read_log_file(FILE *fp, char *buf, size_t size)
{
    size_t n;

    (void)fflush(fp);
    rewind(fp);
    n = fread(buf, 1, size - 1, fp);
    buf[n] = '\0';
    clearerr(fp);
}

static void test_record_cb_skips(void)
{
    struct vrmr_log_record lr;
    char buf[TEST_CONNTRACK_MSG_MAX];
    char out[512] = "";

    struct test_conntrack_msg missing_l3 = {
        .cmd = IPCTNL_MSG_CT_DELETE,
        .with_tuple = 0,
    };

    if (open_log_files() < 0) {
        tap_ok(0, "record_cb: open temporary log files");
        return;
    }

    memset(&lr, 0, sizeof(lr));
    struct nlmsghdr *nlh =
            build_conntrack_msg(buf, sizeof(buf), &missing_l3);
    (void)tap_int_eq("record_cb: record without L3PROTO is skipped",
            vrmr_log_conntrack_record_cb(nlh, &lr), MNL_CB_OK);
    read_log_file(g_connections_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: skipped record writes no completed line", out,
            "");
    read_log_file(g_conn_new_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: skipped record writes no new line", out, "");

    struct test_conntrack_msg loopback = {
        .cmd = IPCTNL_MSG_CT_DELETE,
        .with_tuple = 1,
        .with_reply = 1,
        .src = 0x7f000001,
        .dst = 0x08080808,
        .sp = 12345,
        .dp = 80,
    };
    memset(&lr, 0, sizeof(lr));
    nlh = build_conntrack_msg(buf, sizeof(buf), &loopback);
    (void)tap_int_eq("record_cb: loopback record is skipped",
            vrmr_log_conntrack_record_cb(nlh, &lr), MNL_CB_OK);
    read_log_file(g_connections_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: skipped loopback writes no completed line",
            out, "");
    read_log_file(g_conn_new_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: skipped loopback writes no new line", out, "");

    /* an UPDATE notification has no create/exclusive flag and is not a new
     * connection start */
    struct test_conntrack_msg update = {
        .cmd = IPCTNL_MSG_CT_NEW,
        .flags = 0,
        .with_tuple = 1,
        .with_reply = 1,
        .src = 0x0a000001,
        .dst = 0x08080808,
        .sp = 12345,
        .dp = 80,
    };
    memset(&lr, 0, sizeof(lr));
    nlh = build_conntrack_msg(buf, sizeof(buf), &update);
    (void)tap_int_eq("record_cb: conntrack UPDATE is skipped",
            vrmr_log_conntrack_record_cb(nlh, &lr), MNL_CB_OK);
    read_log_file(g_connections_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: UPDATE writes no completed line", out, "");
    read_log_file(g_conn_new_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: UPDATE writes no new line", out, "");

    close_log_files();
}

static void test_record_cb_logs_valid(void)
{
    struct vrmr_log_record lr;
    char msg_buf[TEST_CONNTRACK_MSG_MAX];
    char out[1024] = "";

    struct test_conntrack_msg msg = {
        .cmd = IPCTNL_MSG_CT_DELETE,
        .with_tuple = 1,
        .with_reply = 1,
        .with_start = 1,
        .ts_start = ts_start_ns,
        .with_stop = 1,
        .ts_stop = ts_start_ns + 5ULL * 1000000000ULL,
        .src = 0x0a000001,
        .dst = 0x08080808,
        .sp = 12345,
        .dp = 80,
    };

    if (open_log_files() < 0) {
        tap_ok(0, "record_cb: open temporary log files");
        return;
    }

    memset(&lr, 0, sizeof(lr));
    struct nlmsghdr *nlh = build_conntrack_msg(msg_buf, sizeof(msg_buf), &msg);
    (void)tap_int_eq("record_cb: valid completed record is accepted",
            vrmr_log_conntrack_record_cb(nlh, &lr), MNL_CB_OK);
    read_log_file(g_connections_log_fp, out, sizeof(out));
    (void)tap_ok(strstr(out, "COMPLETE") != NULL,
            "record_cb: completed record logs COMPLETE");
    (void)tap_ok(strstr(out, "10.0.0.1") != NULL,
            "record_cb: completed record logs the source address");
    (void)tap_ok(strstr(out, "8.8.8.8") != NULL,
            "record_cb: completed record logs the destination address");
    (void)tap_ok(strstr(out, "5s") != NULL,
            "record_cb: completed record logs the 5s age");
    (void)tap_ok(strstr(out, "TCP") != NULL,
            "record_cb: completed record logs TCP");
    read_log_file(g_conn_new_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: completed record writes no new line", out, "");

    close_log_files();
}

static void test_record_cb_icmp_logs(void)
{
    struct vrmr_log_record lr;
    char msg_buf[TEST_CONNTRACK_MSG_MAX];
    char out[1024] = "";

    struct test_conntrack_msg new_msg = {
        .cmd = IPCTNL_MSG_CT_NEW,
        .flags = NLM_F_CREATE | NLM_F_EXCL,
        .with_tuple = 1,
        .with_reply = 1,
        .src = 0x0a000001,
        .dst = 0x08080808,
        .proto = IPPROTO_ICMP,
        .icmp_type = 8,
        .icmp_code = 0,
    };
    struct test_conntrack_msg done_msg = {
        .cmd = IPCTNL_MSG_CT_DELETE,
        .with_tuple = 1,
        .with_reply = 1,
        .with_start = 1,
        .ts_start = ts_start_ns,
        .with_stop = 1,
        .ts_stop = ts_start_ns + 5ULL * 1000000000ULL,
        .src = 0x0a000001,
        .dst = 0x08080808,
        .proto = IPPROTO_ICMP,
        .icmp_type = 3,
        .icmp_code = 3,
    };

    if (open_log_files() < 0) {
        tap_ok(0, "record_cb: open temporary log files");
        return;
    }

    memset(&lr, 0, sizeof(lr));
    struct nlmsghdr *nlh =
            build_conntrack_msg(msg_buf, sizeof(msg_buf), &new_msg);
    (void)tap_int_eq("record_cb: ICMP NEW record is accepted",
            vrmr_log_conntrack_record_cb(nlh, &lr), MNL_CB_OK);
    read_log_file(g_conn_new_log_fp, out, sizeof(out));
    (void)tap_ok(strstr(out, "ICMP type 8 code 0") != NULL,
            "record_cb: ICMP NEW logs type and code");
    (void)tap_ok(strstr(out, "service echo") != NULL,
            "record_cb: ICMP NEW resolves echo, not echo-reply");
    (void)tap_ok(strstr(out, "echo-reply") == NULL,
            "record_cb: ICMP NEW does not name echo-reply");
    read_log_file(g_connections_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: ICMP NEW writes no completed line", out, "");

    /* start the completed record in fresh temporary logs */
    close_log_files();
    if (open_log_files() < 0) {
        tap_ok(0, "record_cb: reopen temporary log files");
        return;
    }

    memset(&lr, 0, sizeof(lr));
    nlh = build_conntrack_msg(msg_buf, sizeof(msg_buf), &done_msg);
    (void)tap_int_eq("record_cb: ICMP DESTROY record is accepted",
            vrmr_log_conntrack_record_cb(nlh, &lr), MNL_CB_OK);
    read_log_file(g_connections_log_fp, out, sizeof(out));
    (void)tap_ok(strstr(out, "COMPLETE") != NULL,
            "record_cb: ICMP DESTROY logs COMPLETE");
    (void)tap_ok(strstr(out, "ICMP type 3 code 3") != NULL,
            "record_cb: ICMP DESTROY logs type and code");
    (void)tap_ok(strstr(out, "service dest-unreach(port)") != NULL,
            "record_cb: ICMP DESTROY logs the real service name");
    read_log_file(g_conn_new_log_fp, out, sizeof(out));
    (void)tap_str_eq("record_cb: ICMP DESTROY writes no new line", out, "");

    close_log_files();
}

/* the additive byte sum the function implements, spelled out independently */
static unsigned int reference_sum(const char *name)
{
    unsigned int sum = 0;
    size_t i;

    for (i = 0; name[i] != '\0'; i++)
        sum += (unsigned char)name[i];

    return sum;
}

int main(void)
{
    char msg[160];
    size_t i;

    static const char *const sums[] = {
            "",
            "a",
            "z",
            "ssh",
            "ash",
            "http",
            "xhttp",
            "firewall(wan0)",
            "192.0.2.1",
            "a-service-name-that-is-far-too-long-to-fit-anywhere",
    };
    /* bytes above 0x7f: a signed char would turn 0xff into a negative value */
    static const char high_80[] = {(char)0x80, '\0'};
    static const char high_ff[] = {(char)0xff, '\0'};
    static const char high_ff_a[] = {(char)0xff, 'a', '\0'};
    static const char high_ff_80[] = {(char)0xff, (char)0x80, '\0'};

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    /* the empty string has no characters to add */
    (void)tap_int_eq("name: empty hashes to 0", vrmr_conn_hash_name(""), 0);

    /* a single character must contribute its byte value rather than nothing */
    (void)tap_int_eq(
            "name: \"a\" hashes to its byte value", vrmr_conn_hash_name("a"),
            'a');
    (void)tap_int_eq(
            "name: \"b\" hashes to its byte value", vrmr_conn_hash_name("b"),
            'b');
    (void)tap_ok(vrmr_conn_hash_name("a") != 0,
            "name: one character is not the empty string");
    (void)tap_ok(vrmr_conn_hash_name("b") != vrmr_conn_hash_name("a"),
            "name: single characters hash apart");

    /* names differing only in the first character */
    (void)tap_int_eq("name: \"ssh\" adds all three bytes",
            vrmr_conn_hash_name("ssh"), 334);
    (void)tap_int_eq("name: \"ash\" adds all three bytes",
            vrmr_conn_hash_name("ash"), 316);
    (void)tap_ok(vrmr_conn_hash_name("ssh") != vrmr_conn_hash_name("ash"),
            "name: \"ssh\" and \"ash\" do not collide");

    (void)tap_int_eq("name: \"http\" adds all four bytes",
            vrmr_conn_hash_name("http"), 448);
    (void)tap_int_eq("name: \"xhttp\" adds all five bytes",
            vrmr_conn_hash_name("xhttp"), 568);
    (void)tap_ok(vrmr_conn_hash_name("http") != vrmr_conn_hash_name("xhttp"),
            "name: \"http\" and \"xhttp\" do not collide");

    /* every position contributes, not just the tail */
    (void)tap_int_eq("name: \"abc\" adds a, b and c",
            vrmr_conn_hash_name("abc"), 294);
    (void)tap_ok(vrmr_conn_hash_name("abc") != vrmr_conn_hash_name("xbc"),
            "name: changing the first character changes the hash");
    (void)tap_ok(vrmr_conn_hash_name("abc") != vrmr_conn_hash_name("axc"),
            "name: changing the middle character changes the hash");
    (void)tap_ok(vrmr_conn_hash_name("abc") != vrmr_conn_hash_name("abx"),
            "name: changing the last character changes the hash");
    (void)tap_ok(vrmr_conn_hash_name("abc") != vrmr_conn_hash_name("ab"),
            "name: dropping the last character changes the hash");

    /*
     * The hash is an additive sum, so it deliberately ignores order; order is
     * what conn_match_conntrackdata() resolves once two names share a bucket.
     * Pinned so a stronger hash remains a deliberate change, not an accident.
     */
    (void)tap_int_eq("name: \"abc\" and \"cba\" share the additive sum",
            vrmr_conn_hash_name("abc"), vrmr_conn_hash_name("cba"));
    (void)tap_int_eq("name: \"who\" and \"how\" share the additive sum",
            vrmr_conn_hash_name("who"), vrmr_conn_hash_name("how"));

    /* high-bit bytes are unsigned, not sign-extended into the sum */
    (void)tap_int_eq("name: 0x80 hashes to 128", vrmr_conn_hash_name(high_80),
            128);
    (void)tap_int_eq("name: 0xff hashes to 255", vrmr_conn_hash_name(high_ff),
            255);
    (void)tap_int_eq("name: 0xff followed by \"a\" sums as unsigned",
            vrmr_conn_hash_name(high_ff_a), 255 + 'a');
    (void)tap_int_eq("name: two high-bit bytes sum as unsigned",
            vrmr_conn_hash_name(high_ff_80), 255 + 128);

    /* ordinary names match an independent reference implementation */
    for (i = 0; i < sizeof(sums) / sizeof(sums[0]); i++) {
        (void)snprintf(msg, sizeof(msg),
                "name: \"%s\" matches the reference byte sum", sums[i]);
        (void)tap_int_eq(msg, vrmr_conn_hash_name(sums[i]),
                reference_sum(sums[i]));
    }

    (void)tap_int_eq("zone hash setup",
            vrmr_hash_setup(&zone_htbl, 10, vrmr_hash_ipaddress,
                    vrmr_compare_ipaddress, NULL),
            0);
    (void)tap_int_eq("service hash setup",
            vrmr_hash_setup(&service_htbl, 10, vrmr_hash_port,
                    vrmr_compare_ports, NULL),
            0);

    test_ct2lr_timestamps();
    test_ct2ae_timestamps();
    test_missing_and_unknown_l3proto();
    test_valid_ipv4_conversions();
    test_icmp_conversions();
    test_connection_view_icmp();
    test_ipv6_dnat_conversions();
    test_ct_counters();
    test_missing_reply_tuple();
    test_missing_reply_view();
    test_connection_view_ipv6_direction();
    test_conntrack_probe();
    test_kill_connection_api();
    test_dump_failure_clears_list();
    test_record_cb_skips();
    test_record_cb_logs_valid();
    test_record_cb_icmp_logs();
    vrmr_hash_cleanup(&zone_htbl);
    vrmr_hash_cleanup(&service_htbl);

    vrmr_test_teardown();

    return tap_finish();
}
