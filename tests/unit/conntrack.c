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
 * loopback skip without handing an empty record to the formatter. */

#include "config.h"
#include "vuurmuur.h"

#include <endian.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    int with_start;
    uint64_t ts_start;
    int with_stop;
    uint64_t ts_stop;
    uint32_t src;
    uint32_t dst;
    uint16_t sp;
    uint16_t dp;
};

static void put_ipv4_tuple(struct nlmsghdr *nlh, uint16_t type, uint32_t src,
        uint32_t dst, uint16_t sp, uint16_t dp)
{
    struct nlattr *tuple = mnl_attr_nest_start(nlh, type);
    struct nlattr *ip = mnl_attr_nest_start(nlh, CTA_TUPLE_IP);

    mnl_attr_put_u32(nlh, CTA_IP_V4_SRC, htonl(src));
    mnl_attr_put_u32(nlh, CTA_IP_V4_DST, htonl(dst));
    mnl_attr_nest_end(nlh, ip);

    struct nlattr *proto = mnl_attr_nest_start(nlh, CTA_TUPLE_PROTO);
    mnl_attr_put_u8(nlh, CTA_PROTO_NUM, IPPROTO_TCP);
    mnl_attr_put_u16(nlh, CTA_PROTO_SRC_PORT, htons(sp));
    mnl_attr_put_u16(nlh, CTA_PROTO_DST_PORT, htons(dp));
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
        put_ipv4_tuple(
                nlh, CTA_TUPLE_ORIG, msg->src, msg->dst, msg->sp, msg->dp);
        if (msg->with_reply)
            put_ipv4_tuple(
                    nlh, CTA_TUPLE_REPLY, msg->dst, msg->src, msg->dp, msg->sp);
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

    test_ct2lr_timestamps();
    test_ct2ae_timestamps();
    test_missing_and_unknown_l3proto();
    test_valid_ipv4_conversions();

    (void)tap_int_eq("zone hash setup",
            vrmr_hash_setup(&zone_htbl, 10, vrmr_hash_ipaddress,
                    vrmr_compare_ipaddress, NULL),
            0);
    (void)tap_int_eq("service hash setup",
            vrmr_hash_setup(&service_htbl, 10, vrmr_hash_port,
                    vrmr_compare_ports, NULL),
            0);
    test_record_cb_skips();
    test_record_cb_logs_valid();
    vrmr_hash_cleanup(&zone_htbl);
    vrmr_hash_cleanup(&service_htbl);

    vrmr_test_teardown();

    return tap_finish();
}
