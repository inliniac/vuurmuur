/*
 * vuurmuur - linux firewall management tool
 *
 * vrmr_get_iface_stats() must match a /proc/net/dev device name exactly, and
 * vrmr_get_iface_stats_from_ipt(): the counters of the first rules in a chain
 * must be readable, and a listing that cannot be anchored must not read as
 * zero traffic.
 *
 * (c) Victor Julien <victor@vuurmuur.org>
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <inttypes.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include "vuurmuur.h"

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/sandbox.h"
#include "../lib/vrmr_exec_priv.h"

/* printf-style wrapper over tap_ok, as in the generation driver */
static void t_ok(int cond, const char *fmt, ...)
{
    char msg[512];
    va_list args;

    va_start(args, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    tap_ok(cond, msg);
}

/* abs_srcdir is exported by AM_TESTS_ENVIRONMENT */
static const char *cases_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/cases", src != NULL ? src : ".");

    return buf;
}

static const char *fixtures_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/unit/fixtures", src != NULL ? src : ".");

    return buf;
}

#define NETDEV_HEADER \
    "Inter-|   Receive                                                |  Transmit\n" \
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"

struct netdev_fixture {
    char root[PATH_MAX];
    char net[PATH_MAX];
    char dev[PATH_MAX];
};

static void netdev_fixture_cleanup(struct netdev_fixture *fx)
{
    vrmr_set_proc_prefix(NULL);

    if (fx->dev[0] != '\0')
        (void)unlink(fx->dev);
    if (fx->net[0] != '\0')
        (void)rmdir(fx->net);
    if (fx->root[0] != '\0')
        (void)rmdir(fx->root);

    memset(fx, 0, sizeof(*fx));
}

static int netdev_fixture_setup(
        struct netdev_fixture *fx, const char *content)
{
    const char *tmp = getenv("TMPDIR");
    FILE *fp;
    int n, write_failed;

    memset(fx, 0, sizeof(*fx));
    if (tmp == NULL)
        tmp = "/tmp";

    n = snprintf(fx->root, sizeof(fx->root), "%s/vuurmuur-ifstats-XXXXXX", tmp);
    if (n < 0 || (size_t)n >= sizeof(fx->root) || mkdtemp(fx->root) == NULL) {
        fx->root[0] = '\0';
        return -1;
    }

    n = snprintf(fx->net, sizeof(fx->net), "%s/net", fx->root);
    if (n < 0 || (size_t)n >= sizeof(fx->net) || mkdir(fx->net, 0700) != 0) {
        fx->net[0] = '\0';
        netdev_fixture_cleanup(fx);
        return -1;
    }

    n = snprintf(fx->dev, sizeof(fx->dev), "%s/dev", fx->net);
    if (n < 0 || (size_t)n >= sizeof(fx->dev) ||
            (fp = fopen(fx->dev, "w")) == NULL) {
        fx->dev[0] = '\0';
        netdev_fixture_cleanup(fx);
        return -1;
    }

    write_failed = fputs(content, fp) == EOF;
    if (fclose(fp) != 0)
        write_failed = 1;
    if (write_failed) {
        netdev_fixture_cleanup(fx);
        return -1;
    }

    vrmr_set_proc_prefix(fx->root);
    return 0;
}

struct iface_stats {
    const char *name;
    uint64_t recv_bytes;
    uint64_t recv_packets;
    uint64_t trans_bytes;
    uint64_t trans_packets;
};

static const char netdev_prefix_shared[] = NETDEV_HEADER
        "    lo: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
        "  eth0: 555 55 0 0 0 0 0 0 666 66 0 0 0 0 0 0\n"
        "  eth0.100: 777 77 0 0 0 0 0 0 888 88 0 0 0 0 0 0\n"
        "  eth0:0: 999 99 0 0 0 0 0 0 1000 100 0 0 0 0 0 0\n"
        "  eth1: 111 11 0 0 0 0 0 0 222 22 0 0 0 0 0 0\n"
        "  eth10: 333 33 0 0 0 0 0 0 444 44 0 0 0 0 0 0\n";

static void test_proc_dev_prefix_stats(void)
{
    static const struct iface_stats cases[] = {
        {"eth0", 555, 55, 666, 66},
        {"eth0.100", 777, 77, 888, 88},
        {"eth0:0", 999, 99, 1000, 100},
        {"eth1", 111, 11, 222, 22},
        {"eth10", 333, 33, 444, 44},
    };
    struct netdev_fixture fx;
    size_t i;

    if (netdev_fixture_setup(&fx, netdev_prefix_shared) != 0) {
        t_ok(0, "/proc/net/dev fixture setup failed");
        return;
    }

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint64_t rx = 0, rxp = 0, tx = 0, txp = 0;
        int r = vrmr_get_iface_stats(cases[i].name, &rx, &rxp, &tx, &txp);

        t_ok(r == 0 && rx == cases[i].recv_bytes &&
                rxp == cases[i].recv_packets &&
                tx == cases[i].trans_bytes &&
                txp == cases[i].trans_packets,
                "%s: own counters (r=%d rx=%" PRIu64 "/%" PRIu64
                " tx=%" PRIu64 "/%" PRIu64 ", want %" PRIu64 "/%" PRIu64
                " %" PRIu64 "/%" PRIu64 ")",
                cases[i].name, r, rx, rxp, tx, txp, cases[i].recv_bytes,
                cases[i].recv_packets, cases[i].trans_bytes,
                cases[i].trans_packets);

        r = vrmr_get_iface_stats(cases[i].name, NULL, NULL, NULL, NULL);
        t_ok(r == 0, "%s: probe sees it present (r=%d)", cases[i].name, r);
    }

    netdev_fixture_cleanup(&fx);
}

static void test_proc_dev_probe_absent(void)
{
    static const char netdev_longer_only[] = NETDEV_HEADER
            "    lo: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
            "  eth0.100: 777 77 0 0 0 0 0 0 888 88 0 0 0 0 0 0\n"
            "  eth10: 333 33 0 0 0 0 0 0 444 44 0 0 0 0 0 0\n";
    struct netdev_fixture fx;
    uint64_t rx = 99, rxp = 99, tx = 99, txp = 99;
    int r;

    if (netdev_fixture_setup(&fx, netdev_longer_only) != 0) {
        t_ok(0, "/proc/net/dev probe fixture setup failed");
        return;
    }

    /* eth10 and eth0.100 share a prefix with the absent devices: neither the
     * probe nor the counter lookup may fall back to the longer name */
    r = vrmr_get_iface_stats("eth1", NULL, NULL, NULL, NULL);
    t_ok(r == 1, "eth1: probe does not match eth10 (r=%d)", r);
    r = vrmr_get_iface_stats("eth0", NULL, NULL, NULL, NULL);
    t_ok(r == 1, "eth0: probe does not match eth0.100 (r=%d)", r);

    r = vrmr_get_iface_stats("eth1", &rx, &rxp, &tx, &txp);
    t_ok(r == 1 && rx == 0 && rxp == 0 && tx == 0 && txp == 0,
            "eth1: absent counters report not-found, not eth10's "
            "(r=%d rx=%" PRIu64 " tx=%" PRIu64 ")",
            r, rx, tx);

    r = vrmr_get_iface_stats("eth10", NULL, NULL, NULL, NULL);
    t_ok(r == 0, "eth10: probe sees its own line (r=%d)", r);
    r = vrmr_get_iface_stats("eth0.100", NULL, NULL, NULL, NULL);
    t_ok(r == 0, "eth0.100: probe sees its own line (r=%d)", r);

    netdev_fixture_cleanup(&fx);
}

static void test_proc_dev_legacy_line(void)
{
    static const char netdev_legacy[] = NETDEV_HEADER
            "eth2:999 99 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"
            "  eth0:0:999 99 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"
            "  eth0:1055472756 4679465 1 2 3 4 5 6 987654321 123456 7 8 9 10 11 12\n"
            "  eth20: 333 33 0 0 0 0 0 0 444 44 0 0 0 0 0 0\n";
    struct netdev_fixture fx;
    uint64_t rx = 0, rxp = 0, tx = 0, txp = 0;
    int r;

    if (netdev_fixture_setup(&fx, netdev_legacy) != 0) {
        t_ok(0, "/proc/net/dev legacy fixture setup failed");
        return;
    }

    /* the old format glues the byte count to the colon; the device name is
     * still everything before the first colon */
    r = vrmr_get_iface_stats("eth2", &rx, &rxp, &tx, &txp);
    t_ok(r == 0 && rx == 999 && rxp == 99 && tx == 1000 && txp == 10,
            "eth2: legacy line counters (r=%d rx=%" PRIu64 "/%" PRIu64
            " tx=%" PRIu64 "/%" PRIu64 ")",
            r, rx, rxp, tx, txp);

    memset(&rx, 0, sizeof(rx));
    memset(&rxp, 0, sizeof(rxp));
    memset(&tx, 0, sizeof(tx));
    memset(&txp, 0, sizeof(txp));
    r = vrmr_get_iface_stats("eth0:0", &rx, &rxp, &tx, &txp);
    t_ok(r == 0 && rx == 999 && rxp == 99 && tx == 1000 && txp == 10,
            "eth0:0: legacy line counters (r=%d rx=%" PRIu64 "/%" PRIu64
            " tx=%" PRIu64 "/%" PRIu64 ")",
            r, rx, rxp, tx, txp);

    memset(&rx, 0, sizeof(rx));
    memset(&rxp, 0, sizeof(rxp));
    memset(&tx, 0, sizeof(tx));
    memset(&txp, 0, sizeof(txp));
    r = vrmr_get_iface_stats("eth0", &rx, &rxp, &tx, &txp);
    t_ok(r == 0 && rx == 1055472756 && rxp == 4679465 &&
                    tx == 987654321 && txp == 123456,
            "padded eth0 legacy line counters (r=%d rx=%" PRIu64 "/%" PRIu64
            " tx=%" PRIu64 "/%" PRIu64 ")",
            r, rx, rxp, tx, txp);

    netdev_fixture_cleanup(&fx);
}

/* Counters above 4 GiB must survive the public API in full. */
static void test_proc_dev_large_counters(void)
{
    static const char netdev_large[] = NETDEV_HEADER
            "  eth0: 5000000000 5000000000 0 0 0 0 0 0 8589934592 4294967296 0 0 0 0 0 0\n";
    struct netdev_fixture fx;
    uint64_t rx = 0, rxp = 0, tx = 0, txp = 0;
    int r;

    if (netdev_fixture_setup(&fx, netdev_large) != 0) {
        t_ok(0, "/proc/net/dev large counter fixture setup failed");
        return;
    }

    r = vrmr_get_iface_stats("eth0", &rx, &rxp, &tx, &txp);
    t_ok(r == 0 && rx == 5000000000ULL && rxp == 5000000000ULL &&
                    tx == 8589934592ULL && txp == 4294967296ULL,
            "64-bit counters are not truncated (r=%d rx=%" PRIu64
            " tx=%" PRIu64 ")",
            r, rx, tx);

    netdev_fixture_cleanup(&fx);
}

static void test_forward_counters(void)
{
    char root[PATH_MAX];
    struct vrmr_config cfg;
    uint64_t rx_packets = 0, rx_bytes = 0, tx_packets = 0, tx_bytes = 0;
    int r;

    memset(&cfg, 0, sizeof(cfg));
    (void)strlcpy(cfg.iptables_location, "/sbin/iptables",
            sizeof(cfg.iptables_location));

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), "counters") != 0) {
        t_ok(0, "sandbox setup failed");
        return;
    }

    /* the fixture puts the eth1 accounting pair in the first two rule lines,
     * which is where a fixed line-count skip never looks */
    r = vrmr_get_iface_stats_from_ipt(&cfg, "eth1", "FORWARD",
            &rx_packets, &rx_bytes, &tx_packets, &tx_bytes);

    t_ok(r == 0 && rx_packets == 111 && rx_bytes == 1110 &&
            tx_packets == 222 && tx_bytes == 2220,
            "counters of the first rules in the chain are read "
            "(r=%d rx=%" PRIu64 "/%" PRIu64 " tx=%" PRIu64 "/%" PRIu64 ")",
            r, rx_packets, rx_bytes, tx_packets, tx_bytes);

    vrmr_test_sandbox_teardown();
}

static void test_forward_overlong_and_short(void)
{
    char root[PATH_MAX];
    struct vrmr_config cfg;
    uint64_t rx_packets = 0, rx_bytes = 0, tx_packets = 0, tx_bytes = 0;
    int r;

    memset(&cfg, 0, sizeof(cfg));
    (void)strlcpy(cfg.iptables_location, "/sbin/iptables",
            sizeof(cfg.iptables_location));

    if (vrmr_test_sandbox_setup(
                fixtures_root(root, sizeof(root)), "overlong") != 0) {
        t_ok(0, "overlong fixture sandbox setup failed");
        return;
    }

    /* the first line has an overlong opt token and must be skipped without
     * overflowing; the second is valid; the short third line must not reuse
     * the parsed fields of the second */
    r = vrmr_get_iface_stats_from_ipt(&cfg, "eth1", "FORWARD",
            &rx_packets, &rx_bytes, &tx_packets, &tx_bytes);
    t_ok(r == 0 && tx_packets == 222 && tx_bytes == 2220 &&
                    rx_packets == 0 && rx_bytes == 0,
            "overlong and short counter lines are rejected cleanly "
            "(r=%d rx=%" PRIu64 "/%" PRIu64 " tx=%" PRIu64 "/%" PRIu64
            ")",
            r, rx_packets, rx_bytes, tx_packets, tx_bytes);

    vrmr_test_sandbox_teardown();
}

static void test_headerless_listing(void)
{
    char root[PATH_MAX];
    struct vrmr_config cfg;
    uint64_t a = 0, b = 0;
    int r;

    memset(&cfg, 0, sizeof(cfg));
    (void)strlcpy(cfg.iptables_location, "/sbin/iptables",
            sizeof(cfg.iptables_location));

    if (vrmr_test_sandbox_setup(fixtures_root(root, sizeof(root)), "headerless") != 0) {
        t_ok(0, "sandbox setup failed");
        return;
    }

    /* cap_read refuses such a fixture and hands over an empty answer, so what
     * is being pinned here is that the parser reads that as a failure and not
     * as zero traffic: a kernel without the table also answers empty, and the
     * two must not be conflated by the caller */
    r = vrmr_get_iface_stats_from_ipt(&cfg, "eth1", "FORWARD", &a, &b, &a, &b);
    t_ok(r < 0, "a listing without a column header fails instead of zeroing (%d)", r);

    vrmr_test_sandbox_teardown();
}

int main(void)
{
    if (vrmr_test_setup() != 0) {
        fprintf(stderr, "ctx setup failed\n");
        return 1;
    }

    test_proc_dev_prefix_stats();
    test_proc_dev_probe_absent();
    test_proc_dev_large_counters();
    test_proc_dev_legacy_line();
    test_forward_counters();
    test_forward_overlong_and_short();
    test_headerless_listing();

    return (tap_finish() != 0) ? 1 : 0;
}
