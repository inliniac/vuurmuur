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

/* Traffic accounting: 64-bit deltas, packet counters, hourly buckets, day
 * rollover, counter resets, device disappearance and re-appearance, reader
 * range sums, restart merge and 13-month pruning. Uses the /proc prefix seam
 * and an isolated traffic directory, no root and no real interfaces. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/vrmr_exec_priv.h"

#define NETDEV_HEADER \
    "Inter-|   Receive                                                |  Transmit\n" \
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"

struct traffic_fixture {
    char root[PATH_MAX];
    char net[PATH_MAX];
    char dev[PATH_MAX];
    char traffic[PATH_MAX];
    char saved_dir[256];
};

static const char *tmp_dir(void)
{
    const char *tmp = getenv("TMPDIR");
    return (tmp != NULL && tmp[0] != '\0') ? tmp : "/tmp";
}

static int fixture_setup(
        struct traffic_fixture *fx, const char *initial_proc)
{
    FILE *fp = NULL;
    int n;

    memset(fx, 0, sizeof(*fx));
    n = snprintf(fx->root, sizeof(fx->root), "%s/vuurmuur-traffic-XXXXXX",
            tmp_dir());
    if (n < 0 || (size_t)n >= sizeof(fx->root) ||
            mkdtemp(fx->root) == NULL)
        return -1;
    n = snprintf(fx->net, sizeof(fx->net), "%s/net", fx->root);
    if (n < 0 || (size_t)n >= sizeof(fx->net) ||
            mkdir(fx->net, 0700) != 0)
        return -1;
    n = snprintf(fx->dev, sizeof(fx->dev), "%s/dev", fx->net);
    if (n < 0 || (size_t)n >= sizeof(fx->dev))
        return -1;
    n = snprintf(fx->traffic, sizeof(fx->traffic), "%s/traffic", fx->root);
    if (n < 0 || (size_t)n >= sizeof(fx->traffic))
        return -1;

    (void)strlcpy(fx->saved_dir, vrmr_test_ctx.conf.traffic_dir,
            sizeof(fx->saved_dir));
    (void)strlcpy(vrmr_test_ctx.conf.traffic_dir, fx->traffic,
            sizeof(vrmr_test_ctx.conf.traffic_dir));
    vrmr_set_proc_prefix(fx->root);

    fp = fopen(fx->dev, "w");
    if (fp == NULL)
        return -1;
    (void)fputs(NETDEV_HEADER, fp);
    (void)fputs(initial_proc, fp);
    if (fclose(fp) != 0)
        return -1;
    return 0;
}

static void fixture_cleanup(struct traffic_fixture *fx)
{
    char cmd[PATH_MAX + 16];

    vrmr_set_proc_prefix(NULL);
    (void)strlcpy(vrmr_test_ctx.conf.traffic_dir, fx->saved_dir,
            sizeof(vrmr_test_ctx.conf.traffic_dir));
    if (fx->root[0] != '\0') {
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", fx->root);
        int ignored = system(cmd);
        (void)ignored;
    }
}

static int write_proc(const struct traffic_fixture *fx, const char *body)
{
    FILE *fp = fopen(fx->dev, "w");

    if (fp == NULL)
        return -1;
    (void)fputs(NETDEV_HEADER, fp);
    (void)fputs(body, fp);
    if (fclose(fp) != 0)
        return -1;
    return 0;
}

static time_t make_time(int year, int month, int day, int hour, int minute,
        int second)
{
    struct tm tm;

    memset(&tm, 0, sizeof(tm));
    tm.tm_year = year - 1900;
    tm.tm_mon = month - 1;
    tm.tm_mday = day;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
    tm.tm_isdst = -1;
    return mktime(&tm);
}

static int day_path(const struct traffic_fixture *fx, const char *device,
        int year, int month, int day, char *buf, size_t size)
{
    char name[32];
    int n;

    n = snprintf(name, sizeof(name), "%04d-%02d-%02d", year, month, day);
    if (n < 0 || (size_t)n >= sizeof(name))
        return -1;
    if (strlcpy(buf, fx->traffic, size) >= size)
        return -1;
    if (strlcat(buf, "/", size) >= size)
        return -1;
    if (strlcat(buf, device, size) >= size)
        return -1;
    if (strlcat(buf, "/", size) >= size)
        return -1;
    if (strlcat(buf, name, size) >= size)
        return -1;
    return 0;
}

static int write_day_file(const struct traffic_fixture *fx, const char *device,
        int year, int month, int day, const char *content)
{
    char dir[PATH_MAX];
    char path[PATH_MAX];
    FILE *fp = NULL;
    int n;

    if (mkdir(fx->traffic, 0700) != 0 && errno != EEXIST)
        return -1;
    n = snprintf(dir, sizeof(dir), "%s/%s", fx->traffic, device);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return -1;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;
    day_path(fx, device, year, month, day, path, sizeof(path));
    fp = fopen(path, "w");
    if (fp == NULL)
        return -1;
    (void)fputs(content, fp);
    if (fclose(fp) != 0)
        return -1;
    return 0;
}

static int path_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static int path_is_symlink(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISLNK(st.st_mode);
}

static int make_day_path_parent(const struct traffic_fixture *fx,
        const char *device, char *dir, size_t dir_size)
{
    int n;

    if (mkdir(fx->traffic, 0700) != 0 && errno != EEXIST)
        return -1;
    n = snprintf(dir, dir_size, "%s/%s", fx->traffic, device);
    if (n < 0 || (size_t)n >= dir_size)
        return -1;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int read_hour(const struct traffic_fixture *fx, const char *device,
        int year, int month, int day, int wanted_hour,
        struct vrmr_traffic_counters *out)
{
    char path[PATH_MAX];
    char line[512];
    FILE *fp = NULL;

    day_path(fx, device, year, month, day, path, sizeof(path));
    fp = fopen(path, "r");
    if (fp == NULL)
        return -1;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        unsigned int hour = 0;
        struct vrmr_traffic_counters c;
        char extra = '\0';

        if (sscanf(line, " %u %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                         " %c",
                    &hour, &c.rx_bytes, &c.rx_packets, &c.tx_bytes,
                    &c.tx_packets, &extra) != 5)
            continue;
        if ((int)hour == wanted_hour) {
            *out = c;
            (void)fclose(fp);
            return 0;
        }
    }
    (void)fclose(fp);
    return -1;
}

static void test_64bit_packets_and_all_devices(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic *t = NULL;
    struct vrmr_traffic_counters c;
    time_t t0 = make_time(2026, 12, 27, 10, 5, 0);
    int r = 0;

    r = fixture_setup(&fx,
            "    lo: 100 10 0 0 0 0 0 0 200 20 0 0 0 0 0 0\n"
            "  eth0: 5000000000 4000000000 0 0 0 0 0 0 7000000000 6000000000 0 0 0 0 0 0\n"
            " idle0: 5 1 0 0 0 0 0 0 6 2 0 0 0 0 0 0\n");
    if (r != 0) {
        tap_ok(0, "traffic: fixture setup");
        return;
    }

    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    tap_non_null("traffic: tracker allocated", t);
    if (t == NULL) {
        fixture_cleanup(&fx);
        return;
    }

    tap_int_eq("traffic: first sample establishes baselines",
            vrmr_traffic_sample(t, t0), 0);

    r = write_proc(&fx,
            "    lo: 1124 11 0 0 0 0 0 0 2248 22 0 0 0 0 0 0\n"
            "  eth0: 11000000000 4000000100 0 0 0 0 0 0 14000000000 6000000200 0 0 0 0 0 0\n"
            " idle0: 5 1 0 0 0 0 0 0 6 2 0 0 0 0 0 0\n");
    tap_int_eq("traffic: second sample reads fixture", r, 0);
    tap_int_eq("traffic: delta sample", vrmr_traffic_sample(t, t0 + 1), 0);
    {
        mode_t before = umask(0);
        tap_int_eq("traffic: flush writes day files", vrmr_traffic_flush(t), 0);
        mode_t after = umask(before);
        tap_int_eq("traffic: flush restores the process umask", (long)after, 0);
        char day[PATH_MAX];
        struct stat st;

        day_path(&fx, "eth0", 2026, 12, 27, day, sizeof(day));
        tap_int_eq("traffic: day file mode stays 0600 under zero umask",
                stat(day, &st) == 0 && (st.st_mode & 0777) == 0600, 1);
    }

    tap_int_eq("traffic: reader totals 64-bit bytes and packets",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_ok(c.rx_bytes == UINT64_C(6000000000),
            "traffic: eth0 rx_bytes is 6000000000");
    tap_ok(c.rx_packets == UINT64_C(100), "traffic: eth0 rx_packets is 100");
    tap_ok(c.tx_bytes == UINT64_C(7000000000),
            "traffic: eth0 tx_bytes is 7000000000");
    tap_ok(c.tx_packets == UINT64_C(200), "traffic: eth0 tx_packets is 200");

    tap_int_eq("traffic: lo is stored too",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "lo", 2026, 12, 27, 1,
                    &c),
            1);
    tap_int_eq("traffic: lo rx_bytes", (long)c.rx_bytes, 1024);
    tap_int_eq("traffic: lo tx_bytes", (long)c.tx_bytes, 2048);

    tap_int_eq("traffic: idle device gets a day file",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "idle0", 2026, 12,
                    27, 1, &c),
            1);
    tap_int_eq("traffic: idle device has zero totals",
            (long)(c.rx_bytes + c.tx_bytes + c.rx_packets + c.tx_packets), 0);

    tap_int_eq("traffic: unknown device reports no data",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth9", 2026, 12, 27,
                    1, &c),
            0);

    vrmr_traffic_free(t);
    fixture_cleanup(&fx);
}

static void test_counter_reset_and_hourly_buckets(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic *t = NULL;
    struct vrmr_traffic_counters c;
    struct vrmr_traffic_counters h10, h11;
    time_t t0 = make_time(2026, 12, 27, 10, 59, 50);
    int r = 0;

    r = fixture_setup(&fx,
            "  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n");
    if (r != 0) {
        tap_ok(0, "traffic: reset fixture setup");
        return;
    }
    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    if (t == NULL) {
        tap_ok(0, "traffic: reset tracker allocated");
        fixture_cleanup(&fx);
        return;
    }
    (void)vrmr_traffic_sample(t, t0);

    r = write_proc(&fx,
            "  eth0: 1100 11 0 0 0 0 0 0 2200 22 0 0 0 0 0 0\n");
    tap_int_eq("traffic: before hour boundary written", r, 0);
    (void)vrmr_traffic_sample(t, t0 + 1);

    r = write_proc(&fx,
            "  eth0: 1150 12 0 0 0 0 0 0 2250 23 0 0 0 0 0 0\n");
    tap_int_eq("traffic: after hour boundary written", r, 0);
    (void)vrmr_traffic_sample(t, make_time(2026, 12, 27, 11, 0, 1));

    /* counter reset must not produce a negative/giant delta */
    r = write_proc(&fx,
            "  eth0: 10 1 0 0 0 0 0 0 20 2 0 0 0 0 0 0\n");
    tap_int_eq("traffic: reset counters written", r, 0);
    (void)vrmr_traffic_sample(t, make_time(2026, 12, 27, 11, 0, 2));

    r = write_proc(&fx,
            "  eth0: 40 4 0 0 0 0 0 0 60 6 0 0 0 0 0 0\n");
    tap_int_eq("traffic: post-reset counters written", r, 0);
    (void)vrmr_traffic_sample(t, make_time(2026, 12, 27, 11, 0, 3));
    tap_int_eq("traffic: reset test flush", vrmr_traffic_flush(t), 0);

    tap_int_eq("traffic: hourly sums aggregated for the day",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: day rx_bytes", (long)c.rx_bytes, 180);
    tap_int_eq("traffic: day rx_packets", (long)c.rx_packets, 5);
    tap_int_eq("traffic: day tx_bytes", (long)c.tx_bytes, 290);
    tap_int_eq("traffic: day tx_packets", (long)c.tx_packets, 7);

    tap_int_eq("traffic: hour 10 row written",
            read_hour(&fx, "eth0", 2026, 12, 27, 10, &h10), 0);
    tap_int_eq("traffic: hour 10 rx_bytes", (long)h10.rx_bytes, 100);
    tap_int_eq("traffic: hour 10 tx_bytes", (long)h10.tx_bytes, 200);
    tap_int_eq("traffic: hour 11 row written",
            read_hour(&fx, "eth0", 2026, 12, 27, 11, &h11), 0);
    tap_int_eq("traffic: hour 11 rx_bytes", (long)h11.rx_bytes, 80);
    tap_int_eq("traffic: hour 11 rx_packets", (long)h11.rx_packets, 4);
    tap_int_eq("traffic: hour 11 tx_bytes", (long)h11.tx_bytes, 90);
    tap_int_eq("traffic: hour 11 tx_packets", (long)h11.tx_packets, 5);

    vrmr_traffic_free(t);
    fixture_cleanup(&fx);
}

static void test_day_rollover_restart_and_reappear(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic *t = NULL;
    struct vrmr_traffic_counters c;
    time_t day1 = make_time(2026, 12, 27, 23, 59, 58);
    time_t day2 = make_time(2026, 12, 28, 0, 0, 1);
    int r = 0;

    r = fixture_setup(&fx,
            "  eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n"
            "  eth1: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n");
    if (r != 0) {
        tap_ok(0, "traffic: rollover fixture setup");
        return;
    }
    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    if (t == NULL) {
        tap_ok(0, "traffic: rollover tracker allocated");
        fixture_cleanup(&fx);
        return;
    }
    (void)vrmr_traffic_sample(t, day1);

    r = write_proc(&fx,
            "  eth0: 160 6 0 0 0 0 0 0 260 7 0 0 0 0 0 0\n"
            "  eth1: 1100 11 0 0 0 0 0 0 2100 21 0 0 0 0 0 0\n");
    tap_int_eq("traffic: day1 delta fixture", r, 0);
    (void)vrmr_traffic_sample(t, day1 + 1);

    /* day rollover plus eth1 disappearing from /proc/net/dev */
    r = write_proc(&fx,
            "  eth0: 260 10 0 0 0 0 0 0 360 11 0 0 0 0 0 0\n");
    tap_int_eq("traffic: day2 delta fixture", r, 0);
    (void)vrmr_traffic_sample(t, day2);
    tap_int_eq("traffic: rollover flush", vrmr_traffic_flush(t), 0);

    tap_int_eq("traffic: day1 totals",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: day1 rx", (long)c.rx_bytes, 60);
    tap_int_eq("traffic: day1 tx", (long)c.tx_bytes, 60);

    tap_int_eq("traffic: day2 totals",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 28,
                    1, &c),
            1);
    tap_int_eq("traffic: day2 rx", (long)c.rx_bytes, 100);
    tap_int_eq("traffic: day2 tx", (long)c.tx_bytes, 100);

    /* eth1 was flushed when it disappeared */
    tap_int_eq("traffic: disappeared device flushed",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth1", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: disappeared device rx", (long)c.rx_bytes, 100);

    /* daemon restart on the same day must merge into the existing day file
     * rather than overwrite it */
    vrmr_traffic_free(t);
    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    tap_non_null("traffic: restarted tracker allocated", t);
    if (t == NULL) {
        fixture_cleanup(&fx);
        return;
    }
    (void)vrmr_traffic_sample(t, day2 + 5);
    r = write_proc(&fx,
            "  eth0: 310 12 0 0 0 0 0 0 410 13 0 0 0 0 0 0\n");
    tap_int_eq("traffic: post-restart fixture", r, 0);
    (void)vrmr_traffic_sample(t, day2 + 10);
    tap_int_eq("traffic: post-restart flush", vrmr_traffic_flush(t), 0);

    tap_int_eq("traffic: restart merged day2",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 28,
                    1, &c),
            1);
    tap_int_eq("traffic: merged day2 rx", (long)c.rx_bytes, 150);
    tap_int_eq("traffic: merged day2 rx_packets", (long)c.rx_packets, 6);
    tap_int_eq("traffic: merged day2 tx", (long)c.tx_bytes, 150);

    /* eth1 re-appears: the baseline is fresh, prior day data is kept */
    r = write_proc(&fx,
            "  eth0: 310 12 0 0 0 0 0 0 410 13 0 0 0 0 0 0\n"
            "  eth1: 1500 15 0 0 0 0 0 0 2500 25 0 0 0 0 0 0\n");
    tap_int_eq("traffic: reappear fixture", r, 0);
    (void)vrmr_traffic_sample(t, day2 + 11);
    r = write_proc(&fx,
            "  eth0: 310 12 0 0 0 0 0 0 410 13 0 0 0 0 0 0\n"
            "  eth1: 1505 16 0 0 0 0 0 0 2505 26 0 0 0 0 0 0\n");
    tap_int_eq("traffic: reappear delta fixture", r, 0);
    (void)vrmr_traffic_sample(t, day2 + 12);
    (void)vrmr_traffic_flush(t);

    tap_int_eq("traffic: reappeared device did not double count",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth1", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: reappeared day1 rx", (long)c.rx_bytes, 100);

    vrmr_traffic_free(t);
    fixture_cleanup(&fx);
}

static void test_reader_ranges_and_validation(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic_counters c;
    int r = 0;

    r = fixture_setup(&fx, "");
    if (r != 0) {
        tap_ok(0, "traffic: range fixture setup");
        return;
    }
    (void)write_day_file(&fx, "eth0", 2026, 1, 30,
            "# header\n0 10 1 20 2\n23 30 3 40 4\n"
            "24 999 9 999 9\n12 bad 0 0 0\n\n");
    (void)write_day_file(&fx, "eth0", 2026, 1, 31, "5 100 10 200 20\n");
    (void)write_day_file(&fx, "eth0", 2026, 2, 1, "0 1 1 1 1\n");

    tap_int_eq("traffic: range across month boundary",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 1, 30,
                    3, &c),
            1);
    tap_int_eq("traffic: range rx_bytes", (long)c.rx_bytes, 141);
    tap_int_eq("traffic: range rx_packets", (long)c.rx_packets, 15);
    tap_int_eq("traffic: range tx_bytes", (long)c.tx_bytes, 261);
    tap_int_eq("traffic: range tx_packets", (long)c.tx_packets, 27);

    tap_int_eq("traffic: days=0 means rest of month",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 1, 30,
                    0, &c),
            1);
    tap_int_eq("traffic: days=0 rx_bytes", (long)c.rx_bytes, 140);
    tap_int_eq("traffic: days=0 tx_bytes", (long)c.tx_bytes, 260);

    tap_int_eq("traffic: invalid date rejected",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 2, 30,
                    1, &c),
            -1);
    tap_int_eq("traffic: path traversal device rejected",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "../x", 2026, 1, 1, 1,
                    &c),
            -1);
    tap_int_eq("traffic: zero/negative day count rejected",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 1, 30,
                    -1, &c),
            -1);
    tap_int_eq("traffic: empty existing file reports data of zero",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 2, 1, 1,
                    &c),
            1);
    tap_int_eq("traffic: valid single row read",
            (long)(c.rx_bytes == 1 && c.rx_packets == 1 && c.tx_bytes == 1 &&
                    c.tx_packets == 1),
            1);

    fixture_cleanup(&fx);
}

static void test_prune(void)
{
    struct traffic_fixture fx;
    char path[PATH_MAX];
    time_t now = make_time(2026, 12, 27, 12, 0, 0);
    int r = 0;

    r = fixture_setup(&fx, "");
    if (r != 0) {
        tap_ok(0, "traffic: prune fixture setup");
        return;
    }
    (void)write_day_file(&fx, "eth0", 2025, 11, 26, "0 1 1 1 1\n");
    (void)write_day_file(&fx, "eth0", 2025, 11, 27, "0 1 1 1 1\n");
    (void)write_day_file(&fx, "eth0", 2026, 12, 27, "0 1 1 1 1\n");
    (void)write_day_file(&fx, "olddev", 2024, 1, 1, "0 1 1 1 1\n");

    tap_int_eq("traffic: prune succeeds", vrmr_traffic_prune(
            &vrmr_test_ctx.conf, now), 0);

    day_path(&fx, "eth0", 2025, 11, 26, path, sizeof(path));
    tap_int_eq("traffic: older than 13 months removed",
            path_exists(path), 0);
    day_path(&fx, "eth0", 2025, 11, 27, path, sizeof(path));
    tap_int_eq("traffic: cutoff day kept", path_exists(path), 1);
    day_path(&fx, "eth0", 2026, 12, 27, path, sizeof(path));
    tap_int_eq("traffic: current day kept", path_exists(path), 1);

    (void)strlcpy(path, fx.traffic, sizeof(path));
    (void)strlcat(path, "/olddev", sizeof(path));
    tap_int_eq("traffic: empty expired device directory removed",
            path_exists(path), 0);

    /* a symlinked device entry is not followed when pruning */
    {
        char linkpath[PATH_MAX + 64], target[PATH_MAX + 64];
        char inside[PATH_MAX + 64];
        FILE *fp = NULL;

        (void)strlcpy(linkpath, fx.traffic, sizeof(linkpath));
        if (strlcat(linkpath, "/linkdev", sizeof(linkpath)) >=
                        sizeof(linkpath) ||
                strlcpy(target, fx.root, sizeof(target)) >= sizeof(target) ||
                strlcat(target, "/targetdev", sizeof(target)) >=
                        sizeof(target))
            tap_ok(0, "traffic: symlink prune path too long");
        if (mkdir(target, 0700) == 0 && symlink(target, linkpath) == 0) {
            (void)strlcpy(inside, target, sizeof(inside));
            (void)strlcat(inside, "/2024-01-01", sizeof(inside));
            fp = fopen(inside, "w");
            if (fp != NULL) {
                (void)fputs("0 1 1 1 1\n", fp);
                (void)fclose(fp);
            }
            tap_int_eq("traffic: prune with symlink device succeeds",
                    vrmr_traffic_prune(&vrmr_test_ctx.conf, now), 0);
            tap_int_eq("traffic: symlink device entry is kept",
                    path_is_symlink(linkpath), 1);
            tap_int_eq("traffic: symlink target is not pruned",
                    path_exists(inside), 1);
            (void)unlink(inside);
            (void)unlink(linkpath);
            (void)rmdir(target);
        } else {
            tap_ok(0, "traffic: symlink prune fixture setup");
        }
    }

    /* the daemon's first sample runs the same prune */
    (void)write_day_file(&fx, "eth0", 2024, 6, 1, "0 1 1 1 1\n");
    day_path(&fx, "eth0", 2024, 6, 1, path, sizeof(path));
    tap_int_eq("traffic: old file exists before sample", path_exists(path), 1);
    {
        struct vrmr_traffic *t = vrmr_traffic_new(&vrmr_test_ctx.conf);
        tap_non_null("traffic: prune tracker allocated", t);
        if (t != NULL) {
            (void)vrmr_traffic_sample(t, now);
            tap_int_eq("traffic: first sample prunes old history",
                    path_exists(path), 0);
            vrmr_traffic_free(t);
        }
    }

    fixture_cleanup(&fx);
}

static void test_failed_disappearance_flush_preserves_delta(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic *t = NULL;
    struct vrmr_traffic_counters c;
    char devpath[PATH_MAX];
    FILE *fp = NULL;
    time_t t0 = make_time(2026, 12, 27, 10, 0, 0);

    if (fixture_setup(&fx,
                "  eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n") != 0) {
        tap_ok(0, "traffic: disappearance fixture setup");
        return;
    }
    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    if (t == NULL) {
        tap_ok(0, "traffic: disappearance tracker allocated");
        fixture_cleanup(&fx);
        return;
    }

    (void)vrmr_traffic_sample(t, t0);
    (void)write_proc(&fx,
            "  eth0: 110 2 0 0 0 0 0 0 210 3 0 0 0 0 0 0\n");
    (void)vrmr_traffic_sample(t, t0 + 1);

    /* make the device directory a regular file so creating the temp day file
     * fails even when the test runs as root */
    if (mkdir(fx.traffic, 0700) != 0 && errno != EEXIST) {
        tap_ok(0, "traffic: disappearance traffic dir");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }
    (void)strlcpy(devpath, fx.traffic, sizeof(devpath));
    (void)strlcat(devpath, "/eth0", sizeof(devpath));
    fp = fopen(devpath, "w");
    if (fp == NULL) {
        tap_ok(0, "traffic: disappearance blocker file");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }
    (void)fputs("not a directory\n", fp);
    (void)fclose(fp);

    /* device disappears: its dirty day cannot be flushed, but the pending
     * delta must stay in memory */
    (void)write_proc(&fx, "");
    tap_int_eq("traffic: disappearance flush failure reported",
            vrmr_traffic_sample(t, t0 + 2), -1);
    tap_int_eq("traffic: repeated absence keeps waiting",
            vrmr_traffic_sample(t, t0 + 3), 0);

    /* repair the directory and let the periodic flush write the pending day */
    if (unlink(devpath) != 0 || mkdir(devpath, 0700) != 0) {
        tap_ok(0, "traffic: disappearance repair");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }
    tap_int_eq("traffic: periodic flush writes deferred day",
            vrmr_traffic_flush(t), 0);
    tap_int_eq("traffic: deferred delta preserved",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: deferred rx_bytes", (long)c.rx_bytes, 10);

    /* absent + clean state is dropped on the next sample */
    (void)vrmr_traffic_sample(t, t0 + 4);

    /* re-appearance starts a fresh baseline but keeps the persisted history */
    (void)write_proc(&fx,
            "  eth0: 120 3 0 0 0 0 0 0 220 4 0 0 0 0 0 0\n");
    (void)vrmr_traffic_sample(t, t0 + 5);
    (void)write_proc(&fx,
            "  eth0: 130 4 0 0 0 0 0 0 230 5 0 0 0 0 0 0\n");
    (void)vrmr_traffic_sample(t, t0 + 6);
    tap_int_eq("traffic: reappearance flush", vrmr_traffic_flush(t), 0);
    tap_int_eq("traffic: reappearance history read",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: old and new delta both kept", (long)c.rx_bytes, 20);
    tap_int_eq("traffic: old and new delta packets kept",
            (long)c.rx_packets, 2);
    tap_int_eq("traffic: old and new tx delta kept", (long)c.tx_bytes, 20);
    tap_int_eq("traffic: old and new tx packets kept",
            (long)c.tx_packets, 2);

    vrmr_traffic_free(t);
    fixture_cleanup(&fx);
}

static void test_reappear_before_flush_keeps_delta(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic *t = NULL;
    struct vrmr_traffic_counters c;
    char devpath[PATH_MAX];
    FILE *fp = NULL;
    time_t t0 = make_time(2026, 12, 27, 11, 0, 0);

    if (fixture_setup(&fx,
                "  eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n") != 0) {
        tap_ok(0, "traffic: reappear-before-flush setup");
        return;
    }
    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    if (t == NULL) {
        tap_ok(0, "traffic: reappear-before-flush tracker");
        fixture_cleanup(&fx);
        return;
    }
    (void)vrmr_traffic_sample(t, t0);
    (void)write_proc(&fx,
            "  eth0: 110 2 0 0 0 0 0 0 210 3 0 0 0 0 0 0\n");
    (void)vrmr_traffic_sample(t, t0 + 1);

    if (mkdir(fx.traffic, 0700) != 0 && errno != EEXIST) {
        tap_ok(0, "traffic: reappear-before-flush dir");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }
    (void)strlcpy(devpath, fx.traffic, sizeof(devpath));
    (void)strlcat(devpath, "/eth0", sizeof(devpath));
    fp = fopen(devpath, "w");
    if (fp == NULL) {
        tap_ok(0, "traffic: reappear-before-flush blocker");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }
    (void)fputs("not a directory\n", fp);
    (void)fclose(fp);

    (void)write_proc(&fx, "");
    tap_int_eq("traffic: reappear-before-flush disappearance fails",
            vrmr_traffic_sample(t, t0 + 2), -1);

    /* device comes back before any periodic flush; the kept pending day must
     * merge with the new delta rather than being lost */
    if (unlink(devpath) != 0 || mkdir(devpath, 0700) != 0) {
        tap_ok(0, "traffic: reappear-before-flush repair");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }
    (void)write_proc(&fx,
            "  eth0: 120 3 0 0 0 0 0 0 220 4 0 0 0 0 0 0\n");
    (void)vrmr_traffic_sample(t, t0 + 3);
    (void)write_proc(&fx,
            "  eth0: 130 4 0 0 0 0 0 0 230 5 0 0 0 0 0 0\n");
    (void)vrmr_traffic_sample(t, t0 + 4);
    tap_int_eq("traffic: reappear-before-flush flush",
            vrmr_traffic_flush(t), 0);
    tap_int_eq("traffic: reappear-before-flush read",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: reappear-before-flush rx kept",
            (long)c.rx_bytes, 20);
    tap_int_eq("traffic: reappear-before-flush tx kept",
            (long)c.tx_bytes, 20);

    vrmr_traffic_free(t);
    fixture_cleanup(&fx);
}

static void test_failed_load_preserves_history(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic *t = NULL;
    struct vrmr_traffic_counters c;
    char dir[PATH_MAX];
    char target[PATH_MAX];
    char path[PATH_MAX];
    time_t t0 = make_time(2026, 12, 27, 10, 5, 0);

    if (fixture_setup(&fx,
                "  eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n") != 0) {
        tap_ok(0, "traffic: load-error fixture setup");
        return;
    }
    if (make_day_path_parent(&fx, "eth0", dir, sizeof(dir)) < 0 ||
            day_path(&fx, "eth0", 2026, 12, 27, path, sizeof(path)) < 0) {
        tap_ok(0, "traffic: load-error path setup");
        fixture_cleanup(&fx);
        return;
    }
    (void)strlcpy(target, dir, sizeof(target));
    (void)strlcat(target, "/target", sizeof(target));
    if (mkdir(target, 0700) != 0 || symlink("target", path) != 0) {
        tap_ok(0, "traffic: load-error symlink setup");
        fixture_cleanup(&fx);
        return;
    }

    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    if (t == NULL) {
        tap_ok(0, "traffic: load-error tracker allocated");
        fixture_cleanup(&fx);
        return;
    }

    tap_int_eq("traffic: unreadable day file fails the sample",
            vrmr_traffic_sample(t, t0), -1);
    tap_int_eq("traffic: unreadable day file is not overwritten",
            path_is_symlink(path), 1);

    /* repair the path and give it real history: the next sample must load it
     * and a flush must keep it rather than replace it with zeroes */
    (void)unlink(path);
    if (write_day_file(&fx, "eth0", 2026, 12, 27,
                "# header\n10 500 5 600 6\n") != 0)
        tap_ok(0, "traffic: load-error history written");

    tap_int_eq("traffic: sample recovers once the day file is readable",
            vrmr_traffic_sample(t, t0 + 1), 0);
    tap_int_eq("traffic: flush after recovery", vrmr_traffic_flush(t), 0);
    tap_int_eq("traffic: recovered history is read back",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: recovered rx_bytes preserved",
            (long)c.rx_bytes, 500);
    tap_int_eq("traffic: recovered tx_bytes preserved",
            (long)c.tx_bytes, 600);

    vrmr_traffic_free(t);
    fixture_cleanup(&fx);
}

static void test_failed_rollover_preserves_history(void)
{
    struct traffic_fixture fx;
    struct vrmr_traffic *t = NULL;
    struct vrmr_traffic_counters c;
    char dir[PATH_MAX];
    char target[PATH_MAX];
    char path[PATH_MAX];
    time_t day1 = make_time(2026, 12, 27, 23, 59, 58);
    time_t day2 = make_time(2026, 12, 28, 0, 0, 1);

    if (fixture_setup(&fx,
                "  eth0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n") != 0) {
        tap_ok(0, "traffic: rollover-error fixture setup");
        return;
    }
    t = vrmr_traffic_new(&vrmr_test_ctx.conf);
    if (t == NULL) {
        tap_ok(0, "traffic: rollover-error tracker allocated");
        fixture_cleanup(&fx);
        return;
    }

    (void)vrmr_traffic_sample(t, day1);
    (void)write_proc(&fx,
            "  eth0: 150 2 0 0 0 0 0 0 250 3 0 0 0 0 0 0\n");
    (void)vrmr_traffic_sample(t, day1 + 1);

    if (make_day_path_parent(&fx, "eth0", dir, sizeof(dir)) < 0 ||
            day_path(&fx, "eth0", 2026, 12, 28, path, sizeof(path)) < 0) {
        tap_ok(0, "traffic: rollover-error path setup");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }
    (void)strlcpy(target, dir, sizeof(target));
    (void)strlcat(target, "/target", sizeof(target));
    if (mkdir(target, 0700) != 0 || symlink("target", path) != 0) {
        tap_ok(0, "traffic: rollover-error symlink setup");
        vrmr_traffic_free(t);
        fixture_cleanup(&fx);
        return;
    }

    (void)write_proc(&fx,
            "  eth0: 200 3 0 0 0 0 0 0 300 4 0 0 0 0 0 0\n");
    tap_int_eq("traffic: unreadable rollover day fails the sample",
            vrmr_traffic_sample(t, day2), -1);
    tap_int_eq("traffic: unreadable rollover day is not overwritten",
            path_is_symlink(path), 1);
    tap_int_eq("traffic: old day was still flushed on failed rollover",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 27,
                    1, &c),
            1);
    tap_int_eq("traffic: old day delta preserved", (long)c.rx_bytes, 50);

    /* repair day2 with pre-existing history; the accumulated delta since the
     * failed rollover must be merged onto it, not replace it */
    (void)unlink(path);
    if (write_day_file(&fx, "eth0", 2026, 12, 28,
                "# header\n0 1000 10 2000 20\n") != 0)
        tap_ok(0, "traffic: rollover-error history written");
    (void)write_proc(&fx,
            "  eth0: 220 4 0 0 0 0 0 0 320 5 0 0 0 0 0 0\n");
    tap_int_eq("traffic: rollover retries successfully",
            vrmr_traffic_sample(t, day2 + 1), 0);
    tap_int_eq("traffic: post-rollover flush", vrmr_traffic_flush(t), 0);

    tap_int_eq("traffic: merged day2 read",
            vrmr_traffic_read_days(&vrmr_test_ctx.conf, "eth0", 2026, 12, 28,
                    1, &c),
            1);
    tap_int_eq("traffic: day2 history plus deferred delta rx_bytes",
            (long)c.rx_bytes, 1070);
    tap_int_eq("traffic: day2 history plus deferred delta rx_packets",
            (long)c.rx_packets, 12);
    tap_int_eq("traffic: day2 history plus deferred delta tx_bytes",
            (long)c.tx_bytes, 2070);
    tap_int_eq("traffic: day2 history plus deferred delta tx_packets",
            (long)c.tx_packets, 22);

    vrmr_traffic_free(t);
    fixture_cleanup(&fx);
}

int main(void)
{
    if (vrmr_test_setup() != 0) {
        fprintf(stderr, "ctx setup failed\n");
        return 1;
    }

    test_64bit_packets_and_all_devices();
    test_counter_reset_and_hourly_buckets();
    test_day_rollover_restart_and_reappear();
    test_reader_ranges_and_validation();
    test_failed_disappearance_flush_preserves_delta();
    test_reappear_before_flush_keeps_delta();
    test_failed_load_preserves_history();
    test_failed_rollover_preserves_history();
    test_prune();

    return (tap_finish() != 0) ? 1 : 0;
}
