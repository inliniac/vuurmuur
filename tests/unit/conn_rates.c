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

#include "config.h"
#include "vuurmuur.h"
#include "conn_rate.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../lib/tap.h"

static void test_rates(void)
{
    struct vrmr_conn_rate_table *table = vrmr_conn_rate_setup();
    uint64_t sb = 1, db = 1, sp = 1, dp = 1;
    bool sc = true, dc = true, spc = true, dpc = true;
    const uint64_t sec = 1000000000ULL;

    (void)tap_non_null("rates: table setup", table);
    if (table == NULL)
        return;
    (void)tap_int_eq("rates: empty table", vrmr_conn_rate_count(table), 0);

    (void)tap_int_eq("rates: first sample succeeds",
            vrmr_conn_rate_update(table, "key-a", 10, 100, 20, 200, sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: first sample bps zero", sb, 0);
    (void)tap_int_eq("rates: first sample dst bps zero", db, 0);
    (void)tap_int_eq("rates: first sample pps zero", sp, 0);
    (void)tap_int_eq("rates: first sample dst pps zero", dp, 0);
    (void)tap_int_eq("rates: first sample not changed", sc, false);
    (void)tap_int_eq("rates: first sample dst not changed", dc, false);
    (void)tap_int_eq("rates: first sample pps not changed", spc, false);
    (void)tap_int_eq("rates: first sample dst pps not changed", dpc, false);
    (void)tap_int_eq("rates: one entry tracked", vrmr_conn_rate_count(table),
            1);

    (void)tap_int_eq("rates: second entry succeeds",
            vrmr_conn_rate_update(table, "key-b", 1, 1, 1, 1, sec, true, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL),
            0);
    (void)tap_int_eq("rates: two entries tracked", vrmr_conn_rate_count(table),
            2);

    /* Non-sampling lookup returns the last rates and keeps the baseline. */
    (void)tap_int_eq("rates: lookup sample=false succeeds",
            vrmr_conn_rate_update(table, "key-a", 1000, 10000, 2000, 20000,
                    2 * sec, false, &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: lookup keeps last bps", sb, 0);
    (void)tap_int_eq("rates: lookup keeps last pps", sp, 0);
    (void)tap_int_eq("rates: lookup keeps changed flag", sc, false);
    (void)tap_int_eq("rates: lookup keeps dst changed flag", dc, false);
    (void)tap_int_eq("rates: lookup keeps pps changed flag", spc, false);
    (void)tap_int_eq("rates: lookup keeps dst pps flag", dpc, false);

    /* One second later: 100 src bytes/packets and 200 dst bytes/packets. */
    (void)tap_int_eq("rates: second sample succeeds",
            vrmr_conn_rate_update(table, "key-a", 20, 200, 40, 400, 2 * sec,
                    true, &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: src bytes/sec", sb, 100);
    (void)tap_int_eq("rates: src packets/sec", sp, 10);
    (void)tap_int_eq("rates: dst bytes/sec", db, 200);
    (void)tap_int_eq("rates: dst packets/sec", dp, 20);
    (void)tap_int_eq("rates: totals changed flags src", sc, true);
    (void)tap_int_eq("rates: totals changed flags dst", dc, true);
    (void)tap_int_eq("rates: pps changed flags src", spc, true);
    (void)tap_int_eq("rates: pps changed flags dst", dpc, true);

    /* Two seconds later: 0.5s-equivalent delta over 2s -> rates are half. */
    (void)tap_int_eq("rates: two-second sample succeeds",
            vrmr_conn_rate_update(table, "key-a", 30, 400, 60, 800, 4 * sec,
                    true, &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: average src bps over 2s", sb, 100);
    (void)tap_int_eq("rates: average src pps over 2s", sp, 5);
    (void)tap_int_eq("rates: total change flags even with same rate", sc,
            true);

    /* Counter reset: cur < prev resets the baseline and reports 0. */
    (void)tap_int_eq("rates: reset sample succeeds",
            vrmr_conn_rate_update(table, "key-a", 1, 1, 1, 1, 5 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: reset src bps zero", sb, 0);
    (void)tap_int_eq("rates: reset dst pps zero", dp, 0);
    (void)tap_int_eq("rates: reset counts as changed", sc, true);
    (void)tap_int_eq("rates: reset counts pps changed", spc, true);
    (void)tap_int_eq("rates: post-reset sample succeeds",
            vrmr_conn_rate_update(table, "key-a", 11, 101, 21, 201, 6 * sec,
                    true, &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: post-reset src bps", sb, 100);
    (void)tap_int_eq("rates: post-reset dst pps", dp, 20);

    /* Zero elapsed keeps the previous rate and does not move the baseline. */
    (void)tap_int_eq("rates: same timestamp succeeds",
            vrmr_conn_rate_update(table, "key-a", 100, 1000, 100, 1000,
                    6 * sec, true, &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: same timestamp keeps src bps", sb, 100);
    (void)tap_int_eq("rates: same timestamp keeps dst bps", db, 200);
    (void)tap_int_eq("rates: same timestamp marks changed totals", sc, true);
    (void)tap_int_eq("rates: same timestamp marks dst changed totals", dc,
            true);
    (void)tap_int_eq("rates: later sample uses old baseline",
            vrmr_conn_rate_update(table, "key-a", 21, 201, 41, 401, 7 * sec,
                    true, &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: cumulative delta src bps", sb, 100);
    (void)tap_int_eq("rates: cumulative delta src pps", sp, 10);

    /* Only key-a is resampled; key-b is pruned. */
    vrmr_conn_rate_begin(table);
    (void)tap_int_eq("rates: seen resample succeeds",
            vrmr_conn_rate_update(table, "key-a", 22, 202, 42, 402, 8 * sec,
                    true, &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    vrmr_conn_rate_prune(table);
    (void)tap_int_eq("rates: unseen entry pruned",
            vrmr_conn_rate_count(table), 1);
    (void)tap_int_eq("rates: pruned lookup returns zero",
            vrmr_conn_rate_update(table, "key-b", 1, 1, 1, 1, 9 * sec, false,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: pruned lookup bps zero", sb, 0);
    (void)tap_int_eq("rates: pruned lookup not changed", sc, false);

    vrmr_conn_rate_reset(table);
    (void)tap_int_eq("rates: reset empties table",
            vrmr_conn_rate_count(table), 0);

    /* After reset, baseline the new entry, then track per-direction changes. */
    (void)tap_int_eq("rates: post-reset new entry succeeds",
            vrmr_conn_rate_update(table, "key-c", 5, 50, 5, 50, sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: new baseline not changed", sc, false);
    (void)tap_int_eq("rates: new baseline dst not changed", dc, false);
    (void)tap_int_eq("rates: unchanged sample succeeds",
            vrmr_conn_rate_update(table, "key-c", 5, 50, 5, 50, 2 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: unchanged sample src flag", sc, false);
    (void)tap_int_eq("rates: unchanged sample dst flag", dc, false);
    (void)tap_int_eq("rates: src-only change succeeds",
            vrmr_conn_rate_update(table, "key-c", 6, 51, 5, 50, 3 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: src-only change flags src", sc, true);
    (void)tap_int_eq("rates: src-only change flags dst", dc, false);
    (void)tap_int_eq("rates: stopped flow succeeds",
            vrmr_conn_rate_update(table, "key-c", 6, 51, 5, 50, 4 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: stopped flow src bps zero", sb, 0);
    (void)tap_int_eq("rates: stopped flow rate change flags src", sc, true);
    (void)tap_int_eq("rates: stopped flow dst stays unchanged", dc, false);
    (void)tap_int_eq("rates: steady zero succeeds",
            vrmr_conn_rate_update(table, "key-c", 6, 51, 5, 50, 5 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: steady zero src unchanged", sc, false);
    (void)tap_int_eq("rates: steady zero dst unchanged", dc, false);
    (void)tap_int_eq("rates: steady zero src pps unchanged", spc, false);
    (void)tap_int_eq("rates: steady zero dst pps unchanged", dpc, false);

    /* Packet rate change without byte change only sets the pps flags. */
    (void)tap_int_eq("rates: pps-only change succeeds",
            vrmr_conn_rate_update(table, "key-c", 7, 51, 5, 50, 6 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: pps-only change byte flag false", sc, false);
    (void)tap_int_eq("rates: pps-only change dst byte flag false", dc, false);
    (void)tap_int_eq("rates: pps-only change pps flag true", spc, true);
    (void)tap_int_eq("rates: pps-only change dst pps flag false", dpc, false);
    (void)tap_int_eq("rates: pps stop succeeds",
            vrmr_conn_rate_update(table, "key-c", 7, 51, 5, 50, 7 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: pps stop byte flag false", sc, false);
    (void)tap_int_eq("rates: pps stop pps flag true", spc, true);
    (void)tap_int_eq("rates: pps steady succeeds",
            vrmr_conn_rate_update(table, "key-c", 7, 51, 5, 50, 8 * sec, true,
                    &sb, &db, &sp, &dp, &sc, &dc, &spc, &dpc),
            0);
    (void)tap_int_eq("rates: pps steady flag false", spc, false);

    vrmr_conn_rate_cleanup(table);
}

static void test_format(void)
{
    char buf[32] = "";

    vrmr_conn_rate_format_bps(0, buf, sizeof(buf));
    (void)tap_str_eq("rates: format zero bps", buf, "0 B/s");
    vrmr_conn_rate_format_bps(999, buf, sizeof(buf));
    (void)tap_str_eq("rates: format bytes bps", buf, "999 B/s");
    vrmr_conn_rate_format_bps(1024, buf, sizeof(buf));
    (void)tap_str_eq("rates: format kilobytes bps", buf, "1.0 K/s");
    vrmr_conn_rate_format_bps(1024 * 1024, buf, sizeof(buf));
    (void)tap_str_eq("rates: format megabytes bps", buf, "1.0 M/s");
    vrmr_conn_rate_format_bps(1024ULL * 1024 * 1024, buf, sizeof(buf));
    (void)tap_str_eq("rates: format gigabytes bps", buf, "1.0 G/s");

    vrmr_conn_rate_format_pps(0, buf, sizeof(buf));
    (void)tap_str_eq("rates: format zero pps", buf, "0 p/s");
    vrmr_conn_rate_format_pps(1024, buf, sizeof(buf));
    (void)tap_str_eq("rates: format pps", buf, "1.0 Kp/s");
    vrmr_conn_rate_format_pps(1023 * 1024, buf, sizeof(buf));
    (void)tap_str_eq("rates: format pps promotes before field limit", buf,
            "1.0 Mp/s");
}

int main(void)
{
    test_rates();
    test_format();
    return tap_finish();
}
