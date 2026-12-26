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
 * collision. This pins the byte range the function promises to hash. */

#include "config.h"
#include "vuurmuur.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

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

    vrmr_test_teardown();

    return tap_finish();
}
