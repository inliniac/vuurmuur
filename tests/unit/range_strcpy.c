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

/* Tier 0: range_strcpy() and the 32-character name edge it has to carry.
 *
 * A host, network or zone part may be 32 characters according to
 * VRMR_ZONE_REGEX, so the split buffers need room for the NUL too and
 * range_strcpy() must never write past the size its caller gave it. No
 * filesystem, root or iptables. */

#include "config.h"
#include "vuurmuur.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

#define GUARD_SIZE 8
#define GUARD_BYTE 0xA5

static void fill_part(char *dst, size_t len, char ch)
{
    (void)memset(dst, ch, len);
    dst[len] = '\0';
}

static int guard_intact(const unsigned char *guard, size_t len)
{
    size_t i = 0;

    for (i = 0; i < len; i++) {
        if (guard[i] != GUARD_BYTE)
            return 0;
    }
    return 1;
}

static void test_range_strcpy_bounds(void)
{
    char src[64] = "";
    int rc = 0;

    struct {
        char data[32];
        unsigned char guard[GUARD_SIZE];
    } b32;
    struct {
        char data[33];
        unsigned char guard[GUARD_SIZE];
    } b33;

    /* 31 characters in a 32-byte destination: the NUL fits after them. */
    (void)memset(&b32, 'Q', sizeof(b32));
    (void)memset(b32.guard, GUARD_BYTE, sizeof(b32.guard));
    fill_part(src, 31, 'a');
    rc = range_strcpy(b32.data, src, 0, 31, sizeof(b32.data));
    tap_int_eq("range: 31 chars in 32 bytes returns 0", rc, 0);
    tap_ok(guard_intact(b32.guard, sizeof(b32.guard)),
            "range: 31 chars in 32 bytes stays in bounds");
    tap_str_eq("range: 31 chars in 32 bytes are reproduced", b32.data, src);

    /* A part that needs 32 characters plus its NUL does not fit a 32-byte
     * destination: range_strcpy refuses it instead of silently truncating,
     * and must not touch the destination. */
    (void)memset(&b32, 'Q', sizeof(b32));
    (void)memset(b32.guard, GUARD_BYTE, sizeof(b32.guard));
    fill_part(src, 32, 'b');
    rc = range_strcpy(b32.data, src, 0, 32, sizeof(b32.data));
    tap_int_eq("range: 32 chars in 32 bytes is refused", rc, -1);
    tap_ok(guard_intact(b32.guard, sizeof(b32.guard)),
            "range: 32 chars in 32 bytes stays in bounds");
    tap_int_eq("range: 32 chars in 32 bytes leaves destination alone",
            b32.data[0], 'Q');
    tap_int_eq("range: 32 chars in 32 bytes leaves the tail alone",
            b32.data[31], 'Q');

    /* 33 characters likewise; the refusal does not depend on the source
     * being the same length as the destination. */
    (void)memset(&b32, 'Q', sizeof(b32));
    (void)memset(b32.guard, GUARD_BYTE, sizeof(b32.guard));
    fill_part(src, 33, 'c');
    rc = range_strcpy(b32.data, src, 0, 33, sizeof(b32.data));
    tap_int_eq("range: 33 chars in 32 bytes is refused", rc, -1);
    tap_ok(guard_intact(b32.guard, sizeof(b32.guard)),
            "range: 33 chars in 32 bytes stays in bounds");
    tap_int_eq("range: 33 chars in 32 bytes leaves destination alone",
            b32.data[0], 'Q');

    /* A 33-byte destination is what a 32-character name part needs. */
    (void)memset(&b33, 'Q', sizeof(b33));
    (void)memset(b33.guard, GUARD_BYTE, sizeof(b33.guard));
    fill_part(src, 32, 'd');
    rc = range_strcpy(b33.data, src, 0, 32, sizeof(b33.data));
    tap_int_eq("range: 32 chars in 33 bytes returns 0", rc, 0);
    tap_ok(guard_intact(b33.guard, sizeof(b33.guard)),
            "range: 32 chars in 33 bytes stays in bounds");
    tap_int_eq("range: 32 chars in 33 bytes fit in full",
            (long)strlen(b33.data), 32);
    tap_str_eq("range: 32 chars in 33 bytes are reproduced", b33.data, src);

    /* start and end select a slice of the source. */
    (void)memset(&b32, 'Q', sizeof(b32));
    (void)memset(b32.guard, GUARD_BYTE, sizeof(b32.guard));
    (void)strlcpy(src, "0123456789", sizeof(src));
    rc = range_strcpy(b32.data, src, 3, 7, sizeof(b32.data));
    tap_int_eq("range: slice returns 0", rc, 0);
    tap_ok(guard_intact(b32.guard, sizeof(b32.guard)),
            "range: slice stays in bounds");
    tap_str_eq("range: slice copies start to end", b32.data, "3456");

    /* A slice that starts past index 0 and overflows the buffer is refused
     * the same way. */
    (void)memset(&b32, 'Q', sizeof(b32));
    (void)memset(b32.guard, GUARD_BYTE, sizeof(b32.guard));
    fill_part(src, 33, 'e');
    rc = range_strcpy(b32.data, src, 1, 33, sizeof(b32.data));
    tap_int_eq("range: late slice is refused", rc, -1);
    tap_ok(guard_intact(b32.guard, sizeof(b32.guard)),
            "range: late slice stays in bounds");
    tap_int_eq("range: late slice leaves destination alone", b32.data[0],
            'Q');

    /* Small sizes cannot hold the requested part, so they are refused
     * without writing. */
    (void)strlcpy(src, "abc", sizeof(src));
    char one[1] = {'Z'};
    rc = range_strcpy(one, src, 0, 3, sizeof(one));
    tap_int_eq("range: size 1 is refused", rc, -1);
    tap_int_eq("range: size 1 leaves destination alone", one[0], 'Z');

    char two[2] = {'Z', 'Z'};
    rc = range_strcpy(two, src, 0, 3, sizeof(two));
    tap_int_eq("range: size 2 is refused", rc, -1);
    tap_int_eq("range: size 2 leaves first byte alone", two[0], 'Z');
    tap_int_eq("range: size 2 leaves second byte alone", two[1], 'Z');
    rc = range_strcpy(two, src, 0, 1, sizeof(two));
    tap_int_eq("range: size 2 holds one character and NUL", rc, 0);
    tap_str_eq("range: size 2 exact fit", two, "a");

    /* Size 0 cannot even hold the terminator, so it is refused and does
     * not write at all. */
    char zero[1] = {'Z'};
    rc = range_strcpy(zero, src, 0, 3, 0);
    tap_int_eq("range: size 0 is refused", rc, -1);
    tap_int_eq("range: size 0 leaves destination alone", zero[0], 'Z');

    /* Out-of-range requests keep returning -1. */
    rc = range_strcpy(b32.data, "abc", 3, 3, sizeof(b32.data));
    tap_int_eq("range: start at the source end is refused", rc, -1);
    rc = range_strcpy(b32.data, "abc", 0, 4, sizeof(b32.data));
    tap_int_eq("range: end past the source end is refused", rc, -1);
}

struct guarded_names {
    char zone[VRMR_MAX_ZONE];
    unsigned char zone_guard[GUARD_SIZE];
    char network[VRMR_MAX_NETWORK];
    unsigned char network_guard[GUARD_SIZE];
    char host[VRMR_MAX_HOST];
    unsigned char host_guard[GUARD_SIZE];
};

static void init_names(struct guarded_names *names)
{
    (void)memset(names, 0, sizeof(*names));
    (void)memset(names->zone_guard, GUARD_BYTE, sizeof(names->zone_guard));
    (void)memset(names->network_guard, GUARD_BYTE,
            sizeof(names->network_guard));
    (void)memset(names->host_guard, GUARD_BYTE, sizeof(names->host_guard));
}

static int names_guards_intact(const struct guarded_names *names)
{
    return guard_intact(names->zone_guard, sizeof(names->zone_guard)) &&
           guard_intact(names->network_guard,
                   sizeof(names->network_guard)) &&
           guard_intact(names->host_guard, sizeof(names->host_guard));
}

static int validate_name(struct guarded_names *names, const char *name)
{
    init_names(names);
    return vrmr_validate_zonename(name, 0, names->zone, names->network,
            names->host, vrmr_test_ctx.reg.zonename, VRMR_QUIET);
}

static int validate_name_for_type(struct guarded_names *names,
        const char *name, enum vrmr_objecttypes type)
{
    init_names(names);
    return vrmr_validate_zonename_for_type(name, type, names->zone,
            names->network, names->host, vrmr_test_ctx.reg.zonename,
            VRMR_QUIET);
}

static void test_validate_zonename_parts(void)
{
    char z31[64] = "", z32[64] = "", z33[64] = "";
    char n31[64] = "", n32[64] = "", n33[64] = "";
    char h31[64] = "", h32[64] = "", h33[64] = "";
    char name[256] = "";
    struct guarded_names names;
    int rc = 0;

    fill_part(z31, 31, 'z');
    fill_part(z32, 32, 'z');
    fill_part(z33, 33, 'z');
    fill_part(n31, 31, 'n');
    fill_part(n32, 32, 'n');
    fill_part(n33, 33, 'n');
    fill_part(h31, 31, 'h');
    fill_part(h32, 32, 'h');
    fill_part(h33, 33, 'h');

    /* 31 characters remain valid in every position. */
    rc = validate_name(&names, z31);
    tap_int_eq("zonename: 31-char zone accepted", rc, 0);
    tap_ok(names_guards_intact(&names),
            "zonename: 31-char zone stays in bounds");
    tap_str_eq("zonename: 31-char zone preserved", names.zone, z31);
    tap_str_eq("zonename: 31-char zone leaves network empty", names.network,
            "");
    tap_str_eq("zonename: 31-char zone leaves host empty", names.host, "");

    (void)snprintf(name, sizeof(name), "%s.%s", n31, z31);
    rc = validate_name(&names, name);
    tap_int_eq("zonename: 31-char network accepted", rc, 0);
    tap_ok(names_guards_intact(&names),
            "zonename: 31-char network stays in bounds");
    tap_str_eq("zonename: 31-char network preserved", names.network, n31);
    tap_str_eq("zonename: 31-char network zone preserved", names.zone, z31);
    tap_str_eq("zonename: 31-char network leaves host empty", names.host, "");

    (void)snprintf(name, sizeof(name), "%s.%s.%s", h31, n31, z31);
    rc = validate_name(&names, name);
    tap_int_eq("zonename: 31-char host accepted", rc, 0);
    tap_ok(names_guards_intact(&names),
            "zonename: 31-char host stays in bounds");
    tap_str_eq("zonename: 31-char host preserved", names.host, h31);
    tap_str_eq("zonename: 31-char host network preserved", names.network,
            n31);
    tap_str_eq("zonename: 31-char host zone preserved", names.zone, z31);

    /* 32 characters are accepted by the regex, so they must survive the
     * split in full and stay inside the caller's buffers. */
    rc = validate_name(&names, z32);
    tap_int_eq("zonename: 32-char zone accepted", rc, 0);
    tap_ok(names_guards_intact(&names),
            "zonename: 32-char zone stays in bounds");
    tap_str_eq("zonename: 32-char zone preserved", names.zone, z32);
    tap_str_eq("zonename: 32-char zone leaves network empty", names.network,
            "");
    tap_str_eq("zonename: 32-char zone leaves host empty", names.host, "");

    (void)snprintf(name, sizeof(name), "%s.%s", n32, z32);
    rc = validate_name(&names, name);
    tap_int_eq("zonename: 32-char network accepted", rc, 0);
    tap_ok(names_guards_intact(&names),
            "zonename: 32-char network stays in bounds");
    tap_str_eq("zonename: 32-char network preserved", names.network, n32);
    tap_str_eq("zonename: 32-char network zone preserved", names.zone, z32);
    tap_str_eq("zonename: 32-char network leaves host empty", names.host, "");

    (void)snprintf(name, sizeof(name), "%s.%s.%s", h32, n32, z32);
    rc = validate_name(&names, name);
    tap_int_eq("zonename: 32-char host accepted", rc, 0);
    tap_ok(names_guards_intact(&names),
            "zonename: 32-char host stays in bounds");
    tap_str_eq("zonename: 32-char host preserved", names.host, h32);
    tap_str_eq("zonename: 32-char host network preserved", names.network,
            n32);
    tap_str_eq("zonename: 32-char host zone preserved", names.zone, z32);

    /* One character more is not a valid name in any part. */
    rc = validate_name(&names, z33);
    tap_int_eq("zonename: 33-char zone rejected", rc, -1);

    (void)snprintf(name, sizeof(name), "%s.%s", n33, z32);
    rc = validate_name(&names, name);
    tap_int_eq("zonename: 33-char network rejected", rc, -1);

    (void)snprintf(name, sizeof(name), "%s.%s.%s", h33, n32, z32);
    rc = validate_name(&names, name);
    tap_int_eq("zonename: 33-char host rejected", rc, -1);
}

static void test_validate_zonename_arity(void)
{
    struct guarded_names names;
    int rc = 0;

    rc = validate_name_for_type(&names, "lan", VRMR_TYPE_ZONE);
    tap_int_eq("arity: one-part zone accepted", rc, 0);
    rc = validate_name_for_type(&names, "a.b", VRMR_TYPE_ZONE);
    tap_int_eq("arity: two-part zone rejected", rc, -1);
    rc = validate_name_for_type(&names, "a.b.c", VRMR_TYPE_ZONE);
    tap_int_eq("arity: three-part zone rejected", rc, -1);

    rc = validate_name_for_type(&names, "net.lan", VRMR_TYPE_NETWORK);
    tap_int_eq("arity: two-part network accepted", rc, 0);
    rc = validate_name_for_type(&names, "lan", VRMR_TYPE_NETWORK);
    tap_int_eq("arity: one-part network rejected", rc, -1);
    rc = validate_name_for_type(&names, "net.lan.extra", VRMR_TYPE_NETWORK);
    tap_int_eq("arity: three-part network rejected", rc, -1);

    rc = validate_name_for_type(&names, "host.net.lan", VRMR_TYPE_HOST);
    tap_int_eq("arity: three-part host accepted", rc, 0);
    rc = validate_name_for_type(&names, "net.lan", VRMR_TYPE_HOST);
    tap_int_eq("arity: two-part host rejected", rc, -1);

    rc = validate_name_for_type(&names, "group.net.lan", VRMR_TYPE_GROUP);
    tap_int_eq("arity: three-part group accepted", rc, 0);
    rc = validate_name_for_type(&names, "net.lan", VRMR_TYPE_GROUP);
    tap_int_eq("arity: two-part group rejected", rc, -1);

    rc = validate_name_for_type(&names, "bad name", VRMR_TYPE_ZONE);
    tap_int_eq("arity: invalid syntax is still rejected", rc, -1);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_range_strcpy_bounds();
    test_validate_zonename_parts();
    test_validate_zonename_arity();

    vrmr_test_teardown();

    return tap_finish();
}
