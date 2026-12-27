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

/* Tier 0: vrmr_mark2str(), the action label connections.log shows for the
 * connmark on a completed connection. createrule.c writes 1 for NEWACCEPT,
 * 2 for NEWQUEUE, NFQ_MARK_BASE + nfqueue_num (nfqueue_num 0..65535) for
 * NEWNFQUEUE and NFLOG_MARK_BASE + nflog_num (nflog_num 0..65535) for
 * NEWNFLOG, so the top of the NFQUEUE range reaches marks 65536..65538 and
 * must not be mistaken for COMPLETE or for an NFLOG group. */

#include "config.h"
#include "vuurmuur.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"

static void check_mark(uint32_t mark, const char *want)
{
    char got[32] = "";
    char what[128] = "";

    vrmr_mark2str(mark, got, sizeof(got));
    (void)snprintf(what, sizeof(what), "mark %u -> %s", mark, want);
    tap_str_eq(what, got, want);
}

static void test_mark_labels(void)
{
    static const struct {
        uint32_t mark;
        const char *want;
    } cases[] = {
            {0, "COMPLETE"},
            {1, "ACCEPT"},
            {2, "QUEUE"},
            {3, "NFQUEUE(0)"},
            {4, "NFQUEUE(1)"},
            {65535, "NFQUEUE(65532)"},
            {65536, "NFQUEUE(65533)"},
            {65537, "NFQUEUE(65534)"},
            {65538, "NFQUEUE(65535)"},
            {65539, "NFLOG(0)"},
            {65540, "NFLOG(1)"},
            {131074, "NFLOG(65535)"},
    };
    size_t i = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        check_mark(cases[i].mark, cases[i].want);
}

static void test_mark_constants(void)
{
    tap_int_eq("mark: NFQ_MARK_BASE is 3", (long)NFQ_MARK_BASE, 3);
    tap_int_eq("mark: NFLOG_MARK_BASE is 65539", (long)NFLOG_MARK_BASE,
            65539);
    tap_int_eq("mark: last NFQUEUE mark is 65538",
            (long)(NFQ_MARK_BASE + 65535U), 65538L);
    tap_int_eq("mark: first NFLOG mark follows the last NFQUEUE mark",
            (long)NFLOG_MARK_BASE,
            (long)(NFQ_MARK_BASE + 65535U) + 1L);
}

static void test_mark_buffer_bounds(void)
{
    char one[2] = {'Z', 'Z'};
    char zero[2] = {'Z', 'Z'};
    char small[8] = "";

    vrmr_mark2str(1, one, 1);
    tap_int_eq("mark: size 1 is terminated", one[0], '\0');
    tap_int_eq("mark: size 1 leaves the tail alone", one[1], 'Z');

    vrmr_mark2str(1, zero, 0);
    tap_int_eq("mark: size 0 leaves the buffer alone", zero[0], 'Z');
    tap_int_eq("mark: size 0 leaves the tail alone", zero[1], 'Z');

    /* "NFLOG(0)" needs 9 bytes, so 8 bytes must truncate and terminate */
    (void)memset(small, 'Q', sizeof(small));
    vrmr_mark2str(65539, small, sizeof(small));
    tap_str_eq("mark: small buffer holds a truncated NFLOG label", small,
            "NFLOG(0");
    tap_int_eq("mark: small buffer stays terminated", small[7], '\0');
}

int main(void)
{
    test_mark_labels();
    test_mark_constants();
    test_mark_buffer_bounds();

    return tap_finish();
}
