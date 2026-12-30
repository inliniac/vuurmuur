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

/* Tier 0: an interface RULE line that does not parse must fail the rule load
 * instead of being dropped while the interface still loads successfully, and
 * rules parsed before the failure must be removed again. */

#include "config.h"
#include "vuurmuur.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

#define MAX_ASK 4

static int ask_answer[MAX_ASK];
static const char *ask_line[MAX_ASK];
static int ask_pos;

static void reset_stub(void)
{
    memset(ask_answer, 0, sizeof(ask_answer));
    memset(ask_line, 0, sizeof(ask_line));
    ask_pos = 0;
}

static int stub_ask(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        const char *question ATTR_UNUSED, char *answer, size_t max_answer,
        enum vrmr_objecttypes type ATTR_UNUSED, int multi ATTR_UNUSED)
{
    int r = 0;

    if (ask_pos >= MAX_ASK)
        return 0;
    r = ask_answer[ask_pos];
    if (r == 1)
        (void)strlcpy(answer, ask_line[ask_pos], max_answer);
    ask_pos++;
    return r;
}

static struct vrmr_plugin_data plugin = {
        .ask = stub_ask,
};

static void test_interface_rules(void)
{
    struct vrmr_ctx ctx;
    struct vrmr_interface iface;
    int r = 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.af = &plugin;
    memset(&iface, 0, sizeof(iface));
    (void)strlcpy(iface.name, "lan", sizeof(iface.name));
    vrmr_list_setup(&iface.ProtectList, free);

    /* valid control */
    reset_stub();
    ask_answer[0] = 1;
    ask_line[0] = "protect against source-routed-packets";
    ask_answer[1] = 0;
    r = vrmr_interfaces_get_rules(&ctx, &iface);
    (void)tap_int_eq("interface-rule: a valid rule parses", r, 0);
    (void)tap_int_eq("interface-rule: the valid rule is kept",
            (long)iface.ProtectList.len, 1);
    vrmr_list_cleanup(&iface.ProtectList);
    vrmr_list_setup(&iface.ProtectList, free);

    /* valid line followed by a malformed action */
    reset_stub();
    ask_answer[0] = 1;
    ask_line[0] = "protect against source-routed-packets";
    ask_answer[1] = 1;
    ask_line[1] = "protekt against rp-filter";
    ask_answer[2] = 0;
    r = vrmr_interfaces_get_rules(&ctx, &iface);
    (void)tap_int_eq("interface-rule: a malformed line fails the rule load",
            r, -1);
    (void)tap_int_eq("interface-rule: parsed rules are rolled back",
            (long)iface.ProtectList.len, 0);

    /* a read error after a valid rule is also an error, not end of list */
    reset_stub();
    ask_answer[0] = 1;
    ask_line[0] = "protect against source-routed-packets";
    ask_answer[1] = -1;
    r = vrmr_interfaces_get_rules(&ctx, &iface);
    (void)tap_int_eq("interface-rule: a mid-list ask error fails the load", r,
            -1);
    (void)tap_int_eq("interface-rule: a mid-list ask error rolls back",
            (long)iface.ProtectList.len, 0);

    vrmr_list_cleanup(&iface.ProtectList);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_interface_rules();

    vrmr_test_teardown();
    return tap_finish();
}
