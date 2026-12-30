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

/* Tier 0: the blocklist file reader and writer over a stub backend. The loop
 * asked until ask() was not 1, so a read that failed part way through read
 * exactly like the end of the file - and the caller then saved the short list
 * as the whole list, which un-blocks everything below the failure. The same
 * stub scripts malformed rule lines and the save path: no root, no firewall. */

#include "config.h"
#include "vuurmuur.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

#define MAX_ASK 4

/* 1 for each rule line, then the value the stub was loaded with */
static int ask_answer[MAX_ASK] = {0};
static const char *ask_line[MAX_ASK] = {NULL};
static int ask_pos = 0;
static int add_calls = 0;
static int tell_calls = 0;
static char tell_last[128] = "";

static void reset_stub(void)
{
    memset(ask_answer, 0, sizeof(ask_answer));
    memset(ask_line, 0, sizeof(ask_line));
    ask_pos = 0;
    add_calls = 0;
    tell_calls = 0;
    memset(tell_last, 0, sizeof(tell_last));
}

static int stub_ask(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        const char *question, char *answer, size_t max_answer,
        enum vrmr_objecttypes type ATTR_UNUSED, int multi ATTR_UNUSED)
{
    int r;

    if (strcmp(question, "RULE") != 0 || ask_pos >= MAX_ASK)
        return (-1);

    r = ask_answer[ask_pos];

    if (r == 1) {
        const char *line = ask_line[ask_pos];
        (void)strlcpy(answer, line != NULL ? line : "block 10.0.0.9\n",
                max_answer);
    }
    ask_pos++;

    return r;
}

static int stub_tell(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        const char *question ATTR_UNUSED, const char *answer,
        int overwrite ATTR_UNUSED, enum vrmr_objecttypes type ATTR_UNUSED)
{
    tell_calls++;
    (void)strlcpy(tell_last, answer != NULL ? answer : "", sizeof(tell_last));

    return 0;
}

static char *stub_list(void *backend ATTR_UNUSED, char *name ATTR_UNUSED,
        int *zonetype ATTR_UNUSED, enum vrmr_backend_types type ATTR_UNUSED)
{
    /* no rules listed: init_list will add() the blocklist rule and read on */
    return NULL;
}

static int stub_add(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        enum vrmr_objecttypes type ATTR_UNUSED)
{
    add_calls++;

    return 0;
}

static struct vrmr_plugin_data stub_rf = {
        .ask = stub_ask,
        .tell = stub_tell,
        .list = stub_list,
        .add = stub_add,
};

static int read_with(const int *answers, const char * const *lines,
        char load_ips, struct vrmr_blocklist *blocklist)
{
    size_t i;

    reset_stub();
    for (i = 0; i < MAX_ASK; i++) {
        ask_answer[i] = answers[i];
        if (answers[i] == 1 && lines != NULL)
            ask_line[i] = lines[i];
    }

    memset(blocklist, 0, sizeof(*blocklist));

    return vrmr_blocklist_init_list(&vrmr_test_ctx, &vrmr_test_ctx.conf,
            &vrmr_test_ctx.zones, blocklist, load_ips, 1);
}

static int read_once(const int *answers)
{
    struct vrmr_blocklist blocklist;

    int r = read_with(answers, NULL, 1, &blocklist);

    /* the list owns strdup'd ips and there is no blocklist teardown to call */
    (void)vrmr_list_cleanup(&blocklist.list);

    return r;
}

static void expect_lines(const char *what, const char * const *lines,
        long want_len, const char *want_item)
{
    struct vrmr_blocklist blocklist;
    char desc[256] = "";
    int answers[MAX_ASK] = {0};
    size_t i;

    for (i = 0; i < MAX_ASK && lines[i] != NULL; i++)
        answers[i] = 1;

    int r = read_with(answers, lines, /*load_ips*/ FALSE, &blocklist);

    (void)snprintf(desc, sizeof(desc), "%s: reader succeeds", what);
    tap_int_eq(desc, r, 0);

    (void)snprintf(desc, sizeof(desc), "%s: list length", what);
    tap_int_eq(desc, (long)blocklist.list.len, want_len);

    if (want_len == 1 && blocklist.list.top != NULL) {
        (void)snprintf(desc, sizeof(desc), "%s: first item", what);
        tap_str_eq(desc, blocklist.list.top->data, want_item);
    } else if (want_len == 0) {
        (void)snprintf(desc, sizeof(desc), "%s: no entry kept", what);
        tap_is_null(desc, blocklist.list.top);
    }

    (void)vrmr_list_cleanup(&blocklist.list);
}

static void test_failed_read_cleans_partial_list(void)
{
    struct vrmr_blocklist blocklist;
    int r = 0;

    r = read_with((const int[]){1, 1, -1, 0}, NULL, 1, &blocklist);
    (void)tap_int_eq("partial read: the read still reports failure", r, -1);
    (void)tap_int_eq("partial read: no partial entry survives the error",
            (long)blocklist.list.len, 0);
    (void)tap_is_null("partial read: the list head is cleared",
            blocklist.list.top);
    (void)vrmr_list_cleanup(&blocklist.list);
}

static void test_parse(void)
{
    const char *valid[] = {"block 1.2.3.4\n", NULL};
    const char *bare_block[] = {"block 1.2.3.4\n", "block\n", NULL};
    const char *block_space[] = {"block 1.2.3.4\n", "block \n", NULL};
    const char *blocked[] = {"blocked\n", NULL};
    const char *block_xyz[] = {"blockXYZ\n", NULL};
    const char *extra_tokens[] = {"block 1.2.3.4 extra\n", NULL};

    expect_lines("a well formed block rule", valid, 1, "1.2.3.4");
    expect_lines("a bare block after a valid rule", bare_block, 1, "1.2.3.4");
    expect_lines("a block with no item after a valid rule", block_space, 1,
            "1.2.3.4");
    expect_lines("a 'blocked' prefix", blocked, 0, NULL);
    expect_lines("a 'blockXYZ' prefix", block_xyz, 0, NULL);
    expect_lines("trailing tokens", extra_tokens, 0, NULL);
}

static void test_ambiguous_ipv4(void)
{
    const char *octal[] = {"block 010.0.0.1\n", NULL};
    const char *short_form[] = {"block 1.2.3\n", NULL};
    const char *hex_form[] = {"block 0x7f000001\n", NULL};
    struct vrmr_blocklist blocklist;

    expect_lines("an octal IPv4 blocklist entry", octal, 0, NULL);
    expect_lines("a short IPv4 blocklist entry", short_form, 0, NULL);
    expect_lines("a hex IPv4 blocklist entry", hex_form, 0, NULL);

    reset_stub();
    memset(&blocklist, 0, sizeof(blocklist));
    vrmr_list_setup(&blocklist.list, free);
    tap_int_eq("direct add of an octal IPv4 literal is refused",
            vrmr_blocklist_add_one(&vrmr_test_ctx.zones, &blocklist, FALSE,
                    FALSE, "010.0.0.1"),
            -1);
    tap_int_eq("the refused literal is not in the list",
            (long)blocklist.list.len, 0);
    (void)vrmr_list_cleanup(&blocklist.list);
}

static void test_empty_item(void)
{
    struct vrmr_blocklist blocklist;
    char *empty = NULL;

    reset_stub();
    memset(&blocklist, 0, sizeof(blocklist));
    vrmr_list_setup(&blocklist.list, free);

    tap_int_eq("add_one refuses an empty item",
            vrmr_blocklist_add_one(&vrmr_test_ctx.zones, &blocklist,
                    /*load_ips*/ FALSE, /*no_refcnt*/ FALSE, ""),
            -1);
    tap_int_eq("the empty item is not in the list",
            (long)blocklist.list.len, 0);
    tap_int_eq("saving the list after the refused item succeeds",
            vrmr_blocklist_save_list(&vrmr_test_ctx, &vrmr_test_ctx.conf,
                    &blocklist),
            0);
    tap_int_eq("the empty list clears the stored rule", tell_calls, 1);
    tap_str_eq("the cleared rule is empty", tell_last, "");
    (void)vrmr_list_cleanup(&blocklist.list);

    /* an empty item carried in the list must not make save read before the
       string: add_one refuses it now, so build that state directly */
    reset_stub();
    memset(&blocklist, 0, sizeof(blocklist));
    vrmr_list_setup(&blocklist.list, free);
    empty = strdup("");
    tap_non_null("empty string allocated", empty);
    if (empty == NULL) {
        (void)vrmr_list_cleanup(&blocklist.list);
        return;
    }
    tap_non_null("empty string appended", vrmr_list_append(&blocklist.list,
            empty));
    tap_int_eq("saving a list with an empty item succeeds",
            vrmr_blocklist_save_list(&vrmr_test_ctx, &vrmr_test_ctx.conf,
                    &blocklist),
            0);
    tap_int_eq("the empty item is written as a bare rule", tell_calls, 1);
    tap_str_eq("the empty item stays empty", tell_last, "block ");
    (void)vrmr_list_cleanup(&blocklist.list);
}

static void test_duplicates(void)
{
    struct vrmr_blocklist blocklist;

    reset_stub();
    memset(&blocklist, 0, sizeof(blocklist));
    vrmr_list_setup(&blocklist.list, free);

    tap_int_eq("first plain IP add succeeds",
            vrmr_blocklist_add_one(&vrmr_test_ctx.zones, &blocklist, FALSE,
                    FALSE, "203.0.113.7"),
            0);
    tap_int_eq("plain IP is in the list", (long)blocklist.list.len, 1);
    tap_int_eq("duplicate plain IP add reports success",
            vrmr_blocklist_add_one(&vrmr_test_ctx.zones, &blocklist, FALSE,
                    FALSE, "203.0.113.7"),
            0);
    tap_int_eq("duplicate plain IP is not appended",
            (long)blocklist.list.len, 1);
    tap_str_eq("duplicate plain IP leaves one entry", blocklist.list.top->data,
            "203.0.113.7");

    tap_int_eq("first host/group name add succeeds",
            vrmr_blocklist_add_one(&vrmr_test_ctx.zones, &blocklist, FALSE,
                    FALSE, "long.host.example"),
            0);
    tap_int_eq("host/group name is in the list", (long)blocklist.list.len, 2);
    tap_int_eq("duplicate host/group name add reports success",
            vrmr_blocklist_add_one(&vrmr_test_ctx.zones, &blocklist, FALSE,
                    FALSE, "long.host.example"),
            0);
    tap_int_eq("duplicate host/group name is not appended",
            (long)blocklist.list.len, 2);

    (void)vrmr_list_cleanup(&blocklist.list);
}

/* The daemon loads the blocklist with load_ips=TRUE: an IPv6 entry must
 * survive validation and land in the list as an address, not be dropped with
 * a warning while the save path keeps reporting success. */
static void test_ipv6_entries(void)
{
    struct vrmr_blocklist blocklist;
    const char *v6[] = {"block 2001:db8::1\n", NULL};
    const char *expanded[] = {"block 2001:0db8:0000:0000:0000:0000:0000:0001\n", NULL};
    int answers[MAX_ASK] = {1, 0, 0, 0};
    int r;

    r = read_with(answers, v6, /*load_ips*/ TRUE, &blocklist);
    tap_int_eq("IPv6 blocklist line loads with load_ips", r, 0);
    tap_int_eq("IPv6 address is in the loaded list", (long)blocklist.list.len, 1);
    if (blocklist.list.top != NULL)
        tap_str_eq("loaded IPv6 address is kept", blocklist.list.top->data,
                "2001:db8::1");
    (void)vrmr_list_cleanup(&blocklist.list);

    r = read_with(answers, expanded, /*load_ips*/ TRUE, &blocklist);
    tap_int_eq("expanded IPv6 blocklist line loads with load_ips", r, 0);
    tap_int_eq("expanded IPv6 address is in the loaded list",
            (long)blocklist.list.len, 1);
    if (blocklist.list.top != NULL)
        tap_str_eq("expanded IPv6 address is kept", blocklist.list.top->data,
                "2001:0db8:0000:0000:0000:0000:0000:0001");
    (void)vrmr_list_cleanup(&blocklist.list);

    reset_stub();
    memset(&blocklist, 0, sizeof(blocklist));
    vrmr_list_setup(&blocklist.list, free);
    tap_int_eq("direct IPv6 add with load_ips succeeds",
            vrmr_blocklist_add_one(&vrmr_test_ctx.zones, &blocklist, TRUE,
                    FALSE, "2001:db8::1"),
            0);
    tap_int_eq("direct IPv6 add is in the list", (long)blocklist.list.len, 1);
    if (blocklist.list.top != NULL)
        tap_str_eq("direct IPv6 add stores the address",
                blocklist.list.top->data, "2001:db8::1");
    (void)vrmr_list_cleanup(&blocklist.list);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    vrmr_test_ctx.rf = &stub_rf;

    (void)tap_int_eq("a blocklist that ends reads as the whole list",
            read_once((const int[]){1, 1, 0, 0}), 0);
    (void)tap_int_eq("an empty blocklist reads as the whole list",
            read_once((const int[]){0, 0, 0, 0}), 0);
    (void)tap_int_eq("a read that fails part way is not the end of it",
            read_once((const int[]){1, 1, -1, 0}), -1);
    (void)tap_int_eq("a failure before anything is read is an error",
            read_once((const int[]){-1, 0, 0, 0}), -1);

    test_parse();
    test_failed_read_cleans_partial_list();
    test_ambiguous_ipv4();
    test_empty_item();
    test_duplicates();
    test_ipv6_entries();

    vrmr_test_teardown();

    return tap_finish();
}
