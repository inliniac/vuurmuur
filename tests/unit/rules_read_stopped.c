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

/* Tier 0: the rules file reader over a stub backend. The loop asked until
 * ask() was not 1, so a read that failed part way through read exactly like
 * the end of the file: the loader reported success and left a partial
 * ruleset for the caller to install. No backend, no root, no firewall. */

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

static void reset_stub(void)
{
    memset(ask_answer, 0, sizeof(ask_answer));
    memset(ask_line, 0, sizeof(ask_line));
    ask_pos = 0;
    add_calls = 0;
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
        (void)strlcpy(answer,
                line != NULL ? line :
                               "accept service http from lan to dmz\n",
                max_answer);
    }
    ask_pos++;

    return r;
}

static char *stub_list(void *backend ATTR_UNUSED, char *name ATTR_UNUSED,
        int *zonetype ATTR_UNUSED, enum vrmr_backend_types type ATTR_UNUSED)
{
    /* no rules listed: init_list will add() the rules rule and read on */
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
        .tell = NULL,
        .list = stub_list,
        .add = stub_add,
};

static int load_with(const int *answers, const char * const *lines,
        unsigned int *loaded)
{
    struct vrmr_rules rules;
    size_t i;
    int r = 0;

    reset_stub();
    for (i = 0; i < MAX_ASK; i++) {
        ask_answer[i] = answers[i];
        if (answers[i] == 1 && lines != NULL)
            ask_line[i] = lines[i];
    }

    memset(&rules, 0, sizeof(rules));

    r = vrmr_rules_init_list(&vrmr_test_ctx, &vrmr_test_ctx.conf, &rules,
            &vrmr_test_ctx.reg);

    *loaded = rules.list.len;

    /* the loader cleans up after a failed read; on success the test owns
       the loaded rules */
    (void)vrmr_rules_cleanup_list(&rules);

    return r;
}

int main(void)
{
    unsigned int loaded = 0;
    int r = 0;
    const char *with_bad[] = {
            "accept service http from lan to dmz\n",
            "not a rule\n",
            NULL,
    };

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    vrmr_test_ctx.rf = &stub_rf;

    r = load_with((const int[]){1, 1, 0, 0}, NULL, &loaded);
    (void)tap_int_eq("a rules read that ends succeeds", r, 0);
    (void)tap_int_eq("a rules read that ends keeps both rules",
            (long)loaded, 2);

    r = load_with((const int[]){1, -1, 0, 0}, NULL, &loaded);
    (void)tap_int_eq("a read that stops after one rule fails", r, -1);
    (void)tap_int_eq("a read that stops after one rule keeps no rules",
            (long)loaded, 0);

    r = load_with((const int[]){1, 1, -1, 0}, NULL, &loaded);
    (void)tap_int_eq("a read that fails part way is not the end of it", r, -1);
    (void)tap_int_eq("a read that fails part way leaves no partial rules",
            (long)loaded, 0);

    r = load_with((const int[]){-1, 0, 0, 0}, NULL, &loaded);
    (void)tap_int_eq("a failure before anything is read is an error", r, -1);
    (void)tap_int_eq("a failure before anything is read keeps no rules",
            (long)loaded, 0);

    r = load_with((const int[]){1, 1, 0, 0}, with_bad, &loaded);
    (void)tap_int_eq("a malformed rule line is still ignored", r, 0);
    (void)tap_int_eq("only the valid rule is kept", (long)loaded, 1);

    vrmr_test_teardown();

    return tap_finish();
}
