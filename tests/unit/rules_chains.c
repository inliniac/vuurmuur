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

/* Tier 0: the chain-name lists are cleaned before they are reset and on a
 * partial listing failure, so a failed table listing does not leak or leave
 * the previous chain names behind. */

#include "config.h"
#include "vuurmuur.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "../lib/vrmr_exec_priv.h"

static int fake_pipe(struct vrmr_config *cnf ATTR_UNUSED,
        const char *command ATTR_UNUSED, char ignore ATTR_UNUSED)
{
    return 0;
}

static int fake_exec(struct vrmr_config *cnf ATTR_UNUSED,
        const char *path ATTR_UNUSED, const char *argv[] ATTR_UNUSED,
        char *output[] ATTR_UNUSED)
{
    return 0;
}

static int fake_read(struct vrmr_config *cnf ATTR_UNUSED,
        const char *command, char *buf, size_t size)
{
    const char *answer = NULL;

    if (strstr(command, "-t filter -nL") != NULL)
        answer = "Chain INPUT\nChain FORWARD\nChain OUTPUT\n";
    else if (strstr(command, "-t mangle -nL") != NULL)
        return -1;
    else if (strstr(command, "-t nat -nL") != NULL)
        answer = "Chain PREROUTING\n";
    else if (strstr(command, "-t raw -nL") != NULL)
        answer = "Chain PREROUTING\n";

    if (answer == NULL)
        return 0;
    if (strlcpy(buf, answer, size) >= size)
        return -1;

    return (int)strlen(buf);
}

static const struct vrmr_exec_ops ops = {
        .pipe = fake_pipe,
        .exec = fake_exec,
        .read = fake_read,
};

static void test_system_chain_failure_cleans_lists(void)
{
    struct vrmr_rules rules;
    struct vrmr_config cnf;

    memset(&rules, 0, sizeof(rules));
    memset(&cnf, 0, sizeof(cnf));
    (void)strlcpy(cnf.iptables_location, "/sbin/iptables",
            sizeof(cnf.iptables_location));

    vrmr_set_exec_ops(&ops);
    int r = vrmr_rules_get_system_chains(&rules, &cnf, VRMR_IPV4);
    vrmr_set_exec_ops(NULL);

    (void)tap_int_eq("rules-chains: a failed table listing fails", r, -1);
    (void)tap_int_eq("rules-chains: filter list is cleaned on failure",
            (long)rules.system_chain_filter.len, 0);
    (void)tap_int_eq("rules-chains: mangle list is empty",
            (long)rules.system_chain_mangle.len, 0);
    (void)tap_int_eq("rules-chains: nat list is empty",
            (long)rules.system_chain_nat.len, 0);
    (void)tap_int_eq("rules-chains: raw list is empty",
            (long)rules.system_chain_raw.len, 0);
    (void)tap_is_null("rules-chains: no nodes remain in filter",
            rules.system_chain_filter.top);

    /* a second call must not keep or leak the first call's names */
    vrmr_set_exec_ops(&ops);
    r = vrmr_rules_get_system_chains(&rules, &cnf, VRMR_IPV4);
    vrmr_set_exec_ops(NULL);
    (void)tap_int_eq("rules-chains: second failed listing also fails", r, -1);
    (void)tap_int_eq("rules-chains: second failure leaves filter empty",
            (long)rules.system_chain_filter.len, 0);
}

static int freed_custom;

static void count_free(void *data)
{
    freed_custom++;
    free(data);
}

static void test_custom_chain_reset_frees_previous(void)
{
    struct vrmr_rules rules;
    char *old = strdup("OLD");

    memset(&rules, 0, sizeof(rules));
    vrmr_list_setup(&rules.list, NULL);
    vrmr_list_setup(&rules.custom_chain_list, count_free);
    if (old == NULL || vrmr_list_append(&rules.custom_chain_list, old) == NULL) {
        free(old);
        (void)tap_ok(0, "rules-chains: custom list fixture can be prepared");
        return;
    }

    freed_custom = 0;
    (void)tap_int_eq("rules-chains: scanning an empty rules list succeeds",
            vrmr_rules_get_custom_chains(&rules), 0);
    (void)tap_int_eq("rules-chains: the previous custom entry was released",
            freed_custom, 1);
    (void)tap_int_eq("rules-chains: the new custom list is empty",
            (long)rules.custom_chain_list.len, 0);
    (void)vrmr_list_cleanup(&rules.custom_chain_list);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_system_chain_failure_cleans_lists();
    test_custom_chain_reset_frees_previous();

    vrmr_test_teardown();
    return tap_finish();
}
