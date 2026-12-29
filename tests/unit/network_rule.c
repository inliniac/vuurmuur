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

/* Tier 0: a network RULE line only supports the protect and accept actions.
 * Anything else used to be accepted with an empty who/danger and later
 * aborted the whole ruleset generation with an internal NULL pointer. */

#include "config.h"
#include "vuurmuur.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static void check_parse(const char *line, int want)
{
    struct vrmr_rule *rule = vrmr_rule_malloc();
    int r = 0;
    char what[128] = "";

    if (rule == NULL) {
        (void)tap_ok(0, "network-rule: vrmr_rule_malloc failed");
        return;
    }

    r = vrmr_zones_network_rule_parse_line(line, rule);
    (void)snprintf(what, sizeof(what), "network-rule: '%s' returns %d", line,
            want);
    (void)tap_int_eq(what, r, want);
    free(rule);
}

static void test_parse_actions(void)
{
    struct vrmr_rule *rule = NULL;

    check_parse("drop service http", -1);
    check_parse("reject service http", -1);
    check_parse("log service http", -1);
    check_parse("separator", -1);
    check_parse("nfqueue service http", -1);

    /* the two supported actions still parse */
    rule = vrmr_rule_malloc();
    if (rule == NULL) {
        (void)tap_ok(0, "network-rule: vrmr_rule_malloc failed");
        return;
    }
    (void)tap_int_eq("network-rule: protect parses",
            vrmr_zones_network_rule_parse_line(
                    "protect against spoofing from class-a", rule),
            0);
    (void)tap_int_eq("network-rule: protect action is stored", rule->action,
            VRMR_AT_PROTECT);
    (void)tap_int_eq("network-rule: protect type is iptables", rule->type,
            VRMR_PROT_IPTABLES);
    (void)tap_str_eq("network-rule: protect danger is stored", rule->danger,
            "spoofing");
    (void)tap_str_eq("network-rule: protect source is stored", rule->source,
            "class-a");
    free(rule);

    rule = vrmr_rule_malloc();
    if (rule == NULL) {
        (void)tap_ok(0, "network-rule: vrmr_rule_malloc failed");
        return;
    }
    (void)tap_int_eq("network-rule: accept parses",
            vrmr_zones_network_rule_parse_line("accept dhcp-client", rule), 0);
    (void)tap_int_eq("network-rule: accept action is stored", rule->action,
            VRMR_AT_ACCEPT);
    (void)tap_int_eq("network-rule: accept type is iptables", rule->type,
            VRMR_PROT_IPTABLES);
    (void)tap_str_eq("network-rule: accept service is stored", rule->service,
            "dhcp-client");
    free(rule);

    /* an overlong line is rejected instead of tripping the length assert */
    {
        char long_line[VRMR_MAX_RULE_LENGTH + 4] = "";

        memset(long_line, 'a', sizeof(long_line) - 1);
        long_line[sizeof(long_line) - 1] = '\0';
        check_parse(long_line, -1);
    }
}

static void test_analyze_rejects_unhandled(void)
{
    static const int actions[] = {VRMR_AT_DROP, VRMR_AT_REJECT, VRMR_AT_LOG,
            VRMR_AT_SEPARATOR};
    size_t i = 0;

    for (i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
        struct vrmr_rule rule;
        struct vrmr_rule_cache cache;
        struct vrmr_zones zones;
        struct vrmr_config conf;
        char what[128] = "";
        int r = 0;

        memset(&rule, 0, sizeof(rule));
        memset(&cache, 0, sizeof(cache));
        memset(&zones, 0, sizeof(zones));
        memset(&conf, 0, sizeof(conf));
        rule.action = actions[i];
        rule.type = VRMR_TYPE_RULE;
        (void)strlcpy(rule.who, "home.lan", sizeof(rule.who));

        r = vrmr_zones_network_analyze_rule(&rule, &cache, &zones, &conf);
        (void)snprintf(what, sizeof(what),
                "network-rule: analyze rejects unhandled action %d", actions[i]);
        (void)tap_int_eq(what, r, -1);
    }
}

static const char *const protect_rules[] = {"drop service http",
        "protect against spoofing from class-a", NULL};
static int protect_rule_pos;

static int stub_ask(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        const char *question ATTR_UNUSED, char *answer, size_t max_answer,
        enum vrmr_objecttypes type ATTR_UNUSED, int multi ATTR_UNUSED)
{
    if (protect_rules[protect_rule_pos] == NULL)
        return 0;
    (void)strlcpy(answer, protect_rules[protect_rule_pos++], max_answer);
    return 1;
}

static void test_get_protectrules_skips_invalid(void)
{
    struct vrmr_ctx ctx;
    struct vrmr_plugin_data plugin;
    struct vrmr_zone network;
    int r = 0;

    memset(&ctx, 0, sizeof(ctx));
    memset(&plugin, 0, sizeof(plugin));
    memset(&network, 0, sizeof(network));

    plugin.ask = stub_ask;
    ctx.zf = &plugin;
    network.type = VRMR_TYPE_NETWORK;
    (void)strlcpy(network.name, "home.lan", sizeof(network.name));
    vrmr_list_setup(&network.ProtectList, free);

    protect_rule_pos = 0;
    r = vrmr_zones_network_get_protectrules(&ctx, &network);
    (void)tap_int_eq("network-rule: invalid rule is skipped, not fatal", r, 0);
    (void)tap_int_eq("network-rule: only the valid rule is appended",
            (long)network.ProtectList.len, 1);
    if (network.ProtectList.top != NULL) {
        struct vrmr_rule *rule = network.ProtectList.top->data;
        (void)tap_int_eq("network-rule: the surviving rule is protect",
                rule->action, VRMR_AT_PROTECT);
    }
    vrmr_list_cleanup(&network.ProtectList);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_parse_actions();
    test_analyze_rejects_unhandled();
    test_get_protectrules_skips_invalid();

    vrmr_test_teardown();
    return tap_finish();
}
