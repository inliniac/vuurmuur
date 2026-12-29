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

/* Invalid in_int/out_int/via_int options must fail analysis instead of
 * silently dropping the rule while the ruleset load reports success, and a
 * rule build failure must propagate out of create_normal_rules(). */

#include "config.h"
#include "vuurmuur.h"
#include "main.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/sandbox.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static struct vrmr_ctx vctx;

static const char *cases_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/cases", src != NULL ? src : ".");

    return buf;
}

static int fixture_load(const char *cases, const char *name)
{
    if (vrmr_test_sandbox_setup(cases, name) != 0)
        return -1;

    if (vrmr_test_setup_ctx(&vctx, "vuurmuur") != 0)
        return -1;

    if (vrmr_init_config(&vctx.conf) < VRMR_CNF_OK)
        return -1;

    (void)strlcpy(version_string, VUURMUUR_VERSION, sizeof(version_string));
    vctx.conf.vrmr_check_iptcaps = FALSE;

    if (vrmr_backends_load(&vctx.conf, &vctx) < 0)
        return -1;
    if (vrmr_services_load(&vctx, &vctx.services, &vctx.reg) < 0)
        return -1;
    if (vrmr_interfaces_load(&vctx, &vctx.interfaces) < 0)
        return -1;
    if (vrmr_zones_load(&vctx, &vctx.zones, &vctx.interfaces, &vctx.reg) < 0)
        return -1;

    (void)vrmr_blocklist_init_list(&vctx, &vctx.conf, &vctx.zones,
            &vctx.blocklist, /*load_ips*/ FALSE, /*no_refcnt*/ FALSE);

    if (vrmr_rules_init_list(&vctx, &vctx.conf, &vctx.rules, &vctx.reg) < 0)
        return -1;

    vrmr_test_effects_reset();
    return 0;
}

static void fixture_unload(void)
{
    (void)vrmr_backends_unload(&vctx.conf, &vctx);
    vrmr_rules_cleanup_list(&vctx.rules);
    vrmr_destroy_zonedatalist(&vctx.zones);
    vrmr_destroy_interfaceslist(&vctx.interfaces);
    vrmr_destroy_serviceslist(&vctx.services);
    vrmr_test_teardown_ctx(&vctx);
    vrmr_test_sandbox_teardown();
}

static int append_rule(const char *text)
{
    struct vrmr_rule *rule = NULL;
    char line[VRMR_MAX_RULE_LENGTH + 2] = "";

    if (strlcpy(line, text, sizeof(line)) >= sizeof(line))
        return -1;

    if ((rule = vrmr_rule_malloc()) == NULL)
        return -1;

    if (vrmr_rules_parse_line(line, rule, &vctx.reg) < 0) {
        free(rule);
        return -1;
    }

    if (vrmr_list_append(&vctx.rules.list, rule) == NULL) {
        vrmr_rules_free_options(rule->opt);
        free(rule);
        return -1;
    }

    return 0;
}

static void check_invalid_option_fixture(const char *cases,
        const char *fixture, const char *line, const char *what)
{
    char msg[256] = "";
    int result = 0;

    if (fixture_load(cases, fixture) != 0) {
        (void)snprintf(msg, sizeof(msg), "%s: fixture load failed", what);
        (void)tap_ok(0, msg);
        return;
    }

    if (append_rule(line) < 0) {
        (void)snprintf(msg, sizeof(msg), "%s: appending the rule failed", what);
        (void)tap_ok(0, msg);
        fixture_unload();
        return;
    }

    result = analyze_all_rules(&vctx, &vctx.rules);
    (void)snprintf(msg, sizeof(msg), "analysis rejects %s", what);
    (void)tap_ok(result < 0, msg);

    fixture_unload();
}

static void check_invalid_option(const char *cases, const char *line,
        const char *what)
{
    check_invalid_option_fixture(cases, "simple", line, what);
}

/* An invalid rule must be dropped by analysis; a valid one must survive. */
static void check_analysis_verdict(const char *cases, const char *fixture,
        const char *line, int keep, const char *what)
{
    char msg[256] = "";
    unsigned int before = 0;
    int result = 0;

    if (fixture_load(cases, fixture) != 0) {
        (void)snprintf(msg, sizeof(msg), "%s: fixture load failed", what);
        (void)tap_ok(0, msg);
        return;
    }

    before = vctx.rules.list.len;
    if (append_rule(line) < 0) {
        (void)snprintf(msg, sizeof(msg), "%s: appending the rule failed", what);
        (void)tap_ok(0, msg);
        fixture_unload();
        return;
    }

    result = analyze_all_rules(&vctx, &vctx.rules);
    (void)snprintf(msg, sizeof(msg), "analysis %s %s",
            keep ? "keeps" : "drops", what);
    (void)tap_ok(result == 0 && vctx.rules.list.len ==
            before + (unsigned int)(keep ? 1 : 0),
            msg);

    fixture_unload();
}

static void check_valid_option(const char *cases)
{
    int result = 0;

    if (fixture_load(cases, "simple") != 0) {
        (void)tap_ok(0, "valid option: fixture load failed");
        return;
    }

    if (append_rule("accept service http from any to any "
                    "options in_int=\"lan\"\n") < 0) {
        (void)tap_ok(0, "valid option: appending the rule failed");
        fixture_unload();
        return;
    }

    result = analyze_all_rules(&vctx, &vctx.rules);
    (void)tap_ok(result == 0, "analysis accepts a loaded interface option");

    fixture_unload();
}

static void check_rule_dropped(const char *cases, const char *fixture,
        const char *line, const char *what)
{
    char msg[256] = "";
    unsigned int before = 0;
    int result = 0;

    if (fixture_load(cases, fixture) != 0) {
        (void)snprintf(msg, sizeof(msg), "%s: fixture load failed", what);
        (void)tap_ok(0, msg);
        return;
    }
    before = vctx.rules.list.len;

    if (append_rule(line) < 0) {
        (void)snprintf(msg, sizeof(msg), "%s: appending the rule failed", what);
        (void)tap_ok(0, msg);
        fixture_unload();
        return;
    }

    result = analyze_all_rules(&vctx, &vctx.rules);
    (void)snprintf(msg, sizeof(msg), "analysis rejects %s", what);
    (void)tap_ok(result == 0 && vctx.rules.list.len == before, msg);

    fixture_unload();
}

static void check_valid_network_broadcast(const char *cases)
{
    int result = 0;

    if (fixture_load(cases, "simple") != 0) {
        (void)tap_ok(0, "network broadcast target: fixture load failed");
        return;
    }

    if (append_rule("accept service http from any to "
                    "dmznet.dmz(broadcast)\n") < 0) {
        (void)tap_ok(0, "network broadcast target: appending failed");
        fixture_unload();
        return;
    }

    result = analyze_all_rules(&vctx, &vctx.rules);
    (void)tap_ok(result == 0,
            "analysis accepts a broadcast target on a network");

    fixture_unload();
}

static void check_create_failure_propagates(const char *cases)
{
    struct vrmr_rule *rule = NULL;
    char forward_rules = 0;
    int result = 0;

    if (fixture_load(cases, "simple") != 0) {
        (void)tap_ok(0, "create propagation: fixture load failed");
        return;
    }

    if (analyze_all_rules(&vctx, &vctx.rules) != 0 ||
            vctx.rules.list.top == NULL ||
            (rule = vctx.rules.list.top->data) == NULL) {
        (void)tap_ok(0, "create propagation: fixture analysis failed");
        fixture_unload();
        return;
    }

    (void)strlcpy(rule->rulecache.option.out_int, "nosuch",
            sizeof(rule->rulecache.option.out_int));

    result = create_normal_rules(&vctx, NULL, &forward_rules);
    (void)tap_ok(result < 0,
            "create_normal_rules propagates a rule build failure");

    fixture_unload();
}

int main(void)
{
    char root[PATH_MAX];
    const char *cases = cases_root(root, sizeof(root));

    if (vrmr_test_setup() != 0) {
        fprintf(stderr, "ctx setup failed\n");
        return 1;
    }

    check_invalid_option(cases,
            "accept service http from any to any "
            "options in_int=\"nosuch\"\n", "invalid in_int");
    check_invalid_option(cases,
            "accept service http from firewall to any "
            "options out_int=\"nosuch\"\n", "invalid out_int");
    check_invalid_option(cases,
            "accept service http from lan to dmz "
            "options via_int=\"nosuch\"\n", "invalid via_int");
    check_valid_option(cases);
    check_rule_dropped(cases, "ipv6v4only",
            "accept service http from any to dmz(broadcast)\n",
            "zone broadcast target");
    check_rule_dropped(cases, "ipv6v4only",
            "accept service http from any to h4.home.lan(broadcast)\n",
            "host broadcast target");
    check_rule_dropped(cases, "ipv6v4only",
            "accept service http from any to g4.home.lan(broadcast)\n",
            "group broadcast target");
    check_valid_network_broadcast(cases);
    check_create_failure_propagates(cases);

    /* Finding 145: NAT port options need a concrete port-bearing service */
    check_analysis_verdict(cases, "portfw_any",
            "portfw service any from dmz to h10.home.lan "
            "options remoteport=\"8080\"\n",
            0, "portfw remoteport on service any");
    check_analysis_verdict(cases, "portfw_any",
            "dnat service any from dmz to h10.home.lan "
            "options listenport=\"8080\"\n",
            0, "dnat listenport on service any");
    check_analysis_verdict(cases, "portfw_any",
            "bounce service any from lan to h10.home.lan "
            "options via_int=\"dmz\",remoteport=\"8080\"\n",
            0, "bounce remoteport on service any");

    /* Finding 146: listenport/remoteport cannot be applied to ICMP */
    check_analysis_verdict(cases, "portfw_any",
            "portfw service icmp8 from dmz to h10.home.lan "
            "options listenport=\"8080\"\n",
            0, "portfw listenport on ICMP service");
    check_analysis_verdict(cases, "portfw_any",
            "dnat service icmp8 from dmz to h10.home.lan "
            "options remoteport=\"8080\"\n",
            0, "dnat remoteport on ICMP service");
    check_analysis_verdict(cases, "portfw_any",
            "bounce service icmp8 from lan to h10.home.lan "
            "options via_int=\"dmz\",listenport=\"8080\"\n",
            0, "bounce listenport on ICMP service");

    /* Finding 104: redirect port rewriting applies to port protocols
     * supported by REDIRECT (TCP, UDP, DCCP and SCTP) */
    check_analysis_verdict(cases, "portfw_any",
            "redirect service any from lan to firewall "
            "options redirectport=8080\n",
            0, "redirect on service any");
    check_analysis_verdict(cases, "portfw_any",
            "redirect service icmp8 from lan to firewall "
            "options redirectport=8080\n",
            0, "redirect on ICMP service");
    check_analysis_verdict(cases, "portfw_any",
            "redirect service dccp80 from lan to firewall "
            "options redirectport=8080\n",
            1, "redirect on DCCP service");
    check_analysis_verdict(cases, "portfw_any",
            "redirect service sctp80 from lan to firewall "
            "options redirectport=8080\n",
            1, "redirect on SCTP service");

    /* controls: the TCP versions of the same options stay valid */
    check_analysis_verdict(cases, "portfw_any",
            "portfw service http from dmz to h10.home.lan "
            "options listenport=\"8080\"\n",
            1, "portfw listenport on TCP service");
    check_analysis_verdict(cases, "portfw_any",
            "redirect service http from lan to firewall "
            "options redirectport=8080\n",
            1, "redirect on TCP service");

    vrmr_test_teardown();

    return (tap_finish() != 0) ? 1 : 0;
}
