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

/* Tier 0: only the literal names 'firewall' and 'firewall(any)' are the
 * firewall pseudo-zone. A real object whose name merely starts with
 * 'firewall' (firewall2.home.lan) must be validated, resolved and checked
 * for ACTIVE like any other host. No filesystem, root or iptables. */

#include "config.h"
#include "vuurmuur.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static void init_zone(struct vrmr_zone *zone, const char *name, int type,
        const char *network, const char *zone_name)
{
    (void)memset(zone, 0, sizeof(*zone));
    zone->type = type;
    (void)strlcpy(zone->name, name, sizeof(zone->name));
    (void)strlcpy(zone->network_name, network, sizeof(zone->network_name));
    (void)strlcpy(zone->zone_name, zone_name, sizeof(zone->zone_name));
}

static void test_validate_exact(void)
{
    struct vrmr_rule *rule = NULL;

    /* firewall2 is a valid host name, so it parses and keeps its exact name */
    rule = vrmr_test_rule_parse(
            "accept service http from firewall2.home.lan to dmz\n");
    (void)tap_non_null("parse: firewall2.home.lan is accepted", rule);
    if (rule != NULL) {
        (void)tap_str_eq(
                "parse: firewall2.home.lan keeps its from name", rule->from,
                "firewall2.home.lan");
        vrmr_test_rule_free(rule);
    }

    /* a token with the firewall prefix is not exempt from name validation */
    rule = vrmr_test_rule_parse(
            "accept service http from firewall!!!.home.lan to dmz\n");
    (void)tap_is_null("parse: firewall!!!.home.lan is rejected", rule);
    vrmr_test_rule_free(rule);

    rule = vrmr_test_rule_parse(
            "accept service http from firewall2!!!.home.lan to dmz\n");
    (void)tap_is_null("parse: firewall2!!!.home.lan is rejected", rule);
    vrmr_test_rule_free(rule);

    rule = vrmr_test_rule_parse(
            "accept service http from dmz to firewall!!!.home.lan\n");
    (void)tap_is_null("parse: invalid to after firewall prefix is rejected",
            rule);
    vrmr_test_rule_free(rule);

    /* the real pseudo-zone names stay accepted, including mixed case */
    rule = vrmr_test_rule_parse("accept service http from firewall to dmz\n");
    (void)tap_non_null("parse: firewall is accepted", rule);
    vrmr_test_rule_free(rule);

    rule = vrmr_test_rule_parse(
            "accept service http from firewall(any) to dmz\n");
    (void)tap_non_null("parse: firewall(any) is accepted", rule);
    vrmr_test_rule_free(rule);

    rule = vrmr_test_rule_parse("accept service http from FireWall to dmz\n");
    (void)tap_non_null("parse: mixed-case firewall is accepted", rule);
    vrmr_test_rule_free(rule);
}

struct rule_fixture {
    struct vrmr_zones zones;
    struct vrmr_services services;
    struct vrmr_interfaces interfaces;
    struct vrmr_zone lan;
    struct vrmr_zone dmz;
    struct vrmr_zone home;
    struct vrmr_zone firewall2;
    struct vrmr_zone firewall3;
    struct vrmr_service http;
    struct vrmr_interface eth0;
    struct vrmr_config cnf;
};

static void init_fixture(struct rule_fixture *fx)
{
    (void)memset(fx, 0, sizeof(*fx));
    vrmr_list_setup(&fx->zones.list, NULL);
    vrmr_list_setup(&fx->services.list, NULL);
    vrmr_list_setup(&fx->interfaces.list, NULL);

    init_zone(&fx->lan, "lan", VRMR_TYPE_ZONE, "", "lan");
    init_zone(&fx->dmz, "dmz", VRMR_TYPE_ZONE, "", "dmz");
    init_zone(&fx->home, "home.lan", VRMR_TYPE_NETWORK, "home", "lan");
    init_zone(&fx->firewall2, "firewall2.home.lan", VRMR_TYPE_HOST, "home",
            "lan");
    init_zone(&fx->firewall3, "firewall3.home.lan", VRMR_TYPE_HOST, "home",
            "lan");

    (void)vrmr_list_append(&fx->zones.list, &fx->lan);
    (void)vrmr_list_append(&fx->zones.list, &fx->dmz);
    (void)vrmr_list_append(&fx->zones.list, &fx->home);
    (void)vrmr_list_append(&fx->zones.list, &fx->firewall2);
    (void)vrmr_list_append(&fx->zones.list, &fx->firewall3);

    fx->http.type = VRMR_TYPE_SERVICE;
    (void)strlcpy(fx->http.name, "http", sizeof(fx->http.name));
    (void)vrmr_list_append(&fx->services.list, &fx->http);

    fx->eth0.type = VRMR_TYPE_INTERFACE;
    (void)strlcpy(fx->eth0.name, "eth0", sizeof(fx->eth0.name));
    (void)vrmr_list_append(&fx->interfaces.list, &fx->eth0);

    fx->cnf.bash_out = FALSE;
    fx->cnf.nfgrp = 8;
}

static void cleanup_fixture(struct rule_fixture *fx)
{
    (void)vrmr_list_cleanup(&fx->interfaces.list);
    (void)vrmr_list_cleanup(&fx->services.list);
    (void)vrmr_list_cleanup(&fx->zones.list);
}

static int analyze(struct rule_fixture *fx, const char *line,
        struct vrmr_rule_cache *cache)
{
    struct vrmr_rule *rule = vrmr_test_rule_parse(line);
    int r = -1;

    if (rule == NULL)
        return -1;

    (void)memset(cache, 0, sizeof(*cache));
    r = vrmr_rules_analyze_rule(rule, cache, &fx->services, &fx->zones,
            &fx->interfaces, &fx->cnf);
    if (cache->description != NULL)
        free(cache->description);
    vrmr_test_rule_free(rule);
    return r;
}

static void test_analyze_real_objects(void)
{
    struct rule_fixture fx;
    struct vrmr_rule_cache cache;
    int r = 0;

    init_fixture(&fx);

    /* firewall2.home.lan is a host, so this is a forward rule to dmz */
    r = analyze(&fx, "accept service http from firewall2.home.lan to dmz\n",
            &cache);
    (void)tap_int_eq("analyze: firewall2.home.lan to dmz succeeds", r, 0);
    if (r == 0) {
        (void)tap_int_eq("analyze: firewall2 source is not the firewall",
                cache.from_firewall, FALSE);
        (void)tap_int_eq("analyze: firewall2 source is the host",
                cache.from == &fx.firewall2, TRUE);
        (void)tap_int_eq("analyze: firewall2 source has the dmz destination",
                cache.to == &fx.dmz, TRUE);
        (void)tap_int_eq("analyze: firewall2 source is FORWARD",
                cache.ruletype, VRMR_RT_FORWARD);
    }

    /* and as a destination it is still a forward rule */
    r = analyze(&fx, "accept service http from dmz to firewall2.home.lan\n",
            &cache);
    (void)tap_int_eq("analyze: dmz to firewall2.home.lan succeeds", r, 0);
    if (r == 0) {
        (void)tap_int_eq("analyze: firewall2 destination is not the firewall",
                cache.to_firewall, FALSE);
        (void)tap_int_eq("analyze: firewall2 destination is the host",
                cache.to == &fx.firewall2, TRUE);
        (void)tap_int_eq("analyze: firewall2 destination is FORWARD",
                cache.ruletype, VRMR_RT_FORWARD);
    }

    /* two prefixed hosts are two hosts, not two firewalls */
    r = analyze(&fx,
            "accept service http from firewall2.home.lan to "
            "firewall3.home.lan\n",
            &cache);
    (void)tap_int_eq("analyze: firewall2 to firewall3 succeeds", r, 0);
    if (r == 0) {
        (void)tap_int_eq("analyze: firewall2 to firewall3 from is host",
                cache.from == &fx.firewall2, TRUE);
        (void)tap_int_eq("analyze: firewall2 to firewall3 to is host",
                cache.to == &fx.firewall3, TRUE);
        (void)tap_int_eq("analyze: firewall2 to firewall3 is FORWARD",
                cache.ruletype, VRMR_RT_FORWARD);
    }

    /* the literal pseudo-zone keeps its old meaning */
    r = analyze(&fx, "accept service http from firewall to dmz\n", &cache);
    (void)tap_int_eq("analyze: firewall to dmz succeeds", r, 0);
    if (r == 0) {
        (void)tap_int_eq("analyze: firewall source flag is set",
                cache.from_firewall, TRUE);
        (void)tap_int_eq("analyze: firewall source is OUTPUT", cache.ruletype,
                VRMR_RT_OUTPUT);
    }

    r = analyze(&fx, "accept service http from dmz to firewall(any)\n", &cache);
    (void)tap_int_eq("analyze: dmz to firewall(any) succeeds", r, 0);
    if (r == 0) {
        (void)tap_int_eq("analyze: firewall(any) destination flag is set",
                cache.to_firewall, TRUE);
        (void)tap_int_eq("analyze: firewall(any) any flag is set",
                cache.to_firewall_any, TRUE);
        (void)tap_int_eq("analyze: firewall(any) destination is INPUT",
                cache.ruletype, VRMR_RT_INPUT);
    }

    r = analyze(&fx, "accept service http from FireWall to dmz\n", &cache);
    (void)tap_int_eq("analyze: mixed-case firewall succeeds", r, 0);
    if (r == 0) {
        (void)tap_int_eq("analyze: mixed-case firewall is the pseudo-zone",
                cache.from_firewall, TRUE);
        (void)tap_int_eq("analyze: mixed-case firewall is OUTPUT",
                cache.ruletype, VRMR_RT_OUTPUT);
    }

    r = analyze(&fx,
            "accept service http from any to any options in_int=\"eth0\"\n",
            &cache);
    (void)tap_int_eq("analyze: loaded in_int interface succeeds", r, 0);

    r = analyze(&fx,
            "accept service http from any to any options in_int=\"nosuch\"\n",
            &cache);
    (void)tap_int_eq("analyze: unknown in_int interface fails", r, -1);

    r = analyze(&fx,
            "accept service http from any to any options out_int=\"nosuch\"\n",
            &cache);
    (void)tap_int_eq("analyze: unknown out_int interface fails", r, -1);

    cleanup_fixture(&fx);
}

static int backend_calls = 0;
static int backend_active = 0;
static char backend_last_name[VRMR_MAX_HOST_NET_ZONE] = "";

static int fake_ask(void *backend, const char *name, const char *question,
        char *answer, size_t max_answer, enum vrmr_objecttypes type,
        int multi)
{
    (void)backend;
    (void)question;
    (void)type;
    (void)multi;

    backend_calls++;
    (void)strlcpy(
            backend_last_name, name == NULL ? "" : name, sizeof(backend_last_name));
    (void)strlcpy(answer, backend_active ? "Yes" : "No", max_answer);
    return 1;
}

static void test_check_active_exact(void)
{
    struct vrmr_plugin_data plugin;
    struct vrmr_ctx ctx;
    int probe = 0;
    int r = 0;

    (void)memset(&plugin, 0, sizeof(plugin));
    (void)memset(&ctx, 0, sizeof(ctx));
    plugin.ask = fake_ask;
    ctx.zf = &plugin;
    ctx.zone_backend = &probe;

    /* the pseudo-zone itself is always active and never asks a backend */
    backend_calls = 0;
    (void)tap_int_eq("active: firewall is always active",
            vrmr_check_active(&ctx, "firewall", VRMR_TYPE_HOST), 1);
    (void)tap_int_eq("active: firewall never asked the backend",
            backend_calls, 0);

    backend_calls = 0;
    (void)tap_int_eq("active: firewall(any) is always active",
            vrmr_check_active(&ctx, "firewall(any)", VRMR_TYPE_HOST), 1);
    (void)tap_int_eq("active: firewall(any) never asked the backend",
            backend_calls, 0);

    /* a host with the prefix is checked like any other host */
    backend_active = 0;
    backend_calls = 0;
    backend_last_name[0] = '\0';
    r = vrmr_check_active(&ctx, "firewall3.home.lan", VRMR_TYPE_HOST);
    (void)tap_int_eq("active: inactive firewall3.home.lan is inactive", r, 0);
    (void)tap_int_eq("active: firewall3.home.lan was asked of the backend",
            backend_calls, 1);
    (void)tap_str_eq("active: backend was asked about firewall3.home.lan",
            backend_last_name, "firewall3.home.lan");

    backend_active = 1;
    backend_calls = 0;
    r = vrmr_check_active(&ctx, "firewall2.home.lan", VRMR_TYPE_HOST);
    (void)tap_int_eq("active: active firewall2.home.lan is active", r, 1);
    (void)tap_int_eq("active: firewall2.home.lan was asked of the backend",
            backend_calls, 1);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_validate_exact();
    test_analyze_real_objects();
    test_check_active_exact();

    vrmr_test_teardown();

    return tap_finish();
}
