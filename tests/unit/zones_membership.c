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

/* Tier 0: group and network membership mutators must not change the live
 * list or its reference counters when the backend save fails. */

#include "config.h"
#include "vuurmuur.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

struct membership_fixture {
    struct vrmr_ctx ctx;
    struct vrmr_plugin_data plugin;
    struct vrmr_zones zones;
    struct vrmr_interfaces interfaces;
    struct vrmr_zone pc1;
    struct vrmr_zone pc2;
    struct vrmr_zone group;
    struct vrmr_zone network;
    struct vrmr_interface lan;
    struct vrmr_interface dmz;
    int probe;
    int tell_fail;
    int tell_calls;
};

static int fake_tell(void *backend, const char *name, const char *question,
        const char *answer, int overwrite, enum vrmr_objecttypes type)
{
    struct membership_fixture *fx = backend;

    (void)name;
    (void)question;
    (void)answer;
    (void)overwrite;
    (void)type;

    fx->tell_calls++;
    return fx->tell_fail ? -1 : 0;
}

static void init_zone(struct vrmr_zone *zone, const char *name,
        const char *host_name, int type)
{
    (void)memset(zone, 0, sizeof(*zone));
    zone->type = type;
    zone->active = 1;
    (void)strlcpy(zone->name, name, sizeof(zone->name));
    if (host_name != NULL)
        (void)strlcpy(zone->host_name, host_name, sizeof(zone->host_name));
    vrmr_list_setup(&zone->GroupList, NULL);
    vrmr_list_setup(&zone->InterfaceList, NULL);
}

static void init_fixture(struct membership_fixture *fx)
{
    (void)memset(fx, 0, sizeof(*fx));

    vrmr_list_setup(&fx->zones.list, NULL);
    vrmr_list_setup(&fx->interfaces.list, NULL);

    init_zone(&fx->pc1, "pc1.home.lan", "pc1", VRMR_TYPE_HOST);
    init_zone(&fx->pc2, "pc2.home.lan", "pc2", VRMR_TYPE_HOST);
    init_zone(&fx->group, "dev.home.lan", "dev", VRMR_TYPE_GROUP);
    init_zone(&fx->network, "home.lan", "home", VRMR_TYPE_NETWORK);

    fx->pc1.active = 1;
    fx->pc2.active = 1;
    fx->pc1.refcnt_group = 1;
    fx->pc2.refcnt_group = 0;
    fx->group.active = 1;
    fx->group.group_member_count = 1;
    (void)strlcpy(fx->group.network_name, "home",
            sizeof(fx->group.network_name));
    (void)strlcpy(fx->group.zone_name, "lan", sizeof(fx->group.zone_name));

    fx->network.active = 1;
    fx->network.active_interfaces = 1;

    (void)memset(&fx->lan, 0, sizeof(fx->lan));
    fx->lan.type = VRMR_TYPE_INTERFACE;
    fx->lan.active = 1;
    fx->lan.refcnt_network = 1;
    (void)strlcpy(fx->lan.name, "lan", sizeof(fx->lan.name));

    (void)memset(&fx->dmz, 0, sizeof(fx->dmz));
    fx->dmz.type = VRMR_TYPE_INTERFACE;
    fx->dmz.active = 1;
    fx->dmz.refcnt_network = 0;
    (void)strlcpy(fx->dmz.name, "dmz", sizeof(fx->dmz.name));

    (void)vrmr_list_append(&fx->group.GroupList, &fx->pc1);
    (void)vrmr_list_append(&fx->network.InterfaceList, &fx->lan);
    (void)vrmr_list_append(&fx->zones.list, &fx->pc1);
    (void)vrmr_list_append(&fx->zones.list, &fx->pc2);
    (void)vrmr_list_append(&fx->zones.list, &fx->group);
    (void)vrmr_list_append(&fx->interfaces.list, &fx->lan);
    (void)vrmr_list_append(&fx->interfaces.list, &fx->dmz);

    fx->plugin.tell = fake_tell;
    fx->ctx.zf = &fx->plugin;
    fx->ctx.zone_backend = fx;
}

static void cleanup_fixture(struct membership_fixture *fx)
{
    vrmr_list_cleanup(&fx->group.GroupList);
    vrmr_list_cleanup(&fx->network.InterfaceList);
    vrmr_list_cleanup(&fx->zones.list);
    vrmr_list_cleanup(&fx->interfaces.list);
}

static void test_group_remove_rollback(struct membership_fixture *fx)
{
    int r = 0;

    fx->tell_fail = 1;
    fx->tell_calls = 0;

    r = vrmr_zones_group_rem_member(&fx->ctx, &fx->group, "pc1");

    (void)tap_int_eq("group rem: failed save returns -1", r, -1);
    (void)tap_int_eq("group rem: failed save keeps the member in the list",
            (long)fx->group.GroupList.len, 1);
    (void)tap_int_eq("group rem: failed save keeps the member first",
            fx->group.GroupList.top != NULL &&
                    fx->group.GroupList.top->data == &fx->pc1,
            1);
    (void)tap_int_eq("group rem: failed save keeps refcnt_group",
            (long)fx->pc1.refcnt_group, 1);
    (void)tap_int_eq("group rem: failed save keeps group_member_count",
            (long)fx->group.group_member_count, 1);
    (void)tap_ok(fx->tell_calls > 0, "group rem: the save was attempted");
}

static void test_group_add_rollback(struct membership_fixture *fx)
{
    int r = 0;

    fx->tell_fail = 1;
    fx->tell_calls = 0;

    r = vrmr_zones_group_add_member(
            &fx->ctx, &fx->zones, &fx->group, "pc2.home.lan");

    (void)tap_int_eq("group add: failed save returns -1", r, -1);
    (void)tap_int_eq("group add: failed save keeps the list length",
            (long)fx->group.GroupList.len, 1);
    (void)tap_int_eq("group add: failed save leaves no phantom member",
            fx->group.GroupList.bot != NULL &&
                    fx->group.GroupList.bot->data == &fx->pc1,
            1);
    (void)tap_int_eq("group add: failed save does not bump refcnt_group",
            (long)fx->pc2.refcnt_group, 0);
    (void)tap_int_eq("group add: failed save keeps group_member_count",
            (long)fx->group.group_member_count, 1);
    (void)tap_ok(fx->tell_calls > 0, "group add: the save was attempted");
}

static void test_group_success(struct membership_fixture *fx)
{
    int r = 0;

    fx->tell_fail = 0;

    r = vrmr_zones_group_add_member(
            &fx->ctx, &fx->zones, &fx->group, "pc2.home.lan");
    (void)tap_int_eq("group add: successful save returns 0", r, 0);
    (void)tap_int_eq("group add: successful save appends the member",
            (long)fx->group.GroupList.len, 2);
    (void)tap_int_eq("group add: successful save bumps refcnt_group",
            (long)fx->pc2.refcnt_group, 1);
    (void)tap_int_eq("group add: successful save bumps group_member_count",
            (long)fx->group.group_member_count, 2);

    r = vrmr_zones_group_rem_member(&fx->ctx, &fx->group, "pc2");
    (void)tap_int_eq("group rem: successful save returns 0", r, 0);
    (void)tap_int_eq("group rem: successful save removes the member",
            (long)fx->group.GroupList.len, 1);
    (void)tap_int_eq("group rem: successful save drops refcnt_group",
            (long)fx->pc2.refcnt_group, 0);
    (void)tap_int_eq("group rem: successful save drops group_member_count",
            (long)fx->group.group_member_count, 1);
}

static void test_network_remove_rollback(struct membership_fixture *fx)
{
    int r = 0;

    fx->tell_fail = 1;
    fx->tell_calls = 0;

    r = vrmr_zones_network_rem_iface(&fx->ctx, &fx->network, "lan");

    (void)tap_int_eq("network rem: failed save returns -1", r, -1);
    (void)tap_int_eq("network rem: failed save keeps the interface in the list",
            (long)fx->network.InterfaceList.len, 1);
    (void)tap_int_eq("network rem: failed save keeps the interface first",
            fx->network.InterfaceList.top != NULL &&
                    fx->network.InterfaceList.top->data == &fx->lan,
            1);
    (void)tap_int_eq("network rem: failed save keeps refcnt_network",
            (long)fx->lan.refcnt_network, 1);
    (void)tap_int_eq("network rem: failed save keeps active_interfaces",
            fx->network.active_interfaces, 1);
    (void)tap_ok(fx->tell_calls > 0, "network rem: the save was attempted");
}

static void test_network_remove_success(struct membership_fixture *fx)
{
    int r = 0;

    fx->tell_fail = 0;

    r = vrmr_zones_network_rem_iface(&fx->ctx, &fx->network, "lan");

    (void)tap_int_eq("network rem: successful save returns 0", r, 0);
    (void)tap_int_eq("network rem: successful save removes the interface",
            (long)fx->network.InterfaceList.len, 0);
    (void)tap_int_eq("network rem: successful save drops refcnt_network",
            (long)fx->lan.refcnt_network, 0);
    (void)tap_int_eq(
            "network rem: successful save drops active_interfaces",
            fx->network.active_interfaces, 0);

    /* a second interface still counts as active when attached */
    r = vrmr_zones_network_add_iface(&fx->interfaces, &fx->network, "dmz");
    (void)tap_int_eq("network add: attaching an interface succeeds", r, 0);
    (void)tap_int_eq("network add: active_interfaces counts it",
            fx->network.active_interfaces, 1);
    (void)tap_int_eq("network add: refcnt_network counts it",
            (long)fx->dmz.refcnt_network, 1);
}

struct zone_ask_fixture {
    struct vrmr_ctx ctx;
    struct vrmr_plugin_data plugin;
    struct vrmr_interfaces interfaces;
    struct vrmr_zone network;
    struct vrmr_interface lan;
    struct vrmr_interface dmz;
    const char *values[4];
    int value_count;
    int pos;
};

static int fake_ask(void *backend, const char *name, const char *question,
        char *answer, size_t max_answer, enum vrmr_objecttypes type, int multi)
{
    struct zone_ask_fixture *fx = backend;

    (void)name;
    (void)question;
    (void)type;
    (void)multi;

    if (fx->pos >= fx->value_count)
        return (0);

    const char *value = fx->values[fx->pos++];
    if (value == NULL)
        return (-1);

    (void)strlcpy(answer, value, max_answer);
    return (1);
}

static void init_ask_fixture(struct zone_ask_fixture *fx,
        const char *const *values, int value_count)
{
    int i = 0;

    (void)memset(fx, 0, sizeof(*fx));
    vrmr_list_setup(&fx->interfaces.list, NULL);
    vrmr_list_setup(&fx->network.InterfaceList, NULL);
    vrmr_list_setup(&fx->network.ProtectList, free);

    fx->network.type = VRMR_TYPE_NETWORK;
    (void)strlcpy(fx->network.name, "home.lan", sizeof(fx->network.name));
    fx->lan.type = VRMR_TYPE_INTERFACE;
    fx->lan.active = 1;
    (void)strlcpy(fx->lan.name, "lan", sizeof(fx->lan.name));
    fx->dmz.type = VRMR_TYPE_INTERFACE;
    fx->dmz.active = 1;
    (void)strlcpy(fx->dmz.name, "dmz", sizeof(fx->dmz.name));
    (void)vrmr_list_append(&fx->interfaces.list, &fx->lan);
    (void)vrmr_list_append(&fx->interfaces.list, &fx->dmz);

    for (i = 0; i < value_count && i < (int)(sizeof(fx->values) /
                                           sizeof(fx->values[0]));
            i++)
        fx->values[i] = values[i];
    fx->value_count = value_count;
    fx->pos = 0;

    fx->plugin.ask = fake_ask;
    fx->ctx.zf = &fx->plugin;
    fx->ctx.zone_backend = fx;
}

static void cleanup_ask_fixture(struct zone_ask_fixture *fx)
{
    vrmr_list_cleanup(&fx->network.ProtectList);
    vrmr_list_cleanup(&fx->network.InterfaceList);
    vrmr_list_cleanup(&fx->interfaces.list);
}

static void test_network_ask_errors(void)
{
    struct zone_ask_fixture fx;
    static const char *const clean[] = {"lan", "dmz"};
    static const char *const error_mid[] = {"lan", NULL};
    static const char *const error_first[] = {NULL};
    static const char *const rule[] = {"protect against spoofing from "
                                       "class-a"};
    static const char *const rule_error_mid[] = {
            "protect against spoofing from class-a", NULL};
    int r = 0;

    /* a clean interface list still loads both entries */
    init_ask_fixture(&fx, clean, 2);
    r = vrmr_zones_network_get_interfaces(
            &fx.ctx, &fx.network, &fx.interfaces);
    (void)tap_int_eq("interfaces: clean list returns 0", r, 0);
    (void)tap_int_eq("interfaces: clean list loads both entries",
            (long)fx.network.InterfaceList.len, 2);
    (void)tap_int_eq("interfaces: clean list counts active interfaces",
            fx.network.active_interfaces, 2);
    (void)tap_int_eq("interfaces: clean list bumps lan refcount",
            (long)fx.lan.refcnt_network, 1);
    (void)tap_int_eq("interfaces: clean list bumps dmz refcount",
            (long)fx.dmz.refcnt_network, 1);
    cleanup_ask_fixture(&fx);

    /* an ask error after one entry is an error, not a short list */
    init_ask_fixture(&fx, error_mid, 2);
    r = vrmr_zones_network_get_interfaces(
            &fx.ctx, &fx.network, &fx.interfaces);
    (void)tap_int_eq("interfaces: mid-list ask error returns -1", r, -1);
    (void)tap_int_eq("interfaces: mid-list ask error drops partial list",
            (long)fx.network.InterfaceList.len, 0);
    (void)tap_int_eq("interfaces: mid-list ask error clears active count",
            fx.network.active_interfaces, 0);
    (void)tap_int_eq("interfaces: mid-list ask error undoes refcount",
            (long)fx.lan.refcnt_network, 0);
    cleanup_ask_fixture(&fx);

    init_ask_fixture(&fx, error_first, 1);
    r = vrmr_zones_network_get_interfaces(
            &fx.ctx, &fx.network, &fx.interfaces);
    (void)tap_int_eq("interfaces: first ask error returns -1", r, -1);
    (void)tap_int_eq("interfaces: first ask error leaves list empty",
            (long)fx.network.InterfaceList.len, 0);
    cleanup_ask_fixture(&fx);

    /* protect rules behave the same way */
    init_ask_fixture(&fx, rule, 1);
    r = vrmr_zones_network_get_protectrules(&fx.ctx, &fx.network);
    (void)tap_int_eq("protectrules: clean list returns 0", r, 0);
    (void)tap_int_eq("protectrules: clean list loads one rule",
            (long)fx.network.ProtectList.len, 1);
    cleanup_ask_fixture(&fx);

    init_ask_fixture(&fx, rule_error_mid, 2);
    r = vrmr_zones_network_get_protectrules(&fx.ctx, &fx.network);
    (void)tap_int_eq("protectrules: mid-list ask error returns -1", r, -1);
    (void)tap_int_eq("protectrules: mid-list ask error drops partial list",
            (long)fx.network.ProtectList.len, 0);
    cleanup_ask_fixture(&fx);

    init_ask_fixture(&fx, error_first, 1);
    r = vrmr_zones_network_get_protectrules(&fx.ctx, &fx.network);
    (void)tap_int_eq("protectrules: first ask error returns -1", r, -1);
    (void)tap_int_eq("protectrules: first ask error leaves list empty",
            (long)fx.network.ProtectList.len, 0);
    cleanup_ask_fixture(&fx);
}

int main(void)
{
    struct membership_fixture fx;

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    init_fixture(&fx);

    test_group_remove_rollback(&fx);
    test_group_add_rollback(&fx);
    test_group_success(&fx);
    test_network_remove_rollback(&fx);
    test_network_remove_success(&fx);

    cleanup_fixture(&fx);
    test_network_ask_errors();
    vrmr_test_teardown();

    return tap_finish();
}
