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

/* Tier 1: the vuurmuur_log reload sequence must use the same checked loaders
 * as startup. A dynamic interface resolves its learned address both before and
 * after the SIGHUP/IPC style reload, and an interface whose address cannot be
 * learned stays down with no bogus 'dynamic' firewall zone. */

#include "config.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vuurmuur.h"
#include "../../vuurmuur_log/vuurmuur_log.h"

#include "sandbox.h"
#include "tap.h"
#include "vrmr_test.h"

static struct vrmr_ctx vctx;

static const char *cases_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/cases", src != NULL ? src : ".");
    return buf;
}

static int setup_case(const char *name)
{
    char root[PATH_MAX];

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), name) != 0) {
        tap_note("%s: sandbox setup failed", name);
        return (-1);
    }

    (void)memset(&vctx, 0, sizeof(vctx));
    if (vrmr_test_setup_ctx(&vctx, "vuurmuur_log") != 0) {
        tap_note("%s: context setup failed", name);
        return (-1);
    }
    if (vrmr_init_config(&vctx.conf) < VRMR_CNF_OK) {
        tap_note("%s: initial config failed", name);
        return (-1);
    }
    if (vrmr_backends_load(&vctx.conf, &vctx) < 0) {
        tap_note("%s: loading backends failed", name);
        return (-1);
    }
    return (0);
}

static void teardown_case(void)
{
    (void)vrmr_backends_unload(&vctx.conf, &vctx);
    vrmr_destroy_serviceslist(&vctx.services);
    vrmr_destroy_zonedatalist(&vctx.zones);
    vrmr_destroy_interfaceslist(&vctx.interfaces);
    vrmr_test_teardown_ctx(&vctx);
    memset(&vctx, 0, sizeof(vctx));
    vrmr_test_sandbox_teardown();
}

/* same teardown/reload shape as the SIGHUP and IPC reload path in
 * vuurmuur_log.c, around the shared loader helper */
static int reload_state(void)
{
    vrmr_destroy_serviceslist(&vctx.services);
    vrmr_destroy_zonedatalist(&vctx.zones);
    vrmr_destroy_interfaceslist(&vctx.interfaces);

    if (vrmr_backends_unload(&vctx.conf, &vctx) < 0)
        return (-1);
    if (vrmr_reload_config(&vctx.conf) < VRMR_CNF_OK)
        return (-1);
    if (vrmr_backends_load(&vctx.conf, &vctx) < 0)
        return (-1);
    return (vuurmuur_log_load_data(&vctx));
}

static int build_zone_hash(struct vrmr_hash_table *hash)
{
    if (vrmr_ins_iface_into_zonelist(
                &vctx.interfaces.list, &vctx.zones.list) < 0)
        return (-1);
    return (vrmr_init_zonedata_hashtable(vctx.zones.list.len * 3,
            &vctx.zones.list, vrmr_hash_ipaddress, vrmr_compare_ipaddress,
            hash));
}

static struct vrmr_interface *find_iface(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.interfaces.list.top; n; n = n->next) {
        struct vrmr_interface *iface = n->data;

        if (iface != NULL && strcmp(iface->name, name) == 0)
            return iface;
    }
    return NULL;
}

static struct vrmr_zone *find_zone(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.zones.list.top; n; n = n->next) {
        struct vrmr_zone *zone = n->data;

        if (zone != NULL && strcmp(zone->name, name) == 0)
            return zone;
    }
    return NULL;
}

static int zone_with_ip(const char *ipaddress)
{
    struct vrmr_list_node *n;

    for (n = vctx.zones.list.top; n; n = n->next) {
        struct vrmr_zone *zone = n->data;

        if (zone != NULL && strcmp(zone->ipv4.ipaddress, ipaddress) == 0)
            return 1;
    }
    return 0;
}

static void test_dynamic_reload(void)
{
    struct vrmr_hash_table hash;
    struct vrmr_zone *found;
    struct vrmr_interface *iface;

    if (setup_case("dynamic") != 0) {
        tap_ok(0, "dynamic: sandbox setup");
        return;
    }
    if (vuurmuur_log_load_data(&vctx) != 0) {
        tap_ok(0, "dynamic: fresh load failed");
        teardown_case();
        return;
    }

    if (build_zone_hash(&hash) != 0) {
        tap_ok(0, "dynamic: fresh zone hash failed");
        teardown_case();
        return;
    }
    found = vrmr_search_zone_in_hash_with_ipv4("203.0.113.10", &hash);
    tap_ok(found != NULL && strcmp(found->name, "firewall(lan)") == 0,
            "dynamic: fresh load resolves the learned address");
    vrmr_hash_cleanup(&hash);

    if (reload_state() != 0) {
        tap_ok(0, "dynamic: reload failed");
        teardown_case();
        return;
    }

    iface = find_iface("lan");
    tap_ok(iface != NULL && iface->up == TRUE &&
                    strcmp(iface->ipv4.ipaddress, "203.0.113.10") == 0,
            "dynamic: reload keeps the learned interface address");

    if (build_zone_hash(&hash) != 0) {
        tap_ok(0, "dynamic: reloaded zone hash failed");
        teardown_case();
        return;
    }
    found = vrmr_search_zone_in_hash_with_ipv4("203.0.113.10", &hash);
    tap_ok(found != NULL && strcmp(found->name, "firewall(lan)") == 0,
            "dynamic: reload resolves the learned address");
    tap_ok(!zone_with_ip("dynamic"),
            "dynamic: reload has no zone with the literal dynamic address");
    vrmr_hash_cleanup(&hash);

    teardown_case();
}

static void test_dyndown_reload(void)
{
    struct vrmr_hash_table hash;
    struct vrmr_interface *iface;

    if (setup_case("dyndown") != 0) {
        tap_ok(0, "dyndown: sandbox setup");
        return;
    }
    if (vuurmuur_log_load_data(&vctx) != 0) {
        tap_ok(0, "dyndown: fresh load failed");
        teardown_case();
        return;
    }

    if (build_zone_hash(&hash) != 0) {
        tap_ok(0, "dyndown: fresh zone hash failed");
        teardown_case();
        return;
    }
    iface = find_iface("lan");
    tap_ok(iface != NULL && iface->up == FALSE &&
                    iface->ipv4.ipaddress[0] == '\0',
            "dyndown: fresh load marks the interface down without an address");
    tap_ok(find_zone("firewall(lan)") == NULL,
            "dyndown: fresh load adds no firewall zone");
    vrmr_hash_cleanup(&hash);

    if (reload_state() != 0) {
        tap_ok(0, "dyndown: reload failed");
        teardown_case();
        return;
    }

    iface = find_iface("lan");
    tap_ok(iface != NULL && iface->up == FALSE &&
                    iface->ipv4.ipaddress[0] == '\0',
            "dyndown: reload keeps the interface down without an address");
    tap_ok(find_zone("firewall(lan)") == NULL,
            "dyndown: reload adds no bogus firewall zone");

    teardown_case();
}

int main(void)
{
    test_dynamic_reload();
    test_dyndown_reload();

    return tap_finish();
}
