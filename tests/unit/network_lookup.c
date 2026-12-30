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

/* Tier 0: vrmr_get_network_for_ipv4() includes the network base address and
 * both endpoints of /31 and /32 networks, while still preferring the smallest
 * matching network. */

#include "config.h"
#include "vuurmuur.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static void add_network(struct vrmr_list *zl, struct vrmr_zone *zone,
        const char *name, const char *network, const char *netmask)
{
    (void)memset(zone, 0, sizeof(*zone));
    zone->type = VRMR_TYPE_NETWORK;
    (void)strlcpy(zone->name, name, sizeof(zone->name));
    (void)strlcpy(zone->ipv4.network, network, sizeof(zone->ipv4.network));
    (void)strlcpy(zone->ipv4.netmask, netmask, sizeof(zone->ipv4.netmask));
    (void)vrmr_list_append(zl, zone);
}

static void expect_lookup(struct vrmr_list *zl, const char *ip,
        const char *want, const char *what)
{
    char *got = vrmr_get_network_for_ipv4(ip, zl);
    char desc[160] = "";

    (void)snprintf(desc, sizeof(desc), "%s: %s -> %s", what, ip,
            want != NULL ? want : "NULL");
    if (want == NULL)
        (void)tap_is_null(desc, got);
    else
        (void)tap_str_eq(desc, got != NULL ? got : "", want);
    free(got);
}

static void test_network_boundaries(void)
{
    struct vrmr_list zl;
    struct vrmr_zone lan16, ptp31, single32, wide;

    vrmr_list_setup(&zl, NULL);
    add_network(&zl, &lan16, "lan16", "192.168.0.0", "255.255.0.0");
    add_network(&zl, &ptp31, "ptp31", "10.10.10.0", "255.255.255.254");
    add_network(&zl, &single32, "single32", "10.20.30.40", "255.255.255.255");
    add_network(&zl, &wide, "wide", "10.0.0.0", "255.0.0.0");

    expect_lookup(&zl, "192.168.0.0", "lan16", "base address of a /16");
    expect_lookup(&zl, "192.168.0.1", "lan16", "host in a /16");
    expect_lookup(&zl, "192.168.255.255", "lan16", "broadcast of a /16");

    expect_lookup(&zl, "10.10.10.0", "ptp31", "/31 base address");
    expect_lookup(&zl, "10.10.10.1", "ptp31", "/31 other endpoint");
    expect_lookup(&zl, "10.20.30.40", "single32", "/32 sole address");

    /* the /31 and /32 are more specific than 10.0.0.0/8 */
    expect_lookup(&zl, "10.10.10.1", "ptp31", "overlap prefers /31");
    expect_lookup(&zl, "10.20.30.40", "single32", "overlap prefers /32");
    expect_lookup(&zl, "203.0.113.5", NULL, "address outside all networks");

    (void)vrmr_list_cleanup(&zl);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_network_boundaries();

    vrmr_test_teardown();
    return tap_finish();
}
