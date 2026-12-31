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

/* VIA= network resolution: effective interfaces are direct interfaces plus
 * transitive VIA interfaces in deterministic order, deduplicated, with
 * missing targets, non-network targets, self-references and cycles skipped. */

#include "config.h"
#include "vuurmuur.h"
#include "textdir/textdir_plugin.h"

#include <limits.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

struct via_fixture {
    struct vrmr_zones zones;
    struct vrmr_interface lan, dmz, wan;
    struct vrmr_zone home, modem, world, relay, loop, inactive, host;
};

static void init_zone(struct vrmr_zone *zone, const char *name, int type)
{
    (void)memset(zone, 0, sizeof(*zone));
    zone->type = type;
    zone->active = TRUE;
    (void)strlcpy(zone->name, name, sizeof(zone->name));
    vrmr_list_setup(&zone->GroupList, NULL);
    vrmr_list_setup(&zone->InterfaceList, NULL);
    vrmr_list_setup(&zone->ViaList, free);
    vrmr_list_setup(&zone->EffectiveInterfaceList, NULL);
    vrmr_list_setup(&zone->ProtectList, free);
}

static void add_iface(struct vrmr_zone *zone, struct vrmr_interface *iface)
{
    (void)vrmr_list_append(&zone->InterfaceList, iface);
    iface->refcnt_network++;
}

static void add_via(struct vrmr_zone *zone, const char *target)
{
    char *copy = strdup(target);

    if (copy != NULL)
        (void)vrmr_list_append(&zone->ViaList, copy);
}

static void init_fixture(struct via_fixture *fx)
{
    (void)memset(fx, 0, sizeof(*fx));
    vrmr_list_setup(&fx->zones.list, NULL);

    (void)memset(&fx->lan, 0, sizeof(fx->lan));
    (void)strlcpy(fx->lan.name, "lan", sizeof(fx->lan.name));
    fx->lan.active = TRUE;
    (void)memset(&fx->dmz, 0, sizeof(fx->dmz));
    (void)strlcpy(fx->dmz.name, "dmz", sizeof(fx->dmz.name));
    fx->dmz.active = TRUE;
    (void)memset(&fx->wan, 0, sizeof(fx->wan));
    (void)strlcpy(fx->wan.name, "wan", sizeof(fx->wan.name));
    fx->wan.active = TRUE;

    init_zone(&fx->home, "home.lan", VRMR_TYPE_NETWORK);
    init_zone(&fx->modem, "modem.inet", VRMR_TYPE_NETWORK);
    init_zone(&fx->world, "world.inet", VRMR_TYPE_NETWORK);
    init_zone(&fx->relay, "relay.inet", VRMR_TYPE_NETWORK);
    init_zone(&fx->loop, "loop.inet", VRMR_TYPE_NETWORK);
    init_zone(&fx->inactive, "down.inet", VRMR_TYPE_NETWORK);
    fx->inactive.active = FALSE;
    init_zone(&fx->host, "pc1.home.lan", VRMR_TYPE_HOST);
    fx->host.network_parent = &fx->home;

    add_iface(&fx->home, &fx->lan);
    add_iface(&fx->modem, &fx->wan);
    add_iface(&fx->relay, &fx->dmz);
    add_iface(&fx->inactive, &fx->dmz);

    /* world -> modem (direct wan) and relay -> world (transitive) */
    add_via(&fx->world, "modem.inet");
    add_via(&fx->relay, "world.inet");
    /* duplicates, missing target, non-network target, inactive target */
    add_iface(&fx->world, &fx->dmz);
    add_via(&fx->world, "modem.inet");
    add_via(&fx->world, "missing.inet");
    add_via(&fx->world, "pc1.home.lan");
    add_via(&fx->world, "down.inet");
    /* self-reference and two-node cycle */
    add_via(&fx->loop, "loop.inet");
    add_via(&fx->loop, "world.inet");
    add_via(&fx->world, "loop.inet");

    (void)vrmr_list_append(&fx->zones.list, &fx->home);
    (void)vrmr_list_append(&fx->zones.list, &fx->modem);
    (void)vrmr_list_append(&fx->zones.list, &fx->world);
    (void)vrmr_list_append(&fx->zones.list, &fx->relay);
    (void)vrmr_list_append(&fx->zones.list, &fx->loop);
    (void)vrmr_list_append(&fx->zones.list, &fx->inactive);
    (void)vrmr_list_append(&fx->zones.list, &fx->host);
}

static void cleanup_fixture(struct via_fixture *fx)
{
    struct vrmr_list_node *node = NULL;

    for (node = fx->zones.list.top; node; node = node->next) {
        struct vrmr_zone *zone = node->data;

        vrmr_list_cleanup(&zone->InterfaceList);
        vrmr_list_cleanup(&zone->ViaList);
        vrmr_list_cleanup(&zone->EffectiveInterfaceList);
        vrmr_list_cleanup(&zone->ProtectList);
    }
    vrmr_list_cleanup(&fx->zones.list);
}

static bool list_has(const struct vrmr_list *list, const void *data)
{
    for (const struct vrmr_list_node *node = list->top; node;
            node = node->next) {
        if (node->data == data)
            return (true);
    }
    return (false);
}

static void test_resolution(struct via_fixture *fx)
{
    struct vrmr_list *eff = NULL;
    const struct vrmr_list_node *first = NULL, *second = NULL;

    (void)tap_int_eq("resolve_via returns 0", vrmr_zones_resolve_via(&fx->zones), 0);

    /* direct interfaces first, then VIA interfaces, no duplicates */
    eff = vrmr_zones_effective_interface_list(&fx->world);
    (void)tap_int_eq("world effective interface count", (long)eff->len, 2);
    first = eff->top;
    second = first != NULL ? first->next : NULL;
    (void)tap_ok(first != NULL &&
            first->data == &fx->dmz, "world direct interface first");
    (void)tap_ok(second != NULL &&
            second->data == &fx->wan, "world VIA interface second");

    /* transitive resolution through world -> modem */
    eff = vrmr_zones_effective_interface_list(&fx->relay);
    (void)tap_int_eq("relay effective interface count", (long)eff->len, 2);
    (void)tap_ok(list_has(eff, &fx->dmz), "relay keeps direct interface");
    (void)tap_ok(list_has(eff, &fx->wan), "relay inherits VIA interface");

    /* no refcount changes on interfaces reached via VIA */
    (void)tap_int_eq("wan refcnt unchanged", (long)fx->wan.refcnt_network, 1);
    (void)tap_int_eq("dmz refcnt unchanged", (long)fx->dmz.refcnt_network, 3);

    /* host uses parent network effective interfaces */
    eff = vrmr_zones_effective_interface_list(&fx->host);
    (void)tap_int_eq("host uses parent network interfaces", (long)eff->len, 1);
    (void)tap_ok(list_has(eff, &fx->lan), "host sees lan");

    /* self-reference and cycles terminate without adding new interfaces */
    eff = vrmr_zones_effective_interface_list(&fx->loop);
    (void)tap_int_eq("loop effective interface count", (long)eff->len, 2);
    (void)tap_ok(list_has(eff, &fx->wan), "loop sees wan via world");
    (void)tap_ok(list_has(eff, &fx->dmz), "loop sees dmz via world");

    /* re-resolution is idempotent */
    (void)tap_int_eq("re-resolve returns 0",
            vrmr_zones_resolve_via(&fx->zones), 0);
    eff = vrmr_zones_effective_interface_list(&fx->world);
    (void)tap_int_eq("re-resolve keeps effective count", (long)eff->len, 2);

    /* inactive VIA target contributes nothing */
    eff = vrmr_zones_effective_interface_list(&fx->inactive);
    (void)tap_int_eq("inactive network still sees direct interface",
            (long)eff->len, 1);
}

/* Fault injection for VIA backend writes: the whole list is serialized into
 * a single overwrite tell(), so a failure cannot leave a partial list on
 * disk while memory still holds the old list. */
struct atomic_save_backend {
    char disk[512];
    int calls;
    int fail;
};

static int atomic_tell(void *backend, const char *name, const char *question,
        const char *answer, int overwrite, enum vrmr_objecttypes type)
{
    struct atomic_save_backend *b = backend;

    (void)name;
    (void)type;
    if (strcmp(question, "VIA") != 0 || overwrite != 1)
        return (-1);
    b->calls++;
    if (b->fail)
        return (-1);
    (void)strlcpy(b->disk, answer, sizeof(b->disk));
    return (0);
}

static void test_atomic_save(void)
{
    struct atomic_save_backend backend;
    struct vrmr_plugin_data plugin;
    struct vrmr_ctx vctx;
    struct vrmr_zone net;
    struct vrmr_list_node *node = NULL;
    char *copy = NULL;

    memset(&backend, 0, sizeof(backend));
    memset(&plugin, 0, sizeof(plugin));
    memset(&vctx, 0, sizeof(vctx));
    plugin.tell = atomic_tell;
    vctx.zf = &plugin;
    vctx.zone_backend = &backend;

    init_zone(&net, "world.mm", VRMR_TYPE_NETWORK);
    (void)vrmr_list_append(&net.ViaList, strdup("home.mm"));
    (void)vrmr_list_append(&net.ViaList, strdup("modem.mm"));
    (void)vrmr_list_append(&net.ViaList, strdup("relay.mm"));

    (void)tap_int_eq("atomic save of 3 VIA entries succeeds",
            vrmr_zones_network_save_via(&vctx, &net), 0);
    (void)tap_int_eq("atomic save uses a single backend call", backend.calls,
            1);
    (void)tap_str_eq("all 3 VIA values written atomically", backend.disk,
            "home.mm,modem.mm,relay.mm");

    /* delete relay.mm, but inject a failure on the single backend write */
    node = net.ViaList.bot;
    copy = node->data;
    node->data = NULL;
    (void)vrmr_list_remove_bot(&net.ViaList);
    free(copy);
    backend.fail = 1;
    (void)tap_int_eq("failed atomic save returns error",
            vrmr_zones_network_save_via(&vctx, &net), -1);
    (void)tap_int_eq("failed atomic save uses one backend call",
            backend.calls, 2);
    (void)tap_str_eq("failed atomic save leaves on-disk list intact",
            backend.disk, "home.mm,modem.mm,relay.mm");

    /* retry without the injected failure */
    backend.fail = 0;
    (void)tap_int_eq("retry atomic save succeeds",
            vrmr_zones_network_save_via(&vctx, &net), 0);
    (void)tap_int_eq("retry uses one backend call", backend.calls, 3);
    (void)tap_str_eq("retry writes exactly the retained VIA values",
            backend.disk, "home.mm,modem.mm");

    /* empty list writes one empty placeholder atomically */
    while (net.ViaList.top != NULL)
        (void)vrmr_list_remove_bot(&net.ViaList);
    (void)tap_int_eq("atomic save of empty VIA list succeeds",
            vrmr_zones_network_save_via(&vctx, &net), 0);
    (void)tap_int_eq("empty VIA save uses one backend call", backend.calls,
            4);
    (void)tap_str_eq("empty VIA placeholder written", backend.disk, "");
    vrmr_list_cleanup(&net.ViaList);
}

/* Real textdir backend: saving a multi-value VIA list into a network file
 * with no existing VIA key must write every value in one atomic line, and
 * get_via() must parse them back (including legacy multi-line files). */
static void test_textdir_save_no_existing_key(void)
{
    const char *tmpdir = getenv("TMPDIR");
    char root[PATH_MAX] = "", zones_dir[PATH_MAX] = "",
         zone_dir[PATH_MAX] = "", net_dir[PATH_MAX] = "",
         world_dir[PATH_MAX] = "", path[PATH_MAX] = "",
         answer[128] = "";
    struct textdir_backend tb;
    struct vrmr_plugin_data plugin;
    struct vrmr_ctx vctx;
    struct vrmr_zone net;
    regex_t zone_reg;
    const char *expected[] = {"home.mm", "modem.mm", "relay.mm"};
    struct vrmr_list_node *node = NULL;
    int r = 0, i = 0;

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";
    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-viatextdir-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL) {
        (void)tap_ok(0, "textdir: temporary directory created");
        return;
    }
    if (snprintf(zones_dir, sizeof(zones_dir), "%s/zones", root) >=
                    (int)sizeof(zones_dir) ||
            mkdir(zones_dir, 0700) < 0 ||
            snprintf(zone_dir, sizeof(zone_dir), "%s/mm", zones_dir) >=
                    (int)sizeof(zone_dir) ||
            mkdir(zone_dir, 0700) < 0 ||
            snprintf(net_dir, sizeof(net_dir), "%s/networks", zone_dir) >=
                    (int)sizeof(net_dir) ||
            mkdir(net_dir, 0700) < 0 ||
            snprintf(world_dir, sizeof(world_dir), "%s/world", net_dir) >=
                    (int)sizeof(world_dir) ||
            mkdir(world_dir, 0700) < 0 ||
            snprintf(path, sizeof(path), "%s/network.config", world_dir) >=
                    (int)sizeof(path)) {
        (void)tap_ok(0, "textdir: network directories created");
        (void)rmdir(world_dir);
        (void)rmdir(net_dir);
        (void)rmdir(zone_dir);
        (void)rmdir(zones_dir);
        (void)rmdir(root);
        return;
    }
    FILE *fp = fopen(path, "w");

    if (fp == NULL || fputs("COMMENT=\"no VIA key yet\"\n", fp) == EOF) {
        (void)tap_ok(0, "textdir: initial object file written");
        if (fp != NULL)
            (void)fclose(fp);
        (void)unlink(path);
        (void)rmdir(world_dir);
        (void)rmdir(net_dir);
        (void)rmdir(zone_dir);
        (void)rmdir(zones_dir);
        (void)rmdir(root);
        return;
    }
    (void)fclose(fp);

    vrmr_set_trusted_owner(geteuid(), getegid());
    if (regcomp(&zone_reg, VRMR_ZONE_REGEX, REG_EXTENDED) != 0) {
        (void)tap_ok(0, "textdir: zone name regex compiled");
        (void)unlink(path);
        (void)rmdir(world_dir);
        (void)rmdir(net_dir);
        (void)rmdir(zone_dir);
        (void)rmdir(zones_dir);
        (void)rmdir(root);
        return;
    }
    memset(&tb, 0, sizeof(tb));
    tb.backend_open = true;
    tb.cfg = &vrmr_test_ctx.conf;
    tb.zonename_reg = &zone_reg;
    (void)strlcpy(tb.textdirlocation, root, sizeof(tb.textdirlocation));
    memset(&plugin, 0, sizeof(plugin));
    memset(&vctx, 0, sizeof(vctx));
    plugin.tell = tell_textdir;
    plugin.ask = ask_textdir;
    vctx.zf = &plugin;
    vctx.zone_backend = &tb;

    init_zone(&net, "world.mm", VRMR_TYPE_NETWORK);
    for (i = 0; i < 3; i++)
        (void)vrmr_list_append(&net.ViaList, strdup(expected[i]));

    (void)tap_int_eq("textdir: atomic multi-value save succeeds",
            vrmr_zones_network_save_via(&vctx, &net), 0);
    r = ask_textdir(&tb, "world.mm", "VIA", answer, sizeof(answer),
            VRMR_TYPE_NETWORK, 1);
    (void)tap_int_eq("textdir: VIA is a single line", r, 1);
    (void)tap_str_eq("textdir: saved comma-separated VIA value", answer,
            "home.mm,modem.mm,relay.mm");
    r = ask_textdir(&tb, "world.mm", "VIA", answer, sizeof(answer),
            VRMR_TYPE_NETWORK, 1);
    (void)tap_int_eq("textdir: no extra VIA lines", r, 0);

    while (net.ViaList.top != NULL)
        (void)vrmr_list_remove_bot(&net.ViaList);
    (void)tap_int_eq("textdir: get_via parses serialized values",
            vrmr_zones_network_get_via(&vctx, &net), 0);
    (void)tap_int_eq("textdir: three VIA entries read back",
            (int)net.ViaList.len, 3);
    i = 0;
    for (node = net.ViaList.top; node; node = node->next, i++)
        (void)tap_str_eq("textdir: VIA value matches", node->data,
                expected[i]);

    /* Round-trip with a joined value >99 bytes (reader buffer regression). */
    while (net.ViaList.top != NULL)
        (void)vrmr_list_remove_bot(&net.ViaList);
    const char *long_names[3] = {
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.zoneone",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.zonetwo",
        "cccccccccccccccccccccccccccccccccccccccc.zonethree"};
    for (i = 0; i < 3; i++)
        (void)vrmr_list_append(&net.ViaList, strdup(long_names[i]));
    (void)tap_int_eq("textdir: save joined VIA list over 99 bytes",
            vrmr_zones_network_save_via(&vctx, &net), 0);
    while (net.ViaList.top != NULL)
        (void)vrmr_list_remove_bot(&net.ViaList);
    (void)tap_int_eq("textdir: read back joined VIA list over 99 bytes",
            vrmr_zones_network_get_via(&vctx, &net), 0);
    (void)tap_int_eq("textdir: long joined VIA list has 3 entries",
            (int)net.ViaList.len, 3);
    i = 0;
    for (node = net.ViaList.top; node; node = node->next, i++)
        (void)tap_str_eq("textdir: long VIA value matches", node->data,
                long_names[i]);

    /* empty list writes a single empty placeholder */
    while (net.ViaList.top != NULL)
        (void)vrmr_list_remove_bot(&net.ViaList);
    (void)tap_int_eq("textdir: atomic empty-list write succeeds",
            vrmr_zones_network_save_via(&vctx, &net), 0);
    r = ask_textdir(&tb, "world.mm", "VIA", answer, sizeof(answer),
            VRMR_TYPE_NETWORK, 1);
    (void)tap_int_eq("textdir: empty placeholder returns no values", r, 0);

    vrmr_list_cleanup(&net.ViaList);
    regfree(&zone_reg);
    (void)unlink(path);
    (void)rmdir(world_dir);
    (void)rmdir(net_dir);
    (void)rmdir(zone_dir);
    (void)rmdir(root);
}

int main(void)
{
    struct via_fixture fx;

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    init_fixture(&fx);
    test_resolution(&fx);
    test_atomic_save();
    test_textdir_save_no_existing_key();
    cleanup_fixture(&fx);
    vrmr_test_teardown();

    return (tap_finish());
}
