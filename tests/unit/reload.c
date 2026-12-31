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

/* Tier 1: reload semantics over the sandbox corpus. Covers:
 *  - deleted backend objects become inactive/removed and stop emitting rules;
 *  - objects that fail validation on reload are deactivated even when their
 *    own fields did not change;
 *  - network protect-rule service changes are detected;
 *  - a failed backend reload restores the previous backends instead of
 *    leaving NULL pointers that crash the next reload/shutdown;
 *  - an empty/invalid rules list is refused unless --force-start was given.
 */

#include "config.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sem.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "vuurmuur.h"
#include "main.h"

#include "sandbox.h"
#include "tap.h"
#include "vrmr_test.h"

static struct vrmr_ctx vctx;
static struct vrmr_shm_table dummy_shm;
static char render_buf[768 * 1024];

static void t_ok(int cond, const char *fmt, ...) ATTR_FMT_PRINTF(2, 3);
static void t_ok(int cond, const char *fmt, ...)
{
    char msg[512] = "";
    va_list ap;

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    tap_ok(cond, msg);
}

static const char *cases_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/cases", src != NULL ? src : ".");
    return buf;
}

static void sb_path(char *dst, size_t size, const char *rel)
{
    const char *root = getenv("VUURMUUR_SYSCONFDIR");

    (void)snprintf(dst, size, "%s/%s", root != NULL ? root : "", rel);
}

static void mkdir_parents(const char *file)
{
    char dir[PATH_MAX];
    char *p;

    (void)strlcpy(dir, file, sizeof(dir));
    for (p = dir + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
            /* reported by the following open */
        }
        *p = '/';
    }
}

static void write_rel(const char *rel, const char *content)
{
    char path[PATH_MAX];
    FILE *fp;

    sb_path(path, sizeof(path), rel);
    mkdir_parents(path);
    fp = fopen(path, "w");
    if (fp == NULL) {
        (void)fprintf(stderr, "Bail out! cannot write %s: %s\n", path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
    (void)fputs(content, fp);
    (void)fclose(fp);
    if (chmod(path, 0600) != 0)
        (void)fprintf(stderr, "# chmod %s: %s\n", path, strerror(errno));
}

static void append_rel(const char *rel, const char *extra)
{
    char path[PATH_MAX];
    FILE *fp;

    sb_path(path, sizeof(path), rel);
    fp = fopen(path, "a");
    if (fp == NULL) {
        (void)fprintf(stderr, "Bail out! cannot append %s: %s\n", path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
    (void)fputs(extra, fp);
    (void)fclose(fp);
}

static void replace_rel(const char *rel, const char *old, const char *new_str)
{
    char path[PATH_MAX];
    char *buf;
    size_t len = 0;
    struct stat st;
    FILE *fp;
    char *at;

    sb_path(path, sizeof(path), rel);
    if ((fp = fopen(path, "r")) == NULL || fstat(fileno(fp), &st) != 0) {
        (void)fprintf(stderr, "Bail out! cannot read %s\n", path);
        exit(EXIT_FAILURE);
    }
    if ((buf = malloc((size_t)st.st_size + 1)) == NULL) {
        (void)fclose(fp);
        exit(EXIT_FAILURE);
    }
    len = fread(buf, 1, (size_t)st.st_size, fp);
    buf[len] = '\0';
    (void)fclose(fp);

    at = strstr(buf, old);
    if (at == NULL) {
        free(buf);
        (void)fprintf(stderr, "Bail out! '%s' not in %s\n", old, path);
        exit(EXIT_FAILURE);
    }

    if ((fp = fopen(path, "w")) == NULL) {
        free(buf);
        exit(EXIT_FAILURE);
    }
    (void)fwrite(buf, 1, (size_t)(at - buf), fp);
    (void)fputs(new_str, fp);
    (void)fputs(at + strlen(old), fp);
    (void)fclose(fp);
    (void)chmod(path, 0600);
    free(buf);
}

static void rm_rf(const char *path)
{
    struct stat st;

    if (lstat(path, &st) != 0)
        return;

    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *de;

        if (d != NULL) {
            while ((de = readdir(d)) != NULL) {
                char child[PATH_MAX];

                if (strcmp(de->d_name, ".") == 0 ||
                        strcmp(de->d_name, "..") == 0)
                    continue;
                if (snprintf(child, sizeof(child), "%s/%s", path,
                            de->d_name) < (int)sizeof(child))
                    rm_rf(child);
            }
            (void)closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void rm_rel(const char *rel)
{
    char path[PATH_MAX];

    sb_path(path, sizeof(path), rel);
    rm_rf(path);
}

static void chmod_rel(const char *rel, mode_t mode)
{
    char path[PATH_MAX];

    sb_path(path, sizeof(path), rel);
    if (chmod(path, mode) != 0)
        (void)fprintf(stderr, "# chmod %s: %s\n", path, strerror(errno));
}

static int load_context(void)
{
    memset(&vctx, 0, sizeof(vctx));

    if (vrmr_test_setup_ctx(&vctx, "vuurmuur") != 0) {
        t_ok(0, "context setup failed");
        return -1;
    }
    memset(&cmdline, 0, sizeof(cmdline));
    cmdline.vrmr_check_iptcaps_set = TRUE;
    cmdline.vrmr_check_iptcaps = FALSE;

    if (vrmr_init_config(&vctx.conf) < VRMR_CNF_OK) {
        t_ok(0, "initial config failed");
        return -1;
    }
    (void)strlcpy(version_string, VUURMUUR_VERSION, sizeof(version_string));
    cmdline_override_config(&vctx.conf);

    if (vrmr_backends_load(&vctx.conf, &vctx) < 0) {
        t_ok(0, "loading backends failed");
        return -1;
    }
    if (vrmr_services_load(&vctx, &vctx.services, &vctx.reg) < 0 ||
            vrmr_interfaces_load(&vctx, &vctx.interfaces) < 0 ||
            vrmr_zones_load(&vctx, &vctx.zones, &vctx.interfaces, &vctx.reg) <
                    0) {
        t_ok(0, "loading objects failed");
        return -1;
    }
    if (vrmr_blocklist_init_list(&vctx, &vctx.conf, &vctx.zones,
                &vctx.blocklist, /*load_ips*/ TRUE, /*no_refcnt*/ FALSE) < 0) {
        t_ok(0, "loading blocklist failed");
        return -1;
    }
    if (vrmr_rules_init_list(&vctx, &vctx.conf, &vctx.rules, &vctx.reg) < 0) {
        t_ok(0, "loading rules failed");
        return -1;
    }
    if (analyze_all_rules(&vctx, &vctx.rules) != 0) {
        t_ok(0, "analyzing rules failed");
        return -1;
    }
    if (load_ruleset(&vctx) < 0) {
        t_ok(0, "initial ruleset load failed");
        return -1;
    }

    memset(&dummy_shm, 0, sizeof(dummy_shm));
    shm_table = &dummy_shm;
    sem_id = -1;

    vrmr_test_effects_reset();
    return 0;
}

static void unload_context(void)
{
    (void)vrmr_backends_unload(&vctx.conf, &vctx);
    (void)vrmr_rules_cleanup_list(&vctx.rules);
    vrmr_destroy_zonedatalist(&vctx.zones);
    vrmr_destroy_interfaceslist(&vctx.interfaces);
    vrmr_destroy_serviceslist(&vctx.services);
    (void)vrmr_list_cleanup(&vctx.blocklist.list);
    vrmr_test_teardown_ctx(&vctx);
    memset(&vctx, 0, sizeof(vctx));
    shm_table = NULL;
    sem_id = -1;
}

static int render_has(const char *needle)
{
    int len = vrmr_test_render(render_buf, sizeof(render_buf));

    return len > 0 && strstr(render_buf, needle) != NULL;
}

static struct vrmr_service *find_service(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.services.list.top; n; n = n->next) {
        struct vrmr_service *s = n->data;

        if (s != NULL && strcmp(s->name, name) == 0)
            return s;
    }
    return NULL;
}

static struct vrmr_zone *find_zone(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.zones.list.top; n; n = n->next) {
        struct vrmr_zone *z = n->data;

        if (z != NULL && strcmp(z->name, name) == 0)
            return z;
    }
    return NULL;
}

static struct vrmr_interface *find_iface(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.interfaces.list.top; n; n = n->next) {
        struct vrmr_interface *i = n->data;

        if (i != NULL && strcmp(i->name, name) == 0)
            return i;
    }
    return NULL;
}

static void begin_case(const char *name, const char *case_name)
{
    char root[PATH_MAX];

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), case_name) !=
            0) {
        t_ok(0, "%s: sandbox setup failed", name);
        exit(EXIT_FAILURE);
    }
}

static void begin(const char *name)
{
    begin_case(name, "simple");
}

static void test_deleted_objects(void)
{
    struct vrmr_service *svc;
    struct vrmr_zone *zone;
    struct vrmr_interface *iface;
    int rc;

    /* deleted service stops generating rules */
    begin("deleted service");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/services/http");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "deleted service: reload succeeds (%d)", rc);
    t_ok(!render_has("--dport 80"),
            "deleted service: its rule is no longer emitted");
    svc = find_service("http");
    t_ok(svc != NULL && svc->status == VRMR_ST_REMOVED && svc->active == FALSE,
            "deleted service: marked removed and inactive");
    unload_context();
    vrmr_test_sandbox_teardown();

    /* deleted zone/network stops generating rules */
    begin("deleted zone");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/zones/dmz");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "deleted zone: reload succeeds (%d)", rc);
    t_ok(!render_has("--dport 80"), "deleted zone: its rule is not emitted");
    zone = find_zone("dmz");
    t_ok(zone != NULL && zone->status == VRMR_ST_REMOVED &&
                    zone->active == FALSE,
            "deleted zone: marked removed and inactive");
    unload_context();
    vrmr_test_sandbox_teardown();

    /* deleted interface deactivates the network and stops rule generation */
    begin("deleted interface");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/interfaces/lan.conf");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "deleted interface: reload succeeds (%d)", rc);
    t_ok(!render_has("--dport 80"),
            "deleted interface: its rule is not emitted");
    iface = find_iface("lan");
    t_ok(iface != NULL && iface->status == VRMR_ST_REMOVED &&
                    iface->active == FALSE,
            "deleted interface: marked removed and inactive");
    zone = find_zone("home.lan");
    t_ok(zone != NULL && zone->active == FALSE,
            "deleted interface: attached network is inactive");
    unload_context();
    vrmr_test_sandbox_teardown();
}

static void write_host_fixture(void)
{
    write_rel("state/zones/lan/networks/home/hosts/web.host",
            "ACTIVE=\"Yes\"\n"
            "IPADDRESS=\"10.0.0.10\"\n"
            "MACADDRESS=\"\"\n"
            "COMMENT=\"web\"\n");
}

static void test_validation_deactivation(void)
{
    struct vrmr_zone *host;
    struct vrmr_zone *zone;
    int rc;

    /* parent network address change: unchanged host no longer belongs */
    begin("network change");
    write_host_fixture();
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->active == TRUE,
            "network change: host starts active");
    replace_rel("state/zones/lan/networks/home/network.config",
            "NETWORK=\"10.0.0.0\"", "NETWORK=\"10.0.1.0\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "network change: reload succeeds (%d)", rc);
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->active == FALSE,
            "network change: unchanged host is deactivated");
    t_ok(!render_has("10.0.0.10"),
            "network change: stale host rules are not generated");
    unload_context();
    vrmr_test_sandbox_teardown();

    /* deactivating the zone deactivates network, hosts and groups */
    begin("zone inactive");
    write_host_fixture();
    write_rel("state/zones/lan/networks/home/groups/servers.group",
            "ACTIVE=\"Yes\"\n"
            "MEMBER=\"web\"\n"
            "COMMENT=\"servers\"\n");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    t_ok(find_zone("servers.home.lan") != NULL &&
                    find_zone("servers.home.lan")->active == TRUE,
            "zone inactive: group starts active");
    replace_rel(
            "state/zones/lan/zone.config", "ACTIVE=\"Yes\"", "ACTIVE=\"No\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "zone inactive: reload succeeds (%d)", rc);
    zone = find_zone("home.lan");
    t_ok(zone != NULL && zone->active == FALSE,
            "zone inactive: network is deactivated");
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->active == FALSE,
            "zone inactive: unchanged host is deactivated");
    zone = find_zone("servers.home.lan");
    t_ok(zone != NULL && zone->active == FALSE,
            "zone inactive: unchanged group is deactivated");
    t_ok(!render_has("--dport 80"),
            "zone inactive: no rules generated from the inactive zone");
    unload_context();
    vrmr_test_sandbox_teardown();
}

static void test_service_broadcast_change(void)
{
    struct vrmr_service *http;
    int rc;

    begin("service broadcast change");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    http = find_service("http");
    t_ok(http != NULL && http->broadcast == FALSE,
            "service broadcast: starts with broadcast disabled");
    t_ok(!render_has("10.1.0.255"),
            "service broadcast: no broadcast rules at load");

    replace_rel("state/services/http", "BROADCAST=\"\"",
            "BROADCAST=\"Yes\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "service broadcast: enable reload succeeds (%d)", rc);
    http = find_service("http");
    t_ok(http != NULL && http->broadcast == TRUE &&
                    http->status == VRMR_ST_CHANGED,
            "service broadcast: enable is detected and stored");
    t_ok(render_has("10.1.0.255"),
            "service broadcast: broadcast rules are emitted after enable");

    replace_rel("state/services/http", "BROADCAST=\"Yes\"",
            "BROADCAST=\"\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "service broadcast: disable reload succeeds (%d)", rc);
    http = find_service("http");
    t_ok(http != NULL && http->broadcast == FALSE &&
                    http->status == VRMR_ST_CHANGED,
            "service broadcast: disable is detected and stored");
    t_ok(!render_has("10.1.0.255"),
            "service broadcast: broadcast rules are removed after disable");

    unload_context();
    vrmr_test_sandbox_teardown();
}

static void test_interface_shape_change(void)
{
    struct vrmr_interface *lan;
    int rc;

    begin("interface shape change");
    append_rel("state/interfaces/lan.conf",
            "SHAPE=\"Yes\"\n"
            "BW_IN=\"80000\"\n"
            "BW_IN_UNIT=\"kbit\"\n"
            "BW_OUT=\"40000\"\n"
            "BW_OUT_UNIT=\"kbit\"\n"
            "TCPMSS=\"Yes\"\n");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    lan = find_iface("lan");
    t_ok(lan != NULL && lan->shape == TRUE && lan->bw_in == 80000 &&
                    lan->bw_out == 40000 &&
                    strcmp(lan->bw_in_unit, "kbit") == 0 &&
                    strcmp(lan->bw_out_unit, "kbit") == 0 &&
                    lan->tcpmss_clamp == TRUE,
            "interface shape: initial shaping and tcpmss read");

    replace_rel("state/interfaces/lan.conf", "SHAPE=\"Yes\"",
            "SHAPE=\"No\"");
    replace_rel("state/interfaces/lan.conf", "BW_IN=\"80000\"",
            "BW_IN=\"90000\"");
    replace_rel("state/interfaces/lan.conf", "BW_IN_UNIT=\"kbit\"",
            "BW_IN_UNIT=\"mbit\"");
    replace_rel("state/interfaces/lan.conf", "BW_OUT=\"40000\"",
            "BW_OUT=\"60000\"");
    replace_rel("state/interfaces/lan.conf", "BW_OUT_UNIT=\"kbit\"",
            "BW_OUT_UNIT=\"mbit\"");
    replace_rel("state/interfaces/lan.conf", "TCPMSS=\"Yes\"",
            "TCPMSS=\"No\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "interface shape: reload succeeds (%d)", rc);
    lan = find_iface("lan");
    t_ok(lan != NULL && lan->status == VRMR_ST_CHANGED,
            "interface shape: interface is marked changed");
    t_ok(lan != NULL && lan->shape == FALSE && lan->bw_in == 90000 &&
                    lan->bw_out == 60000 &&
                    strcmp(lan->bw_in_unit, "mbit") == 0 &&
                    strcmp(lan->bw_out_unit, "mbit") == 0 &&
                    lan->tcpmss_clamp == FALSE,
            "interface shape: all shaping and tcpmss fields are updated");
    t_ok(!render_has("qdisc add dev eth0 root"),
            "interface shape: disabled shaping emits no tc qdisc");
    t_ok(!render_has("TCPMSS --clamp-mss-to-pmtu"),
            "interface shape: disabled tcpmss emits no clamp rule");

    unload_context();
    vrmr_test_sandbox_teardown();
}

static void test_reload_refcounts(void)
{
    struct vrmr_zone *web;
    struct vrmr_interface *lan;
    struct vrmr_interface *dmz;
    int rc;

    begin("reload refcounts");
    write_rel("state/zones/lan/networks/home/hosts/web.host",
            "ACTIVE=\"Yes\"\n"
            "IPADDRESS=\"10.0.0.10\"\n"
            "MACADDRESS=\"\"\n"
            "COMMENT=\"web\"\n");
    write_rel("state/zones/lan/networks/home/groups/servers.group",
            "ACTIVE=\"Yes\"\n"
            "MEMBER=\"web\"\n"
            "COMMENT=\"servers\"\n");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    lan = find_iface("lan");
    dmz = find_iface("dmz");
    web = find_zone("web.home.lan");
    t_ok(lan != NULL && lan->refcnt_network == 1,
            "reload refcounts: lan starts attached once");
    t_ok(dmz != NULL && dmz->refcnt_network == 1,
            "reload refcounts: dmz starts attached once");
    t_ok(web != NULL && web->refcnt_group == 1,
            "reload refcounts: member host starts in one group");

    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "reload refcounts: first reload succeeds (%d)", rc);
    lan = find_iface("lan");
    dmz = find_iface("dmz");
    web = find_zone("web.home.lan");
    t_ok(lan != NULL && lan->refcnt_network == 1 && dmz != NULL &&
                    dmz->refcnt_network == 1,
            "reload refcounts: interface counts stay 1 after reload");
    t_ok(web != NULL && web->refcnt_group == 1,
            "reload refcounts: group member count stays 1 after reload");

    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "reload refcounts: second reload succeeds (%d)", rc);
    lan = find_iface("lan");
    web = find_zone("web.home.lan");
    t_ok(lan != NULL && lan->refcnt_network == 1,
            "reload refcounts: interface count does not grow on reload");
    t_ok(web != NULL && web->refcnt_group == 1,
            "reload refcounts: group count does not grow on reload");

    /* a CHANGED host copy must preserve the live counters */
    replace_rel("state/zones/lan/networks/home/hosts/web.host",
            "IPADDRESS=\"10.0.0.10\"", "IPADDRESS=\"10.0.0.11\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "reload refcounts: host change reload succeeds (%d)", rc);
    web = find_zone("web.home.lan");
    t_ok(web != NULL && web->status == VRMR_ST_CHANGED &&
                    web->refcnt_group == 1,
            "reload refcounts: changed host keeps its group reference");

    /* removing the interface from the network releases its reference */
    write_rel("state/zones/lan/networks/home/network.config",
            "ACTIVE=\"Yes\"\n"
            "NETWORK=\"10.0.0.0\"\n"
            "NETMASK=\"255.255.255.0\"\n"
            "RULE=\"\"\n"
            "COMMENT=\"home\"\n");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "reload refcounts: network change reload succeeds (%d)",
            rc);
    lan = find_iface("lan");
    dmz = find_iface("dmz");
    t_ok(lan != NULL && lan->refcnt_network == 0,
            "reload refcounts: detached interface count drops to 0");
    t_ok(dmz != NULL && dmz->refcnt_network == 1,
            "reload refcounts: still attached interface keeps its count");

    /* removing the group member releases its reference */
    write_rel("state/zones/lan/networks/home/groups/servers.group",
            "ACTIVE=\"Yes\"\n"
            "COMMENT=\"servers\"\n");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "reload refcounts: group change reload succeeds (%d)", rc);
    web = find_zone("web.home.lan");
    t_ok(web != NULL && web->refcnt_group == 0,
            "reload refcounts: removed group member count drops to 0");

    unload_context();
    vrmr_test_sandbox_teardown();
}

static void test_reload_blocklist_refcnts(void)
{
    struct vrmr_zone *web;
    struct vrmr_zone *db;
    int rc;

    begin("reload blocklist refcounts");
    write_rel("state/zones/lan/networks/home/hosts/web.host",
            "ACTIVE=\"Yes\"\n"
            "IPADDRESS=\"10.0.0.10\"\n"
            "MACADDRESS=\"\"\n"
            "COMMENT=\"web\"\n");
    write_rel("state/rules/blocklist.conf",
            "RULE=\"block web.home.lan\"\n");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    web = find_zone("web.home.lan");
    t_ok(web != NULL && web->refcnt_blocklist == 1,
            "blocklist refcounts: starts with web counted once");

    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "blocklist refcounts: unchanged reload succeeds (%d)", rc);
    web = find_zone("web.home.lan");
    t_ok(web != NULL && web->refcnt_blocklist == 1,
            "blocklist refcounts: unchanged reload keeps refcount");

    /* add db, remove web, and change the host struct at the same time */
    write_rel("state/zones/lan/networks/home/hosts/db.host",
            "ACTIVE=\"Yes\"\n"
            "IPADDRESS=\"10.0.0.12\"\n"
            "MACADDRESS=\"\"\n"
            "COMMENT=\"db\"\n");
    write_rel("state/rules/blocklist.conf",
            "RULE=\"block db.home.lan\"\n");
    replace_rel("state/zones/lan/networks/home/hosts/web.host",
            "IPADDRESS=\"10.0.0.10\"", "IPADDRESS=\"10.0.0.11\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "blocklist refcounts: changed reload succeeds (%d)", rc);
    db = find_zone("db.home.lan");
    web = find_zone("web.home.lan");
    t_ok(db != NULL && db->refcnt_blocklist == 1,
            "blocklist refcounts: added host is counted");
    t_ok(web != NULL && web->refcnt_blocklist == 0,
            "blocklist refcounts: removed host is no longer counted");

    /* changing a still-blocklisted host keeps its count */
    replace_rel("state/zones/lan/networks/home/hosts/db.host",
            "IPADDRESS=\"10.0.0.12\"", "IPADDRESS=\"10.0.0.13\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "blocklist refcounts: host change reload succeeds (%d)",
            rc);
    db = find_zone("db.home.lan");
    t_ok(db != NULL && db->status == VRMR_ST_CHANGED &&
                    db->refcnt_blocklist == 1,
            "blocklist refcounts: changed blocklisted host keeps its count");

    unload_context();
    vrmr_test_sandbox_teardown();
}

static void test_protect_rule_change(void)
{
    struct vrmr_zone *net;
    int rc;

    begin("protect rule change");
    replace_rel("state/zones/lan/networks/home/network.config", "RULE=\"\"",
            "RULE=\"accept dhcp-client\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel("state/zones/lan/networks/home/network.config",
            "accept dhcp-client", "accept dhcp-server");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "protect rule change: reload succeeds (%d)", rc);
    net = find_zone("home.lan");
    t_ok(net != NULL && net->status == VRMR_ST_CHANGED,
            "protect rule change: network is marked changed");
    t_ok(render_has("--dport 67"),
            "protect rule change: dhcp-server rules are generated after reload");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* run in a child so a crash shows up as a failed assertion, not a dead test */
static int failed_backend_child(void)
{
    int rc;

    replace_rel("vuurmuur/config.conf", "SERVICES_BACKEND=\"textdir\"",
            "SERVICES_BACKEND=\"nosuchbackend\"");

    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 10;
    if (vctx.sf == NULL || vctx.sf->close == NULL)
        return 11;
    if (strcmp(vctx.conf.serv_backend_name, "textdir") != 0)
        return 12;

    /* a second reload must neither crash nor lose the backends */
    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 13;
    if (vctx.sf == NULL || vctx.sf->close == NULL)
        return 14;

    /* now fail in a later backend: the services plugin gets loaded first and
       has to be cleaned up before the old backends are restored */
    replace_rel("vuurmuur/config.conf",
            "SERVICES_BACKEND=\"nosuchbackend\"",
            "SERVICES_BACKEND=\"textdir\"");
    replace_rel("vuurmuur/config.conf", "ZONES_BACKEND=\"textdir\"",
            "ZONES_BACKEND=\"nosuchbackend\"");

    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 17;
    if (vctx.sf == NULL || vctx.zf == NULL || vctx.zf->close == NULL)
        return 18;
    if (strcmp(vctx.conf.zone_backend_name, "textdir") != 0)
        return 19;

    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 20;
    if (vctx.zf == NULL || vctx.zf->close == NULL)
        return 21;

    if (vrmr_backends_unload(&vctx.conf, &vctx) < 0)
        return 22;
    if (vctx.sf != NULL || vctx.zf != NULL || vctx.af != NULL ||
            vctx.rf != NULL)
        return 23;

    return 0;
}

static int unload_null_child(void)
{
    struct vrmr_ctx zero;
    struct vrmr_config cfg;

    memset(&zero, 0, sizeof(zero));
    memset(&cfg, 0, sizeof(cfg));

    if (vrmr_backends_unload(&cfg, &zero) < 0)
        return 20;
    if (zero.sf != NULL || zero.zf != NULL || zero.af != NULL ||
            zero.rf != NULL)
        return 21;

    return 0;
}

static int run_child(int (*fn)(void))
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0)
        return -1;
    if (pid == 0)
        _exit(fn());

    if (waitpid(pid, &status, 0) < 0)
        return -1;

    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    if (!WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static void test_failed_backend_reload(void)
{
    int code;

    begin("failed backend reload");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }

    code = run_child(failed_backend_child);
    t_ok(code == 0,
            "failed backend reload: backends restored and second reload safe "
            "(code %d)",
            code);

    unload_context();
    vrmr_test_sandbox_teardown();

    code = run_child(unload_null_child);
    t_ok(code == 0, "unload on unopened/NULL backends is safe (code %d)",
            code);
}

static void test_empty_rules_reload(void)
{
    size_t before;
    int rc;

    begin("empty rules reload");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    before = vctx.rules.list.len;
    t_ok(before == 1, "empty rules reload: starts with one rule");

    /* missing rules.conf must not silently install the deny-all ruleset */
    rm_rel("state/rules/rules.conf");
    cmdline.force_start = FALSE;
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "empty rules reload: refused without --force-start (%d)", rc);
    t_ok(vctx.rules.list.len == before,
            "empty rules reload: previous rules are retained (%u)",
            vctx.rules.list.len);
    t_ok(!render_has("iptables-restore"),
            "empty rules reload: no ruleset was applied");

    /* the same empty ruleset is accepted when explicitly forced */
    cmdline.force_start = TRUE;
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "empty rules reload: --force-start accepts the reload (%d)",
            rc);

    unload_context();
    vrmr_test_sandbox_teardown();

    /* unparseable-only rules file is empty after loading too */
    begin("garbage rules reload");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    write_rel("state/rules/rules.conf", "RULE=\"\"\n");
    cmdline.force_start = FALSE;
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "garbage rules reload: refused without --force-start (%d)",
            rc);
    t_ok(vctx.rules.list.len == 1,
            "garbage rules reload: previous rule is retained (%u)",
            vctx.rules.list.len);

    unload_context();
    vrmr_test_sandbox_teardown();
}

/* A group added between reloads has to be validated exactly like a fresh
 * startup does; otherwise an empty group or one under an inactive parent stays
 * active until the next restart. */
static void test_new_group_validation(void)
{
    struct vrmr_zone *group;
    const char *group_body = "ACTIVE=\"Yes\"\nCOMMENT=\"new\"\n";
    int rc;

    begin("new empty group");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    write_rel("state/zones/lan/networks/home/groups/empty.group", group_body);
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "new empty group: reload succeeds (%d)", rc);
    group = find_zone("empty.home.lan");
    t_ok(group != NULL, "new empty group: inserted into the zone list");
    t_ok(group != NULL && group->active == FALSE,
            "new empty group: deactivated on reload");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("new group inactive parent");
    replace_rel(
            "state/zones/lan/zone.config", "ACTIVE=\"Yes\"", "ACTIVE=\"No\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    write_rel("state/zones/lan/networks/home/groups/late.group", group_body);
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "new group inactive parent: reload succeeds (%d)", rc);
    group = find_zone("late.home.lan");
    t_ok(group != NULL, "new group inactive parent: inserted");
    t_ok(group != NULL && group->active == FALSE,
            "new group inactive parent: deactivated on reload");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* A backend enumeration that fails must not look like an empty list: objects
 * it did not return are kept instead of being marked removed. */
static void test_enumeration_error_reload(void)
{
    struct vrmr_service *svc;
    struct vrmr_interface *iface;
    struct vrmr_zone *zone;
    int rc;

    begin("services enumeration error");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/services");
    rc = reload_services(&vctx, &vctx.services, vctx.reg.servicename);
    t_ok(rc < 0, "services enumeration error: reload returns -1 (%d)", rc);
    svc = find_service("http");
    t_ok(svc != NULL && svc->status != VRMR_ST_REMOVED,
            "services enumeration error: service is not marked removed");
    t_ok(svc != NULL && svc->active == TRUE,
            "services enumeration error: service stays active");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("interfaces enumeration error");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/interfaces");
    rc = reload_interfaces(&vctx, &vctx.interfaces);
    t_ok(rc < 0, "interfaces enumeration error: reload returns -1 (%d)", rc);
    iface = find_iface("lan");
    t_ok(iface != NULL && iface->status != VRMR_ST_REMOVED,
            "interfaces enumeration error: interface is not marked removed");
    t_ok(iface != NULL && iface->active == TRUE,
            "interfaces enumeration error: interface stays active");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("zones enumeration error");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/zones");
    rc = reload_zonedata(
            &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
    t_ok(rc < 0, "zones enumeration error: reload returns -1 (%d)", rc);
    zone = find_zone("dmz");
    t_ok(zone != NULL && zone->status != VRMR_ST_REMOVED,
            "zones enumeration error: zone is not marked removed");
    t_ok(zone != NULL && zone->active == TRUE,
            "zones enumeration error: zone stays active");
    unload_context();
    vrmr_test_sandbox_teardown();

    /* a genuine removal is still reported as a change */
    begin("service removal reports change");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/services/http");
    rc = reload_services(&vctx, &vctx.services, vctx.reg.servicename);
    t_ok(rc == 1, "service removal: reload reports a change (%d)", rc);
    svc = find_service("http");
    t_ok(svc != NULL && svc->status == VRMR_ST_REMOVED &&
                    svc->active == FALSE,
            "service removal: service is marked removed and inactive");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* A per-object backend read error during reload is a failed reload, not a
 * deletion of the object. */
static void test_read_error_fails_reload(void)
{
    struct vrmr_service *svc;
    struct vrmr_zone *host;
    struct vrmr_zone *zone;
    struct vrmr_interface *iface;
    int rc;

    if (geteuid() == 0) {
        tap_note("running as root: unreadable-object reload cases skipped");
        return;
    }

    begin("unreadable service");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    chmod_rel("state/services/http", 0000);
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "unreadable service: reload fails (%d)", rc);
    svc = find_service("http");
    t_ok(svc != NULL && svc->status != VRMR_ST_REMOVED,
            "unreadable service: not marked removed");
    t_ok(svc != NULL && svc->active == TRUE,
            "unreadable service: stays active");
    t_ok(svc != NULL && svc->PortrangeList.len == 1,
            "unreadable service: previous ports are retained");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("unreadable host");
    write_host_fixture();
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->active == TRUE, "unreadable host: starts active");
    chmod_rel("state/zones/lan/networks/home/hosts/web.host", 0000);
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "unreadable host: reload fails (%d)", rc);
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->status != VRMR_ST_REMOVED,
            "unreadable host: not marked removed");
    t_ok(host != NULL && host->active == TRUE,
            "unreadable host: stays active");
    t_ok(host != NULL && strcmp(host->ipv4.ipaddress, "10.0.0.10") == 0,
            "unreadable host: previous address is retained");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("unreadable interface");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    chmod_rel("state/interfaces/lan.conf", 0000);
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "unreadable interface: reload fails (%d)", rc);
    iface = find_iface("lan");
    t_ok(iface != NULL && iface->status != VRMR_ST_REMOVED,
            "unreadable interface: not marked removed");
    t_ok(iface != NULL && iface->active == TRUE,
            "unreadable interface: stays active");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("unreadable zone");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    chmod_rel("state/zones/dmz/zone.config", 0000);
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "unreadable zone: reload fails (%d)", rc);
    zone = find_zone("dmz");
    t_ok(zone != NULL && zone->status != VRMR_ST_REMOVED,
            "unreadable zone: not marked removed");
    t_ok(zone != NULL && zone->active == TRUE,
            "unreadable zone: stays active");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* A failed read of a temporary network/group must release the member
 * references it took while parsing. */
static int (*saved_zone_ask)(void *, const char *, const char *, char *,
        size_t, enum vrmr_objecttypes, int);

static int failing_network_ask(void *backend, const char *name,
        const char *question, char *answer, size_t max_answer,
        enum vrmr_objecttypes type, int multi)
{
    if (strcmp(name, "home.lan") == 0 && strcmp(question, "NETWORK") == 0)
        return (-1);
    return saved_zone_ask(backend, name, question, answer, max_answer, type,
            multi);
}

static void test_read_error_releases_member_refs(void)
{
    struct vrmr_interface *lan;
    struct vrmr_zone *web;
    char long_value[301];
    char body[1024];
    int rc;

    memset(long_value, 'x', sizeof(long_value) - 1);
    long_value[sizeof(long_value) - 1] = '\0';

    begin("network read error refs");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    lan = find_iface("lan");
    t_ok(lan != NULL && lan->refcnt_network == 1,
            "network read error: lan starts attached once");
    saved_zone_ask = vctx.zf->ask;
    vctx.zf->ask = failing_network_ask;
    rc = apply_changes(&vctx, &vctx.reg);
    vctx.zf->ask = saved_zone_ask;
    t_ok(rc < 0, "network read error: reload fails (%d)", rc);
    lan = find_iface("lan");
    t_ok(lan != NULL && lan->refcnt_network == 1,
            "network read error: interface refcount is restored");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("group read error refs");
    write_host_fixture();
    write_rel("state/zones/lan/networks/home/groups/servers.group",
            "ACTIVE=\"Yes\"\n"
            "MEMBER=\"web\"\n"
            "COMMENT=\"servers\"\n");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    web = find_zone("web.home.lan");
    t_ok(web != NULL && web->refcnt_group == 1,
            "group read error: host starts in one group");
    (void)snprintf(body, sizeof(body),
            "ACTIVE=\"Yes\"\n"
            "MEMBER=\"web\"\n"
            "MEMBER=\"%s\"\n"
            "COMMENT=\"servers\"\n",
            long_value);
    write_rel("state/zones/lan/networks/home/groups/servers.group", body);
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "group read error: reload fails (%d)", rc);
    web = find_zone("web.home.lan");
    t_ok(web != NULL && web->refcnt_group == 1,
            "group read error: host refcount is restored");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* Removing or changing an interface protect rule must restore the per-device
 * proc entry the previous generation wrote. */
static void test_interface_proc_cleanup(void)
{
    int rc;

    begin("proc rule removed");
    replace_rel("state/interfaces/lan.conf", "RULE=\"\"",
            "RULE=\"protect against rp-filter\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    t_ok(render_has("write: /proc/sys/net/ipv4/conf/eth0/rp_filter = 1"),
            "proc rule removed: rule is applied at startup");
    replace_rel("state/interfaces/lan.conf",
            "RULE=\"protect against rp-filter\"", "RULE=\"\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "proc rule removed: reload succeeds (%d)", rc);
    t_ok(render_has("write: /proc/sys/net/ipv4/conf/eth0/rp_filter = 0"),
            "proc rule removed: the stale rp_filter is cleared");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("proc rule swapped");
    replace_rel("state/interfaces/lan.conf", "RULE=\"\"",
            "RULE=\"protect against rp-filter\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel("state/interfaces/lan.conf",
            "RULE=\"protect against rp-filter\"",
            "RULE=\"protect against icmp-redirect\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "proc rule swapped: reload succeeds (%d)", rc);
    t_ok(render_has("write: /proc/sys/net/ipv4/conf/eth0/rp_filter = 0"),
            "proc rule swapped: the old rp_filter is cleared");
    t_ok(render_has(
                "write: /proc/sys/net/ipv4/conf/eth0/accept_redirects = 0"),
            "proc rule swapped: the new icmp-redirect is applied");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("proc rule interface inactive");
    replace_rel("state/interfaces/lan.conf", "RULE=\"\"",
            "RULE=\"protect against rp-filter\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel(
            "state/interfaces/lan.conf", "ACTIVE=\"Yes\"", "ACTIVE=\"No\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "proc rule interface inactive: reload succeeds (%d)", rc);
    t_ok(render_has("write: /proc/sys/net/ipv4/conf/eth0/rp_filter = 0"),
            "proc rule interface inactive: the stale rp_filter is cleared");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("proc rule interface virtual");
    replace_rel("state/interfaces/lan.conf", "RULE=\"\"",
            "RULE=\"protect against rp-filter\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel("state/interfaces/lan.conf", "VIRTUAL=\"No\"",
            "VIRTUAL=\"Yes\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "proc rule interface virtual: reload succeeds (%d)", rc);
    t_ok(render_has("write: /proc/sys/net/ipv4/conf/eth0/rp_filter = 0"),
            "proc rule interface virtual: the stale rp_filter is cleared");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("proc rule device changed");
    replace_rel("state/interfaces/lan.conf", "RULE=\"\"",
            "RULE=\"protect against rp-filter\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel("state/interfaces/lan.conf", "DEVICE=\"eth0\"",
            "DEVICE=\"eth1\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "proc rule device changed: reload succeeds (%d)", rc);
    t_ok(render_has("write: /proc/sys/net/ipv4/conf/eth0/rp_filter = 0"),
            "proc rule device changed: the old eth0 rp_filter is cleared");
    t_ok(render_has("write: /proc/sys/net/ipv4/conf/eth1/rp_filter = 1"),
            "proc rule device changed: the new eth1 rp_filter is applied");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* A malformed service RANGE value is a user error: the valid entries are
 * skipped over/kept, and a service left without ports is deactivated on
 * reload instead of being marked removed while the old definition stays. */
static void test_malformed_service_range_reload(void)
{
    struct vrmr_service *http;
    int rc;

    begin("malformed service range with a valid entry");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel("state/services/http", "TCP=\"80\"", "RANGE=\"6;80,\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "malformed range reload succeeds (%d)", rc);
    http = find_service("http");
    t_ok(http != NULL && http->status != VRMR_ST_REMOVED,
            "malformed range service is not marked removed");
    t_ok(http != NULL && http->active == TRUE,
            "malformed range service stays active with its valid entry");
    t_ok(http != NULL && http->PortrangeList.len == 1,
            "malformed range keeps the one valid portrange");
    t_ok(render_has("--dport 80"),
            "malformed range still emits the valid port rule");
    unload_context();
    vrmr_test_sandbox_teardown();

    begin("malformed service range without valid entries");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel("state/services/http", "TCP=\"80\"", "RANGE=\"6;,\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "all-malformed range reload succeeds (%d)", rc);
    http = find_service("http");
    t_ok(http != NULL && http->active == FALSE &&
                    http->status == VRMR_ST_DEACTIVATED,
            "all-malformed range deactivates the service");
    t_ok(!render_has("--dport 80"),
            "all-malformed range stops generating the port rule");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* Finding 335: SIGHUP/dynamic-IP reloads do not go through the SHM reload
 * ACK path, so the progress ladder must not stay at 90 in the shm slot. */
static void test_reload_progress_reset(void)
{
    union semun arg;
    unsigned short init[2] = {1, 0};
    int sem;
    int rc;

    begin("reload progress reset");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }

    sem = semget(IPC_PRIVATE, 2, 0600);
    if (sem < 0) {
        t_ok(0, "progress reset: semget failed");
        unload_context();
        vrmr_test_sandbox_teardown();
        return;
    }
    arg.array = init;
    if (semctl(sem, 0, SETALL, arg) == -1) {
        arg.val = 0;
        (void)semctl(sem, 0, IPC_RMID, arg);
        t_ok(0, "progress reset: semctl failed");
        unload_context();
        vrmr_test_sandbox_teardown();
        return;
    }

    sem_id = sem;
    dummy_shm.reload_progress = 90;
    dummy_shm.reload_result = VRMR_RR_READY;
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "progress reset: reload succeeds (%d)", rc);
    t_ok(dummy_shm.reload_progress == 0,
            "progress reset: stale 90 is cleared after reload (%d)",
            dummy_shm.reload_progress);
    t_ok(dummy_shm.reload_result == VRMR_RR_READY,
            "progress reset: reload result stays ready");

    arg.val = 0;
    (void)semctl(sem, 0, IPC_RMID, arg);
    sem_id = -1;
    dummy_shm.reload_progress = 0;
    unload_context();
    vrmr_test_sandbox_teardown();
}

static void test_reload_via(void)
{
    struct vrmr_zone *world;
    struct vrmr_list *eff;
    int rc;

    begin_case("via network reload", "via-network");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    world = find_zone("world.inet");
    eff = vrmr_zones_effective_interface_list(world);
    t_ok(world != NULL && world->active == TRUE &&
                    eff != NULL && eff->len == 1,
            "via reload: world.inet starts active with its VIA interface");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reload: unchanged reload succeeds (%d)", rc);
    t_ok(render_has("-i eth0 -o eth2"),
            "via reload: rules use the VIA interface");

    replace_rel("state/zones/inet/networks/world/network.config",
            "VIA=\"modem.inet\"", "VIA=\"\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reload: removing VIA succeeds (%d)", rc);
    world = find_zone("world.inet");
    t_ok(world != NULL && world->active == FALSE &&
                    (world->status == VRMR_ST_DEACTIVATED ||
                            world->status == VRMR_ST_CHANGED),
            "via reload: world.inet is deactivated without interfaces");
    t_ok(!render_has("-i eth0 -o eth2"),
            "via reload: rules no longer use the VIA interface");

    replace_rel("state/zones/inet/networks/world/network.config",
            "VIA=\"\"", "VIA=\"modem.inet\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reload: restoring VIA succeeds (%d)", rc);
    world = find_zone("world.inet");
    eff = vrmr_zones_effective_interface_list(world);
    t_ok(world != NULL && world->active == TRUE &&
                    (world->status == VRMR_ST_ACTIVATED ||
                            world->status == VRMR_ST_CHANGED) &&
                    eff != NULL && eff->len == 1,
            "via reload: VIA interfaces are recomputed");
    t_ok(render_has("-i eth0 -o eth2"),
            "via reload: rules use the VIA interface again");
    /* changing VIA to a different active network while staying active must
     * be detected by the ViaList diff and recompute effective interfaces */
    append_rel("state/zones/inet/networks/world/network.config",
            "VIA=\"dmznet.dmz\"\n");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reload: adding a second VIA succeeds (%d)", rc);
    world = find_zone("world.inet");
    eff = vrmr_zones_effective_interface_list(world);
    t_ok(world != NULL && world->status == VRMR_ST_CHANGED &&
                    world->active == TRUE && eff != NULL && eff->len == 2,
            "via reload: second VIA network is resolved");
    t_ok(render_has("-i eth0 -o eth1"),
            "via reload: rules use the second VIA network's interface");

    replace_rel("state/zones/inet/networks/world/network.config",
            "VIA=\"dmznet.dmz\"\n", "");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reload: removing the second VIA succeeds (%d)", rc);
    t_ok(!render_has("-i eth0 -o eth1"),
            "via reload: rules no longer use the removed VIA interface");

    /* self-VIA must not resolve against the stale live object on reload */
    replace_rel("state/zones/inet/networks/world/network.config",
            "VIA=\"modem.inet\"", "VIA=\"world.inet\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reload: self-VIA succeeds (%d)", rc);
    world = find_zone("world.inet");
    eff = vrmr_zones_effective_interface_list(world);
    t_ok(world != NULL && world->active == FALSE &&
                    eff != NULL && eff->len == 0,
            "via reload: self-VIA is rejected and the network deactivated");

    unload_context();
    vrmr_test_sandbox_teardown();
}

/* A VIA-only network enumerated before its transit must be reactivated when
 * the transit becomes active on reload. */
static void test_reload_via_reactivation(void)
{
    struct vrmr_zone *child, *transit;
    struct vrmr_list *eff;
    int rc;

    begin_case("via reactivation", "via-network");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    child = find_zone("aa-child.inet");
    transit = find_zone("zz-transit.inet");
    t_ok(child != NULL && child->active == FALSE,
            "via reactivation: child starts inactive with inactive transit");
    t_ok(transit != NULL && transit->active == FALSE,
            "via reactivation: transit starts inactive");

    replace_rel("state/zones/inet/networks/zz-transit/network.config",
            "ACTIVE=\"No\"", "ACTIVE=\"Yes\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reactivation: activating transit succeeds (%d)", rc);
    child = find_zone("aa-child.inet");
    transit = find_zone("zz-transit.inet");
    eff = vrmr_zones_effective_interface_list(child);
    t_ok(transit != NULL && transit->active == TRUE,
            "via reactivation: transit is now active");
    t_ok(child != NULL && child->active == TRUE &&
                    eff != NULL && eff->len == 1,
            "via reactivation: child is reactivated with its VIA interface");

    replace_rel("state/zones/inet/networks/zz-transit/network.config",
            "ACTIVE=\"Yes\"", "ACTIVE=\"No\"");
    vrmr_test_effects_reset();
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "via reactivation: deactivating transit succeeds (%d)", rc);
    child = find_zone("aa-child.inet");
    eff = vrmr_zones_effective_interface_list(child);
    t_ok(child != NULL && child->active == FALSE &&
                    eff != NULL && eff->len == 0,
            "via reactivation: child is deactivated with no effective iface");

    unload_context();
    vrmr_test_sandbox_teardown();
}

static int (*orig_zf_ask)(void *, const char *, const char *, char *, size_t,
        enum vrmr_objecttypes, int);
static int world_active_asks = 0;

static int fail_second_world_active_ask(void *backend, const char *name,
        const char *question, char *answer, size_t max_answer,
        enum vrmr_objecttypes type, int multi)
{
    if (strcmp(name, "world.inet") == 0 && strcmp(question, "ACTIVE") == 0 &&
            ++world_active_asks == 2)
        return (-1);
    return orig_zf_ask(
            backend, name, question, answer, max_answer, type, multi);
}

static void test_reload_via_active_ask_error(void)
{
    struct vrmr_zone *world;
    int rc;

    begin_case("via ACTIVE ask error", "via-network");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    world = find_zone("world.inet");
    t_ok(world != NULL && world->active == TRUE,
            "via ACTIVE ask error: world.inet starts active");

    orig_zf_ask = vctx.zf->ask;
    world_active_asks = 0;
    vctx.zf->ask = fail_second_world_active_ask;
    rc = apply_changes(&vctx, &vctx.reg);
    vctx.zf->ask = orig_zf_ask;

    t_ok(rc < 0, "via ACTIVE ask error: reload fails (%d)", rc);
    t_ok(world_active_asks == 2,
            "via ACTIVE ask error: the final-pass ACTIVE read failed");
    world = find_zone("world.inet");
    t_ok(world != NULL && world->active == TRUE,
            "via ACTIVE ask error: previous active state is kept");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* Initial load: a VIA target deactivated by validation must not contribute
 * interfaces to its dependents. */
static void test_load_via_inactive_target(void)
{
    struct vrmr_zone *transit, *child;
    struct vrmr_list *eff;

    begin_case("via inactive target at load", "via-inactive-target");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    transit = find_zone("transit.inet");
    child = find_zone("child.lan");
    eff = vrmr_zones_effective_interface_list(child);
    t_ok(transit != NULL && transit->active == FALSE,
            "via load: transit deactivated by inactive parent");
    t_ok(child != NULL && child->active == FALSE &&
                    eff != NULL && eff->len == 0,
            "via load: dependent of deactivated transit is inactive");
    unload_context();
    vrmr_test_sandbox_teardown();
}

int main(void)
{
    test_deleted_objects();
    test_validation_deactivation();
    test_service_broadcast_change();
    test_interface_shape_change();
    test_reload_refcounts();
    test_reload_blocklist_refcnts();
    test_protect_rule_change();
    test_failed_backend_reload();
    test_empty_rules_reload();
    test_new_group_validation();
    test_enumeration_error_reload();
    test_read_error_fails_reload();
    test_read_error_releases_member_refs();
    test_interface_proc_cleanup();
    test_malformed_service_range_reload();
    test_reload_progress_reset();
    test_reload_via();
    test_reload_via_reactivation();
    test_reload_via_active_ask_error();
    test_load_via_inactive_target();

    return tap_finish();
}
