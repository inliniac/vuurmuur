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

/* Tier 1: malformed backend values must degrade the one object that carries
 * them instead of aborting the whole service/interface/zone load. Covers the
 * boolean buffers, over-long device names and IPV6CIDR values, malformed
 * service RANGE/HELPER/BROADCAST values, and the shipped sixxs/pptp service
 * definitions. */

#include "config.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "vuurmuur.h"

#include "sandbox.h"
#include "tap.h"
#include "vrmr_test.h"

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

static int sandbox_begin_case(const char *what, const char *case_name)
{
    char root[PATH_MAX];

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), case_name) !=
            0) {
        t_ok(0, "%s: sandbox setup failed", what);
        return -1;
    }
    return 0;
}

static int sandbox_begin(const char *what)
{
    return sandbox_begin_case(what, "simple");
}

static int sb_path(char *dst, size_t size, const char *rel)
{
    const char *root = getenv("VUURMUUR_SYSCONFDIR");
    int n = snprintf(dst, size, "%s/%s", root != NULL ? root : "", rel);

    return n >= 0 && (size_t)n < size ? 0 : -1;
}

static char *read_file(const char *path)
{
    struct stat st;
    FILE *fp = fopen(path, "r");
    char *buf = NULL;
    size_t n = 0;

    if (fp == NULL || fstat(fileno(fp), &st) != 0) {
        if (fp != NULL)
            fclose(fp);
        return NULL;
    }
    if ((buf = malloc((size_t)st.st_size + 1)) == NULL) {
        fclose(fp);
        return NULL;
    }
    n = fread(buf, 1, (size_t)st.st_size, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static int sb_write(const char *rel, const char *content)
{
    char path[PATH_MAX];
    FILE *fp = NULL;

    if (sb_path(path, sizeof(path), rel) < 0)
        return -1;
    fp = fopen(path, "w");
    if (fp == NULL)
        return -1;
    if (fputs(content, fp) == EOF) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0)
        return -1;
    return chmod(path, 0600);
}

static void sb_replace(
        const char *rel, const char *old, const char *replacement)
{
    char path[PATH_MAX];
    char *buf = NULL;
    char *at = NULL;
    FILE *fp = NULL;
    size_t before = 0;

    if (sb_path(path, sizeof(path), rel) < 0)
        return;
    buf = read_file(path);
    if (buf == NULL || (at = strstr(buf, old)) == NULL) {
        t_ok(0, "%s: '%s' not found in %s", rel, old, rel);
        free(buf);
        return;
    }
    before = (size_t)(at - buf);
    fp = fopen(path, "w");
    if (fp == NULL) {
        t_ok(0, "%s: cannot rewrite", rel);
        free(buf);
        return;
    }
    (void)fwrite(buf, 1, before, fp);
    (void)fputs(replacement, fp);
    (void)fputs(at + strlen(old), fp);
    (void)fclose(fp);
    (void)chmod(path, 0600);
    free(buf);
}

static void sb_append(const char *rel, const char *extra)
{
    char path[PATH_MAX];
    FILE *fp = NULL;

    if (sb_path(path, sizeof(path), rel) < 0)
        return;
    fp = fopen(path, "a");
    if (fp == NULL) {
        t_ok(0, "%s: cannot append", rel);
        return;
    }
    (void)fputs(extra, fp);
    (void)fclose(fp);
}

static int ctx_open(struct vrmr_ctx *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    if (vrmr_test_setup_ctx(ctx, "vuurmuur") != 0)
        return -1;
    if (vrmr_init_config(&ctx->conf) < VRMR_CNF_OK) {
        vrmr_test_teardown_ctx(ctx);
        return -1;
    }
    ctx->conf.vrmr_check_iptcaps = FALSE;
    if (vrmr_backends_load(&ctx->conf, ctx) < 0) {
        vrmr_test_teardown_ctx(ctx);
        return -1;
    }
    return 0;
}

static void ctx_close(struct vrmr_ctx *ctx)
{
    (void)vrmr_backends_unload(&ctx->conf, ctx);
    vrmr_rules_cleanup_list(&ctx->rules);
    vrmr_destroy_zonedatalist(&ctx->zones);
    vrmr_destroy_interfaceslist(&ctx->interfaces);
    vrmr_destroy_serviceslist(&ctx->services);
    (void)vrmr_list_cleanup(&ctx->blocklist.list);
    vrmr_test_teardown_ctx(ctx);
}

static struct vrmr_service *find_service(
        const struct vrmr_services *services, const char *name)
{
    struct vrmr_list_node *n = NULL;

    for (n = services->list.top; n != NULL; n = n->next) {
        struct vrmr_service *s = n->data;
        if (s != NULL && strcmp(s->name, name) == 0)
            return s;
    }
    return NULL;
}

static struct vrmr_zone *find_zone(
        const struct vrmr_zones *zones, const char *name)
{
    struct vrmr_list_node *n = NULL;

    for (n = zones->list.top; n != NULL; n = n->next) {
        struct vrmr_zone *z = n->data;
        if (z != NULL && strcmp(z->name, name) == 0)
            return z;
    }
    return NULL;
}

static struct vrmr_interface *find_iface(
        const struct vrmr_interfaces *ifaces, const char *name)
{
    struct vrmr_list_node *n = NULL;

    for (n = ifaces->list.top; n != NULL; n = n->next) {
        struct vrmr_interface *i = n->data;
        if (i != NULL && strcmp(i->name, name) == 0)
            return i;
    }
    return NULL;
}

static void test_interface_boolean_values(void)
{
    struct vrmr_ctx vctx;
    struct vrmr_interface *lan = NULL, *dmz = NULL;
    int rc = 0;

    if (sandbox_begin("interface ACTIVE true") != 0)
        return;
    sb_replace("state/interfaces/lan.conf", "ACTIVE=\"Yes\"",
            "ACTIVE=\"true\"");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        lan = find_iface(&vctx.interfaces, "lan");
        dmz = find_iface(&vctx.interfaces, "dmz");
        t_ok(rc == 0, "interface ACTIVE=true loads (%d)", rc);
        t_ok(lan != NULL && lan->active == FALSE,
                "interface ACTIVE=true deactivates only that interface");
        t_ok(dmz != NULL && dmz->active == TRUE,
                "interface ACTIVE=true keeps the other interface active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("interface VIRTUAL true") != 0)
        return;
    sb_replace("state/interfaces/lan.conf", "VIRTUAL=\"No\"",
            "VIRTUAL=\"true\"");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        lan = find_iface(&vctx.interfaces, "lan");
        dmz = find_iface(&vctx.interfaces, "dmz");
        t_ok(rc == 0, "interface VIRTUAL=true loads (%d)", rc);
        t_ok(lan != NULL && lan->active == FALSE,
                "interface VIRTUAL=true deactivates that interface");
        t_ok(dmz != NULL && dmz->active == TRUE,
                "interface VIRTUAL=true keeps the other interface active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("interface SHAPE/TCPMSS true") != 0)
        return;
    sb_append("state/interfaces/lan.conf",
            "SHAPE=\"true\"\nTCPMSS=\"true\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        lan = find_iface(&vctx.interfaces, "lan");
        t_ok(rc == 0, "interface SHAPE/TCPMSS=true loads (%d)", rc);
        t_ok(lan != NULL && lan->active == FALSE,
                "interface SHAPE/TCPMSS=true deactivates that interface");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("zone ACTIVE true") != 0)
        return;
    sb_replace("state/zones/lan/zone.config", "ACTIVE=\"Yes\"",
            "ACTIVE=\"true\"");
    if (ctx_open(&vctx) == 0) {
        struct vrmr_zone *lan_zone = NULL, *dmz_zone = NULL;

        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        if (rc == 0)
            rc = vrmr_zones_load(
                    &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
        lan_zone = find_zone(&vctx.zones, "lan");
        dmz_zone = find_zone(&vctx.zones, "dmz");
        t_ok(rc == 0, "zone ACTIVE=true loads (%d)", rc);
        t_ok(lan_zone != NULL && lan_zone->active == FALSE,
                "zone ACTIVE=true deactivates that zone");
        t_ok(dmz_zone != NULL && dmz_zone->active == TRUE,
                "zone ACTIVE=true keeps the other zone active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("service ACTIVE true") != 0)
        return;
    sb_replace("state/services/http", "ACTIVE=\"Yes\"", "ACTIVE=\"true\"");
    if (ctx_open(&vctx) == 0) {
        struct vrmr_service *http = NULL;

        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service ACTIVE=true loads (%d)", rc);
        t_ok(http != NULL && http->active == FALSE,
                "service ACTIVE=true deactivates that service");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("service BROADCAST false") != 0)
        return;
    sb_replace("state/services/http", "BROADCAST=\"\"",
            "BROADCAST=\"false\"");
    if (ctx_open(&vctx) == 0) {
        struct vrmr_service *http = NULL;

        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service BROADCAST=false loads (%d)", rc);
        t_ok(http != NULL && http->active == TRUE &&
                        http->broadcast == FALSE,
                "service BROADCAST=false is treated as not broadcasting");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();
}

static void test_interface_device_length(void)
{
    struct vrmr_ctx vctx;
    struct vrmr_interface *lan = NULL, *dmz = NULL;
    int rc = 0;

    if (sandbox_begin("interface DEVICE 16 chars") != 0)
        return;
    sb_replace("state/interfaces/lan.conf", "DEVICE=\"eth0\"",
            "DEVICE=\"1234567890123456\"");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        lan = find_iface(&vctx.interfaces, "lan");
        dmz = find_iface(&vctx.interfaces, "dmz");
        t_ok(rc == 0, "16-char DEVICE loads (%d)", rc);
        t_ok(lan != NULL && lan->active == FALSE && lan->device[0] == '\0',
                "16-char DEVICE deactivates that interface and clears it");
        t_ok(dmz != NULL && dmz->active == TRUE,
                "16-char DEVICE keeps the other interface active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("interface legacy INTERFACE 16 chars") != 0)
        return;
    sb_write("state/interfaces/lan.conf", "ACTIVE=\"Yes\"\n"
                                          "IPADDRESS=\"10.0.0.1\"\n"
                                          "INTERFACE=\"1234567890123456\"\n"
                                          "VIRTUAL=\"No\"\n"
                                          "RULE=\"\"\n"
                                          "COMMENT=\"lan\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        lan = find_iface(&vctx.interfaces, "lan");
        t_ok(rc == 0, "16-char legacy INTERFACE loads (%d)", rc);
        t_ok(lan != NULL && lan->active == FALSE && lan->device[0] == '\0',
                "16-char legacy INTERFACE deactivates that interface");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();
}

static void test_network_ipv6cidr_length(void)
{
    struct vrmr_ctx vctx;
    struct vrmr_zone *home = NULL, *dmz = NULL;
    int rc = 0;

    if (sandbox_begin("network IPV6CIDR 4 chars") != 0)
        return;
    sb_append("state/zones/lan/networks/home/network.config",
            "IPV6NETWORK=\"2001:db8::\"\nIPV6CIDR=\"64abc\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        if (rc == 0)
            rc = vrmr_zones_load(
                    &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
        home = find_zone(&vctx.zones, "home.lan");
        dmz = find_zone(&vctx.zones, "dmznet.dmz");
        t_ok(rc == 0, "4-char IPV6CIDR loads zones (%d)", rc);
        t_ok(home != NULL && home->active == FALSE,
                "4-char IPV6CIDR deactivates that network");
        t_ok(dmz != NULL && dmz->active == TRUE,
                "4-char IPV6CIDR keeps the other network active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();
}

/* Overlong IP fields are parse errors for the one object that contains them,
 * not fatal errors for the whole interface/zone load. */
static void test_overlong_ip_values(void)
{
    struct vrmr_ctx vctx;
    struct vrmr_interface *lan = NULL, *dmz = NULL;
    struct vrmr_zone *h10 = NULL, *home = NULL, *dmznet = NULL;
    char longval[61];
    char body[512];
    int rc = 0;

    memset(longval, '9', sizeof(longval) - 1);
    longval[sizeof(longval) - 1] = '\0';

    if (sandbox_begin_case("interface overlong IPADDRESS", "hostin") != 0)
        return;
    sb_replace("state/interfaces/lan.conf", "IPADDRESS=\"10.0.0.1\"",
            "IPADDRESS=\"12345678901234567890\"");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        lan = find_iface(&vctx.interfaces, "lan");
        dmz = find_iface(&vctx.interfaces, "dmz");
        t_ok(rc == 0, "interface overlong IPADDRESS loads (%d)", rc);
        t_ok(lan != NULL && lan->active == FALSE &&
                        lan->ipv4.ipaddress[0] == '\0',
                "interface overlong IPADDRESS deactivates and clears it");
        t_ok(dmz != NULL && dmz->active == TRUE,
                "interface overlong IPADDRESS keeps the other interface active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin_case("interface overlong IPV6ADDRESS", "hostin") != 0)
        return;
    (void)snprintf(body, sizeof(body), "IPV6ADDRESS=\"%s\"\n", longval);
    sb_append("state/interfaces/lan.conf", body);
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        lan = find_iface(&vctx.interfaces, "lan");
        dmz = find_iface(&vctx.interfaces, "dmz");
        t_ok(rc == 0, "interface overlong IPV6ADDRESS loads (%d)", rc);
        t_ok(lan != NULL && lan->active == FALSE &&
                        lan->ipv6.ip6[0] == '\0' && lan->ipv6.cidr6 == -1,
                "interface overlong IPV6ADDRESS deactivates and clears it");
        t_ok(dmz != NULL && dmz->active == TRUE,
                "interface overlong IPV6ADDRESS keeps the other interface active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin_case("host overlong IPADDRESS", "hostin") != 0)
        return;
    sb_replace("state/zones/lan/networks/home/hosts/h10.host",
            "IPADDRESS=\"10.0.0.10\"", "IPADDRESS=\"12345678901234567890\"");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        if (rc == 0)
            rc = vrmr_zones_load(
                    &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
        h10 = find_zone(&vctx.zones, "h10.home.lan");
        home = find_zone(&vctx.zones, "home.lan");
        t_ok(rc == 0, "host overlong IPADDRESS loads zones (%d)", rc);
        t_ok(h10 != NULL && h10->active == FALSE &&
                        h10->ipv4.ipaddress[0] == '\0',
                "host overlong IPADDRESS deactivates and clears that host");
        t_ok(home != NULL && home->active == TRUE,
                "host overlong IPADDRESS keeps its network active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin_case("host overlong IPV6ADDRESS", "hostin") != 0)
        return;
    (void)snprintf(body, sizeof(body), "IPV6ADDRESS=\"%s\"\n", longval);
    sb_append("state/zones/lan/networks/home/hosts/h10.host", body);
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        if (rc == 0)
            rc = vrmr_zones_load(
                    &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
        h10 = find_zone(&vctx.zones, "h10.home.lan");
        home = find_zone(&vctx.zones, "home.lan");
        t_ok(rc == 0, "host overlong IPV6ADDRESS loads zones (%d)", rc);
        t_ok(h10 != NULL && h10->active == FALSE &&
                        h10->ipv6.ip6[0] == '\0' && h10->ipv6.cidr6 == -1,
                "host overlong IPV6ADDRESS deactivates and clears that host");
        t_ok(home != NULL && home->active == TRUE,
                "host overlong IPV6ADDRESS keeps its network active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin_case("network overlong NETWORK", "simple") != 0)
        return;
    sb_replace("state/zones/lan/networks/home/network.config",
            "NETWORK=\"10.0.0.0\"", "NETWORK=\"12345678901234567890\"");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        if (rc == 0)
            rc = vrmr_zones_load(
                    &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
        home = find_zone(&vctx.zones, "home.lan");
        dmznet = find_zone(&vctx.zones, "dmznet.dmz");
        t_ok(rc == 0, "network overlong NETWORK loads zones (%d)", rc);
        t_ok(home != NULL && home->active == FALSE &&
                        home->ipv4.network[0] == '\0',
                "network overlong NETWORK deactivates and clears that network");
        t_ok(dmznet != NULL && dmznet->active == TRUE,
                "network overlong NETWORK keeps the other network active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin_case("network overlong NETMASK", "simple") != 0)
        return;
    sb_replace("state/zones/lan/networks/home/network.config",
            "NETMASK=\"255.255.255.0\"",
            "NETMASK=\"12345678901234567890\"");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        if (rc == 0)
            rc = vrmr_zones_load(
                    &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
        home = find_zone(&vctx.zones, "home.lan");
        dmznet = find_zone(&vctx.zones, "dmznet.dmz");
        t_ok(rc == 0, "network overlong NETMASK loads zones (%d)", rc);
        t_ok(home != NULL && home->active == FALSE &&
                        home->ipv4.netmask[0] == '\0',
                "network overlong NETMASK deactivates and clears that network");
        t_ok(dmznet != NULL && dmznet->active == TRUE,
                "network overlong NETMASK keeps the other network active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin_case("network overlong IPV6NETWORK", "simple") != 0)
        return;
    (void)snprintf(body, sizeof(body),
            "ACTIVE=\"Yes\"\n"
            "NETWORK=\"10.0.0.0\"\n"
            "NETMASK=\"255.255.255.0\"\n"
            "INTERFACE=\"lan\"\n"
            "RULE=\"\"\n"
            "IPV6NETWORK=\"%s\"\n"
            "IPV6CIDR=\"64\"\n"
            "COMMENT=\"home\"\n",
            longval);
    sb_write("state/zones/lan/networks/home/network.config", body);
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_interfaces_load(&vctx, &vctx.interfaces);
        if (rc == 0)
            rc = vrmr_zones_load(
                    &vctx, &vctx.zones, &vctx.interfaces, &vctx.reg);
        home = find_zone(&vctx.zones, "home.lan");
        dmznet = find_zone(&vctx.zones, "dmznet.dmz");
        t_ok(rc == 0, "network overlong IPV6NETWORK loads zones (%d)", rc);
        t_ok(home != NULL && home->active == FALSE &&
                        home->ipv6.net6[0] == '\0' &&
                        home->ipv6.cidr6 == -1,
                "network overlong IPV6NETWORK deactivates and clears it");
        t_ok(dmznet != NULL && dmznet->active == TRUE,
                "network overlong IPV6NETWORK keeps the other network active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();
}

static void test_service_malformed_values(void)
{
    struct vrmr_ctx vctx;
    struct vrmr_service *http = NULL;
    struct vrmr_portdata *port = NULL;
    int rc = 0;

    if (sandbox_begin("service malformed RANGE with valid entry") != 0)
        return;
    sb_write("state/services/http", "ACTIVE=\"Yes\"\n"
                                    "RANGE=\"6;80,\"\n"
                                    "COMMENT=\"HTTP\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service malformed RANGE loads (%d)", rc);
        t_ok(http != NULL && http->active == TRUE &&
                        http->PortrangeList.len == 1,
                "malformed RANGE keeps the valid entry and the service active");
        if (http != NULL && http->PortrangeList.top != NULL)
            port = http->PortrangeList.top->data;
        t_ok(port != NULL && port->protocol == 6 && port->dst_low == 80 &&
                        port->dst_high == 0,
                "malformed RANGE keeps protocol 6 destination port 80");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("service malformed RANGE without valid entries") != 0)
        return;
    sb_write("state/services/http", "ACTIVE=\"Yes\"\n"
                                    "RANGE=\"6;,\"\n"
                                    "COMMENT=\"HTTP\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service with only malformed RANGE loads (%d)", rc);
        t_ok(http != NULL && http->active == FALSE &&
                        http->PortrangeList.len == 0,
                "service with only malformed RANGE is deactivated");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("service overlong BROADCAST/HELPER") != 0)
        return;
    sb_write("state/services/http",
            "ACTIVE=\"Yes\"\n"
            "TCP=\"80\"\n"
            "BROADCAST=\"not-a-boolean-value-over-32-chars\"\n"
            "HELPER=\"01234567890123456789012345678901\"\n"
            "COMMENT=\"HTTP\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service overlong BROADCAST/HELPER loads (%d)", rc);
        t_ok(http != NULL && http->active == TRUE &&
                        http->broadcast == FALSE &&
                        http->helper[0] == '\0',
                "overlong service values are ignored with the service active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("service very long HELPER") != 0)
        return;
    {
        char helper_long[100];
        char body[256];

        memset(helper_long, 'h', sizeof(helper_long) - 1);
        helper_long[sizeof(helper_long) - 1] = '\0';
        (void)snprintf(body, sizeof(body),
                "ACTIVE=\"Yes\"\nTCP=\"80\"\nHELPER=\"%s\"\n", helper_long);
        sb_write("state/services/http", body);
    }
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service very long HELPER loads (%d)", rc);
        t_ok(http != NULL && http->active == TRUE &&
                        http->helper[0] == '\0',
                "very long HELPER is ignored with the service active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("service invalid HELPER token") != 0)
        return;
    sb_write("state/services/http",
            "ACTIVE=\"Yes\"\n"
            "TCP=\"80\"\n"
            "HELPER=\"ftp x\"\n"
            "COMMENT=\"HTTP\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service invalid HELPER token loads (%d)", rc);
        t_ok(http != NULL && http->active == TRUE &&
                        http->helper[0] == '\0',
                "HELPER with whitespace is ignored with the service active");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();

    if (sandbox_begin("service valid HELPER token") != 0)
        return;
    sb_write("state/services/http",
            "ACTIVE=\"Yes\"\n"
            "TCP=\"80\"\n"
            "HELPER=\"ftp\"\n"
            "COMMENT=\"HTTP\"\n");
    if (ctx_open(&vctx) == 0) {
        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        http = find_service(&vctx.services, "http");
        t_ok(rc == 0, "service valid HELPER token loads (%d)", rc);
        t_ok(http != NULL && http->active == TRUE &&
                        strcmp(http->helper, "ftp") == 0,
                "valid HELPER token is kept");
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();
}

static void copy_shipped_service(const char *src, const char *name)
{
    char path[PATH_MAX];
    char rel[64];
    char *content = NULL;

    (void)snprintf(path, sizeof(path), "%s/../services/%s", src, name);
    content = read_file(path);
    if (content == NULL) {
        t_ok(0, "could not read the shipped %s service", name);
        return;
    }
    (void)snprintf(rel, sizeof(rel), "state/services/%s", name);
    if (sb_write(rel, content) != 0)
        t_ok(0, "could not install the shipped %s service", name);
    free(content);
}

static void test_shipped_services(void)
{
    const char *src = getenv("abs_srcdir");
    struct vrmr_ctx vctx;
    struct vrmr_service *sixxs = NULL, *pptp = NULL, *tinc = NULL;
    int rc = 0;

    if (sandbox_begin("shipped sixxs/pptp/tinc services") != 0)
        return;

    if (src == NULL)
        src = ".";
    copy_shipped_service(src, "sixxs");
    copy_shipped_service(src, "pptp");
    copy_shipped_service(src, "tinc");

    if (ctx_open(&vctx) == 0) {
        int proto6 = 0, proto47 = 0;
        int sixxs_udp_hb = 0, sixxs_udp_ayiya = 0, sixxs_tcp = 0;
        int tinc_tcp_ephemeral_src = 0, tinc_tcp_fixed_src = 0;
        int tinc_udp_fixed_src = 0;
        struct vrmr_list_node *n = NULL;

        rc = vrmr_services_load(&vctx, &vctx.services, &vctx.reg);
        sixxs = find_service(&vctx.services, "sixxs");
        pptp = find_service(&vctx.services, "pptp");
        tinc = find_service(&vctx.services, "tinc");
        t_ok(rc == 0, "shipped services load (%d)", rc);
        t_ok(sixxs != NULL && sixxs->active == TRUE,
                "shipped sixxs service is active by default");
        if (sixxs != NULL) {
            for (n = sixxs->PortrangeList.top; n != NULL; n = n->next) {
                struct vrmr_portdata *p = n->data;
                if (p == NULL)
                    continue;
                if (p->protocol == 6)
                    sixxs_tcp++;
                if (p->protocol == 17 && p->dst_low == 3874 &&
                        p->src_low == 1024 && p->src_high == 65535)
                    sixxs_udp_hb++;
                if (p->protocol == 17 && p->dst_low == 5072 &&
                        p->src_low == 1024 && p->src_high == 65535)
                    sixxs_udp_ayiya++;
            }
        }
        t_ok(sixxs_udp_hb == 1 && sixxs_udp_ayiya == 1 && sixxs_tcp == 0,
                "shipped sixxs has UDP 3874 heartbeat and UDP 5072 AYIYA "
                "ranges only (hb=%d ayiya=%d tcp=%d)",
                sixxs_udp_hb, sixxs_udp_ayiya, sixxs_tcp);
        if (pptp != NULL) {
            for (n = pptp->PortrangeList.top; n != NULL; n = n->next) {
                struct vrmr_portdata *p = n->data;
                if (p == NULL)
                    continue;
                if (p->protocol == 6)
                    proto6++;
                if (p->protocol == 47)
                    proto47++;
            }
        }
        t_ok(pptp != NULL && pptp->active == TRUE,
                "shipped pptp service is active");
        t_ok(proto6 == 1 && proto47 == 1,
                "shipped pptp has both TCP and GRE ranges (tcp=%d gre=%d)",
                proto6, proto47);
        if (tinc != NULL) {
            for (n = tinc->PortrangeList.top; n != NULL; n = n->next) {
                struct vrmr_portdata *p = n->data;
                if (p == NULL)
                    continue;
                if (p->protocol == 6 && p->dst_low == 655 &&
                        p->src_low == 1024 && p->src_high == 65535)
                    tinc_tcp_ephemeral_src++;
                if (p->protocol == 6 && p->dst_low == 655 &&
                        p->src_low == 655 && p->src_high == 0)
                    tinc_tcp_fixed_src++;
                if (p->protocol == 17 && p->dst_low == 655 &&
                        p->src_low == 655 && p->src_high == 0)
                    tinc_udp_fixed_src++;
            }
        }
        t_ok(tinc != NULL && tinc->active == TRUE,
                "shipped tinc service is active by default");
        t_ok(tinc_tcp_ephemeral_src == 1 && tinc_tcp_fixed_src == 0 &&
                        tinc_udp_fixed_src == 1,
                "shipped tinc accepts ephemeral TCP source ports and keeps "
                "the fixed UDP source port (tcp=%d bad_tcp=%d udp=%d)",
                tinc_tcp_ephemeral_src, tinc_tcp_fixed_src, tinc_udp_fixed_src);
        ctx_close(&vctx);
    }
    vrmr_test_sandbox_teardown();
}

int main(void)
{
    test_interface_boolean_values();
    test_interface_device_length();
    test_network_ipv6cidr_length();
    test_overlong_ip_values();
    test_service_malformed_values();
    test_shipped_services();

    return tap_finish();
}
