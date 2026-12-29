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

/* Tier 1: the exported vrmr_load() must propagate a failed interface load.
 * It used to compare the 0/-1 result with "< -1", so the failure was ignored
 * and the function returned success with a partially loaded interface list. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/sandbox.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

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

/* an invalid BW_IN_UNIT makes vrmr_read_interface_info() fail */
static int break_lan_conf(void)
{
    char path[PATH_MAX] = "";
    const char *sb = getenv("VUURMUUR_SYSCONFDIR");
    FILE *fp = NULL;

    if (sb == NULL)
        return -1;
    if (snprintf(path, sizeof(path), "%s/state/interfaces/lan.conf", sb) >=
            (int)sizeof(path))
        return -1;

    fp = fopen(path, "w");
    if (fp == NULL)
        return -1;
    (void)fputs("ACTIVE=\"Yes\"\n"
                "IPADDRESS=\"10.0.0.1\"\n"
                "DEVICE=\"eth9\"\n"
                "VIRTUAL=\"No\"\n"
                "BW_IN_UNIT=\"bogus\"\n"
                "RULE=\"\"\n"
                "COMMENT=\"lan\"\n",
            fp);
    (void)fclose(fp);
    return chmod(path, 0600);
}

static void unload_ctx(struct vrmr_ctx *ctx)
{
    (void)vrmr_backends_unload(&ctx->conf, ctx);
    vrmr_rules_cleanup_list(&ctx->rules);
    vrmr_destroy_zonedatalist(&ctx->zones);
    vrmr_destroy_interfaceslist(&ctx->interfaces);
    vrmr_destroy_serviceslist(&ctx->services);
    (void)vrmr_list_cleanup(&ctx->blocklist.list);
    vrmr_test_teardown_ctx(ctx);
}

static void test_vrmr_load(int broken, int want_rc, size_t want_ifaces,
        const char *what)
{
    char root[PATH_MAX] = "";
    struct vrmr_ctx ctx;
    int rc = 0;

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), "simple") !=
            0) {
        t_ok(0, "%s: sandbox setup failed", what);
        return;
    }
    if (broken && break_lan_conf() != 0) {
        t_ok(0, "%s: could not break the lan interface fixture", what);
        vrmr_test_sandbox_teardown();
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    if (vrmr_test_setup_ctx(&ctx, "vuurmuur") != 0) {
        t_ok(0, "%s: context setup failed", what);
        vrmr_test_sandbox_teardown();
        return;
    }

    rc = vrmr_load(&ctx);
    t_ok(rc == want_rc, "%s: vrmr_load returns %d (got %d)", what, want_rc,
            rc);
    t_ok(ctx.interfaces.list.len == want_ifaces,
            "%s: interface list has %zu entries (got %u)", what, want_ifaces,
            ctx.interfaces.list.len);

    unload_ctx(&ctx);
    vrmr_test_sandbox_teardown();
}

int main(void)
{
    test_vrmr_load(0, 0, 2, "vrmr-load: valid fixture");
    test_vrmr_load(1, -1, 0,
            "vrmr-load: interface load failure is propagated and cleaned up");

    return tap_finish();
}
