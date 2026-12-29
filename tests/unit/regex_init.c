/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by   *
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

/* Tier 0: vrmr_regex_setup()/vrmr_deinit() lifecycle. A failed setup used to
 * leave the struct uninitialised or half built while the setdown branch
 * regfree()d every pointer unconditionally, so vrmr_deinit() after a failed
 * vrmr_init() crashed on stack garbage. */

#include "config.h"
#include "vuurmuur.h"

#include <dlfcn.h>
#include <errno.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../lib/tap.h"

static int fail_regcomp_at = -1;
static int regcomp_calls = 0;

/* The test binary defines regcomp so calls made inside the shared library are
 * interposed; resolve the real implementation with dlsym. */
static int (*real_regcomp_fn)(regex_t *, const char *, int);

int regcomp(regex_t *preg, const char *pattern, int cflags)
{
    if (real_regcomp_fn == NULL) {
        void *sym = dlsym(RTLD_NEXT, "regcomp");

        if (sym == NULL)
            return REG_BADPAT;
        memcpy(&real_regcomp_fn, &sym, sizeof(real_regcomp_fn));
    }
    regcomp_calls++;
    if (fail_regcomp_at > 0 && regcomp_calls == fail_regcomp_at)
        return REG_BADPAT;
    return real_regcomp_fn(preg, pattern, cflags);
}

static void reset_regcomp_fault(int fail_at)
{
    regcomp_calls = 0;
    fail_regcomp_at = fail_at;
}

static int noop_error(int errorcode ATTR_UNUSED, const char *head ATTR_UNUSED,
        char *fmt ATTR_UNUSED, ...) ATTR_FMT_PRINTF(3, 4);
static int noop_error(int errorcode ATTR_UNUSED, const char *head ATTR_UNUSED,
        char *fmt ATTR_UNUSED, ...)
{
    return 0;
}

static int capture_begin(FILE **fp_out, int *saved_out)
{
    FILE *fp = tmpfile();

    if (fp == NULL)
        return -1;
    (void)fflush(stdout);
    *saved_out = dup(STDOUT_FILENO);
    if (*saved_out < 0) {
        (void)fclose(fp);
        return -1;
    }
    if (dup2(fileno(fp), STDOUT_FILENO) < 0) {
        (void)close(*saved_out);
        (void)fclose(fp);
        return -1;
    }
    *fp_out = fp;
    return 0;
}

static void capture_end(FILE *fp, int saved)
{
    (void)fflush(stdout);
    (void)dup2(saved, STDOUT_FILENO);
    (void)close(saved);
    (void)fclose(fp);
}

static int reg_is_clear(const struct vrmr_regex *reg)
{
    return reg->zonename == NULL && reg->zone_part == NULL &&
           reg->network_part == NULL && reg->host_part == NULL &&
           reg->servicename == NULL && reg->interfacename == NULL &&
           reg->macaddr == NULL && reg->configline == NULL;
}

static void test_failed_init_deinit_survives(void)
{
    struct vrmr_ctx ctx;
    char longdir[600];
    FILE *fp = NULL;
    int saved = -1;
    int r = 0;

    memset(longdir, 'x', sizeof(longdir) - 1);
    longdir[sizeof(longdir) - 1] = '\0';
    setenv("VUURMUUR_SYSCONFDIR", longdir, 1);

    /* no memset: this is the uninitialised ctx a library caller has */
    memset(&ctx, 0xAA, sizeof(ctx));

    if (capture_begin(&fp, &saved) != 0) {
        (void)tap_ok(0, "regex-init: stdout can be captured");
        unsetenv("VUURMUUR_SYSCONFDIR");
        return;
    }
    r = vrmr_init(&ctx, "unit");
    vrmr_deinit(&ctx);
    capture_end(fp, saved);
    unsetenv("VUURMUUR_SYSCONFDIR");

    (void)tap_int_eq("regex-init: a long sysconfdir fails vrmr_init", r, -1);
    (void)tap_ok(reg_is_clear(&ctx.reg),
            "regex-init: a failed pre-init leaves the regexes clear");
    (void)tap_ok(1, "regex-init: vrmr_deinit after a failed vrmr_init survives");
}

static void test_init_regex_failure_deinit_survives(void)
{
    struct vrmr_ctx ctx;
    FILE *fp = NULL;
    int saved = -1;
    int r = 0;

    memset(&ctx, 0xAA, sizeof(ctx));
    reset_regcomp_fault(2);

    if (capture_begin(&fp, &saved) != 0) {
        (void)tap_ok(0, "regex-init: stdout can be captured");
        fail_regcomp_at = -1;
        return;
    }
    r = vrmr_init(&ctx, "unit");
    capture_end(fp, saved);
    fail_regcomp_at = -1;

    (void)tap_int_eq("regex-init: a mid-setup regcomp failure fails init", r,
            -1);
    (void)tap_ok(reg_is_clear(&ctx.reg),
            "regex-init: a failed regex setup leaves no partial pointers");
    vrmr_deinit(&ctx);
    (void)tap_ok(1, "regex-init: deinit after failed regex setup survives");
}

static void test_regex_setup_cleanup(void)
{
    struct vrmr_regex reg;
    int r = 0;

    vrprint.error = noop_error;

    /* failure part way through releases exactly what was compiled */
    memset(&reg, 0xAA, sizeof(reg));
    reset_regcomp_fault(3);
    r = vrmr_regex_setup(1, &reg);
    fail_regcomp_at = -1;
    (void)tap_int_eq("regex-init: setup failure returns -1", r, -1);
    (void)tap_ok(reg_is_clear(&reg),
            "regex-init: setup failure leaves every pointer NULL");
    (void)tap_int_eq("regex-init: setdown after setup failure succeeds",
            vrmr_regex_setup(0, &reg), 0);

    /* a successful setup can be released twice */
    memset(&reg, 0, sizeof(reg));
    (void)tap_int_eq("regex-init: setup succeeds",
            vrmr_regex_setup(1, &reg), 0);
    (void)tap_int_eq("regex-init: setdown succeeds",
            vrmr_regex_setup(0, &reg), 0);
    (void)tap_ok(reg_is_clear(&reg), "regex-init: setdown clears all pointers");
    (void)tap_int_eq("regex-init: a second setdown is harmless",
            vrmr_regex_setup(0, &reg), 0);
}

int main(void)
{
    unsetenv("VUURMUUR_SYSCONFDIR");
    unsetenv("VUURMUUR_DATADIR");
    unsetenv("VUURMUUR_TRAFFIC_DIR");

    test_failed_init_deinit_survives();
    test_init_regex_failure_deinit_survives();
    test_regex_setup_cleanup();

    return tap_finish();
}
