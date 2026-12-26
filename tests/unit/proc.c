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

/* Tier 0: vrmr_set_proc_entry() and the result of writing a proc entry.
 * /proc is mapped onto /dev by the test seam, so /proc/full becomes /dev/full:
 * the write/close fails with ENOSPC even though fopen() succeeded. Both the
 * wildcard and the plain path have to report that failure instead of logging
 * success, while a write that does land keeps working and bash_out is left
 * alone. */

#include "config.h"
#include "vuurmuur.h"
#include "vrmr_exec_priv.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static char captured[16384];
static int captured_errors;

static void capture_append(
        const char *kind, const char *head, const char *fmt, va_list ap)
{
    char msg[2048];
    size_t used = strlen(captured);

    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    if (used < sizeof(captured) - 1) {
        (void)snprintf(captured + used, sizeof(captured) - used,
                "%s%s%s%s\n", kind, head == NULL ? "" : head,
                head == NULL ? "" : ": ", msg);
    }
}

static int capture_error(int errorcode, const char *head, char *fmt, ...)
{
    va_list ap;

    (void)errorcode;
    captured_errors++;
    va_start(ap, fmt);
    capture_append("error ", head, fmt, ap);
    va_end(ap);

    return 0;
}

static int capture_info(const char *head, char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    capture_append("info ", head, fmt, ap);
    va_end(ap);

    return 0;
}

static int capture_debug(const char *head, char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    capture_append("debug ", head, fmt, ap);
    va_end(ap);

    return 0;
}

static void capture_reset(void)
{
    captured[0] = '\0';
    captured_errors = 0;
}

static int captured_has(const char *needle)
{
    return strstr(captured, needle) != NULL;
}

/* bash_out writes the command to stdout instead of the proc entry. Redirect
 * stdout around the call so the TAP stream stays clean and the exact command
 * can be compared. */
static int run_bash_out(
        const char *proc_entry, const char *who, char *out, size_t size)
{
    FILE *tmp = tmpfile();
    int saved = -1;
    int retval;
    size_t n = 0;

    if (tmp == NULL)
        return -2;

    (void)fflush(stdout);
    saved = dup(STDOUT_FILENO);
    if (saved < 0 || dup2(fileno(tmp), STDOUT_FILENO) < 0) {
        if (saved >= 0)
            (void)close(saved);
        (void)fclose(tmp);
        return -2;
    }

    capture_reset();
    retval = vrmr_set_proc_entry(
            &vrmr_test_ctx.conf, proc_entry, 1, who);
    (void)fflush(stdout);
    (void)dup2(saved, STDOUT_FILENO);
    (void)close(saved);

    rewind(tmp);
    n = fread(out, 1, size - 1, tmp);
    out[n] = '\0';
    (void)fclose(tmp);

    return retval;
}

static void test_write_failure(void)
{
    int r;

    vrmr_set_proc_prefix("/dev");

    capture_reset();
    r = vrmr_set_proc_entry(&vrmr_test_ctx.conf, "/proc/full", 1, NULL);
    (void)tap_int_eq("non-wildcard write to /dev/full returns -1", r, -1);
    (void)tap_ok(!captured_has("succesfull"),
            "non-wildcard write to /dev/full does not report success");
    (void)tap_ok(captured_errors > 0,
            "non-wildcard write to /dev/full reports an error");

    capture_reset();
    r = vrmr_set_proc_entry(&vrmr_test_ctx.conf, "/proc/*", 1, "full");
    (void)tap_int_eq("wildcard write to /dev/full returns -1", r, -1);
    (void)tap_ok(!captured_has("succesfull"),
            "wildcard write to /dev/full does not report success");
    (void)tap_ok(captured_errors > 0,
            "wildcard write to /dev/full reports an error");
}

static void test_write_success(void)
{
    int r;

    vrmr_set_proc_prefix("/dev");

    capture_reset();
    r = vrmr_set_proc_entry(&vrmr_test_ctx.conf, "/proc/null", 1, NULL);
    (void)tap_int_eq("non-wildcard write to /dev/null returns 0", r, 0);
    (void)tap_ok(captured_has("succesfull"),
            "non-wildcard successful write reports success");
    (void)tap_int_eq(
            "non-wildcard successful write reports no error", captured_errors, 0);

    capture_reset();
    r = vrmr_set_proc_entry(&vrmr_test_ctx.conf, "/proc/*", 1, "null");
    (void)tap_int_eq("wildcard write to /dev/null returns 0", r, 0);
    (void)tap_ok(captured_has("succesfull"),
            "wildcard successful write reports success");
    (void)tap_int_eq(
            "wildcard successful write reports no error", captured_errors, 0);
}

static void test_write_target(void)
{
    char dir[] = "/tmp/vuurmuur-proc-XXXXXX";
    char path[PATH_MAX];
    char got[8] = "";
    FILE *fp = NULL;
    int r;

    if (mkdtemp(dir) == NULL) {
        (void)tap_ok(0, "temp directory for the proc target");
        return;
    }

    (void)snprintf(path, sizeof(path), "%s/probe", dir);
    vrmr_set_proc_prefix(dir);

    capture_reset();
    r = vrmr_set_proc_entry(&vrmr_test_ctx.conf, "/proc/probe", 1, NULL);
    (void)tap_int_eq("write to a temp proc entry returns 0", r, 0);
    (void)tap_int_eq(
            "write to a temp proc entry reports no error", captured_errors, 0);

    fp = fopen(path, "r");
    if (fp != NULL) {
        if (fgets(got, sizeof(got), fp) == NULL)
            got[0] = '\0';
        (void)fclose(fp);
    }
    (void)tap_str_eq("the value reaches the temp proc entry", got, "1");

    (void)unlink(path);
    (void)rmdir(dir);
}

static void test_bash_out(void)
{
    char out[512] = "";
    int r;

    vrmr_set_proc_prefix("/dev");
    vrmr_test_ctx.conf.bash_out = TRUE;

    r = run_bash_out("/proc/full", NULL, out, sizeof(out));
    (void)tap_int_eq("bash_out non-wildcard returns 0", r, 0);
    (void)tap_str_eq("bash_out non-wildcard prints the echo command", out,
            "echo \"1\" > /proc/full\n");
    (void)tap_int_eq("bash_out non-wildcard reports no error", captured_errors,
            0);

    out[0] = '\0';
    r = run_bash_out("/proc/*", "full", out, sizeof(out));
    (void)tap_int_eq("bash_out wildcard returns 0", r, 0);
    (void)tap_str_eq("bash_out wildcard prints the echo command", out,
            "echo \"1\" > /proc/full\n");
    (void)tap_int_eq(
            "bash_out wildcard reports no error", captured_errors, 0);

    vrmr_test_ctx.conf.bash_out = FALSE;
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    /* the wildcard path logs success through vrmr_debug(MEDIUM, ...) */
    vrmr_debug_level = MEDIUM;
    vrprint.error = capture_error;
    vrprint.info = capture_info;
    vrprint.debug = capture_debug;

    test_write_failure();
    test_write_success();
    test_write_target();
    test_bash_out();

    vrmr_set_proc_prefix(NULL);
    vrmr_test_teardown();

    return tap_finish();
}
