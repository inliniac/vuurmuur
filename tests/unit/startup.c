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

/* Tier 0/1 startup handling:
 *  - `vuurmuur -c FILE` must apply the configfile override before the first
 *    config load, otherwise the initial settings come from the default file
 *    and only switch on the first reload;
 *  - a failed blocklist load at startup is fatal and leaves no partial list
 *    for a later ruleset generation to use.
 */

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
#include "main.h"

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

static char *read_file(const char *path)
{
    struct stat st;
    FILE *fp = fopen(path, "r");
    char *buf;

    if (fp == NULL || fstat(fileno(fp), &st) != 0) {
        if (fp != NULL)
            fclose(fp);
        return NULL;
    }
    if ((buf = malloc((size_t)st.st_size + 1)) == NULL) {
        fclose(fp);
        return NULL;
    }
    size_t n = fread(buf, 1, (size_t)st.st_size, fp);
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static int write_file(const char *path, const char *buf)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL)
        return -1;
    (void)fputs(buf, fp);
    (void)fclose(fp);
    return chmod(path, 0600);
}

/* returns a copy of orig with the LOGDIR line replaced, or removed when
 * logdir is NULL */
static char *config_with_logdir(const char *orig, const char *logdir)
{
    const char *at = strstr(orig, "LOGDIR=");
    const char *line_end;
    size_t prefix, suffix, n, need;
    char *out;

    if (at == NULL)
        return NULL;
    line_end = strchr(at, '\n');
    if (line_end == NULL)
        line_end = at + strlen(at);
    else
        line_end++;
    prefix = (size_t)(at - orig);
    suffix = strlen(line_end);
    need = prefix + (logdir != NULL ? strlen(logdir) + 32 : 0) + suffix + 1;
    if ((out = malloc(need)) == NULL)
        return NULL;
    memcpy(out, orig, prefix);
    n = prefix;
    if (logdir != NULL)
        n += (size_t)snprintf(out + n, need - n, "LOGDIR=\"%s\"\n", logdir);
    memcpy(out + n, line_end, suffix + 1);
    return out;
}

static void test_dash_c_initial_load(void)
{
    char root[PATH_MAX];
    char default_path[PATH_MAX], custom_path[PATH_MAX];
    char logcustom[PATH_MAX];
    char *orig = NULL, *line = NULL;
    size_t line_size;
    struct vrmr_ctx ctx;
    int r;

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), "simple") !=
            0) {
        t_ok(0, "-c: sandbox setup failed");
        return;
    }

    const char *sb = getenv("VUURMUUR_SYSCONFDIR");
    (void)snprintf(default_path, sizeof(default_path),
            "%s/vuurmuur/config.conf", sb);
    (void)snprintf(custom_path, sizeof(custom_path), "%s/custom.conf", sb);
    (void)snprintf(logcustom, sizeof(logcustom), "%s/logcustom", sb);
    if (mkdir(logcustom, 0700) != 0 && errno != EEXIST) {
        t_ok(0, "-c: cannot create custom logdir");
        vrmr_test_sandbox_teardown();
        return;
    }

    orig = read_file(default_path);
    if (orig == NULL) {
        t_ok(0, "-c: cannot read default config");
        vrmr_test_sandbox_teardown();
        return;
    }

    /* same configfile with a different LOGDIR and DROP_INVALID */
    (void)snprintf(logcustom, sizeof(logcustom), "%s/logcustom", sb);
    const char *logline = strstr(orig, "LOGDIR=");
    const char *drop = strstr(orig, "DROP_INVALID=\"Yes\"");
    if (logline == NULL || drop == NULL) {
        t_ok(0, "-c: fixture layout unexpected");
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }
    /* build the replacement LOGDIR line and swap DROP_INVALID too */
    line_size = strlen(orig) + 1024;
    line = malloc(line_size);
    if (line == NULL) {
        t_ok(0, "-c: out of memory");
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }
    size_t log_off = (size_t)(logline - orig);
    size_t line_end = log_off;
    while (orig[line_end] != '\0' && orig[line_end] != '\n')
        line_end++;
    size_t n = (size_t)snprintf(line, line_size, "%.*s", (int)log_off, orig);
    n += (size_t)snprintf(line + n, line_size - n, "LOGDIR=\"%s\"",
            logcustom);
    (void)snprintf(line + n, line_size - n, "%s", orig + line_end);
    char *d = strstr(line, "DROP_INVALID=\"Yes\"");
    if (d != NULL) {
        static const char replacement[] = "DROP_INVALID=\"No\"";
        size_t old_len = strlen("DROP_INVALID=\"Yes\"");

        /* shrink by one byte, keeping the rest of the line and its NUL */
        (void)memcpy(d, replacement, sizeof(replacement) - 1);
        (void)memmove(d + sizeof(replacement) - 1, d + old_len,
                strlen(d + old_len) + 1);
    }
    if (write_file(custom_path, line) != 0) {
        t_ok(0, "-c: cannot write custom config");
        free(line);
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }

    /* mirror main(): vrmr_init resets the config, the commandline is parsed,
       then the configfile override is applied before the initial load */
    memset(&ctx, 0, sizeof(ctx));
    if (vrmr_test_setup_ctx(&ctx, "vuurmuur") != 0) {
        t_ok(0, "-c: context setup failed");
        free(line);
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }
    memset(&cmdline, 0, sizeof(cmdline));
    (void)strlcpy(cmdline.configfile, custom_path, sizeof(cmdline.configfile));
    cmdline.configfile_set = TRUE;

    t_ok(strcmp(ctx.conf.configfile, default_path) == 0,
            "-c: vrmr_init starts from the compiled-in default config");

    cmdline_override_configfile(&ctx.conf);
    r = vrmr_init_config(&ctx.conf);
    t_ok(r >= VRMR_CNF_OK, "-c: initial config load succeeds (%d)", r);
    t_ok(strcmp(ctx.conf.configfile, custom_path) == 0,
            "-c: initial load reads the -c file (%s)", ctx.conf.configfile);
    t_ok(strcmp(ctx.conf.vuurmuur_logdir_location, logcustom) == 0,
            "-c: initial LOGDIR comes from the -c file (%s)",
            ctx.conf.vuurmuur_logdir_location);
    t_ok(ctx.conf.conntrack_invalid_drop == false,
            "-c: initial DROP_INVALID comes from the -c file");

    /* and the first reload keeps reading the same file */
    cmdline_override_config(&ctx.conf);
    r = vrmr_reload_config(&ctx.conf);
    t_ok(r >= VRMR_CNF_OK, "-c: reload succeeds (%d)", r);
    t_ok(strcmp(ctx.conf.vuurmuur_logdir_location, logcustom) == 0,
            "-c: reload still uses the -c LOGDIR");

    vrmr_test_teardown_ctx(&ctx);
    free(line);
    free(orig);
    vrmr_test_sandbox_teardown();
}

static void test_missing_logdir_sets_log_paths(void)
{
    char root[PATH_MAX];
    char default_path[PATH_MAX], missing_path[PATH_MAX];
    char expected[PATH_MAX], expected_error[PATH_MAX];
    char *orig = NULL, *mod = NULL;
    struct vrmr_ctx ctx;
    int r;

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), "simple") !=
            0) {
        t_ok(0, "missing-logdir: sandbox setup failed");
        return;
    }

    const char *sb = getenv("VUURMUUR_SYSCONFDIR");
    (void)snprintf(default_path, sizeof(default_path),
            "%s/vuurmuur/config.conf", sb);
    (void)snprintf(missing_path, sizeof(missing_path), "%s/missing-logs.conf",
            sb);
    orig = read_file(default_path);
    mod = orig != NULL ? config_with_logdir(orig, NULL) : NULL;
    if (mod == NULL || write_file(missing_path, mod) != 0) {
        t_ok(0, "missing-logdir: cannot prepare config");
        free(mod);
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    if (vrmr_test_setup_ctx(&ctx, "vuurmuur") != 0) {
        t_ok(0, "missing-logdir: context setup failed");
        free(mod);
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }
    (void)strlcpy(ctx.conf.configfile, missing_path,
            sizeof(ctx.conf.configfile));

    r = vrmr_init_config(&ctx.conf);
    t_ok(r == VRMR_CNF_W_MISSING_VAR,
            "missing-logdir: warning result is preserved (%d)", r);
    t_ok(strcmp(ctx.conf.vuurmuur_logdir_location,
                       VRMR_DEFAULT_LOGDIR_LOCATION) == 0,
            "missing-logdir: default logdir is selected (%s)",
            ctx.conf.vuurmuur_logdir_location);
    (void)snprintf(expected, sizeof(expected), "%s/vuurmuur.log",
            VRMR_DEFAULT_LOGDIR_LOCATION);
    (void)snprintf(expected_error, sizeof(expected_error), "%s/error.log",
            VRMR_DEFAULT_LOGDIR_LOCATION);
    t_ok(strcmp(ctx.conf.vuurmuurlog_location, expected) == 0,
            "missing-logdir: vuurmuur.log path is set (%s)",
            ctx.conf.vuurmuurlog_location);
    t_ok(strcmp(ctx.conf.errorlog_location, expected_error) == 0,
            "missing-logdir: error.log path is set (%s)",
            ctx.conf.errorlog_location);
    t_ok(strcmp(vrprint.infolog, expected) == 0,
            "missing-logdir: global info path is set");
    t_ok(strcmp(vrprint.errorlog, expected_error) == 0,
            "missing-logdir: global error path is set");
    t_ok(strcmp(vrprint.debuglog, ctx.conf.debuglog_location) == 0 &&
                    strcmp(vrprint.auditlog, ctx.conf.auditlog_location) == 0,
            "missing-logdir: global debug and audit paths are set");

    vrmr_test_teardown_ctx(&ctx);
    free(mod);
    free(orig);
    vrmr_test_sandbox_teardown();
}

static void test_reload_logdir_transaction(void)
{
    char root[PATH_MAX];
    char default_path[PATH_MAX], config_path[PATH_MAX];
    char oldlog[PATH_MAX], newlog[PATH_MAX];
    char old_error[PATH_MAX + 32], old_info[PATH_MAX + 32],
            old_debug[PATH_MAX + 32], old_audit[PATH_MAX + 32];
    char linkpath[PATH_MAX + 32];
    char *orig = NULL, *mod = NULL;
    struct vrmr_ctx ctx;
    int r;

    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), "simple") !=
            0) {
        t_ok(0, "reload-logdir: sandbox setup failed");
        return;
    }

    const char *sb = getenv("VUURMUUR_SYSCONFDIR");
    (void)snprintf(default_path, sizeof(default_path),
            "%s/vuurmuur/config.conf", sb);
    (void)snprintf(config_path, sizeof(config_path), "%s/reload-logs.conf",
            sb);
    (void)snprintf(oldlog, sizeof(oldlog), "%s/logold", sb);
    (void)snprintf(newlog, sizeof(newlog), "%s/lognew", sb);
    if (mkdir(oldlog, 0700) != 0 || mkdir(newlog, 0700) != 0) {
        t_ok(0, "reload-logdir: cannot create log directories");
        vrmr_test_sandbox_teardown();
        return;
    }
    /* a dangling symlink makes check_logfile() fail even as root: open()
     * gets ENOENT and O_CREAT|O_EXCL gets EEXIST */
    (void)snprintf(linkpath, sizeof(linkpath), "%s/vuurmuur.log", newlog);
    if (symlink("missing-target", linkpath) != 0) {
        t_ok(0, "reload-logdir: cannot create failing log symlink");
        vrmr_test_sandbox_teardown();
        return;
    }

    orig = read_file(default_path);
    mod = orig != NULL ? config_with_logdir(orig, oldlog) : NULL;
    if (mod == NULL || write_file(config_path, mod) != 0) {
        t_ok(0, "reload-logdir: cannot prepare initial config");
        free(mod);
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }

    memset(&ctx, 0, sizeof(ctx));
    if (vrmr_test_setup_ctx(&ctx, "vuurmuur") != 0) {
        t_ok(0, "reload-logdir: context setup failed");
        free(mod);
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }
    (void)strlcpy(ctx.conf.configfile, config_path,
            sizeof(ctx.conf.configfile));

    r = vrmr_init_config(&ctx.conf);
    t_ok(r >= VRMR_CNF_OK,
            "reload-logdir: initial config load succeeds (%d)", r);
    (void)snprintf(old_error, sizeof(old_error), "%s/error.log", oldlog);
    (void)snprintf(old_info, sizeof(old_info), "%s/vuurmuur.log", oldlog);
    (void)snprintf(old_debug, sizeof(old_debug), "%s/debug.log", oldlog);
    (void)snprintf(old_audit, sizeof(old_audit), "%s/audit.log", oldlog);
    t_ok(strcmp(vrprint.errorlog, old_error) == 0 &&
                    strcmp(vrprint.infolog, old_info) == 0 &&
                    strcmp(vrprint.debuglog, old_debug) == 0 &&
                    strcmp(vrprint.auditlog, old_audit) == 0,
            "reload-logdir: accepted config sets global log paths");

    free(mod);
    mod = config_with_logdir(orig, newlog);
    if (mod == NULL || write_file(config_path, mod) != 0) {
        t_ok(0, "reload-logdir: cannot prepare failing config");
        vrmr_test_teardown_ctx(&ctx);
        free(mod);
        free(orig);
        vrmr_test_sandbox_teardown();
        return;
    }

    r = vrmr_reload_config(&ctx.conf);
    t_ok(r < VRMR_CNF_OK,
            "reload-logdir: unwritable-logfile reload is rejected (%d)", r);
    t_ok(strcmp(ctx.conf.vuurmuur_logdir_location, oldlog) == 0,
            "reload-logdir: rejected reload keeps the old config (%s)",
            ctx.conf.vuurmuur_logdir_location);
    t_ok(strcmp(ctx.conf.errorlog_location, old_error) == 0,
            "reload-logdir: rejected reload keeps conf log paths");
    t_ok(strcmp(vrprint.errorlog, old_error) == 0 &&
                    strcmp(vrprint.infolog, old_info) == 0 &&
                    strcmp(vrprint.debuglog, old_debug) == 0 &&
                    strcmp(vrprint.auditlog, old_audit) == 0,
            "reload-logdir: rejected reload keeps global log paths");

    vrmr_test_teardown_ctx(&ctx);
    free(mod);
    free(orig);
    vrmr_test_sandbox_teardown();
}

/* stub blocklist backend: asks return 1 for one entry then the scripted
 * value, simulating a read failure part way through the file */
static int ask_answer[4] = {0};
static int ask_pos = 0;
static int ask_entries = 0;

static int stub_ask(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        const char *question ATTR_UNUSED, char *answer, size_t max_answer,
        enum vrmr_objecttypes type ATTR_UNUSED, int multi ATTR_UNUSED)
{
    int r;

    if (ask_pos >= 4)
        return (-1);
    r = ask_answer[ask_pos++];
    if (r == 1) {
        (void)snprintf(answer, max_answer, "block 10.0.0.%d\n",
                ++ask_entries + 8);
    }
    return r;
}

static char *stub_list(void *backend ATTR_UNUSED, char *name ATTR_UNUSED,
        int *zonetype ATTR_UNUSED, enum vrmr_backend_types type ATTR_UNUSED)
{
    return NULL;
}

static int stub_add(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        enum vrmr_objecttypes type ATTR_UNUSED)
{
    return 0;
}

static struct vrmr_plugin_data stub_rf = {
        .ask = stub_ask,
        .list = stub_list,
        .add = stub_add,
};

static void test_blocklist_startup_failure(void)
{
    int r;

    if (vrmr_test_setup() < 0) {
        t_ok(0, "blocklist startup: context setup failed");
        return;
    }
    vrmr_test_ctx.rf = &stub_rf;

    /* one entry, then the backend read fails */
    ask_answer[0] = 1;
    ask_answer[1] = -1;
    ask_answer[2] = 0;
    ask_answer[3] = 0;
    ask_pos = 0;
    ask_entries = 0;
    memset(&vrmr_test_ctx.blocklist, 0, sizeof(vrmr_test_ctx.blocklist));

    r = startup_load_blocklist(&vrmr_test_ctx);
    t_ok(r < 0, "blocklist startup: partial read is refused (%d)", r);
    t_ok(vrmr_test_ctx.blocklist.list.len == 0 &&
                    vrmr_test_ctx.blocklist.list.top == NULL,
            "blocklist startup: partial entries are cleaned up");

    /* a complete read still succeeds and keeps its entries */
    ask_answer[0] = 1;
    ask_answer[1] = 0;
    ask_answer[2] = 0;
    ask_answer[3] = 0;
    ask_pos = 0;
    ask_entries = 0;
    memset(&vrmr_test_ctx.blocklist, 0, sizeof(vrmr_test_ctx.blocklist));
    r = startup_load_blocklist(&vrmr_test_ctx);
    t_ok(r == 0, "blocklist startup: complete read succeeds (%d)", r);
    t_ok(vrmr_test_ctx.blocklist.list.len == 1,
            "blocklist startup: complete read keeps its entry");

    (void)vrmr_list_cleanup(&vrmr_test_ctx.blocklist.list);
    vrmr_test_teardown();
}

int main(void)
{
    test_dash_c_initial_load();
    test_missing_logdir_sets_log_paths();
    test_reload_logdir_transaction();
    test_blocklist_startup_failure();

    return tap_finish();
}
