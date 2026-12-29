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

/* Tier 0: ask_textdir() keeps its file handle open across multi=1 calls, so
 * the handle must stay bound to the object it was opened for. After an
 * abandoned multi loop, the next multi=1 ask for another object must read that
 * object's file instead of continuing in the stale one, and closing the
 * backend must not leak the open handle. */

#include "config.h"
#include "vuurmuur.h"
#include "textdir/textdir_plugin.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

static char root[PATH_MAX];
static char rules_dir[PATH_MAX];
static struct textdir_backend tb;

static int write_file(const char *path, const char *content)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL)
        return -1;
    if (fputs(content, fp) == EOF) {
        (void)fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static int setup_tree(void)
{
    const char *tmpdir = getenv("TMPDIR");
    char path[PATH_MAX];

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";
    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-textdirask-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL)
        return -1;
    if (snprintf(rules_dir, sizeof(rules_dir), "%s/rules", root) >=
                    (int)sizeof(rules_dir) ||
            mkdir(rules_dir, 0700) < 0)
        return -1;
    (void)chmod(rules_dir, 0700);

    if (snprintf(path, sizeof(path), "%s/blocklist.conf", rules_dir) >=
                    (int)sizeof(path) ||
            write_file(path, "RULE=\"block 10.0.0.1\"\n"
                             "RULE=\"block 10.0.0.2\"\n") != 0)
        return -1;
    if (snprintf(path, sizeof(path), "%s/rules.conf", rules_dir) >=
                    (int)sizeof(path) ||
            write_file(path, "RULE=\"accept service any\"\n") != 0)
        return -1;

    (void)memset(&tb, 0, sizeof(tb));
    tb.backend_open = true;
    tb.cfg = &vrmr_test_ctx.conf;
    if (snprintf(tb.textdirlocation, sizeof(tb.textdirlocation), "%s",
                root) >= (int)sizeof(tb.textdirlocation))
        return -1;

    return 0;
}

static void cleanup_tree(void)
{
    char path[PATH_MAX];

    if (snprintf(path, sizeof(path), "%s/blocklist.conf", rules_dir) <
            (int)sizeof(path))
        (void)unlink(path);
    if (snprintf(path, sizeof(path), "%s/rules.conf", rules_dir) <
            (int)sizeof(path))
        (void)unlink(path);
    (void)rmdir(rules_dir);
    (void)rmdir(root);
}

static void test_multi_handle_bound_to_object(void)
{
    char answer[128] = "";
    int r = 0;

    r = ask_textdir(&tb, "blocklist", "RULE", answer, sizeof(answer),
            VRMR_TYPE_RULE, 1);
    (void)tap_int_eq("ask: first multi value from blocklist", r, 1);
    (void)tap_str_eq("ask: blocklist starts at its first entry", answer,
            "block 10.0.0.1");
    (void)tap_ok(tb.file != NULL,
            "ask: multi handle stays open between iterations");

    /* Abandon the blocklist loop after one value and ask for another object
     * with multi=1: this must not continue in blocklist.conf. */
    answer[0] = '\0';
    r = ask_textdir(&tb, "rules", "RULE", answer, sizeof(answer),
            VRMR_TYPE_RULE, 1);
    (void)tap_int_eq("ask: rules read after an abandoned blocklist loop", r, 1);
    (void)tap_str_eq("ask: the new object is read from its own file", answer,
            "accept service any");

    r = ask_textdir(&tb, "rules", "RULE", answer, sizeof(answer),
            VRMR_TYPE_RULE, 1);
    (void)tap_int_eq("ask: the rules multi loop ends at its own EOF", r, 0);
    (void)tap_ok(tb.file == NULL, "ask: a finished multi loop closes the file");
}

static int write_blocklist_long(size_t prefix_len, char fill,
        const char *tail)
{
    char path[PATH_MAX];
    char content[2048] = "";
    size_t pos = 0;
    size_t i = 0;

    if (snprintf(path, sizeof(path), "%s/blocklist.conf", rules_dir) >=
            (int)sizeof(path))
        return -1;

    pos += (size_t)snprintf(content + pos, sizeof(content) - pos,
            "COMMENT=\"");
    for (i = 0; i < prefix_len && pos + 1 < sizeof(content); i++)
        content[pos++] = fill;
    if (pos + 1 < sizeof(content))
        content[pos++] = '"';
    if (pos + 1 < sizeof(content))
        content[pos++] = '\n';
    if (snprintf(content + pos, sizeof(content) - pos, "%s", tail) >=
            (int)(sizeof(content) - pos))
        return -1;
    return write_file(path, content);
}

static int write_blocklist_split_key(void)
{
    char path[PATH_MAX];
    char content[1024] = "";
    size_t pos = 0;
    size_t i = 0;

    if (snprintf(path, sizeof(path), "%s/blocklist.conf", rules_dir) >=
            (int)sizeof(path))
        return -1;

    pos += (size_t)snprintf(content + pos, sizeof(content) - pos,
            "COMMENT=\"");
    for (i = 0; i < 502; i++)
        content[pos++] = 'B';
    (void)snprintf(content + pos, sizeof(content) - pos, "ACTIVE=\"No\"\n");
    return write_file(path, content);
}

static void restore_blocklist(void)
{
    char path[PATH_MAX];

    if (snprintf(path, sizeof(path), "%s/blocklist.conf", rules_dir) <
            (int)sizeof(path))
        (void)write_file(path, "RULE=\"block 10.0.0.1\"\n"
                               "RULE=\"block 10.0.0.2\"\n");
}

static void test_overlong_line_rejected(void)
{
    char answer[600] = "";
    char long_value[501];
    int r = 0;

    /* a 600-byte value on one physical line must be an error, not a
     * truncated value */
    if (write_blocklist_long(600, 'A', "ACTIVE=\"No\"\n") != 0) {
        (void)tap_ok(0, "the overlong comment fixture can be written");
        restore_blocklist();
        return;
    }
    r = ask_textdir(&tb, "blocklist", "COMMENT", answer, sizeof(answer),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("ask: an over-long line returns -1", r, -1);

    /* a key that starts only in the continuation of one physical line must
     * not be parsed as a separate setting */
    if (write_blocklist_split_key() != 0) {
        (void)tap_ok(0, "the split-key fixture can be written");
        restore_blocklist();
        return;
    }
    r = ask_textdir(&tb, "blocklist", "ACTIVE", answer, sizeof(answer),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("ask: a continuation key is not read as a setting", r,
            -1);

    /* the longest newline-terminated line the 512-byte buffer accepts still
     * reads normally */
    memset(long_value, 'C', 500);
    long_value[500] = '\0';
    if (write_blocklist_long(500, 'C', "") != 0) {
        (void)tap_ok(0, "the max-length fixture can be written");
        restore_blocklist();
        return;
    }
    r = ask_textdir(&tb, "blocklist", "COMMENT", answer, sizeof(answer),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("ask: the longest valid line is accepted", r, 1);
    (void)tap_str_eq("ask: the longest valid value is intact", answer,
            long_value);

    restore_blocklist();
}

static void test_close_releases_open_handle(void)
{
    char answer[128] = "";
    int r = 0;

    r = ask_textdir(&tb, "blocklist", "RULE", answer, sizeof(answer),
            VRMR_TYPE_RULE, 1);
    (void)tap_int_eq("ask: blocklist reopens for the close test", r, 1);
    (void)tap_ok(tb.file != NULL, "ask: the handle is open before close");

    r = close_textdir(&tb, VRMR_BT_RULES);
    (void)tap_int_eq("ask: closing the backend succeeds", r, 0);
    (void)tap_ok(tb.file == NULL,
            "ask: closing the backend releases the open object file");
}

static void test_too_long_value_reports_code(void)
{
    char small[4] = "";
    int r = 0;

    r = ask_textdir(&tb, "rules", "RULE", small, sizeof(small),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("ask: an overlong value returns VRMR_ASK_TOO_LONG", r,
            VRMR_ASK_TOO_LONG);
    (void)tap_ok(tb.file == NULL,
            "ask: a too-long value closes the object handle");
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    vrmr_set_trusted_owner(geteuid(), getegid());

    if (setup_tree() != 0) {
        (void)fprintf(stdout, "Bail out! setup_tree failed\n");
        vrmr_test_teardown();
        return EXIT_FAILURE;
    }

    test_multi_handle_bound_to_object();
    test_overlong_line_rejected();
    test_too_long_value_reports_code();
    test_close_releases_open_handle();

    cleanup_tree();
    vrmr_test_teardown();

    return tap_finish();
}
