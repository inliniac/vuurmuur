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

/* Tier 0: tell_textdir() writing a textdir object file. The writer used to
 * reopen the object with "w+", ignore fprintf() and fclose() errors and return
 * 0, so a write fault left the object truncated while callers reported success
 * and audited the change. RLIMIT_FSIZE fails the write the same way a full
 * filesystem or quota does; the original object has to survive untouched. */

#include "config.h"
#include "vuurmuur.h"
#include "textdir/textdir_plugin.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

static const char fixture[] = "ACTIVE=\"Yes\"\n"
                              "MEMBER=\"pc1\"\n"
                              "COMMENT=\"keepme\"\n";

static char root[PATH_MAX];
static char rules_dir[PATH_MAX];
static char target_path[PATH_MAX];
static struct textdir_backend tb;
static int errors_seen;
static struct rlimit saved_fsize;
static void (*saved_sigxfsz)(int);
static int limit_is_set;

static int capture_error(int errorcode, const char *head ATTR_UNUSED,
        char *fmt ATTR_UNUSED, ...) ATTR_FMT_PRINTF(3, 4);
static int capture_error(int errorcode, const char *head ATTR_UNUSED,
        char *fmt ATTR_UNUSED, ...)
{
    (void)errorcode;
    errors_seen++;

    return 0;
}

static int write_target_contents(const char *content, mode_t mode)
{
    FILE *fp = NULL;
    size_t len = strlen(content);

    (void)unlink(target_path);
    fp = fopen(target_path, "w");
    if (fp == NULL)
        return -1;
    if (fwrite(content, 1, len, fp) != len) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0)
        return -1;
    if (chmod(target_path, mode) != 0)
        return -1;

    return 0;
}

static int write_target(mode_t mode)
{
    return write_target_contents(fixture, mode);
}

static int read_target(char *buf, size_t size)
{
    FILE *fp = NULL;
    size_t n = 0;

    if (size == 0)
        return -1;
    fp = fopen(target_path, "r");
    if (fp == NULL) {
        buf[0] = '\0';
        return -1;
    }
    n = fread(buf, 1, size - 1, fp);
    buf[n] = '\0';
    (void)fclose(fp);

    return (int)n;
}

static int count_dir_entries(const char *path)
{
    DIR *d = NULL;
    struct dirent *entry = NULL;
    int count = 0;

    d = opendir(path);
    if (d == NULL)
        return -1;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
                strcmp(entry->d_name, "..") == 0)
            continue;
        count++;
    }
    (void)closedir(d);

    return count;
}

static int begin_write_limit(rlim_t limit)
{
    struct rlimit rl;

    (void)fflush(stdout);
    (void)fflush(stderr);

    if (getrlimit(RLIMIT_FSIZE, &saved_fsize) != 0)
        return -1;

    rl.rlim_cur = limit;
    rl.rlim_max = saved_fsize.rlim_max;
    if (rl.rlim_cur > rl.rlim_max)
        rl.rlim_cur = rl.rlim_max;

    saved_sigxfsz = signal(SIGXFSZ, SIG_IGN);
    if (saved_sigxfsz == SIG_ERR)
        return -1;
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) {
        (void)signal(SIGXFSZ, saved_sigxfsz);
        return -1;
    }
    limit_is_set = 1;

    return 0;
}

static void end_write_limit(void)
{
    if (!limit_is_set)
        return;
    (void)setrlimit(RLIMIT_FSIZE, &saved_fsize);
    (void)signal(SIGXFSZ, saved_sigxfsz);
    limit_is_set = 0;
    (void)fflush(stdout);
    (void)fflush(stderr);
}

static void test_write_failure_keeps_original(void)
{
    char after[1024] = "";
    int r = 0;

    if (write_target(0640) != 0) {
        (void)tap_ok(0, "the textdir object fixture can be written");
        return;
    }

    errors_seen = 0;

    /* 20 bytes fits part of the fixture, so a writer that truncates in place
     * leaves a partial file instead of failing cleanly */
    if (begin_write_limit(20) != 0) {
        (void)tap_ok(0, "RLIMIT_FSIZE can be lowered for the failure test");
        return;
    }
    r = tell_textdir(&tb, "rules", "MEMBER", "pc2", 0, VRMR_TYPE_RULE);
    end_write_limit();

    (void)tap_int_eq("a write fault makes tell_textdir return -1", r, -1);
    (void)tap_ok(errors_seen > 0, "the write fault is reported as an error");
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("the failed write leaves the original contents intact",
            after, fixture);
    (void)tap_int_eq("the failed write leaves no temporary file behind",
            count_dir_entries(rules_dir), 1);
}

static void test_write_success(void)
{
    char after[1024] = "";
    struct stat before;
    struct stat after_st;
    int r = 0;

    if (write_target(0640) != 0) {
        (void)tap_ok(0, "the textdir object fixture can be written");
        return;
    }
    if (stat(target_path, &before) != 0) {
        (void)tap_ok(0, "the textdir object fixture can be stat'ed");
        return;
    }

    errors_seen = 0;
    r = tell_textdir(&tb, "rules", "MEMBER", "pc2", 0, VRMR_TYPE_RULE);
    (void)tap_int_eq("appending to a textdir object succeeds", r, 0);
    (void)tap_int_eq("the successful write reports no error", errors_seen, 0);
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("the object keeps the original lines and the new one",
            after,
            "ACTIVE=\"Yes\"\nMEMBER=\"pc1\"\nMEMBER=\"pc2\"\n"
            "COMMENT=\"keepme\"\n");
    (void)tap_int_eq("the replacement leaves no temporary file behind",
            count_dir_entries(rules_dir), 1);

    if (stat(target_path, &after_st) != 0) {
        (void)tap_ok(0, "the rewritten textdir object can be stat'ed");
        return;
    }
    (void)tap_int_eq("the replacement keeps the original file mode",
            (long)(after_st.st_mode & 07777), (long)(before.st_mode & 07777));
    (void)tap_int_eq("the replacement keeps the original owner",
            (long)after_st.st_uid, (long)before.st_uid);
    (void)tap_int_eq("the replacement keeps the original group",
            (long)after_st.st_gid, (long)before.st_gid);

    r = tell_textdir(&tb, "rules", "MEMBER", "pc3", 1, VRMR_TYPE_RULE);
    (void)tap_int_eq("overwriting a textdir value succeeds", r, 0);
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("the overwrite replaces the matching line only", after,
            "ACTIVE=\"Yes\"\nMEMBER=\"pc3\"\nCOMMENT=\"keepme\"\n");
}

static void test_missing_final_newline(void)
{
    char after[1024] = "";
    char answer[64] = "";
    int r = 0;

    /* appending after an existing key on a last line without a newline */
    if (write_target_contents("ACTIVE=\"Yes\"\nMEMBER=\"pc1\"", 0640) != 0) {
        (void)tap_ok(0, "the newline fixture can be written");
        return;
    }
    errors_seen = 0;
    r = tell_textdir(&tb, "rules", "MEMBER", "pc2", 0, VRMR_TYPE_RULE);
    (void)tap_int_eq("append after a line without final newline succeeds", r,
            0);
    (void)tap_int_eq("append without final newline reports no error",
            errors_seen, 0);
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("a missing final newline does not concatenate members",
            after, "ACTIVE=\"Yes\"\nMEMBER=\"pc1\"\nMEMBER=\"pc2\"\n");

    answer[0] = '\0';
    r = ask_textdir(&tb, "rules", "MEMBER", answer, sizeof(answer),
            VRMR_TYPE_RULE, 1);
    (void)tap_int_eq("the old member is still readable", r, 1);
    (void)tap_str_eq("the old member value is intact", answer, "pc1");
    r = ask_textdir(&tb, "rules", "MEMBER", answer, sizeof(answer),
            VRMR_TYPE_RULE, 1);
    (void)tap_int_eq("the appended member is readable separately", r, 1);
    (void)tap_str_eq("the appended member value is intact", answer, "pc2");
    (void)ask_textdir(&tb, "rules", "MEMBER", answer, sizeof(answer),
            VRMR_TYPE_RULE, 1);

    /* appending a new key at EOF after a line without a newline */
    if (write_target_contents("ACTIVE=\"Yes\"", 0640) != 0) {
        (void)tap_ok(0, "the new-key newline fixture can be written");
        return;
    }
    r = tell_textdir(&tb, "rules", "MEMBER", "pc2", 0, VRMR_TYPE_RULE);
    (void)tap_int_eq("new-key append after a line without newline succeeds", r,
            0);
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("new-key append starts on its own line", after,
            "ACTIVE=\"Yes\"\nMEMBER=\"pc2\"\n");

    answer[0] = '\0';
    r = ask_textdir(&tb, "rules", "ACTIVE", answer, sizeof(answer),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("the existing setting is still readable", r, 1);
    (void)tap_str_eq("the existing setting value is intact", answer, "Yes");
    answer[0] = '\0';
    r = ask_textdir(&tb, "rules", "MEMBER", answer, sizeof(answer),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("the new setting is readable", r, 1);
    (void)tap_str_eq("the new setting value is intact", answer, "pc2");
}

static void test_value_validation(void)
{
    char after[1024] = "";
    char big[700];
    char value[600];
    int r = 0;

    if (write_target(0640) != 0) {
        (void)tap_ok(0, "the validation fixture can be written");
        return;
    }

    errors_seen = 0;
    r = tell_textdir(&tb, "rules", "COMMENT", "note\"\nACTIVE=\"No", 1,
            VRMR_TYPE_RULE);
    (void)tap_int_eq("a value with a newline is rejected", r, -1);
    (void)tap_ok(errors_seen > 0, "the embedded newline is reported");
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("the rejected newline leaves the file untouched", after,
            fixture);

    memset(big, 'A', 600);
    big[600] = '\0';
    errors_seen = 0;
    r = tell_textdir(&tb, "rules", "COMMENT", big, 1, VRMR_TYPE_RULE);
    (void)tap_int_eq("an over-long value is rejected", r, -1);
    (void)tap_ok(errors_seen > 0, "the over-long value is reported");
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("the rejected over-long value leaves the file untouched",
            after, fixture);

    /* 7 + 500 + 4 = 511 bytes including the newline: the longest line the
     * 512-byte reader accepts */
    memset(big, 'B', 500);
    big[500] = '\0';
    errors_seen = 0;
    r = tell_textdir(&tb, "rules", "COMMENT", big, 1, VRMR_TYPE_RULE);
    (void)tap_int_eq("the longest readable value is accepted", r, 0);
    (void)tap_int_eq("the longest readable value reports no error",
            errors_seen, 0);
    value[0] = '\0';
    r = ask_textdir(&tb, "rules", "COMMENT", value, sizeof(value),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("the longest readable value round-trips", r, 1);
    (void)tap_str_eq("the longest readable value is not truncated", value,
            big);
}

static void test_append_prefix_match(void)
{
    char after[1024] = "";
    int r = 0;

    if (write_target_contents(
                "MEMBER=\"pc1\"\nMEMBER_EXTRA=\"foo\"\n", 0640) != 0) {
        (void)tap_ok(0, "the prefix fixture can be written");
        return;
    }
    r = tell_textdir(&tb, "rules", "MEMBER", "pc2", 0, VRMR_TYPE_RULE);
    (void)tap_int_eq("append with a longer key present succeeds", r, 0);
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("append inserts after the exact key, not its prefix",
            after, "MEMBER=\"pc1\"\nMEMBER=\"pc2\"\n"
                   "MEMBER_EXTRA=\"foo\"\n");
}

static void test_lowercase_key_roundtrip(void)
{
    char after[1024] = "";
    char answer[64] = "";
    int r = 0;

    if (write_target_contents("active=\"No\"\n", 0640) != 0) {
        (void)tap_ok(0, "the lowercase-key fixture can be written");
        return;
    }

    r = tell_textdir(&tb, "rules", "ACTIVE", "1", 1, VRMR_TYPE_RULE);
    (void)tap_int_eq("overwriting a lowercase key succeeds", r, 0);
    (void)read_target(after, sizeof(after));
    (void)tap_str_eq("the lowercase key is replaced instead of duplicated",
            after, "ACTIVE=\"1\"\n");

    answer[0] = '\0';
    r = ask_textdir(&tb, "rules", "ACTIVE", answer, sizeof(answer),
            VRMR_TYPE_RULE, 0);
    (void)tap_int_eq("the updated value is readable", r, 1);
    (void)tap_str_eq("the updated value is the written one", answer, "1");
}

static void test_existing_long_line_preserved(void)
{
    char content[700];
    char after[1024] = "";
    int r = 0;

    memset(content, 'C', 600);
    content[600] = '\0';
    if (snprintf(after, sizeof(after),
                "ACTIVE=\"Yes\"\nCOMMENT=\"%s\"\nIPADDRESS=\"10.0.0.5\"\n",
                content) >= (int)sizeof(after)) {
        (void)tap_ok(0, "the long-line fixture fits");
        return;
    }
    if (write_target_contents(after, 0640) != 0) {
        (void)tap_ok(0, "the long-line fixture can be written");
        return;
    }
    r = tell_textdir(&tb, "rules", "IPADDRESS", "10.0.0.6", 1,
            VRMR_TYPE_RULE);
    (void)tap_int_eq("editing next to an existing long line succeeds", r, 0);
    {
        char expected[800];

        (void)snprintf(expected, sizeof(expected),
                "ACTIVE=\"Yes\"\nCOMMENT=\"%s\"\nIPADDRESS=\"10.0.0.6\"\n",
                content);
        (void)read_target(after, sizeof(after));
        (void)tap_str_eq("an unrelated edit keeps the long line in one piece",
                after, expected);
    }
}

static int setup_tree(void)
{
    const char *tmpdir = getenv("TMPDIR");

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";

    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-textdirtell-XXXXXX",
                tmpdir) >= (int)sizeof(root) ||
            mkdtemp(root) == NULL)
        return -1;
    if (snprintf(rules_dir, sizeof(rules_dir), "%s/rules", root) >=
                    (int)sizeof(rules_dir) ||
            mkdir(rules_dir, 0700) < 0)
        return -1;
    (void)chmod(rules_dir, 0700);

    if (snprintf(target_path, sizeof(target_path), "%s/rules.conf",
                rules_dir) >= (int)sizeof(target_path))
        return -1;

    memset(&tb, 0, sizeof(tb));
    tb.backend_open = true;
    tb.cfg = &vrmr_test_ctx.conf;
    if (snprintf(tb.textdirlocation, sizeof(tb.textdirlocation), "%s",
                root) >= (int)sizeof(tb.textdirlocation))
        return -1;

    return 0;
}

static void cleanup_tree(void)
{
    DIR *d = opendir(rules_dir);

    if (d != NULL) {
        struct dirent *entry = NULL;
        char path[PATH_MAX];

        while ((entry = readdir(d)) != NULL) {
            if (strcmp(entry->d_name, ".") == 0 ||
                    strcmp(entry->d_name, "..") == 0)
                continue;
            if (snprintf(path, sizeof(path), "%s/%s", rules_dir,
                        entry->d_name) < (int)sizeof(path))
                (void)unlink(path);
        }
        (void)closedir(d);
    }
    (void)rmdir(rules_dir);
    (void)rmdir(root);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    /* the files we write are owned by us, not by root */
    vrmr_set_trusted_owner(geteuid(), getegid());
    vrprint.error = capture_error;

    if (setup_tree() != 0) {
        (void)fprintf(stdout, "Bail out! setup_tree failed\n");
        vrmr_test_teardown();
        return EXIT_FAILURE;
    }

    test_write_failure_keeps_original();
    test_write_success();
    test_missing_final_newline();
    test_value_validation();
    test_append_prefix_match();
    test_lowercase_key_roundtrip();
    test_existing_long_line_preserved();

    cleanup_tree();
    end_write_limit();
    vrmr_test_teardown();

    return tap_finish();
}
