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

#include "config.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "session.h"

static long now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long)ts.tv_sec * 1000L + (long)(ts.tv_nsec / 1000000L);
}

static void raw_append(struct tui_session *s, const char *buf, size_t n)
{
    if (s->raw_len + n > s->raw_cap) {
        size_t cap = s->raw_cap == 0 ? 8192 : s->raw_cap;
        while (cap < s->raw_len + n)
            cap *= 2;
        unsigned char *p = realloc(s->raw, cap);
        if (p == NULL)
            return;
        s->raw = p;
        s->raw_cap = cap;
    }
    memcpy(s->raw + s->raw_len, buf, n);
    s->raw_len += n;
}

static void raw_dump(const struct tui_session *s)
{
    if (s->raw == NULL || s->raw_len == 0)
        return;
    (void)fprintf(stderr, "# raw-output-hex begin (%zu bytes)\n", s->raw_len);
    for (size_t i = 0; i < s->raw_len; i += 96) {
        size_t end = i + 96 < s->raw_len ? i + 96 : s->raw_len;
        (void)fprintf(stderr, "# RAWHEX ");
        for (size_t j = i; j < end; j++)
            (void)fprintf(stderr, "%02x", s->raw[j]);
        (void)fprintf(stderr, "\n");
    }
    (void)fprintf(stderr, "# raw-output-hex end\n");
}

int tui_session_start_setup(struct tui_session *s, const char *tests_dir,
        const char *bin, int cols, int rows, const char *prefix,
        tui_session_setup_fn setup)
{
    char *argv[] = {(char *)bin, NULL};

    memset(s, 0, sizeof(*s));
    s->cols = cols;
    s->rows = rows;
    (void)snprintf(s->name, sizeof(s->name), "%s", prefix);
    (void)snprintf(s->prefix, sizeof(s->prefix), "%s-%dx%d", prefix, cols,
            rows);

    if (tui_fixture_create(&s->fx, tests_dir) != 0)
        return -1;
    if (setup != NULL && setup(s->fx.root) != 0) {
        tui_fixture_destroy(&s->fx);
        return -1;
    }
    if (tui_screen_init(&s->scr, rows, cols) != 0) {
        tui_fixture_destroy(&s->fx);
        return -1;
    }
    if (tui_pty_spawn(&s->pty, bin, argv, rows, cols) != 0) {
        tui_screen_free(&s->scr);
        tui_fixture_destroy(&s->fx);
        return -1;
    }
    if (!tui_session_wait(s, "Main Menu", 8000)) {
        (void)tap_ok(0, "startup did not reach main menu");
        tui_screen_dump(&s->scr, "startup");
        return -1;
    }
    (void)tui_session_wait(s, "Quit", 2000);
    tui_session_quiet(s);
    return 0;
}

int tui_session_start(struct tui_session *s, const char *tests_dir,
        const char *bin, int cols, int rows, const char *prefix)
{
    return tui_session_start_setup(
            s, tests_dir, bin, cols, rows, prefix, NULL);
}

int tui_session_resize(struct tui_session *s, int rows, int cols)
{
    if (s == NULL || rows <= 0 || cols <= 0)
        return -1;
    if (tui_screen_resize(&s->scr, rows, cols) != 0)
        return -1;
    if (tui_pty_resize(&s->pty, rows, cols) != 0)
        return -1;
    s->rows = rows;
    s->cols = cols;
    (void)snprintf(s->prefix, sizeof(s->prefix), "%s-%dx%d", s->name, cols,
            rows);
    return 0;
}

void tui_session_close(struct tui_session *s)
{
    tui_pty_close(&s->pty);
    tui_screen_free(&s->scr);
    tui_fixture_destroy(&s->fx);
    free(s->raw);
    s->raw = NULL;
    s->raw_len = 0;
    s->raw_cap = 0;
}

/* Wait for one PTY read and feed it to the screen model. */
static ssize_t session_pump(struct tui_session *s, int timeout_ms)
{
    char buf[4096];
    ssize_t n = tui_pty_read(&s->pty, buf, sizeof(buf), timeout_ms);

    if (n > 0) {
        raw_append(s, buf, (size_t)n);
        tui_screen_feed(&s->scr, buf, (size_t)n);
    }
    return n;
}

/* Drain output already buffered by the pty without waiting for more. */
static void session_drain(struct tui_session *s)
{
    while (session_pump(s, 0) > 0)
        ;
}

/* The coverage-instrumented child can be descheduled between frame writes.
 * A 120ms idle window was observed to be too short on a busy CI runner, so
 * require a longer no-output window before trusting a snapshot. */
#define TUI_QUIET_IDLE_MS 250

int tui_session_wait(struct tui_session *s, const char *needle, int timeout_ms)
{
    long deadline = now_ms() + timeout_ms;

    for (;;) {
        session_drain(s);
        if (tui_screen_contains(&s->scr, needle))
            return 1;
        if (now_ms() >= deadline)
            break;
        if (session_pump(s, 25) < 0)
            break;
    }
    session_drain(s);
    return tui_screen_contains(&s->scr, needle);
}

void tui_session_quiet(struct tui_session *s)
{
    for (int i = 0; i < 10000; i++) {
        if (session_pump(s, TUI_QUIET_IDLE_MS) <= 0)
            break;
    }
}

int tui_session_contains(struct tui_session *s, const char *needle)
{
    return tui_screen_contains(&s->scr, needle);
}

int tui_session_wait_absent(
        struct tui_session *s, const char *needle, int timeout_ms)
{
    long deadline = now_ms() + timeout_ms;

    for (;;) {
        session_drain(s);
        if (!tui_screen_contains(&s->scr, needle))
            return 1;
        if (now_ms() >= deadline)
            break;
        if (session_pump(s, 25) < 0)
            break;
    }
    session_drain(s);
    return !tui_screen_contains(&s->scr, needle);
}

void tui_session_send(struct tui_session *s, const char *str)
{
    (void)tui_pty_send(&s->pty, str, strlen(str));
}

static char *replace_all(char *text, const char *needle, const char *repl)
{
    size_t needle_len = strlen(needle);
    size_t repl_len = strlen(repl);
    size_t count = 0;
    size_t old_len = strlen(text);
    char *out = NULL;
    const char *p = text;
    const char *src = text;
    size_t o = 0;

    if (needle_len == 0)
        return text;
    while ((p = strstr(p, needle)) != NULL) {
        count++;
        p += needle_len;
    }
    if (count == 0)
        return text;
    out = malloc(old_len + count * (repl_len + 1) + 1);
    if (out == NULL) {
        free(text);
        return NULL;
    }
    while ((p = strstr(src, needle)) != NULL) {
        size_t n = (size_t)(p - src);
        memcpy(out + o, src, n);
        o += n;
        memcpy(out + o, repl, repl_len);
        o += repl_len;
        src = p + needle_len;
    }
    (void)strcpy(out + o, src);
    free(text);
    return out;
}

static char *normalize_snapshot(char *snap, const char *root)
{
    if (snap == NULL)
        return NULL;

    if (root != NULL && root[0] != '\0') {
        char *masked = strdup(root);
        size_t len = masked != NULL ? strlen(masked) : 0;
        if (masked == NULL) {
            free(snap);
            return NULL;
        }
        if (len >= 6)
            memcpy(masked + len - 6, "XXXXXX", 6);
        else if (len > 0)
            memset(masked, 'X', len);
        snap = replace_all(snap, root, masked);
        free(masked);
        if (snap == NULL)
            return NULL;
    }
    snap = replace_all(snap, PACKAGE_VERSION, "X.Y.Z");
    return snap;
}

static int read_file(const char *path, char **out, size_t *len_out)
{
    FILE *fp = fopen(path, "rb");
    char *buf = NULL;
    long size = 0;

    *out = NULL;
    *len_out = 0;
    if (fp == NULL)
        return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    size = ftell(fp);
    if (size < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    buf = malloc((size_t)size + 1);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }
    if (size > 0 && fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        free(buf);
        fclose(fp);
        return -1;
    }
    buf[size] = '\0';
    fclose(fp);
    *out = buf;
    *len_out = (size_t)size;
    return 0;
}

static void report_snapshot_diff(const char *want, const char *got)
{
    const char *a = want;
    const char *b = got;
    int line = 1;
    char wl[512] = "";
    char gl[512] = "";
    size_t wn = 0;
    size_t gn = 0;

    while (*a != '\0' && *b != '\0' && *a == *b) {
        if (*a == '\n')
            line++;
        a++;
        b++;
    }
    while (wn + 1 < sizeof(wl) && a[wn] != '\0' && a[wn] != '\n')
        wn++;
    while (gn + 1 < sizeof(gl) && b[gn] != '\0' && b[gn] != '\n')
        gn++;
    memcpy(wl, a, wn);
    memcpy(gl, b, gn);
    wl[wn] = '\0';
    gl[gn] = '\0';
    tap_note("first difference at line %d", line);
    tap_note("golden: %s", wl);
    tap_note("actual: %s", gl);
}

int tui_session_expect_snapshot(struct tui_session *s, const char *tests_dir,
        const char *name, int update)
{
    char base_path[PATH_MAX];
    char variant_path[PATH_MAX];
    char msg[160] = "";
    const char *path = base_path;
    char *snap = tui_screen_snapshot(&s->scr);
    char *got = normalize_snapshot(snap, s->fx.root);
    char *want = NULL;
    size_t want_len = 0;
    int ok = 0;

    if (got == NULL) {
        (void)tap_ok(0, "snapshot allocation failed");
        return 0;
    }
    if (snprintf(base_path, sizeof(base_path), "%s/tui/screens/%s-%dx%d.screen",
                tests_dir, name, s->cols, s->rows) >= (int)sizeof(base_path) ||
            snprintf(variant_path, sizeof(variant_path),
                    "%s/tui/screens/%s-%dx%d.noipv6.screen", tests_dir, name,
                    s->cols, s->rows) >= (int)sizeof(variant_path)) {
        (void)tap_ok(0, "snapshot path too long");
        free(got);
        return 0;
    }
#ifndef IPV6_ENABLED
    /* An IPv4-only build hides the IPv6 fields, so the canonical screen can
     * differ. Where a .noipv6 variant exists it is the golden for this build. */
    if (access(variant_path, R_OK) == 0)
        path = variant_path;
#endif
    if (update) {
        char dir[PATH_MAX] = "";
        FILE *fp = NULL;
        (void)snprintf(dir, sizeof(dir), "%s/tui/screens", tests_dir);
        if (mkdir(dir, 0700) < 0 && errno != EEXIST) {
            (void)tap_ok(0, "cannot create snapshot directory");
            free(got);
            return 0;
        }
#ifndef IPV6_ENABLED
        /* Keep the canonical IPv6-enabled screens as the base corpus: only a
         * screen that actually differs in this build gets a .noipv6 variant. */
        {
            char *base = NULL;
            size_t base_len = 0;
            int differs = 1;

            if (read_file(base_path, &base, &base_len) == 0) {
                differs = strcmp(base, got) != 0;
                free(base);
            }
            path = differs ? variant_path : base_path;
            if (!differs)
                (void)remove(variant_path);
            (void)base_len;
        }
#endif
        fp = fopen(path, "wb");
        if (fp == NULL) {
            (void)tap_ok(0, "cannot write snapshot golden");
            free(got);
            return 0;
        }
        ok = fwrite(got, 1, strlen(got), fp) == strlen(got);
        fclose(fp);
        (void)snprintf(msg, sizeof(msg), "%s: %s snapshot updated",
                s->prefix, name);
        (void)tap_ok(ok, msg);
        free(got);
        return ok;
    }
    if (read_file(path, &want, &want_len) != 0) {
        (void)snprintf(msg, sizeof(msg), "%s: %s snapshot golden missing",
                s->prefix, name);
        (void)tap_ok(0, msg);
        tap_note("expected %s; run `make check UPDATE=--update`", path);
        tui_screen_dump(&s->scr, "actual");
        free(got);
        return 0;
    }
    if (strcmp(want, got) == 0) {
        (void)snprintf(msg, sizeof(msg), "%s: %s snapshot matches",
                s->prefix, name);
        ok = 1;
        (void)tap_ok(ok, msg);
    } else {
        (void)snprintf(msg, sizeof(msg), "%s: %s snapshot differs",
                s->prefix, name);
        (void)tap_ok(0, msg);
        report_snapshot_diff(want, got);
        tui_screen_dump(&s->scr, "actual");
        raw_dump(s);
    }
    free(want);
    free(got);
    (void)want_len;
    return ok;
}

int tui_session_expect(struct tui_session *s, const char *needle,
        const char *what)
{
    char msg[256] = "";
    int ok = tui_session_wait(s, needle, 4000);

    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(ok, msg);
    if (!ok) {
        tap_note("expected to find '%s'", needle);
        tui_screen_dump(&s->scr, "screen");
    }
    return ok;
}

static int session_count(struct tui_session *s, const char *needle)
{
    char *snap = tui_screen_snapshot(&s->scr);
    size_t nlen = strlen(needle);
    int count = 0;

    if (snap == NULL || nlen == 0) {
        free(snap);
        return 0;
    }
    for (const char *p = snap; (p = strstr(p, needle)) != NULL; p += nlen)
        count++;
    free(snap);
    return count;
}

int tui_session_expect_occurrences(struct tui_session *s, const char *needle,
        int want, const char *what)
{
    char msg[256] = "";
    long deadline = now_ms() + 4000;
    int ok = 0;

    for (;;) {
        session_drain(s);
        if (session_count(s, needle) >= want) {
            ok = 1;
            break;
        }
        if (now_ms() >= deadline)
            break;
        if (session_pump(s, 25) < 0)
            break;
    }
    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(ok, msg);
    if (!ok) {
        tap_note("expected at least %d occurrences of '%s', got %d", want,
                needle, session_count(s, needle));
        tui_screen_dump(&s->scr, "screen");
    }
    return ok;
}

int tui_session_raw_contains(
        struct tui_session *s, const char *needle, const char *what)
{
    char msg[256] = "";
    size_t nlen = strlen(needle);
    int found = 0;

    if (nlen > 0 && s->raw != NULL && s->raw_len >= nlen) {
        for (size_t i = 0; i + nlen <= s->raw_len; i++) {
            if (memcmp(s->raw + i, needle, nlen) == 0) {
                found = 1;
                break;
            }
        }
    }
    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(found, msg);
    if (!found)
        tap_note("raw output does not contain '%s'", needle);
    return found;
}

int tui_session_expect_absent(struct tui_session *s, const char *needle,
        int timeout_ms, const char *what)
{
    char msg[256] = "";
    int ok = tui_session_wait_absent(s, needle, timeout_ms);

    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(ok, msg);
    if (!ok) {
        tap_note("text '%s' is still on screen", needle);
        tui_screen_dump(&s->scr, "screen");
    }
    return ok;
}

int tui_session_absolutely_not_contains(
        struct tui_session *s, const char *needle, const char *what)
{
    char msg[256] = "";
    int absent = !tui_session_contains(s, needle);

    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(absent, msg);
    if (!absent)
        tap_note("unexpected text '%s' still on screen", needle);
    return absent;
}

int tui_session_file_contains(struct tui_session *s, const char *relpath,
        const char *needle, const char *what)
{
    char path[PATH_MAX];
    char msg[256] = "";
    char *buf = NULL;
    size_t len = 0;
    const char *root = getenv("VUURMUUR_SYSCONFDIR");
    int ok = 0;

    if (root != NULL &&
            snprintf(path, sizeof(path), "%s/%s", root, relpath) <
                    (int)sizeof(path) &&
            read_file(path, &buf, &len) == 0) {
        ok = strstr(buf, needle) != NULL;
        free(buf);
    }
    (void)len;
    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(ok, msg);
    if (!ok)
        tap_note("expected '%s' in %s/%s", needle, root ? root : "?", relpath);
    return ok;
}

int tui_session_file_not_contains(struct tui_session *s, const char *relpath,
        const char *needle, const char *what)
{
    char path[PATH_MAX];
    char msg[256] = "";
    char *buf = NULL;
    size_t len = 0;
    const char *root = getenv("VUURMUUR_SYSCONFDIR");
    int ok = 0;

    if (root != NULL &&
            snprintf(path, sizeof(path), "%s/%s", root, relpath) <
                    (int)sizeof(path) &&
            read_file(path, &buf, &len) == 0) {
        ok = strstr(buf, needle) == NULL;
        free(buf);
    }
    (void)len;
    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(ok, msg);
    if (!ok)
        tap_note("unexpected '%s' in %s/%s", needle, root ? root : "?", relpath);
    return ok;
}

int tui_session_file_count(struct tui_session *s, const char *relpath,
        const char *needle, int want, const char *what)
{
    char path[PATH_MAX];
    char msg[256] = "";
    char *buf = NULL;
    size_t len = 0;
    const char *root = getenv("VUURMUUR_SYSCONFDIR");
    int count = 0;
    int ok = 0;

    if (root != NULL &&
            snprintf(path, sizeof(path), "%s/%s", root, relpath) <
                    (int)sizeof(path) &&
            read_file(path, &buf, &len) == 0) {
        const char *p = buf;
        while ((p = strstr(p, needle)) != NULL) {
            count++;
            p += strlen(needle);
        }
        free(buf);
        ok = count == want;
    }
    (void)len;
    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(ok, msg);
    if (!ok)
        tap_note("expected %d occurrences of '%s' in %s/%s, got %d", want,
                needle, root ? root : "?", relpath, count);
    return ok;
}

int tui_session_file_missing(
        struct tui_session *s, const char *relpath, const char *what)
{
    char path[PATH_MAX];
    char msg[256] = "";
    const char *root = getenv("VUURMUUR_SYSCONFDIR");
    struct stat st;
    int ok = 0;

    if (root != NULL &&
            snprintf(path, sizeof(path), "%s/%s", root, relpath) <
                    (int)sizeof(path)) {
        ok = stat(path, &st) != 0;
    }
    (void)snprintf(msg, sizeof(msg), "%s: %s", s->prefix, what);
    (void)tap_ok(ok, msg);
    if (!ok)
        tap_note("expected %s/%s to be absent", root ? root : "?", relpath);
    return ok;
}

int tui_session_wait_exit(struct tui_session *s, int timeout_ms)
{
    char buf[4096];
    long deadline = now_ms() + timeout_ms;

    while (now_ms() < deadline) {
        if (tui_pty_reap(&s->pty))
            return 1;
        ssize_t n = tui_pty_read(&s->pty, buf, sizeof(buf), 20);
        if (n > 0)
            tui_screen_feed(&s->scr, buf, (size_t)n);
    }
    return tui_pty_reap(&s->pty);
}

void tui_session_main_item(struct tui_session *s, int index)
{
    tui_session_send(s, TUI_HOME);
    for (int i = 0; i < index; i++)
        tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
}
