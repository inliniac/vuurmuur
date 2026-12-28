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

/* TUI smoke test: start the real vuurmuur_conf binary on a fixture tree in a
 * pty at 80x24 and 135x40, reach the main menu, compare the canonical screen
 * grid snapshot, and exit cleanly. */

#include "config.h"

#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "fixture.h"
#include "pty.h"
#include "screen.h"

static long now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long)ts.tv_sec * 1000L + (long)(ts.tv_nsec / 1000000L);
}

static int pump_until(struct tui_pty *pty, struct tui_screen *scr,
        const char *needle, int timeout_ms)
{
    char buf[4096];
    long deadline = now_ms() + timeout_ms;

    while (now_ms() < deadline) {
        if (tui_screen_contains(scr, needle))
            return 1;
        ssize_t n = tui_pty_read(pty, buf, sizeof(buf), 25);
        if (n > 0) {
            tui_screen_feed(scr, buf, (size_t)n);
        } else if (n < 0) {
            break;
        }
    }
    return tui_screen_contains(scr, needle);
}

static void pump_quiet(struct tui_pty *pty, struct tui_screen *scr)
{
    char buf[4096];

    for (int i = 0; i < 10000; i++) {
        ssize_t n = tui_pty_read(pty, buf, sizeof(buf), 50);
        if (n > 0)
            tui_screen_feed(scr, buf, (size_t)n);
        else
            break;
    }
}

static int wait_exit(struct tui_pty *pty, struct tui_screen *scr,
        int timeout_ms)
{
    char buf[4096];
    long deadline = now_ms() + timeout_ms;

    while (now_ms() < deadline) {
        if (tui_pty_reap(pty))
            return 1;
        ssize_t n = tui_pty_read(pty, buf, sizeof(buf), 20);
        if (n > 0)
            tui_screen_feed(scr, buf, (size_t)n);
    }
    return tui_pty_reap(pty);
}

static char *read_file(const char *path, size_t *len_out)
{
    FILE *fp = fopen(path, "rb");
    char *buf = NULL;
    long size = 0;

    *len_out = 0;
    if (fp == NULL)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    size = ftell(fp);
    if (size < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    buf = malloc((size_t)size + 1);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    if (size > 0 && fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    buf[size] = '\0';
    fclose(fp);
    *len_out = (size_t)size;
    return buf;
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

/* The main menu prints Vuurmuur's version; keep it out of the layout golden
 * so a version bump does not churn the snapshots. */
static char *normalize_version(char *snap)
{
    const char *ver = PACKAGE_VERSION;
    const char *repl = "X.Y.Z";
    size_t ver_len = strlen(ver);
    size_t repl_len = strlen(repl);
    size_t count = 0;
    size_t old_len = strlen(snap);
    char *out = NULL;
    const char *p = snap;
    const char *s = snap;
    size_t o = 0;

    if (ver_len == 0)
        return snap;
    while ((p = strstr(p, ver)) != NULL) {
        count++;
        p += ver_len;
    }
    if (count == 0)
        return snap;
    out = malloc(old_len + count * (repl_len + 1) + 1);
    if (out == NULL) {
        free(snap);
        return NULL;
    }
    while ((p = strstr(s, ver)) != NULL) {
        size_t n = (size_t)(p - s);
        memcpy(out + o, s, n);
        o += n;
        memcpy(out + o, repl, repl_len);
        o += repl_len;
        s = p + ver_len;
    }
    (void)strcpy(out + o, s);
    free(snap);
    return out;
}

static int expect_snapshot(const struct tui_screen *scr, const char *name,
        int cols, int rows, const char *tests_dir, int update)
{
    char path[PATH_MAX];
    char msg[160] = "";
    char *got = normalize_version(tui_screen_snapshot(scr));
    char *want = NULL;
    size_t want_len = 0;
    int ok = 0;

    if (got == NULL) {
        (void)tap_ok(0, "snapshot allocation failed");
        return 0;
    }
    if (snprintf(path, sizeof(path), "%s/tui/screens/%s-%dx%d.screen",
                tests_dir, name, cols, rows) >= (int)sizeof(path)) {
        (void)tap_ok(0, "snapshot path too long");
        free(got);
        return 0;
    }

    if (update) {
        FILE *fp = NULL;
        char dir[PATH_MAX] = "";
        (void)snprintf(dir, sizeof(dir), "%s/tui/screens", tests_dir);
        if (mkdir(dir, 0700) < 0 && errno != EEXIST) {
            (void)tap_ok(0, "cannot create snapshot directory");
            free(got);
            return 0;
        }
        fp = fopen(path, "wb");
        if (fp == NULL) {
            (void)tap_ok(0, "cannot write snapshot golden");
            free(got);
            return 0;
        }
        if (fwrite(got, 1, strlen(got), fp) != strlen(got))
            ok = 0;
        else
            ok = 1;
        fclose(fp);
        (void)snprintf(msg, sizeof(msg), "%dx%d: %s snapshot updated", cols,
                rows, name);
        (void)tap_ok(ok, msg);
        free(got);
        return ok;
    }

    want = read_file(path, &want_len);
    if (want == NULL) {
        (void)snprintf(msg, sizeof(msg), "%dx%d: %s snapshot golden missing",
                cols, rows, name);
        (void)tap_ok(0, msg);
        tap_note("expected %s; run `make check UPDATE=--update`", path);
        tui_screen_dump(scr, "actual");
        free(got);
        return 0;
    }
    (void)want_len;
    if (strcmp(want, got) == 0) {
        (void)snprintf(msg, sizeof(msg), "%dx%d: %s snapshot matches", cols,
                rows, name);
        ok = 1;
        (void)tap_ok(ok, msg);
    } else {
        (void)snprintf(msg, sizeof(msg), "%dx%d: %s snapshot differs", cols,
                rows, name);
        (void)tap_ok(0, msg);
        report_snapshot_diff(want, got);
        tui_screen_dump(scr, "actual");
        tap_note("update with `make check UPDATE=--update`");
    }
    free(want);
    free(got);
    return ok;
}

static int resize_pty_and_screen(
        struct tui_pty *pty, struct tui_screen *scr, int rows, int cols)
{
    if (tui_screen_resize(scr, rows, cols) != 0)
        return -1;
    if (tui_pty_resize(pty, rows, cols) != 0)
        return -1;
    return 0;
}

/* Phase 1: main menu resize, selection preservation across layouts, the
 * below-minimum too-small overlay and restoration after growing back. */
static void main_menu_resize_test(
        const char *tests_dir, const char *bin, int update)
{
    struct tui_fixture fx;
    struct tui_pty pty;
    struct tui_screen scr;
    char *argv[] = {(char *)bin, NULL};
    int ok = 0;

    if (tui_fixture_create(&fx, tests_dir) != 0) {
        (void)tap_ok(0, "resize: fixture setup");
        return;
    }
    if (tui_screen_init(&scr, 24, 80) != 0) {
        (void)tap_ok(0, "resize: screen init");
        tui_fixture_destroy(&fx);
        return;
    }
    if (tui_pty_spawn(&pty, bin, argv, 24, 80) != 0) {
        (void)tap_ok(0, "resize: pty spawn");
        tui_screen_free(&scr);
        tui_fixture_destroy(&fx);
        return;
    }

    ok = pump_until(&pty, &scr, "Main Menu", 8000);
    ok = ok && pump_until(&pty, &scr, "Ready.", 3000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: initial main menu at 80x24");

    /* Select BlockList so state preservation is observable. */
    (void)tui_pty_send(&pty, "\x1bOB", 3);
    ok = pump_until(&pty, &scr, "-BlockList", 3000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: BlockList selected before resize");

    (void)tap_int_eq("resize: grow 80x24 -> 100x30",
            resize_pty_and_screen(&pty, &scr, 30, 100), 0);
    ok = pump_until(&pty, &scr, "Main Menu", 5000);
    ok = ok && pump_until(&pty, &scr, "Ready.", 3000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: main menu redrawn at 100x30");
    (void)tap_ok(tui_screen_contains(&scr, "-BlockList"),
            "resize: selection preserved at 100x30");
    (void)expect_snapshot(&scr, "main-menu-resized", 100, 30, tests_dir,
            update);

    (void)tap_int_eq("resize: shrink 100x30 -> 70x20",
            resize_pty_and_screen(&pty, &scr, 20, 70), 0);
    ok = pump_until(&pty, &scr, "Terminal too small", 5000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: too-small overlay at 70x20");
    (void)expect_snapshot(&scr, "too-small", 70, 20, tests_dir, update);

    /* Grow back to the same 100x30 size that was active before the overlay:
     * exercises the no-shell-rebuild restore path. */
    (void)tap_int_eq("resize: grow 70x20 -> 100x30",
            resize_pty_and_screen(&pty, &scr, 30, 100), 0);
    ok = pump_until(&pty, &scr, "Main Menu", 5000);
    ok = ok && pump_until(&pty, &scr, "Ready.", 3000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: main menu restored at 100x30");
    (void)tap_ok(tui_screen_contains(&scr, "-BlockList"),
            "resize: selection preserved after too-small overlay");
    (void)expect_snapshot(&scr, "main-menu-resized", 100, 30, tests_dir,
            update);

    /* Boundary check: 79 columns is too small, 80x24 is valid. */
    (void)tap_int_eq("resize: shrink 100x30 -> 79x24",
            resize_pty_and_screen(&pty, &scr, 24, 79), 0);
    ok = pump_until(&pty, &scr, "Terminal too small", 5000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: 79x24 is treated as too small");

    (void)tap_int_eq("resize: grow 79x24 -> 80x24",
            resize_pty_and_screen(&pty, &scr, 24, 80), 0);
    ok = pump_until(&pty, &scr, "Main Menu", 5000);
    ok = ok && pump_until(&pty, &scr, "Ready.", 3000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: main menu restored at 80x24");
    (void)tap_ok(tui_screen_contains(&scr, "-BlockList"),
            "resize: selection preserved at 80x24");

    /* Restore default selection and verify the canonical 80x24 snapshot. */
    (void)tui_pty_send(&pty, "\x1bOA", 3);
    ok = pump_until(&pty, &scr, "-Rules", 3000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: selection returned to Rules");
    (void)expect_snapshot(&scr, "main-menu", 80, 24, tests_dir, update);

    (void)tap_int_eq("resize: grow 80x24 -> 135x40",
            resize_pty_and_screen(&pty, &scr, 40, 135), 0);
    ok = pump_until(&pty, &scr, "Main Menu", 5000);
    ok = ok && pump_until(&pty, &scr, "Ready.", 3000);
    pump_quiet(&pty, &scr);
    (void)tap_ok(ok, "resize: main menu redrawn at 135x40");
    (void)expect_snapshot(&scr, "main-menu", 135, 40, tests_dir, update);

    (void)tui_pty_send(&pty, "q", 1);
    ok = wait_exit(&pty, &scr, 3000);
    (void)tap_ok(ok, "resize: q exits cleanly");
    if (ok) {
        (void)tap_int_eq("resize: exit status 0", tui_pty_exit_code(&pty), 0);
    }

    tui_pty_close(&pty);
    tui_screen_free(&scr);
    tui_fixture_destroy(&fx);
}

/* Under a UTF-8 locale, screen/tmux advertise U8 and ncurses normally
 * draws ACS borders as Unicode line-drawing characters.  vuurmuur_conf
 * forces the terminal ACS mapping for those terminals so the output is
 * locale-independent.  Run the smoke snapshot once with screen-256color
 * to cover that path; screen sends ACS via SO/SI, which the VT parser
 * handles. */
static void screen_utf8_acs_test(
        const char *tests_dir, const char *bin, int update)
{
    struct tui_fixture fx;
    struct tui_pty pty;
    struct tui_screen scr;
    char *argv[] = {(char *)bin, NULL};
    int ok = 0;

    if (setlocale(LC_CTYPE, "C.UTF-8") == NULL) {
        (void)tap_ok(1, "screen-256color UTF-8 ACS test skipped: "
                        "C.UTF-8 locale unavailable");
        return;
    }
    if (tui_fixture_create(&fx, tests_dir) != 0) {
        (void)tap_ok(0, "screen-256color UTF-8 ACS fixture setup");
        return;
    }
    if (tui_screen_init(&scr, 24, 80) != 0) {
        (void)tap_ok(0, "screen-256color UTF-8 ACS screen init");
        tui_fixture_destroy(&fx);
        return;
    }
    if (setenv("LC_ALL", "C.UTF-8", 1) != 0 ||
            setenv("TERM", "screen-256color", 1) != 0) {
        (void)tap_ok(0, "screen-256color UTF-8 ACS environment");
        tui_screen_free(&scr);
        tui_fixture_destroy(&fx);
        return;
    }
    if (tui_pty_spawn(&pty, bin, argv, 24, 80) != 0) {
        (void)tap_ok(0, "screen-256color UTF-8 ACS pty spawn");
        tui_screen_free(&scr);
        tui_fixture_destroy(&fx);
        return;
    }

    ok = pump_until(&pty, &scr, "Main Menu", 8000);
    if (!ok && tui_pty_reap(&pty)) {
        tap_note("screen-256color terminfo unavailable, skipping ACS test");
        tui_pty_close(&pty);
        tui_screen_free(&scr);
        tui_fixture_destroy(&fx);
        return;
    }
    (void)tap_ok(ok, "screen-256color UTF-8: main menu appears");
    if (ok) {
        (void)pump_until(&pty, &scr, "Quit", 3000);
        pump_quiet(&pty, &scr);
        (void)expect_snapshot(
                &scr, "main-menu", 80, 24, tests_dir, update);
    } else {
        tui_screen_dump(&scr, "screen");
    }

    (void)tui_pty_send(&pty, "q", 1);
    (void)wait_exit(&pty, &scr, 3000);
    tui_pty_close(&pty);
    tui_screen_free(&scr);
    tui_fixture_destroy(&fx);
}

int main(void)
{
    static const struct {
        int cols;
        int rows;
    } sizes[] = {{80, 24}, {135, 40}};
    const char *tests_dir = getenv("abs_srcdir");
    const char *bin = getenv("VUURMUUR_CONF_BIN");
    const char *update_env = getenv("UPDATE");
    int update = update_env != NULL && strcmp(update_env, "--update") == 0;

    if (tests_dir == NULL) {
        (void)fprintf(stdout, "Bail out! abs_srcdir not set\n");
        return EXIT_FAILURE;
    }
    if (bin == NULL || bin[0] == '\0') {
        (void)fprintf(stdout, "Bail out! VUURMUUR_CONF_BIN not set\n");
        return EXIT_FAILURE;
    }

    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        struct tui_fixture fx;
        struct tui_pty pty;
        struct tui_screen scr;
        char *argv[] = {(char *)bin, NULL};
        char msg[160] = "";
        int ok = 0;

        if (tui_fixture_create(&fx, tests_dir) != 0) {
            (void)snprintf(msg, sizeof(msg), "%dx%d: fixture setup",
                    sizes[i].cols, sizes[i].rows);
            (void)tap_ok(0, msg);
            continue;
        }
        if (tui_screen_init(&scr, sizes[i].rows, sizes[i].cols) != 0) {
            (void)snprintf(msg, sizeof(msg), "%dx%d: screen init",
                    sizes[i].cols, sizes[i].rows);
            (void)tap_ok(0, msg);
            tui_fixture_destroy(&fx);
            continue;
        }
        if (tui_pty_spawn(&pty, bin, argv, sizes[i].rows, sizes[i].cols) != 0) {
            (void)snprintf(msg, sizeof(msg), "%dx%d: pty spawn",
                    sizes[i].cols, sizes[i].rows);
            (void)tap_ok(0, msg);
            tui_screen_free(&scr);
            tui_fixture_destroy(&fx);
            continue;
        }

        ok = pump_until(&pty, &scr, "Main Menu", 8000);
        (void)snprintf(msg, sizeof(msg), "%dx%d: main menu appears",
                sizes[i].cols, sizes[i].rows);
        (void)tap_ok(ok, msg);
        if (ok) {
            (void)pump_until(&pty, &scr, "Quit", 3000);
            pump_quiet(&pty, &scr);
            (void)snprintf(msg, sizeof(msg), "%dx%d: Rules item visible",
                    sizes[i].cols, sizes[i].rows);
            (void)tap_ok(tui_screen_contains(&scr, "Rules"), msg);
            (void)snprintf(msg, sizeof(msg),
                    "%dx%d: Apply Changes item visible", sizes[i].cols,
                    sizes[i].rows);
            (void)tap_ok(tui_screen_contains(&scr, "Apply Changes"), msg);
            (void)snprintf(msg, sizeof(msg), "%dx%d: Quit item visible",
                    sizes[i].cols, sizes[i].rows);
            (void)tap_ok(tui_screen_contains(&scr, "Quit"), msg);
            (void)expect_snapshot(&scr, "main-menu", sizes[i].cols,
                    sizes[i].rows, tests_dir, update);
        } else {
            tui_screen_dump(&scr, "screen");
        }

        (void)tui_pty_send(&pty, "q", 1);
        ok = wait_exit(&pty, &scr, 3000);
        (void)snprintf(msg, sizeof(msg), "%dx%d: q exits cleanly",
                sizes[i].cols, sizes[i].rows);
        (void)tap_ok(ok, msg);
        if (ok) {
            (void)snprintf(msg, sizeof(msg), "%dx%d: exit status 0",
                    sizes[i].cols, sizes[i].rows);
            (void)tap_int_eq(msg, tui_pty_exit_code(&pty), 0);
        } else {
            tui_screen_dump(&scr, "screen at exit timeout");
        }

        tui_pty_close(&pty);
        tui_screen_free(&scr);
        tui_fixture_destroy(&fx);
    }

    screen_utf8_acs_test(tests_dir, bin, update);
    main_menu_resize_test(tests_dir, bin, update);

    return tap_finish();
}
