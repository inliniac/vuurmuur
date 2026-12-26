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

/* Phase 0 resize harness test: verify tui_pty_resize delivers the new
 * geometry/SIGWINCH to a child and that the VT screen buffer resizes. */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../lib/tap.h"
#include "pty.h"
#include "screen.h"

static long now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (long)ts.tv_sec * 1000L + (long)(ts.tv_nsec / 1000000L);
}

static int read_until(struct tui_pty *pty, char *buf, size_t size,
        const char *needle, int timeout_ms)
{
    long deadline = now_ms() + timeout_ms;
    size_t used = strlen(buf);

    while (now_ms() < deadline) {
        if (strstr(buf, needle) != NULL)
            return 1;
        if (used + 1 >= size)
            break;
        ssize_t n = tui_pty_read(pty, buf + used, size - used - 1, 25);
        if (n > 0) {
            used += (size_t)n;
            buf[used] = '\0';
        } else if (n < 0)
            break;
    }
    return strstr(buf, needle) != NULL;
}

static void pty_resize_test(void)
{
    static const char script[] =
            "stty size; trap 'stty size; exit 0' WINCH; echo READY; "
            "while :; do sleep 1 & wait $!; done";
    char *argv[] = {"/bin/sh", "-c", (char *)script, NULL};
    struct tui_pty pty;
    char out[512] = "";
    int ok = 0;

    if (tui_pty_spawn(&pty, "/bin/sh", argv, 24, 80) != 0) {
        (void)tap_ok(0, "pty resize: spawn shell");
        return;
    }
    ok = read_until(&pty, out, sizeof(out), "24 80", 4000);
    ok = ok && read_until(&pty, out, sizeof(out), "READY", 4000);
    (void)tap_ok(ok, "pty resize: child reports initial 24x80 geometry");
    if (!ok) {
        tap_note("child output: %s", out);
        tui_pty_close(&pty);
        return;
    }

    (void)tap_int_eq("pty resize: TIOCSWINSZ succeeds",
            tui_pty_resize(&pty, 30, 100), 0);
    ok = read_until(&pty, out, sizeof(out), "30 100", 4000);
    (void)tap_ok(ok, "pty resize: child observes 30x100 after SIGWINCH");
    if (!ok)
        tap_note("child output: %s", out);
    tui_pty_close(&pty);
}

static void screen_resize_test(void)
{
    struct tui_screen scr;

    if (tui_screen_init(&scr, 24, 80) != 0) {
        (void)tap_ok(0, "screen resize: init");
        return;
    }
    tui_screen_feed(&scr, "hello", 5);
    (void)tap_ok(tui_screen_contains(&scr, "hello"),
            "screen resize: initial text present");
    (void)tap_int_eq("screen resize: resize 80x24 -> 100x30",
            tui_screen_resize(&scr, 30, 100), 0);
    (void)tap_int_eq("screen resize: rows updated", scr.rows, 30);
    (void)tap_int_eq("screen resize: cols updated", scr.cols, 100);
    (void)tap_ok(tui_screen_contains(&scr, "hello"),
            "screen resize: overlapping content preserved");
    tui_screen_feed(&scr, "ok", 2);
    (void)tap_ok(tui_screen_contains(&scr, "ok"),
            "screen resize: feed after resize works");
    tui_screen_free(&scr);
}

int main(void)
{
    pty_resize_test();
    screen_resize_test();
    return tap_finish();
}
