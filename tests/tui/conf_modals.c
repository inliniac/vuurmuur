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

/* Phase 2 modal/dialog resize coverage: help/status/about/error popups and
 * legacy section input/select/confirm dialogs. */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "session.h"

#define SNAP(name)                                                             \
    do {                                                                       \
        tui_session_quiet(&s);                                                 \
        tui_session_expect_snapshot(&s, tests_dir, name, update);              \
    } while (0)

static void test_main_modals(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (tui_session_start(&s, tests_dir, bin, 80, 24, "modals-main") != 0) {
        (void)tap_ok(0, "modals-main: session start");
        return;
    }
    (void)tui_session_expect(&s, "Main Menu", "modals-main: main menu");

    /* Help: resize, scroll and shrink while open. */
    tui_session_send(&s, TUI_F12);
    (void)tui_session_expect(&s, "Vuurmuur Help", "help opens");
    (void)tap_int_eq("help resize to 100x30", tui_session_resize(&s, 30, 100),
            0);
    (void)tui_session_expect(&s, "Vuurmuur Help", "help survives resize");
    SNAP("help-resized");
    tui_session_send(&s, TUI_PGDN);
    tui_session_send(&s, TUI_PGDN);
    (void)tui_session_expect(
            &s, "The Log Viewer allows", "help scrolls to later text");
    (void)tap_int_eq("help shrink to 80x24", tui_session_resize(&s, 24, 80),
            0);
    (void)tui_session_expect(
            &s, "The Log Viewer allows", "help scroll state survives shrink");
    (void)tap_int_eq("help shrink below minimum",
            tui_session_resize(&s, 24, 79), 0);
    (void)tui_session_expect(
            &s, "Terminal too small", "help shows too-small overlay");
    tui_session_send(&s, TUI_F10);
    tui_session_quiet(&s);
    (void)tui_session_expect(&s, "Terminal too small",
            "help ignores F10 during too-small overlay");
    tui_session_send(&s, "q");
    tui_session_quiet(&s);
    (void)tui_session_expect(&s, "Terminal too small",
            "help ignores q during too-small overlay");
    (void)tap_int_eq("help grow back to 80x24",
            tui_session_resize(&s, 24, 80), 0);
    (void)tui_session_expect(
            &s, "The Log Viewer allows", "help resumes after too-small");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "help closes back to main menu");

    /* About: topbar change + resize. */
    tui_session_main_item(&s, 12);
    (void)tui_session_expect(&s, "GPL2+", "about opens");
    (void)tap_int_eq("about resize to 100x30",
            tui_session_resize(&s, 30, 100), 0);
    (void)tui_session_expect(&s, "GPL2+", "about survives resize");
    (void)tui_session_expect(&s, "F10:back", "about topbar survives resize");
    SNAP("about-resized");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "about closes back to main menu");

    /* Status list popup: resize. */
    tui_session_send(&s, TUI_F5);
    (void)tui_session_expect(&s, "One or more problems", "status popup opens");
    (void)tap_int_eq("status popup resize to 80x24",
            tui_session_resize(&s, 24, 80), 0);
    (void)tui_session_expect(
            &s, "One or more problems", "status popup survives resize");
    SNAP("status-list-resized");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "status popup closes");

    /* Error popup from Apply Changes: resize, then dismiss with enter. */
    tui_session_send(&s, TUI_F11);
    (void)tui_session_expect(
            &s, "daemon not running", "apply error popup opens");
    (void)tap_int_eq("error popup resize to 100x30",
            tui_session_resize(&s, 30, 100), 0);
    (void)tui_session_expect(
            &s, "daemon not running", "apply error popup survives resize");
    (void)tui_session_expect(&s, "Press any key to continue...",
            "apply error popup still waits for key");
    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_expect(
            &s, "Main Menu", "apply error popup closes back to main menu");

    tui_session_send(&s, "q");
    (void)tui_session_wait_exit(&s, 3000);
    tui_session_close(&s);
}

static void test_legacy_dialogs(
        const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (tui_session_start(&s, tests_dir, bin, 80, 24, "modals-section") != 0) {
        (void)tap_ok(0, "modals-section: session start");
        return;
    }
    (void)tui_session_expect(&s, "Main Menu", "modals-section: main menu");
    tui_session_send(&s, "b");
    (void)tui_session_expect(&s, "192.0.2.1", "blocklist opens");

    /* Selectbox resize. */
    tui_session_send(&s, TUI_INS);
    (void)tui_session_expect(
            &s, "What do you want to block?", "selectbox opens");
    (void)tap_int_eq("selectbox resize to 100x30",
            tui_session_resize(&s, 30, 100), 0);
    (void)tui_session_expect(&s, "What do you want to block?",
            "selectbox survives resize");
    (void)tui_session_expect(
            &s, "IPAddress", "selectbox items preserved after resize");
    SNAP("blocklist-add-type-resized");

    /* Input box: type, shrink, verify text survived, accept. */
    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_expect(&s, "New IPAddress", "input box opens");
    tui_session_send(&s, "198.51.100.7");
    (void)tui_session_expect(
            &s, "198.51.100.7", "input box shows typed text");
    (void)tap_int_eq("input box shrink to 80x24",
            tui_session_resize(&s, 24, 80), 0);
    (void)tui_session_expect(&s, "New IPAddress",
            "input box survives resize");
    (void)tui_session_expect(&s, "198.51.100.7",
            "input box text preserved after resize");
    SNAP("blocklist-add-ip-resized");
    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_wait_absent(&s, "New IPAddress", 2000);
    (void)tui_session_expect(&s, "198.51.100.7", "input accepted");

    /* Confirm dialog from the legacy section; resize and cancel. */
    tui_session_send(&s, "d");
    (void)tui_session_expect(
            &s, "This IP/Host/Group?", "confirm dialog opens");
    (void)tap_int_eq("confirm resize to 100x30",
            tui_session_resize(&s, 30, 100), 0);
    (void)tui_session_expect(&s, "This IP/Host/Group?",
            "confirm dialog survives resize");
    (void)tui_session_expect(&s, "Yes", "confirm choices preserved");
    SNAP("blocklist-remove-confirm-resized");
    tui_session_send(&s, "n");
    (void)tui_session_wait_absent(&s, "This IP/Host/Group?", 2000);
    (void)tui_session_expect(&s, "BlockList", "confirm cancel returns");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(
            &s, "Main Menu", "main menu returns after legacy dialogs");
    (void)tui_session_expect(&s, "Ready.", "main menu redrawn");

    /* The converted blocklist view shows the overlay below the minimum,
     * ignores input there and resumes its own state when grown back. */
    (void)tap_int_eq("blocklist resize to 80x24",
            tui_session_resize(&s, 24, 80), 0);
    (void)tui_session_expect(&s, "Main Menu", "main menu at 80x24");
    tui_session_send(&s, "b");
    (void)tui_session_expect(&s, "192.0.2.1", "blocklist reopens");
    (void)tap_int_eq("blocklist shrink below minimum",
            tui_session_resize(&s, 24, 79), 0);
    (void)tui_session_expect(&s, "Terminal too small",
            "blocklist shows too-small overlay");
    tui_session_send(&s, TUI_F10);
    tui_session_quiet(&s);
    (void)tui_session_expect(&s, "Terminal too small",
            "blocklist ignores F10 during too-small overlay");
    (void)tap_int_eq("blocklist grow to 80x24",
            tui_session_resize(&s, 24, 80), 0);
    (void)tui_session_expect(&s, "BlockList", "blocklist restored at 80x24");
    (void)tui_session_expect(&s, "192.0.2.1", "blocklist state restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "main menu returns after resize");
    (void)tui_session_expect(&s, "Ready.", "main menu ready after restore");

    tui_session_send(&s, "q");
    (void)tui_session_wait_exit(&s, 3000);
    tui_session_close(&s);
}

int main(void)
{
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

    test_main_modals(tests_dir, bin, update);
    test_legacy_dialogs(tests_dir, bin, update);
    return tap_finish();
}
