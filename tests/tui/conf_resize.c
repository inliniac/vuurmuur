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

/* Phase 3/4 coverage: resize every migrated top-level screen and several
 * full-screen edit forms in place, then resize back and leave cleanly. */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "session.h"

#define SNAP(s, name)                                                          \
    do {                                                                       \
        tui_session_quiet(s);                                                  \
        tui_session_expect_snapshot(s, tests_dir, name, update);               \
    } while (0)

static int start_session(struct tui_session *s, const char *tests_dir,
        const char *bin, const char *name)
{
    if (tui_session_start(s, tests_dir, bin, 80, 24, name) != 0) {
        (void)tap_ok(0, "resize-screens: session start");
        return -1;
    }
    (void)tui_session_expect(s, "Main Menu", "resize-screens: main menu");
    return 0;
}

static void resize_settle(struct tui_session *s, int rows, int cols)
{
    (void)tap_int_eq("resize screen", tui_session_resize(s, rows, cols), 0);
    tui_session_quiet(s);
}

static void finish_session(struct tui_session *s)
{
    tui_session_send(s, "q");
    (void)tui_session_wait_exit(s, 3000);
    tui_session_close(s);
}

static void test_blocklist(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-blocklist") != 0)
        return;
    tui_session_send(&s, "b");
    (void)tui_session_expect(&s, "192.0.2.1", "blocklist opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "BlockList", "blocklist resized");
    (void)tui_session_expect(&s, "192.0.2.1", "blocklist entry resized");
    (void)tui_session_expect(&s, "<INS> new", "blocklist hints resized");
    SNAP(&s, "blocklist-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "192.0.2.1", "blocklist restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "blocklist closes");
    finish_session(&s);
}

static void test_services(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-services") != 0)
        return;
    tui_session_send(&s, TUI_F8);
    (void)tui_session_expect(&s, "Services", "services opens");
    (void)tui_session_expect(&s, "http", "services list content");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Services", "services resized");
    (void)tui_session_expect(&s, "https", "services items resized");
    SNAP(&s, "services-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "https", "services restored");

    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_expect(&s, "Name: http", "service editor opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Name: http", "service editor resized");
    (void)tui_session_expect(&s, "Edit Service", "service form title resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Name: http", "service editor restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_wait_absent(&s, "Edit Service", 2000);
    (void)tui_session_expect(&s, "https", "services list returns");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "services closes");
    finish_session(&s);
}

static void test_interfaces(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-interfaces") != 0)
        return;
    tui_session_main_item(&s, 3);
    (void)tui_session_expect(&s, "10.1.0.1", "interfaces opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Interfaces", "interfaces resized");
    (void)tui_session_expect(&s, "10.1.0.1", "interfaces items resized");
    SNAP(&s, "interfaces-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "10.1.0.1", "interfaces restored");

    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_expect(&s, "Name: dmz", "interface editor opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Edit Interface", "interface editor resized");
    (void)tui_session_expect(&s, "Name: dmz", "interface field resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Name: dmz", "interface editor restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_wait_absent(&s, "Edit Interface", 2000);
    (void)tui_session_expect(&s, "10.1.0.1", "interfaces list returns");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "interfaces closes");
    finish_session(&s);
}

static void test_config(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-config") != 0)
        return;
    tui_session_send(&s, TUI_F6);
    (void)tui_session_expect(&s, "Configuration Menu", "config menu opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Configuration Menu", "config resized");
    (void)tui_session_expect(&s, "General", "config entries resized");
    SNAP(&s, "config-menu-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Configuration Menu", "config restored");

    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_expect(
            &s, "Iptables location (full path):", "config form opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(
            &s, "Iptables location (full path):", "config form resized");
    (void)tui_session_expect(&s, "Edit Config: General", "config title resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(
            &s, "Iptables location (full path):", "config form restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_wait_absent(&s, "Edit Config: General", 2000);
    (void)tui_session_expect(&s, "Configuration Menu",
            "config menu returns");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "config closes");
    finish_session(&s);
}

static void test_rules(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-rules") != 0)
        return;
    tui_session_send(&s, TUI_F9);
    (void)tui_session_expect(&s, "Rules Section", "rules opens");
    (void)tui_session_expect(&s, "Accept", "rules list content");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Rules Section", "rules resized");
    (void)tui_session_expect(&s, "Accept", "rules rows resized");
    SNAP(&s, "rules-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Accept", "rules restored");

    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_expect(&s, "Edit Rule: 1", "rule editor opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Edit Rule: 1", "rule editor resized");
    (void)tui_session_expect(&s, "Service", "rule editor fields resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Edit Rule: 1", "rule editor restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_wait_absent(&s, "Edit Rule: 1", 2000);
    (void)tui_session_expect(&s, "Rules Section", "rules list returns");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "rules closes");
    finish_session(&s);
}

static void test_zones(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-zones") != 0)
        return;
    tui_session_send(&s, TUI_F7);
    (void)tui_session_expect(
            &s, "to enter the networks", "zones opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Zones", "zones resized");
    (void)tui_session_expect(
            &s, "to enter the networks", "zones hints resized");
    SNAP(&s, "zones-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(
            &s, "to enter the networks", "zones restored");

    tui_session_send(&s, TUI_ENTER);
    (void)tui_session_expect(&s, "dmznet", "networks opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "dmznet", "networks resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "dmznet", "networks restored");
    tui_session_send(&s, "e");
    (void)tui_session_expect(
            &s, "Edit Zone: Network", "network editor opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(
            &s, "Edit Zone: Network", "network editor resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(
            &s, "Edit Zone: Network", "network editor restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_wait_absent(&s, "Edit Zone: Network", 2000);
    (void)tui_session_expect(&s, "dmznet", "networks returns");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_wait_absent(&s, "dmznet", 2000);
    (void)tui_session_expect(
            &s, "to enter the networks", "zones returns");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "zones closes");
    finish_session(&s);
}

static void test_logview(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-logview") != 0)
        return;
    tui_session_send(&s, "l");
    (void)tui_session_expect(&s, "DROP", "logview opens");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Logview", "logview resized");
    (void)tui_session_expect(&s, "DROP", "logview rows resized");
    SNAP(&s, "logview-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "DROP", "logview restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "logview closes");
    finish_session(&s);
}

static void test_status(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-status") != 0)
        return;
    tui_session_send(&s, "s");
    (void)tui_session_expect(&s, "Status Section", "status opens");
    (void)tui_session_expect(&s, "Hostname", "status labels");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "Status Section", "status resized");
    (void)tui_session_expect(&s, "Hostname", "status labels resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Hostname", "status restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "status closes");
    finish_session(&s);
}

static void test_traffic_volume(
        const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-traffic") != 0)
        return;
    tui_session_send(&s, "a");
    (void)tui_session_expect(
            &s, "Traffic Volume Section", "traffic volume opens");
    (void)tui_session_expect(&s, "Today", "traffic volume table");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(
            &s, "Traffic Volume Section", "traffic volume resized");
    (void)tui_session_expect(&s, "Today", "traffic volume table resized");
    SNAP(&s, "traffic-volume-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Today", "traffic volume restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "traffic volume closes");
    finish_session(&s);
}

static void test_connections(const char *tests_dir, const char *bin, int update)
{
    struct tui_session s;

    if (start_session(&s, tests_dir, bin, "screens-conn") != 0)
        return;
    tui_session_send(&s, "c");
    (void)tui_session_expect(&s, "m:manage", "connections opens");
    (void)tui_session_expect(&s, "3: https", "connections table");
    resize_settle(&s, 30, 100);
    (void)tui_session_expect(&s, "m:manage", "connections resized");
    (void)tui_session_expect(&s, "3: https", "connections table resized");
    SNAP(&s, "connections-resized");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "3: https", "connections restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "connections closes");
    finish_session(&s);
}

static void test_too_small_screen(const char *tests_dir, const char *bin,
        int update)
{
    struct tui_session s;

    (void)update;
    if (start_session(&s, tests_dir, bin, "screens-small") != 0)
        return;
    tui_session_send(&s, TUI_F8);
    (void)tui_session_expect(&s, "Services", "services opens for small test");
    (void)tui_session_expect(&s, "http", "services content");
    resize_settle(&s, 24, 79);
    (void)tui_session_expect(
            &s, "Terminal too small", "services shows too-small overlay");
    tui_session_send(&s, TUI_F10);
    tui_session_quiet(&s);
    (void)tui_session_expect(&s, "Terminal too small",
            "services ignores F10 during too-small overlay");
    resize_settle(&s, 24, 80);
    (void)tui_session_expect(&s, "Services", "services restored after small");
    (void)tui_session_expect(&s, "http", "services content restored");
    tui_session_send(&s, TUI_F10);
    (void)tui_session_expect(&s, "Main Menu", "services closes");
    finish_session(&s);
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

    test_blocklist(tests_dir, bin, update);
    test_services(tests_dir, bin, update);
    test_interfaces(tests_dir, bin, update);
    test_config(tests_dir, bin, update);
    test_rules(tests_dir, bin, update);
    test_zones(tests_dir, bin, update);
    test_logview(tests_dir, bin, update);
    test_status(tests_dir, bin, update);
    test_traffic_volume(tests_dir, bin, update);
    test_connections(tests_dir, bin, update);
    test_too_small_screen(tests_dir, bin, update);
    return tap_finish();
}
