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

/* Per-window TUI tests: every unique window/panel and the confirm, input,
 * select and filter dialogs, at 80x24 and 135x40. Fresh fixture per case. */

#include "config.h"

#include <errno.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>

#include "../lib/tap.h"
#include "session.h"

/* Callers must wait for text unique to the new screen first: quiet only
 * waits for the pty to go idle, it cannot tell the old frame from a slow
 * redraw of the new one. */
#define SNAP(name)                                                             \
    do {                                                                       \
        tui_session_quiet(s);                                                  \
        tui_session_expect_snapshot(s, tests_dir, name, update);               \
    } while (0)

static void close_dialog(struct tui_session *s, const char *needle)
{
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, needle, 2000);
    tui_session_quiet(s);
}

static void dismiss_dialog(struct tui_session *s, const char *key)
{
    tui_session_send(s, key);
    tui_session_quiet(s);
}


static int write_test_file(const char *path, const char *data, int append)
{
    FILE *fp = fopen(path, append ? "a" : "w");

    if (fp == NULL)
        return -1;
    if (fputs(data, fp) == EOF || fclose(fp) != 0)
        return -1;
    if (chmod(path, 0600) != 0)
        return -1;
    return 0;
}

static int make_test_dir(const char *path)
{
    char tmp[PATH_MAX] = "";

    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp))
        return -1;
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int setup_logview_malformed(const char *root)
{
    char path[PATH_MAX] = "";

    if (snprintf(path, sizeof(path), "%s/log/traffic.log", root) >=
            (int)sizeof(path))
        return -1;
    return write_test_file(path,
            "\n"
            "foo bar\n"
            "ttl:63)\n"
            "Oct  3 12:34:59: DROP service tcp/80 from lan to wan, "
            "prefix: \"x\" (in: eth0 out: eth1 192.0.2.1:443 -> "
            "192.0.2.2:80 TCP flags: *A**S* len:52 ttl:64)\n",
            1);
}

static int setup_connections_256(const char *root)
{
    (void)root;
    return setenv("TERM", "xterm-256color", 1) == 0 ? 0 : -1;
}

static int setup_connections_long_name(const char *root)
{
    static const char zone_name[] = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    static const char net_name[] = "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnn";
    static const char host_name[] = "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhh";
    char path[PATH_MAX] = "";
    char file[PATH_MAX] = "";

    if (snprintf(path, sizeof(path), "%s/state/zones/%s", root,
                zone_name) >= (int)sizeof(path) ||
            make_test_dir(path) != 0)
        return -1;
    if (snprintf(file, sizeof(file), "%s/zone.config", path) >=
                    (int)sizeof(file) ||
            write_test_file(file, "ACTIVE=\"Yes\"\nCOMMENT=\"long zone\"\n",
                    0) != 0)
        return -1;
    if (snprintf(path, sizeof(path), "%s/state/zones/%s/networks/%s", root,
                zone_name, net_name) >= (int)sizeof(path) ||
            make_test_dir(path) != 0)
        return -1;
    if (snprintf(file, sizeof(file), "%s/network.config", path) >=
                    (int)sizeof(file) ||
            write_test_file(file,
                    "ACTIVE=\"Yes\"\nNETWORK=\"10.3.0.0\"\n"
                    "NETMASK=\"255.255.255.0\"\nINTERFACE=\"lan\"\n"
                    "RULE=\"\"\nCOMMENT=\"long net\"\n",
                    0) != 0)
        return -1;
    if (snprintf(path, sizeof(path), "%s/state/zones/%s/networks/%s/hosts",
                root, zone_name, net_name) >= (int)sizeof(path) ||
            make_test_dir(path) != 0)
        return -1;
    if (snprintf(file, sizeof(file), "%s/%s.host", path, host_name) >=
                    (int)sizeof(file) ||
            write_test_file(file,
                    "ACTIVE=\"Yes\"\nIPADDRESS=\"10.3.0.1\"\n"
                    "MACADDRESS=\"\"\nCOMMENT=\"long host\"\n",
                    0) != 0)
        return -1;
    if (snprintf(file, sizeof(file), "%s/connections.fixture", root) >=
            (int)sizeof(file))
        return -1;
    return write_test_file(file,
            "tcp 10.3.0.1 40000 10.0.0.1 443 established 1 100 1 100\n", 1);
}

static void case_logview_malformed(struct tui_session *s,
        const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    tui_session_send(s, "l");
    (void)tui_session_expect(s, "Logview", "malformed logview opens");
    (void)tui_session_expect(s, "DROP", "valid line still renders");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "malformed logview closes");
}

static void case_connections_256(struct tui_session *s, const char *tests_dir,
        int update)
{
    (void)tests_dir;
    (void)update;
    tui_session_send(s, "c");
    (void)tui_session_expect(s, "m:manage", "256-color connections opens");
    (void)tui_session_expect(s, "3: https", "256-color connections draws");
    (void)tui_session_raw_contains(s, "\x1b[38;5;75m",
            "256-color totals use light blue");
    (void)tui_session_raw_contains(s, "\x1b[38;5;114m",
            "256-color byte rates use light green");
    if (s->cols < 100) {
        tui_session_send(s, "r");
        (void)tui_session_expect_occurrences(
                s, "0 p/s", 6, "256-color pps toggles on");
    } else {
        (void)tui_session_expect_occurrences(
                s, "0 p/s", 6, "256-color pps auto-enabled");
    }
    (void)tui_session_raw_contains(s, "\x1b[38;5;141m",
            "256-color packet rates use purple");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "256-color connections closes");
}

static void case_connections_long_name(struct tui_session *s,
        const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    tui_session_send(s, "c");
    (void)tui_session_expect(s, "Connections", "long-name connections opens");
    (void)tui_session_expect(s, "m:manage", "long-name connections draws");
    (void)tui_session_expect(s, "~", "long name is shortened safely");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "long-name connections closes");
}

static void case_viewers(struct tui_session *s, const char *tests_dir,
        int update)
{
    (void)tui_session_raw_contains(
            s, "VUURMUUR_SYSCONFDIR", "startup warns about sysconf override");
    (void)tui_session_raw_contains(
            s, "VUURMUUR_DATADIR", "startup warns about datadir override");
    (void)tui_session_raw_contains(
            s, "VUURMUUR_RUNDIR", "startup warns about rundir override");
    (void)tui_session_raw_contains(s, "VUURMUUR_TRAFFIC_DIR",
            "startup warns about traffic dir override");
    (void)tui_session_raw_contains(
            s, "VUURMUUR_TRUSTED_UID=auto",
            "startup warns about trusted-uid override");
    (void)tui_session_raw_contains(
            s, "VUURMUUR_TEST_USERNAME",
            "startup warns about username override");
    (void)tui_session_raw_contains(s, "VUURMUUR_HOSTNAME",
            "startup warns about hostname override");
    (void)tui_session_raw_contains(s, "VUURMUUR_CONNTRACK_FIXTURE",
            "startup warns about conntrack fixture override");

    tui_session_send(s, TUI_F12);
    (void)tui_session_expect(s, "Help", "help window opens");
    SNAP("help");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_F5);
    (void)tui_session_expect(
            s, "Press <F10> to close this window.", "status list window opens");
    (void)tui_session_expect(s, "One or more problems", "status list content");
    SNAP("status-list");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
    tui_session_send(s, TUI_HOME);
    for (int i = 0; i < 12; i++)
        tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "GPL2+", "about window opens");
    SNAP("about");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
}

static void case_logview(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_send(s, "l");
    (void)tui_session_expect(s, "DROP", "traffic logview shows a line");
    SNAP("logview-traffic");

    tui_session_send(s, "f");
    (void)tui_session_expect(s, "Enter filter", "log filter dialog opens");
    tui_session_send(s, "DROP");
    (void)tui_session_expect(
            s, "> DROP", "log filter shows the example string");
    SNAP("log-filter");
    tui_session_send(s, "\r\r");
    (void)tui_session_expect(s, "Active filter", "log filter applies");
    (void)tui_session_wait_absent(s, "ACCEPT", 3000);
    (void)tui_session_absolutely_not_contains(
            s, "ACCEPT", "log filter removes non-matching lines");
    SNAP("logview-filtered");

    tui_session_send(s, "m");
    (void)tui_session_expect(s, "Manage Logging", "manage log list opens");
    SNAP("manage-logging");
    tui_session_send(s, TUI_ENTER);
    /* The action menu queries conntrack first; the sandbox has no kernel
     * conntrack access, so an error popup can precede the menu. */
    for (int k = 0; k < 3; k++) {
        if (tui_session_wait(s, "Kill options", 150))
            break;
        if (tui_session_contains(s, "Press any key to continue...")) {
            tui_session_send(s, TUI_ENTER);
            (void)tui_session_wait_absent(
                    s, "Press any key to continue...", 2000);
            tui_session_quiet(s);
        }
    }
    (void)tui_session_expect(
            s, "BlockList options", "manage log actions open");
    (void)tui_session_expect(s, "Kill options", "manage log action list");
    SNAP("manage-log-actions");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Kill options", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Logview", 2000);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
    tui_session_quiet(s);

    tui_session_main_item(s, 6);
    (void)tui_session_expect(s, "Select a log to view.", "log chooser opens");
    SNAP("logview-chooser");
    for (int i = 0; i < 5; i++)
        tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "test error line two", "plain logview opens");
    SNAP("logview-plain");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Select a log to view.", 2000);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
}

static void case_config(struct tui_session *s, const char *tests_dir,
        int update)
{
    static const struct {
        const char *needle;
        const char *snap;
    } forms[] = {
            {"Edit Config: General", "config-general"},
            {"Edit Config: Connections", "config-connections"},
            {"Edit Config: Interfaces", "config-interfaces"},
            {"System Protection", "config-sysprot"},
            {"Conntrack", "config-conntrack"},
            {"Edit Config: Logging", "config-logging"},
            {"Edit Config: Modules", "config-modules"},
            {"Edit Config: Plugins", "config-plugins"},
    };

    tui_session_main_item(s, 10);
    (void)tui_session_expect(s, "Defaults for creating new rules:",
            "Vuurmuur_conf settings form opens");
    SNAP("vcconfig-settings");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 3000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Configuration Menu", "config menu opens");
    SNAP("config-menu");
    for (size_t i = 0; i < sizeof(forms) / sizeof(forms[0]); i++) {
        if (i > 0)
            tui_session_send(s, TUI_DOWN);
        tui_session_send(s, TUI_ENTER);
        (void)tui_session_expect(
                s, forms[i].needle, "config form opens");
        SNAP(forms[i].snap);
        tui_session_send(s, TUI_F10);
        (void)tui_session_wait(s, "Configuration Menu", 2000);
        tui_session_quiet(s);
    }
    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
    for (int k = 0; k < 8; k++) {
        if (tui_session_wait(s, "Tables", 150))
            break;
        if (tui_session_contains(s, "Press any key to continue...")) {
            tui_session_send(s, TUI_ENTER);
            (void)tui_session_wait_absent(
                    s, "Press any key to continue...", 2000);
            tui_session_quiet(s);
        }
    }
    (void)tui_session_expect(s, "Tables", "capabilities view opens");
    (void)tui_session_expect(s, "Targets", "capabilities targets column");
    (void)tui_session_expect(s, "Matches", "capabilities matches column");
    (void)tui_session_expect(s, "conntrack", "capabilities conntrack row");
    tui_session_send(s, TUI_F5);
    (void)tui_session_expect(
            s, "Probe Capabilities", "capabilities probe confirm opens");
    (void)tui_session_expect(s, "Try to determine capabities?",
            "capabilities probe confirm text");
    (void)tui_session_expect(s, "Yes", "capabilities probe yes choice");
    (void)tui_session_expect(s, "No", "capabilities probe no choice");
}

static void case_zones(struct tui_session *s, const char *tests_dir, int update)
{
    tui_session_send(s, TUI_F7);
    (void)tui_session_expect(
            s, "to enter the networks", "zones list opens");
    if (s->cols == 135) {
        tui_session_send(s, "t");
        (void)tui_session_expect_absent(s, "Network Topology", 2000,
                "hide the pane for list-only snapshots");
    }
    SNAP("zones-list");

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "New Zone", "new zone input opens");
    SNAP("new-zone");
    close_dialog(s, "New Zone");

    tui_session_send(s, "e");
    (void)tui_session_expect(s, "Edit Zone: Zone", "zone edit opens");
    SNAP("zone-edit");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Zone: Zone", 2000);
    (void)tui_session_wait(s, "to enter the networks", 2000);
    tui_session_quiet(s);

    tui_session_send(s, "r");
    (void)tui_session_expect(s, "Rename Zone", "rename zone dialog opens");
    SNAP("rename-zone");
    close_dialog(s, "Rename Zone");

    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, "d");
    (void)tui_session_expect(s, "This zone?", "zone delete confirm opens");
    SNAP("zone-delete-confirm");
    dismiss_dialog(s, "n");
    (void)tui_session_wait_absent(s, "This zone?", 2000);
    (void)tui_session_wait(s, "to enter the networks", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_UP);
    tui_session_quiet(s);

    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "dmznet", "networks list opens");
    SNAP("networks-list");

    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "Hosts, Groups or this Network",
            "network open chooser opens");
    SNAP("network-open-select");
    close_dialog(s, "Hosts, Groups or this Network");

    tui_session_send(s, "r");
    (void)tui_session_expect(s, "Rename Network", "rename network input opens");
    SNAP("rename-network");
    close_dialog(s, "Rename Network");

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "New Network", "new network input opens");
    SNAP("new-network");
    close_dialog(s, "New Network");

    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, "d");
    (void)tui_session_expect(
            s, "This network?", "network delete confirm opens");
    SNAP("network-delete-confirm");
    dismiss_dialog(s, "n");
    (void)tui_session_wait_absent(s, "This network?", 2000);
    (void)tui_session_wait(s, "dmznet", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_UP);
    tui_session_quiet(s);

    tui_session_send(s, "e");
    (void)tui_session_expect(s, "Edit Zone: Network", "network edit opens");
    SNAP("network-edit");
    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Interfaces and Via Networks",
            "integrated interfaces/Via list opens");
    SNAP("network-interfaces");
    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "Select an interface or Via network",
            "integrated interface/Via chooser opens");
    SNAP("network-interface-add");
    close_dialog(s, "Select an interface or Via network");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Interfaces and Via Networks", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Zone: Network", 2000);
    (void)tui_session_wait(s, "dmznet", 2000);
    tui_session_quiet(s);

    /* integrated list: add a Via network with INS, remove it with DEL */
    tui_session_send(s, "e");
    (void)tui_session_expect(s, "Edit Zone: Network", "network edit reopens");
    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Interfaces and Via Networks",
            "integrated list opens");
    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "Select an interface or Via network",
            "integrated chooser opens");
    (void)tui_session_expect(s, "Via Network: home.lan",
            "integrated chooser lists Via Network");
    for (int i = 0; i < 3; i++) {
        tui_session_send(s, TUI_DOWN);
        tui_session_quiet(s);
    }
    tui_session_send(s, TUI_ENTER);
    tui_session_quiet(s);
    (void)tui_session_expect(s, "Via Network: home.lan",
            "added Via network appears in the integrated list");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Interfaces and Via Networks", 2000);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Zone: Network", 2000);
    (void)tui_session_wait(s, "dmznet", 2000);
    tui_session_send(s, TUI_UP);
    tui_session_quiet(s);
    (void)tui_session_file_contains(s,
            "state/zones/dmz/networks/dmznet/network.config",
            "VIA=\"home.lan\"",
            "Via network added from integrated list is saved");

    tui_session_send(s, "e");
    (void)tui_session_expect(s, "Edit Zone: Network", "network edit reopens");
    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Interfaces and Via Networks",
            "integrated list reopens");
    (void)tui_session_expect(s, "Via Network: home.lan",
            "Via network is listed for removal");
    tui_session_send(s, TUI_DOWN);
    tui_session_quiet(s);
    tui_session_send(s, TUI_DEL);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Interfaces and Via Networks", 2000);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Zone: Network", 2000);
    (void)tui_session_wait(s, "dmznet", 2000);
    tui_session_send(s, TUI_UP);
    tui_session_quiet(s);
    (void)tui_session_file_contains(s,
            "state/zones/dmz/networks/dmznet/network.config",
            "VIA=\"\"",
            "removed Via network is cleared in network.config");

}

static void case_hosts_groups(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_send(s, TUI_F7);
    (void)tui_session_expect(
            s, "to enter the networks", "zones list opens");
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "dmznet", "networks list opens");
    tui_session_send(s, "h");
    (void)tui_session_expect(s, "Hosts", "hosts list opens");
    SNAP("hosts-list");

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "New Host", "new host input opens");
    SNAP("new-host");
    close_dialog(s, "New Host");

    tui_session_send(s, "e");
    (void)tui_session_expect(s, "Edit Zone: Host", "host edit opens");
    SNAP("host-edit");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Zone: Host", 2000);
    (void)tui_session_wait(s, "Hosts", 2000);
    tui_session_quiet(s);

    tui_session_send(s, "r");
    (void)tui_session_expect(s, "Rename Host", "rename host dialog opens");
    SNAP("rename-host");
    close_dialog(s, "Rename Host");

    tui_session_send(s, "d");
    (void)tui_session_expect(s, "This host?", "host delete confirm opens");
    SNAP("host-delete-confirm");
    dismiss_dialog(s, "n");
    (void)tui_session_wait_absent(s, "This host?", 2000);
    (void)tui_session_wait(s, "Hosts", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Hosts", 2000);
    (void)tui_session_wait(s, "dmznet", 2000);
    tui_session_send(s, "g");
    (void)tui_session_expect(s, "Groups", "groups list opens");
    SNAP("groups-list");

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "New Group", "new group input opens");
    SNAP("new-group");
    close_dialog(s, "New Group");

    tui_session_send(s, "r");
    (void)tui_session_expect(s, "Rename Group", "rename group input opens");
    SNAP("rename-group");
    close_dialog(s, "Rename Group");

    tui_session_send(s, "d");
    (void)tui_session_expect(
            s, "This group?", "group delete confirm opens");
    SNAP("group-delete-confirm");
    dismiss_dialog(s, "n");
    (void)tui_session_wait_absent(s, "This group?", 2000);
    (void)tui_session_wait(s, "Groups", 2000);
    tui_session_quiet(s);

    tui_session_send(s, "e");
    (void)tui_session_expect(s, "Edit Zone: Group", "group edit opens");
    SNAP("group-edit");
    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Members", "group members opens");
    SNAP("group-members");
    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "Select a host", "member chooser opens");
    SNAP("group-member-select");
    close_dialog(s, "Select a host");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Edit Zone: Group", 2000);
    tui_session_quiet(s);
}

static void case_blocklist(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_send(s, "b");
    (void)tui_session_expect(s, "<INS> new", "blocklist list opens");
    (void)tui_session_expect(s, "192.0.2.1", "seed blocklist entry visible");
    SNAP("blocklist-list");
    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(
            s, "What do you want to block?", "blocklist type chooser opens");
    SNAP("blocklist-add-type");
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "New IPAddress", "blocklist IP input opens");
    SNAP("blocklist-add-ip");
    tui_session_send(s, "198.51.100.7\r");
    (void)tui_session_wait_absent(s, "New IPAddress", 2000);
    (void)tui_session_expect(
            s, "198.51.100.7", "added blocklist entry appears");
    SNAP("blocklist-added");
    tui_session_send(s, "d");
    (void)tui_session_expect(
            s, "This IP/Host/Group?", "blocklist remove confirm opens");
    SNAP("blocklist-remove-confirm");
    tui_session_send(s, "n");
    (void)tui_session_wait_absent(s, "This IP/Host/Group?", 2000);
    (void)tui_session_wait(s, "BlockList", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(
            s, "What do you want to block?", "blocklist type chooser reopens");
    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "Select a host or group to block",
            "blocklist host/group chooser opens");
    SNAP("blocklist-add-host-select");
    close_dialog(s, "Select a host or group to block");

    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
    (void)tui_session_file_contains(s, "state/rules/blocklist.conf",
            "block 198.51.100.7", "new blocklist entry persisted");
}

static void case_services(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_send(s, TUI_F8);
    (void)tui_session_expect(s, "http", "services list opens");
    SNAP("services-list");
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "Edit Service", "service edit opens");
    SNAP("service-edit");
    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Portranges", "portrange manager opens");
    SNAP("service-portranges");

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(
            s, "Select a Protocol", "portrange protocol chooser opens");
    SNAP("portrange-type");
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "TCP Portrange", "TCP portrange form opens");
    SNAP("portrange-tcp");
    tui_session_send(s, "8080");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "TCP Portrange", 2000);
    (void)tui_session_expect(s, "8080", "new portrange appears in manager");
    SNAP("service-portranges-added");
    tui_session_send(s, "d");
    (void)tui_session_expect(
            s, "Delete portrange", "portrange delete confirm opens");
    SNAP("portrange-delete-confirm");
    tui_session_send(s, "y");
    (void)tui_session_wait_absent(s, "Delete portrange", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(
            s, "Select a Protocol", "portrange protocol chooser reopens");
    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "ICMP", "ICMP portrange form opens");
    SNAP("portrange-icmp");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect_absent(s, "Type   Code", 2000,
            "ICMP portrange form closes");
    (void)tui_session_wait(s, "Portranges", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(
            s, "Select a Protocol", "portrange protocol chooser reopens");
    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "UDP Portrange", "UDP portrange form opens");
    SNAP("portrange-udp");
    tui_session_send(s, "9090");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "UDP Portrange", 2000);
    (void)tui_session_expect(s, "9090", "UDP portrange added to manager");
    (void)tui_session_wait(s, "Portranges", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(
            s, "Select a Protocol", "portrange protocol chooser reopens");
    for (int i = 0; i < 6; i++)
        tui_session_send(s, TUI_DOWN);
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(
            s, "Enter protocol number", "other protocol input opens");
    SNAP("portrange-other-protocol");
    tui_session_send(s, "99\r");
    (void)tui_session_wait_absent(s, "Enter protocol number", 2000);
    (void)tui_session_expect(s, "this protocol doesn't use ports",
            "other protocol portrange added");
    (void)tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Portranges", 2000);
    (void)tui_session_wait(s, "Edit Service", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Service", 2000);
    (void)tui_session_wait(s, "Services", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "New Service", "new service input opens");
    SNAP("new-service");
    close_dialog(s, "New Service");

    tui_session_send(s, "r");
    (void)tui_session_expect(s, "Rename Service", "rename service input opens");
    SNAP("rename-service");
    close_dialog(s, "Rename Service");

    tui_session_send(s, "d");
    (void)tui_session_expect(s, "Are you sure?", "service delete confirm opens");
    SNAP("service-delete-confirm");
    tui_session_send(s, "n");
    (void)tui_session_wait_absent(s, "Are you sure?", 2000);
    (void)tui_session_wait(s, "Services", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
    (void)tui_session_file_contains(s, "state/services/http", "COMMENT=\"HTTP\"",
            "service fixture still exists");
}

static void case_interfaces(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_main_item(s, 3);
    (void)tui_session_expect(s, "10.1.0.1", "interfaces list opens");
    if (s->cols == 135) {
        tui_session_send(s, "t");
        (void)tui_session_expect_absent(s, "Network Topology", 2000,
                "hide the pane for list-only snapshots");
    }
    SNAP("interfaces-list");
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "Edit Interface", "interface edit opens");
    SNAP("interface-edit");
    tui_session_send(s, TUI_F5);
    (void)tui_session_expect(
            s, "Src-rt-pkts", "interface advanced fields appear");
    SNAP("interface-edit-advanced");
    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Shaping", "shaping interface form opens");
    SNAP("shape-interface");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Shaping", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F7);
    (void)tui_session_expect(s, "Tcpmss", "tcpmss interface form opens");
    SNAP("tcpmss-interface");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Tcpmss", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Interface", 2000);
    (void)tui_session_wait(s, "Interfaces", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(
            s, "New Interface", "new interface input opens");
    SNAP("new-interface");
    close_dialog(s, "New Interface");

    tui_session_send(s, "r");
    (void)tui_session_expect(
            s, "Rename Interface", "rename interface input opens");
    SNAP("rename-interface");
    close_dialog(s, "Rename Interface");

    tui_session_send(s, "d");
    (void)tui_session_expect(
            s, "Are you sure?", "interface delete confirm opens");
    SNAP("interface-delete-confirm");
    tui_session_send(s, "n");
    (void)tui_session_wait_absent(s, "Are you sure?", 2000);
    (void)tui_session_wait(s, "Interfaces", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
    tui_session_quiet(s);
}

static void case_rules(struct tui_session *s, const char *tests_dir, int update)
{
    tui_session_send(s, TUI_F9);
    (void)tui_session_expect(s, "Rules Section", "rules list opens");
    SNAP("rules-list");

    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(s, "Edit Rule: 1", "rule edit opens");
    SNAP("rule-edit");
    tui_session_send(s, TUI_F5);
    (void)tui_session_expect(s, "Rule Limit", "rule advanced fields appear");
    SNAP("rule-edit-advanced");
    tui_session_send(s, TUI_F6);
    (void)tui_session_expect(s, "Shaping", "rule shaping form opens");
    SNAP("rule-shape");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Shaping", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Edit Rule: 1", 2000);
    (void)tui_session_wait(s, "Rules Section", 2000);
    tui_session_quiet(s);

    tui_session_send(s, "m");
    (void)tui_session_expect(s, "Move Rule", "move rule dialog opens");
    SNAP("rule-move");
    close_dialog(s, "Enter the new rule number:");

    tui_session_send(s, TUI_DOWN);
    tui_session_send(s, "e");
    (void)tui_session_expect(
            s, "Enter comment (optional)", "separator editor opens");
    SNAP("rule-separator");
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait_absent(s, "Enter comment (optional)", 2000);
    (void)tui_session_wait(s, "Rules Section", 2000);
    tui_session_send(s, TUI_HOME);
    (void)tui_session_quiet(s);

    tui_session_send(s, "f");
    (void)tui_session_expect(s, "Set the filter", "rule filter dialog opens");
    SNAP("rule-filter");
    close_dialog(s, "Set the filter");

    tui_session_send(s, TUI_INS);
    (void)tui_session_expect(s, "Edit Rule: 1", "new rule editor opens");
    tui_session_send(s, " ");
    (void)tui_session_expect(s, "Select action", "action chooser opens");
    SNAP("rule-action-select");
    tui_session_send(s, TUI_UP);
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_wait_absent(s, "Select action", 2000);
    (void)tui_session_wait(s, "Edit Rule: 1", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Not all required fields are filled in",
            "incomplete rule confirm opens");
    SNAP("rule-incomplete-confirm");
    tui_session_send(s, "n");
    (void)tui_session_wait(s, "Rules Section", 2000);
    tui_session_quiet(s);

    tui_session_send(s, TUI_HOME);
    tui_session_send(s, "c");
    (void)tui_session_expect_occurrences(
            s, "Accept", 2, "duplicated rule row appears");
    SNAP("rules-duplicated");
    tui_session_send(s, TUI_END);
    (void)tui_session_quiet(s);
    tui_session_send(s, "d");
    (void)tui_session_expect(s, "Are you sure?", "rule delete confirm opens");
    SNAP("rule-delete-confirm");
    tui_session_send(s, "y");
    (void)tui_session_wait_absent(s, "Are you sure?", 2000);
    (void)tui_session_wait(s, "Rules Section", 2000);
    tui_session_quiet(s);
    tui_session_send(s, TUI_F10);
    (void)tui_session_wait(s, "Main Menu", 2000);
    tui_session_quiet(s);
    (void)tui_session_file_count(s, "state/rules/rules.conf",
            "Accept service http from lan to dmz", 2,
            "duplicated rule addition persisted");
    (void)tui_session_file_not_contains(s, "state/rules/rules.conf",
            "testdrop", "deleted rule was removed");
    (void)tui_session_file_not_contains(s, "state/rules/rules.conf",
            "service  from", "incomplete rule was not saved");
}

static void case_status(struct tui_session *s, const char *tests_dir,
        int update)
{
    (void)update;
    (void)tests_dir;
    tui_session_send(s, "s");
    (void)tui_session_expect(s, "Status Section", "status section opens");
    (void)tui_session_expect(s, "Hostname", "status hostname label visible");
    (void)tui_session_expect(s, "Uptime", "status uptime label visible");
    (void)tui_session_expect(s, "Load", "status load label visible");
    (void)tui_session_expect(s, "Connections", "status connections label visible");
    (void)tui_session_expect(s, "Interfaces", "status interfaces label visible");
}

static void case_traffic_volume(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_send(s, "a");
    (void)tui_session_expect(
            s, "Traffic Volume Section", "traffic volume opens");
    (void)tui_session_expect(s, "Today", "traffic volume table visible");
    (void)tui_session_expect(s, "dmz", "traffic volume interface rows");
    (void)tui_session_expect(s, "lan", "traffic volume interface rows done");
    SNAP("traffic-volume");
}

static int setup_topology_overflow_mode(const char *root, int dense)
{
    char path[PATH_MAX], file[PATH_MAX];

    if (snprintf(file, sizeof(file), "%s/state/interfaces/spare.conf", root) >=
                    (int)sizeof(file) ||
            write_test_file(file, "ACTIVE=\"No\"\nDEVICE=\"tui2\"\n", 0) != 0)
        return -1;
    if (snprintf(file, sizeof(file),
                "%s/state/zones/dmz/networks/dmznet/network.config",
                root) >= (int)sizeof(file) ||
            write_test_file(file, "INTERFACE=\"lan\"\n", 1) != 0)
        return -1;
    for (int i = 0; i < 13; i++) {
        if (snprintf(path, sizeof(path), "%s/state/zones/dmz/networks/%s-%02d",
                    root, dense ? "dense-port" : "extra",
                    i) >= (int)sizeof(path) ||
                make_test_dir(path) != 0 ||
                snprintf(file, sizeof(file), "%s/network.config", path) >=
                        (int)sizeof(file) ||
                write_test_file(file,
                        "ACTIVE=\"No\"\nNETWORK=\"10.3.0.0\"\n"
                        "NETMASK=\"255.255.255.0\"\n",
                        0) != 0 ||
                write_test_file(file,
                        dense ? "INTERFACE=\"lan\"\n" : "INTERFACE=\"\"\n",
                        1) != 0)
            return -1;
    }
    return 0;
}

static int setup_topology_overflow(const char *root)
{
    return setup_topology_overflow_mode(root, 0);
}

static int setup_topology_dense(const char *root)
{
    return setup_topology_overflow_mode(root, 1);
}

static int setup_topology_empty(const char *root)
{
    char path[PATH_MAX], dest[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/state/zones", root) >=
                    (int)sizeof(path) ||
            snprintf(dest, sizeof(dest), "%s/unused-zones", root) >=
                    (int)sizeof(dest) ||
            rename(path, dest) != 0 || mkdir(path, 0700) != 0)
        return -1;
    if (snprintf(path, sizeof(path), "%s/state/rules/rules.conf", root) >=
            (int)sizeof(path))
        return -1;
    return write_test_file(path, "", 0);
}

static int setup_topology_addresses(const char *root)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path),
                "%s/state/zones/dmz/networks/dmznet/network.config",
                root) >= (int)sizeof(path) ||
            write_test_file(path,
                    "IPV6NETWORK=\"2001:0db8:0:0:0:0:0:0\"\nIPV6CIDR=\"64\"\n",
                    1) != 0)
        return -1;
    if (snprintf(path, sizeof(path), "%s/state/interfaces/dmz.conf", root) >=
                    (int)sizeof(path) ||
            write_test_file(
                    path, "IPV6ADDRESS=\"2001:0db8:0:0:0:0:0:1\"\n", 1) != 0)
        return -1;
    if (snprintf(path, sizeof(path), "%s/state/interfaces/lan.conf", root) >=
                    (int)sizeof(path) ||
            write_test_file(path, "IPV6ADDRESS=\"2001:db8::2\"\n", 1) != 0)
        return -1;
    if (snprintf(path, sizeof(path),
                "%s/state/zones/dmz/networks/emptynet/network.config",
                root) >= (int)sizeof(path) ||
            write_test_file(path,
                    "ACTIVE=\"Yes\"\nNETWORK=\"10.2.0.1\"\n"
                    "NETMASK=\"255.255.255.255\"\nINTERFACE=\"lan\"\n",
                    0) != 0)
        return -1;
    if (snprintf(path, sizeof(path),
                "%s/state/zones/lan/networks/home/network.config",
                root) >= (int)sizeof(path))
        return -1;
    return write_test_file(path,
            "ACTIVE=\"Yes\"\nNETWORK=\"0.0.0.0\"\n"
            "NETMASK=\"0.0.0.0\"\nINTERFACE=\"lan\"\n",
            0);
}

static int write_via_fixture(const char *root, const char *relative, const char *data)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/state/%s", root, relative) >=
            (int)sizeof(path))
        return -1;
    char *base = strrchr(path, '/');
    *base = '\0';
    if (make_test_dir(path) != 0)
        return -1;
    *base = '/';
    return write_test_file(path, data, 0);
}

/* The zone map puts dmz and inet in opposite banks. The configured VIA
 * chain must still draw inline, with only modem.dmz attached to wan. */
static int setup_topology_via(const char *root)
{
    static const struct {
        const char *path;
        const char *data;
    } files[] = {
            {"interfaces/wan.conf",
                    "ACTIVE=\"Yes\"\nIPADDRESS=\"198.51.100.1\"\n"
                    "DEVICE=\"eth2\"\nVIRTUAL=\"No\"\n"},
            {"zones/inet/zone.config", "ACTIVE=\"Yes\"\n"},
            {"zones/dmz/networks/modem/network.config",
                    "ACTIVE=\"Yes\"\nNETWORK=\"198.51.100.0\"\n"
                    "NETMASK=\"255.255.255.0\"\nINTERFACE=\"wan\"\n"},
            {"zones/inet/networks/world/network.config",
                    "ACTIVE=\"Yes\"\nNETWORK=\"0.0.0.0\"\n"
                    "NETMASK=\"0.0.0.0\"\nINTERFACE=\"\"\nVIA=\"modem.dmz\"\n"},
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        if (write_via_fixture(root, files[i].path, files[i].data) != 0)
            return -1;
    }
    return 0;
}

static int has_via_label(const struct tui_screen *scr, const char *wanted);
static bool card_has_dotted_socket(const struct tui_screen *scr, const char *name);

static int row_of(const struct tui_screen *scr, const char *name)
{
    for (int row = 0; row < scr->rows; row++) {
        if (strstr(scr->cells[row], name) != NULL)
            return row;
    }
    return -1;
}

static int column_of(const struct tui_screen *scr, const char *name)
{
    int row = row_of(scr, name);
    if (row < 0)
        return -1;
    return (int)(strstr(scr->cells[row], name) - scr->cells[row]);
}

static bool appears_once(const char *screen, const char *needle)
{
    const char *p = screen == NULL ? NULL : strstr(screen, needle);
    return p != NULL && strstr(p + 1, needle) == NULL;
}

static bool has_wire_between(const struct tui_screen *scr, int top, int end)
{
    if (top < 0 || end < top || end >= scr->rows)
        return false;
    for (int y = top; y <= end; y++) {
        const char *line = scr->cells[y];
        for (int x = 1; x < scr->cols - 1; x++) {
            if (line[x] == '.' && strchr(" .+|", line[x - 1]) != NULL &&
                    strchr(" .+|", line[x + 1]) != NULL)
                return true;
        }
    }
    return false;
}

static void case_topology_via(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "Network Topology", "via topology opens");
    (void)tui_session_expect(s, "wan (eth2)", "real firewall port is visible");
    (void)tui_session_expect(s, "world.inet", "cross-zone dependent card is visible");
    (void)tui_session_expect(s, "dmznet.dmz", "unrelated network is in the same map");
    tui_session_quiet(s);
    int fw = column_of(&s->scr, "FIREWALL");
    int left = column_of(&s->scr, "dmznet.dmz");
    int modem = column_of(&s->scr, "modem.dmz");
    int world = column_of(&s->scr, "world.inet");
    tap_ok(fw >= 0 && abs(fw + 4 - s->cols / 2) <= 1,
            "firewall is centered on the screen");
    tap_ok(left >= 0 && left < fw && modem > fw && world > fw,
            "both banks render and the VIA chain stays on its transit bank");
    tap_ok(card_has_dotted_socket(&s->scr, "modem.dmz") &&
                    card_has_dotted_socket(&s->scr, "world.inet"),
            "real transit and dependent cards are connected by a dotted wire");
    int a = row_of(&s->scr, "modem.dmz"), b = row_of(&s->scr, "world.inet");
    if (s->cols == 80)
        tap_ok(a >= 0 && b > a, "narrow chain wraps within the right bank");
    else
        tap_ok(a >= 0 && b == a && world > modem,
                "wide chain places the dependent outward on the same row");
    char *screen = tui_screen_snapshot(&s->scr);
    tap_ok(appears_once(screen, "FIREWALL") && appears_once(screen, "wan (eth2)") &&
                    appears_once(screen, "+ modem.dmz") && appears_once(screen, "world.inet"),
            "firewall, port, transit and dependent each appear exactly once");
    free(screen);
    tap_ok(has_via_label(&s->scr, "via:modem.dmz"),
            "dependent retains the full VIA label");
    (void)tui_session_absolutely_not_contains(s, "VIA paths (configured)",
            "there is no separate VIA strip");
    (void)tui_session_absolutely_not_contains(s, "Zone map",
            "there is no second map below the VIA graph");
    SNAP("topology-via");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "F10 closes via topology");
}

static void case_topology_via_sidebars(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    if (s->cols == 80)
        tap_int_eq("widen for the topology sidebars",
                tui_session_resize(s, 40, 135), 0);
    tui_session_send(s, TUI_F7);
    (void)tui_session_expect(s, "Network Topology", "Zones shows its sidebar");
    tui_session_quiet(s);
    tap_ok(has_via_label(&s->scr, "via:modem.dmz"), "Zones shows the VIA label");
    (void)tui_session_absolutely_not_contains(s, ".....",
            "Zones sidebar still uses labels instead of wires");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "Zones closes");

    tui_session_main_item(s, 3);
    (void)tui_session_expect(s, "Network Topology", "Interfaces shows its sidebar");
    tui_session_quiet(s);
    tap_ok(has_via_label(&s->scr, "via:modem.dmz"),
            "Interfaces shows the same VIA label");
    (void)tui_session_absolutely_not_contains(s, ".....",
            "Interfaces sidebar still uses labels instead of wires");
    (void)tui_session_absolutely_not_contains(
            s, "via world.inet", "wan summary is absent before selection");
    tui_session_send(s, TUI_END);
    (void)tui_session_expect(s, "wan: direct modem.dmz", "wan direct summary");
    (void)tui_session_expect(
            s, "via world.inet", "wan VIA reachability summary");
    tui_session_send(s, TUI_HOME);
    (void)tui_session_expect_absent(s, "via world.inet", 2000,
            "VIA summary follows interface selection");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "Interfaces closes");
}

#define INACTIVE_VIA_NETWORK "inactive-uplink-reference"
#define INACTIVE_VIA_TARGET INACTIVE_VIA_NETWORK ".inet"

static int setup_topology_via_labels(const char *root)
{
    char dir[PATH_MAX], path[PATH_MAX];
    if (setup_topology_via(root) != 0 ||
            snprintf(dir, sizeof(dir), "%s/state/zones/inet/networks/"
                INACTIVE_VIA_NETWORK, root) >= (int)sizeof(dir) ||
            make_test_dir(dir) != 0 ||
            snprintf(path, sizeof(path), "%s/network.config", dir) >=
                    (int)sizeof(path) ||
            write_test_file(path, "ACTIVE=\"No\"\nNETWORK=\"192.0.2.0\"\n"
                    "NETMASK=\"255.255.255.0\"\nINTERFACE=\"lan\"\n", 0) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/state/zones/inet/networks/world/network.config",
                    root) >= (int)sizeof(path))
        return -1;
    return write_test_file(path,
            "ACTIVE=\"Yes\"\nNETWORK=\"0.0.0.0\"\nNETMASK=\"0.0.0.0\"\n"
            "INTERFACE=\"\"\nVIA=\"" INACTIVE_VIA_TARGET
            "\"\nVIA=\"modem.dmz\"\n",
            0);
}

/* VIA continuations start at the label column. Check the full text across
 * rows without fixing the wrap points or allowing dropped name characters. */
static int has_wrapped_text(const struct tui_screen *scr, const char *prefix,
        const char *wanted)
{
    size_t len = strlen(wanted);
    for (int y = 0; y < scr->rows; y++) {
        const char *start = strstr(scr->cells[y], prefix);
        if (start == NULL)
            continue;
        int x = (int)(start - scr->cells[y]);
        size_t used = 0;
        int matches = 1;
        for (int row = y; row < scr->rows && matches; row++) {
            for (const char *p = scr->cells[row] + x; *p != '|' && *p != '\0';
                    p++) {
                if (*p == ' ')
                    continue;
                if (*p != wanted[used]) {
                    matches = 0;
                    break;
                }
                if (++used == len)
                    return 1;
            }
        }
    }
    return 0;
}

static int has_via_label(const struct tui_screen *scr, const char *wanted)
{
    return has_wrapped_text(scr, "via:", wanted);
}

static void case_topology_via_labels(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "world.inet", "dependent card appears");
    tui_session_quiet(s);
    tap_ok(card_has_dotted_socket(&s->scr, "world.inet"),
            "the resolved target connects to the same dependent card");
    tui_session_send(s, "l");
    (void)tui_session_expect_absent(s, "Recent Traffic", 2000,
            "make room for wrapped labels in the map");
    tui_session_quiet(s);
    tap_ok(has_via_label(&s->scr, "via:modem.dmz"),
            "fullscreen shows the second target");
    tap_ok(has_via_label(&s->scr, "via:" INACTIVE_VIA_TARGET "(unresolved)"),
            "fullscreen wraps the inactive VIA target without truncation");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "multi-VIA topology closes");

    if (s->cols == 80)
        tap_int_eq("widen for the topology sidebar",
                tui_session_resize(s, 40, 135), 0);
    tui_session_send(s, TUI_F7);
    (void)tui_session_expect(s, "+1", "sidebar counts the additional target");
    tui_session_quiet(s);
    tap_ok(has_via_label(&s->scr, "via:" INACTIVE_VIA_TARGET "(unresolved)+1"),
            "sidebar wraps the full VIA name, status and count");
    tap_ok(!has_via_label(&s->scr, "via:modem.dmz"),
            "sidebar does not repeat the extra target");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "multi-VIA sidebar closes");
}

#define RELAY_NETWORK "relay-with-a-long-transit-name"
#define RELAY_TARGET RELAY_NETWORK ".inet"

static int setup_topology_via_chain(const char *root)
{
    char dir[PATH_MAX], path[PATH_MAX];
    if (setup_topology_via(root) != 0 ||
            snprintf(dir, sizeof(dir), "%s/state/zones/inet/networks/"
                RELAY_NETWORK, root) >= (int)sizeof(dir) ||
            make_test_dir(dir) != 0 ||
            snprintf(path, sizeof(path), "%s/network.config", dir) >=
                    (int)sizeof(path) ||
            write_test_file(path, "ACTIVE=\"Yes\"\nNETWORK=\"203.0.113.0\"\n"
                    "NETMASK=\"255.255.255.0\"\nINTERFACE=\"\"\nVIA=\"modem.dmz\"\n", 0) != 0 ||
            snprintf(path, sizeof(path),
                    "%s/state/zones/inet/networks/world/network.config",
                    root) >= (int)sizeof(path))
        return -1;
    return write_test_file(path,
            "ACTIVE=\"Yes\"\nNETWORK=\"0.0.0.0\"\nNETMASK=\"0.0.0.0\"\n"
            "INTERFACE=\"\"\nVIA=\"" RELAY_TARGET "\"\n", 0);
}

static void case_topology_via_chain(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "wan (eth2)", "transitive map opens at the port");
    tui_session_send(s, "l");
    (void)tui_session_expect_absent(s, "Recent Traffic", 2000,
            "make room for the wrapped chain");
    if (s->cols == 80)
        tui_session_send(s, TUI_DOWN);
    (void)tui_session_expect(s, "world.inet", "last card fits below its transit");
    tui_session_quiet(s);
    int modem = row_of(&s->scr, "modem.dmz");
    int relay = row_of(&s->scr, "relay-with-a");
    int world = row_of(&s->scr, "world.inet");
    tap_ok(modem >= 0 && modem < relay && relay < world,
            "wrapped cards stay in chain order within one bank");
    tap_ok(has_wrapped_text(&s->scr, "relay-with-a", RELAY_TARGET),
            "wrapped transit title keeps its full network name");
    tap_ok(has_wire_between(&s->scr, modem, relay) &&
                    has_wire_between(&s->scr, relay, world),
            "both wrapped continuations have dotted wires in the map");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "transitive topology closes");
}

static int setup_topology_via_branches(const char *root)
{
    if (setup_topology_via(root) != 0 ||
            write_via_fixture(root, "zones/dmz/networks/backup/network.config",
                    "ACTIVE=\"Yes\"\nNETWORK=\"192.0.2.0\"\n"
                    "NETMASK=\"255.255.255.0\"\nINTERFACE=\"wan\"\n") != 0 ||
            write_via_fixture(root, "zones/inet/networks/spare/network.config",
                    "ACTIVE=\"Yes\"\nNETWORK=\"203.0.113.0\"\nNETMASK=\"255.255.255.0\"\n"
                    "INTERFACE=\"\"\nVIA=\"modem.dmz\"\n") != 0 ||
            write_via_fixture(root, "zones/inet/networks/mirror/network.config",
                    "ACTIVE=\"Yes\"\nNETWORK=\"203.0.113.64\"\n"
                    "NETMASK=\"255.255.255.192\"\n"
                    "INTERFACE=\"\"\nVIA=\"home.lan\"\n") != 0)
        return -1;
    return write_via_fixture(root, "zones/inet/networks/world/network.config",
            "ACTIVE=\"Yes\"\nNETWORK=\"0.0.0.0\"\nNETMASK=\"0.0.0.0\"\n"
            "INTERFACE=\"\"\nVIA=\"modem.dmz\"\nVIA=\"backup.dmz\"\n");
}

/* Inspect just the cells adjacent to a card's border, not the dots in its
 * printed IP prefix or qualified name. */
static bool card_has_dotted_socket(const struct tui_screen *scr, const char *name)
{
    for (int y = 1; y < scr->rows - 1; y++) {
        const char *line = scr->cells[y];
        const char *p = strstr(line, name);
        if (p == NULL || p - line < 3 || p[-1] != ' ' ||
                (p[-2] != '|' && p[-2] != '+'))
            continue;
        int left = (int)(p - line) - 2;
        int right = left + 2 + (int)strlen(name);
        while (right < scr->cols - 1 && line[right] != '|' && line[right] != '+')
            right++;
        if (right >= scr->cols - 1)
            continue;
        if (y >= 2 && scr->cells[y - 1][left + 1] == '+' &&
                scr->cells[y - 2][left + 1] == '.')
            return true;
        for (int r = y; r < scr->rows - 1; r++) {
            const char *cells = scr->cells[r];
            if ((cells[left] == '+' && cells[left - 1] == '.') ||
                    (cells[right] == '+' && cells[right + 1] == '.'))
                return true;
            if (cells[left] == '+' && cells[left + 2] == '-') {
                if (cells[left + 1] == '+' && scr->cells[r + 1][left + 1] == '.')
                    return true;
                break;
            }
        }
    }
    return false;
}

static void case_topology_via_branches(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    if (s->cols == 80)
        tap_int_eq("widen to inspect both parents and branches",
                tui_session_resize(s, 40, 135), 0);
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "Network Topology", "branch map opens");
    tui_session_send(s, "l");
    (void)tui_session_expect_absent(s, "Recent Traffic", 2000,
            "reveal the remaining network cards");
    (void)tui_session_expect(s, "+ backup.dmz", "second transit uses the shared wan port");
    (void)tui_session_expect(s, "spare.inet", "second dependent keeps its own card");
    tui_session_quiet(s);
    char *screen = tui_screen_snapshot(&s->scr);
    tap_ok(appears_once(screen, "wan (eth2)") && appears_once(screen, "world.inet"),
            "multiple direct and VIA links do not duplicate port or dependent");
    free(screen);
    bool wired = card_has_dotted_socket(&s->scr, "spare.inet") &&
            card_has_dotted_socket(&s->scr, "backup.dmz");
    if (!wired)
        tui_screen_dump(&s->scr, "VIA branches");
    tap_ok(wired, "fan-out and the second configured parent connect to real cards");
    int mirror = column_of(&s->scr, "mirror.inet");
    int home = column_of(&s->scr, "home.lan");
    int fw = column_of(&s->scr, "FIREWALL");
    tap_ok(mirror >= 0 && mirror < home && home < fw &&
                    card_has_dotted_socket(&s->scr, "mirror.inet"),
            "left-hand chain reads outward from the centered firewall");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "branch map closes");
}

static void case_topology(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tui_session_expect(s, "Quit", "all main menu items fit");
    /* Open the actual item at the minimum size, and use the shortcut on the
     * wider terminal. Both the shell and the menu selection must come back. */
    if (s->rows == 24) {
        tui_session_send(s, TUI_END TUI_UP);
        (void)tui_session_expect(
                s, "-Topology", "Topology item can be selected");
    }
    tui_session_quiet(s);
    char *before = tui_screen_snapshot(&s->scr);
    tui_session_send(s, s->rows == 24 ? TUI_ENTER : "t");
    (void)tui_session_expect(s, "Network Topology", "topology view opens");
    (void)tui_session_expect(s, "FIREWALL", "firewall is visible");
    (void)tui_session_expect(s, "-- dmz ", "zone name in box border");
    (void)tui_session_expect(
            s, "-- dmznet ", "nested network with its own border");
    (void)tui_session_expect(s, "+ dmz", "left link ends at the DMZ port");
    (void)tui_session_expect(
            s, "lan (tui0) +", "right link ends at the LAN port");
    (void)tui_session_expect(s, "10.1.0.0/24", "network shows its IPv4 prefix");
    (void)tui_session_expect(
            s, "4: 10.1.0.1", "DMZ port lists its IPv4 address");
    (void)tui_session_expect_occurrences(s, "4: 10.0.0.1", 2,
            "both links to LAN identify its interface address");
    (void)tui_session_expect(s, "[H pc1]", "C locale uses ASCII host badges");
    (void)tui_session_expect(s, "[G grp1]", "C locale uses ASCII group badges");
    SNAP("topology");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "F10 closes topology");
    tui_session_quiet(s);
    char *after = tui_screen_snapshot(&s->scr);
    tap_str_eq("closing topology restores the entire main menu and shell",
            after, before);
    free(after);
    free(before);
}

static void case_topology_overflow(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)update;
    (void)tests_dir;
    tui_session_send(s, "t");
    (void)tui_session_expect(
            s, "Hosts/groups hidden", "large topology hides badges");
    (void)tui_session_expect(
            s, "PgUp/PgDn", "large topology advertises scrolling");
    (void)tui_session_expect(s, "FIREWALL", "opening starts at the firewall");
    (void)tui_session_expect(
            s, "10.1.0.1", "first dmznet interface has an address");
    (void)tui_session_expect_occurrences(
            s, "10.0.0.1", 3, "all links to LAN have their own labeled port");
    tui_session_send(s, TUI_HOME);
    (void)tui_session_expect(s, "-- dmz ", "Home shows the first zone");
    (void)tui_session_expect(
            s, "No interface", "unattached networks have no port");
    (void)tui_session_absolutely_not_contains(
            s, "[H pc1]", "host badge is hidden");
    tui_session_send(s, TUI_DOWN);
    (void)tui_session_expect_absent(
            s, "-- dmz ", 2000, "Down scrolls by one row");
    tui_session_send(s, TUI_UP);
    (void)tui_session_expect(s, "-- dmz ", "Up restores the first row");
    tui_session_send(s, TUI_PGDN);
    (void)tui_session_expect_absent(
            s, "-- dmz ", 2000, "Page Down scrolls past the first zone header");
    tui_session_send(s, TUI_PGUP);
    (void)tui_session_expect(s, "-- dmz ", "Page Up restores the first page");
    tui_session_send(s, TUI_END);
    (void)tui_session_expect(s, "!extra-12", "End reaches the last network");
    tui_session_send(s, TUI_HOME);
    (void)tui_session_expect(s, "-- dmz ", "Home returns to the start");

    tap_int_eq("shrink topology below shell minimum",
            tui_session_resize(s, 20, 70), 0);
    (void)tui_session_expect(
            s, "Terminal too small", "standard shell resize overlay");
    /* Allow ten extra rows for the Recent Traffic pane at this height. */
    tap_int_eq("grow topology to fit", tui_session_resize(s, 85, 135), 0);
    (void)tui_session_expect(s, "Network Topology", "topology survives resize");
    (void)tui_session_expect(s, "Recent Traffic", "recent pane survives resize");
    (void)tui_session_expect(
            s, "[H pc1]", "host badges reappear when they fit");
    (void)tui_session_expect(
            s, "Unassigned interfaces", "firewall labels unassigned ports");
    (void)tui_session_expect(
            s, "spare (tui2)", "unassigned interface also fits");
    (void)tui_session_expect_absent(
            s, "PgUp/PgDn", 2000, "scroll keys are hidden when diagram fits");
    tui_session_send(s, "q");
    (void)tui_session_expect(s, "Main Menu", "q returns to resized main menu");
    (void)tui_session_expect(
            s, "user: tui-user", "shell status frame restored after resize");
}

static void case_topology_dense(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    tui_session_send(s, "t");
    (void)tui_session_expect(
            s, "FIREWALL", "dense topology shows its firewall");
    (void)tui_session_expect(s, "PgUp/PgDn", "dense topology can scroll");
    if (s->cols == 80) {
        tui_session_send(s, TUI_END);
        (void)tui_session_expect(
                s, "10.3.0.0/24", "last networks still show CIDR");
        (void)tui_session_expect(s, "+-+--+ lan",
                "straight wires preserve ports when bends do not fit");
    }
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "dense topology closes");
}

static int setup_topology_live(const char *root)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/log/traffic.log", root) >=
            (int)sizeof(path))
        return -1;
    return write_test_file(path,
            "Oct  3 12:34:57: DROP service https from pc1.dmznet.dmz to "
            "firewall(dmz), prefix: \"older\" (in: tui1 10.1.0.9:80 -> "
            "10.1.0.1:443 TCP flags: ****S* len:52 ttl:64)\n",
            0);
}

static void case_topology_live(
        struct tui_session *s, const char *tests_dir, int update)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/log/traffic.log", s->fx.root) >=
            (int)sizeof(path)) {
        tap_ok(0, "traffic log path fits");
        return;
    }
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "FIREWALL", "live topology opens");
    (void)tui_session_expect(
            s, "Recent Traffic", "recent pane is visible by default");
    tap_ok(!tui_session_wait(s, "12:34:57:", 350),
            "does not replay the old drop");

    tap_int_eq("append accept and part of a drop",
            write_test_file(path,
                    "Oct  3 12:34:58: ACCEPT service https from 10.1.0.30 to "
                    "firewall(dmz), prefix: \"x\" (in: tui1 10.1.0.30:3030 -> "
                    "10.1.0.1:443 TCP flags: ****S* len:52 ttl:64)\n"
                    "Oct  3 12:34:59: DROP service https from pc1.dmznet.dmz "
                    "to "
                    "firewall(dmz), prefix: \"x\" (in: tui1 10.1.0.9:3000 -> ",
                    1),
            0);
    tap_ok(!tui_session_wait(s, "DROP https", 350),
            "wait for a complete drop record");
    (void)tui_session_absolutely_not_contains(
            s, "ACCEPT https", "no accept in drops-only mode");
    tap_int_eq("complete the drop record",
            write_test_file(
                    path, "10.1.0.1:443 TCP flags: ****S* len:52 ttl:64)\n", 1),
            0);
    static const char log_row[] =
            "Oct  3 12:34:59: DROP https  pc1.dmznet.dmz -> firewall(dmz)  'x'";
    (void)tui_session_expect(s, log_row, "new record uses the Logview format");
    (void)tui_session_expect(
            s, "4: IPv4   6: IPv6", "status keeps the legend during a drop");
    (void)tui_session_expect(s, "X dmz", "inbound drop marks the DMZ port");
    (void)tui_session_raw_contains(s, "\x1b[31m\x1b[44mX", "drop X is red");
    (void)tui_session_expect_absent(
            s, "X dmz", 4000, "first drop flash expires");
    (void)tui_session_expect(
            s, "+ dmz", "expiry restores the unmarked firewall port");
    (void)tui_session_expect(
            s, log_row, "record stays visible after the flash expires");

    tui_session_send(s, "l");
    (void)tui_session_expect_absent(
            s, "Recent Traffic", 2000, "l collapses the recent pane");
    (void)tui_session_expect_absent(
            s, log_row, 2000, "collapsed pane does not show the record");
    tui_session_send(s, "l");
    (void)tui_session_expect(
            s, log_row, "reopening the pane restores its history");

    /* Check this flash's terminal output, not colors from the earlier drop. */
    s->raw_len = 0;
    tap_int_eq("append a forwarding drop",
            write_test_file(path,
                    "Oct  3 12:35:00: DROP service https from 10.1.0.30 to "
                    "10.0.0.40, "
                    "prefix: \"fw policy\" (in: tui1 out: tui0 10.1.0.30:3030 "
                    "-> "
                    "10.0.0.40:443 TCP flags: ****S* len:52 ttl:64)\n",
                    1),
            0);
    (void)tui_session_expect(s, "DROP https  10.1.0.30 -> 10.0.0.40",
            "forwarding drop is shown");
    SNAP("topology-live-forward");
    /* xterm ACS t is the left network tee; x is the right rail's riser. */
    (void)tui_session_raw_contains(
            s, "\x1b[31m\x1b[44mt", "source rail is red");
    (void)tui_session_raw_contains(
            s, "\x1b[31m\x1b[44mx", "destination rail is red");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "can exit during a flash");
}

enum topology_via_flash
{
    TOPOLOGY_VIA_TITLE = 1,
    TOPOLOGY_VIA_PORT = 2,
    TOPOLOGY_VIA_SOLID = 4,
    TOPOLOGY_VIA_DOTS = 8,
};

/* The canonical grid drops color. Inspect the xterm foreground and ACS mode
 * of each redraw run so a colored rail also fails when the terminal keeps
 * the existing color across cursor moves or changes character sets. */
static unsigned topology_via_drop_ink(const struct tui_session *s, size_t *dots)
{
    const unsigned char *p = s->raw, *end = p + s->raw_len;
    int red = 0, acs = 0;
    unsigned ink = 0;
    if (dots != NULL)
        *dots = 0;

    while (p < end) {
        unsigned char ch = *p++;
        if (ch == '\x1b' && p < end) {
            if (*p == '(' && end - p >= 2) {
                acs = p[1] == '0';
                p += 2;
            } else if (*p++ == '[') {
                const unsigned char *params = p;
                while (p < end && (*p < '@' || *p > '~'))
                    p++;
                if (p == end)
                    break;
                if (*p == 'm') {
                    unsigned sgr = 0;
                    for (const unsigned char *q = params; q <= p; q++) {
                        if (*q >= '0' && *q <= '9')
                            sgr = sgr * 10 + (*q - '0');
                        else if (*q == ';' || q == p) {
                            if (sgr == 0 || (sgr >= 30 && sgr <= 39))
                                red = sgr == 31;
                            sgr = 0;
                        }
                    }
                }
                p++;
            }
        } else if (ch == '\x0e' || ch == '\x0f') {
            acs = ch == '\x0e';
        } else if (red && ch >= ' ' && ch <= '~') {
            /* ACS q/x are straight rail segments, not the Via junctions.
             * A wrapped dotted edge may emit only one dot before a cursor
             * move. Don't count the dot inside a qualified network name. */
            if (acs && (ch == 'q' || ch == 'x'))
                ink |= TOPOLOGY_VIA_SOLID;
            else if (!acs && ch == '.' &&
                    (p == end || *p == '.' || *p <= ' ' || *p == '\x1b')) {
                ink |= TOPOLOGY_VIA_DOTS;
                if (dots != NULL)
                    (*dots)++;
            } else if (ch == 'X')
                ink |= TOPOLOGY_VIA_PORT;
            else if (ch == 'w' && end - p >= 4 && memcmp(p, "orld", 4) == 0)
                ink |= TOPOLOGY_VIA_TITLE;
        }
    }
    return ink;
}

static void case_topology_via_live(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    static const struct {
        const char *record, *recent;
    } traffic[] = {
            {"Oct  3 12:35:10: DROP service ICMP from world.inet to "
             "firewall(wan), prefix: \"x\" (in: eth2 203.0.113.9 -> "
             "198.51.100.1 ICMP len:64 ttl:64)\n",
                    "DROP ICMP  world.inet -> firewall(wan)"},
            {"Oct  3 12:35:11: DROP service ICMP from firewall(wan) to "
             "203.0.113.9, prefix: \"x\" (out: eth2 198.51.100.1 -> "
             "203.0.113.9 ICMP len:64 ttl:64)\n",
                    "DROP ICMP  firewall(wan) -> 203.0.113.9"},
    };
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/log/traffic.log", s->fx.root) >=
            (int)sizeof(path)) {
        tap_ok(0, "traffic log path fits");
        return;
    }
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "world.inet", "live VIA endpoint is visible");
    (void)tui_session_expect(s, "wan (eth2) +", "live port starts unmarked");
    for (size_t i = 0; i < sizeof(traffic) / sizeof(traffic[0]); i++) {
        tui_session_quiet(s);
        s->raw_len = 0;
        tap_int_eq("append a drop for a VIA-only endpoint",
                write_test_file(path, traffic[i].record, 1), 0);
        (void)tui_session_expect(s, traffic[i].recent, "VIA drop is logged");
        (void)tui_session_expect(s, "wan (eth2) X", "drop marks the logged wan interface");
        (void)tui_session_expect(s, "Xworld.inet", "drop marks the dependent card");
        unsigned ink = topology_via_drop_ink(s, NULL);
        tap_ok((ink & TOPOLOGY_VIA_TITLE) != 0,
                "VIA endpoint title flashes red");
        tap_ok((ink & TOPOLOGY_VIA_PORT) != 0, "observed wan port flashes red");
        tap_ok((ink & TOPOLOGY_VIA_SOLID) != 0,
                "drop highlight runs along the solid modem attachment");
        tap_ok((ink & TOPOLOGY_VIA_DOTS) != 0,
                "drop highlight continues along the configured VIA wire");
        (void)tui_session_expect_absent(
                s, "wan (eth2) X", 4000, "VIA drop flash expires");
    }
    (void)tui_session_expect_absent(s, "Xworld.inet", 4000,
            "previous endpoint flash expires");
    s->raw_len = 0;
    tap_int_eq("append a VIA drop with no logged device",
            write_test_file(path,
                    "Oct  3 12:35:12: DROP service ICMP from world.inet to "
                    "firewall(wan), prefix: \"x\" (203.0.113.9 -> "
                    "198.51.100.1 ICMP len:64 ttl:64)\n", 1), 0);
    (void)tui_session_expect(s, "Xworld.inet", "the unqualified drop marks its endpoint");
    (void)tui_session_absolutely_not_contains(s, "wan (eth2) X",
            "a device not present in the log is not highlighted");
    tap_ok((topology_via_drop_ink(s, NULL) & (TOPOLOGY_VIA_DOTS | TOPOLOGY_VIA_SOLID)) == 0,
            "route is not highlighted without the logged device");
    (void)tui_session_expect_absent(s, "Xworld.inet", 4000,
            "unqualified drop flash expires");
    tap_int_eq("append a drop between direct ports on opposite banks",
            write_test_file(path,
                    "Oct  3 12:35:13: DROP service ICMP from 10.1.0.30 to "
                    "198.51.100.30, prefix: \"x\" (in: tui1 out: eth2 10.1.0.30 -> "
                    "198.51.100.30 ICMP len:64 ttl:64)\n", 1), 0);
    (void)tui_session_expect(s, "DROP ICMP  10.1.0.30 -> 198.51.100.30",
            "forwarded drop is logged");
    (void)tui_session_expect(s, "X", "forwarded drop marks the firewall");
    int mark = column_of(&s->scr, "X");
    tap_ok(mark >= 0 && abs(mark - s->cols / 2) <= 1,
            "a drop between opposite direct ports is marked inside the firewall");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "live VIA topology closes");
}

static int setup_topology_via_backup(const char *root)
{
    if (setup_topology_via(root) != 0)
        return -1;
    return write_via_fixture(root, "zones/dmz/networks/backup/network.config",
            "ACTIVE=\"Yes\"\nNETWORK=\"192.0.2.0\"\n"
            "NETMASK=\"255.255.255.0\"\nINTERFACE=\"wan\"\n");
}

static int setup_topology_via_ambiguous(const char *root)
{
    if (setup_topology_via_backup(root) != 0)
        return -1;
    return write_via_fixture(root, "zones/inet/networks/world/network.config",
            "ACTIVE=\"Yes\"\nNETWORK=\"0.0.0.0\"\nNETMASK=\"0.0.0.0\"\n"
            "INTERFACE=\"\"\nVIA=\"modem.dmz\"\nVIA=\"backup.dmz\"\n");
}

static int setup_topology_via_ambiguous_transit(const char *root)
{
    if (setup_topology_via_backup(root) != 0)
        return -1;
    return write_via_fixture(root, "zones/dmz/networks/modem/network.config",
            "ACTIVE=\"Yes\"\nNETWORK=\"198.51.100.0\"\n"
            "NETMASK=\"255.255.255.0\"\nINTERFACE=\"wan\"\nVIA=\"backup.dmz\"\n");
}

static int setup_topology_via_ambiguous_endpoint(const char *root)
{
    if (setup_topology_via(root) != 0)
        return -1;
    return write_via_fixture(root, "zones/inet/networks/world/network.config",
            "ACTIVE=\"Yes\"\nNETWORK=\"0.0.0.0\"\nNETMASK=\"0.0.0.0\"\n"
            "INTERFACE=\"wan\"\nVIA=\"modem.dmz\"\n");
}

static void exercise_via_drop(struct tui_session *s, bool transitive)
{
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/log/traffic.log", s->fx.root) >=
            (int)sizeof(path)) {
        tap_ok(0, "traffic log path fits");
        return;
    }
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "wan (eth2)", "drop map opens at the port");
    if (transitive && s->cols == 80) {
        tui_session_send(s, "l");
        (void)tui_session_expect_absent(s, "Recent Traffic", 2000,
                "make room for both wrapped VIA hops");
        tui_session_send(s, TUI_DOWN);
    }
    (void)tui_session_expect(s, "world.inet", "dependent card is on screen");
    tui_session_quiet(s);
    const char *port_mark = tui_screen_contains(&s->scr, "+ wan (eth2)")
                                    ? "X wan (eth2)" : "wan (eth2) X";
    s->raw_len = 0;
    tap_int_eq("append a drop on the logged wan port",
            write_test_file(path,
                    "Oct  3 12:35:10: DROP service ICMP from world.inet to "
                    "firewall(wan), prefix: \"x\" (in: eth2 203.0.113.9 -> "
                    "198.51.100.1 ICMP len:64 ttl:64)\n", 1), 0);
    (void)tui_session_expect(s, "Xworld.inet", "dependent card flashes");
    (void)tui_session_expect(s, port_mark, "logged port flashes");
    tui_session_quiet(s);
    size_t dots;
    unsigned ink = topology_via_drop_ink(s, &dots);
    if (transitive) {
        tap_ok(dots >= 2 && (ink & TOPOLOGY_VIA_SOLID) != 0,
                "both VIA hops and the solid attachment flash");
    } else {
        tap_ok((ink & (TOPOLOGY_VIA_DOTS | TOPOLOGY_VIA_SOLID)) == 0,
                "same-port alternatives are not painted as one guessed route");
    }
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "can close during a VIA drop");
}

static void case_topology_via_drop_transitive(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    exercise_via_drop(s, true);
}

static void case_topology_via_drop_ambiguous(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    exercise_via_drop(s, false);
}

static void case_topology_live_follow(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    char path[PATH_MAX], old[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/log/traffic.log", s->fx.root) >=
                    (int)sizeof(path) ||
            snprintf(old, sizeof(old), "%s/log/traffic.log.1", s->fx.root) >=
                    (int)sizeof(old)) {
        tap_ok(0, "traffic log paths fit");
        return;
    }
    tap_int_eq("remove traffic log after startup", unlink(path), 0);
    tui_session_send(s, "t");
    (void)tui_session_expect(
            s, "Traffic log unavailable", "missing log is nonfatal");
    (void)tui_session_expect(s, "FIREWALL", "diagram is still available");
    tap_int_eq("create traffic log while viewing topology",
            write_test_file(path,
                    "Oct  3 12:35:01: REJECT service https from 2001:db8::1 to "
                    "2001:db8::99, prefix: \"x\" (2001:db8::1:3030 -> "
                    "2001:db8::99:443 TCP flags: ****S* len:52 ttl:64)\n",
                    0),
            0);
    (void)tui_session_expect(s, "REJECT https  2001:db8::1 -> 2001:db8::99",
            "IPv6 firewall address and peer are read");
    (void)tui_session_expect(
            s, "X dmz", "IPv6 destination maps to the DMZ link");

    /* The replacement line is shorter than the saved read offset. */
    tap_int_eq("truncate the traffic log",
            write_test_file(path,
                    "Oct  3 12:35:02: DROP service ICMP from 10.2.0.1 to "
                    "firewall(lan), "
                    "prefix: \"x\" (in: tui0 10.2.0.1 -> 10.0.0.1 ICMP len:64 "
                    "ttl:64)\n",
                    0),
            0);
    (void)tui_session_expect(s, "DROP ICMP  10.2.0.1 -> firewall(lan)",
            "reads new entries after same-inode truncation");
    (void)tui_session_expect(
            s, "X lan", "select /32 over /0 on the shared device");

    tap_int_eq("rotate the traffic log", rename(path, old), 0);
    tap_int_eq("write a new log after rotation",
            write_test_file(path,
                    "Oct  3 12:35:03: DROP service ICMP from firewall(lan) to "
                    "10.0.0.40, "
                    "prefix: \"x\" (out: tui0 10.0.0.1 -> 10.0.0.40 ICMP "
                    "len:64 ttl:64)\n",
                    0),
            0);
    (void)tui_session_expect(s, "DROP ICMP  firewall(lan) -> 10.0.0.40",
            "follows the replacement traffic log");
    (void)tui_session_expect(
            s, "lan (tui0) X", "outbound drop marks the right LAN port");
    if (s->cols == 80)
        (void)tui_session_absolutely_not_contains(
                s, "12:35:01:", "two rows fit at 80x24");
    else
        (void)tui_session_expect(
                s, "12:35:01:", "a taller pane fits older records");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "can exit after rotation");
}

static void case_topology_live_actions(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    static const char queue[] =
            "Oct  3 12:35:00: NFQUEUE service https from 10.1.0.30 to "
            "10.0.0.40, "
            "prefix: \"x\" (in: tui1 out: tui0 10.1.0.30:3030 -> "
            "10.0.0.40:443 TCP flags: ****S* len:52 ttl:64)\n";
    static const char accept[] =
            "Oct  3 12:35:00: ACCEPT service https from 10.1.0.30 to "
            "10.0.0.40, "
            "prefix: \"x\" (in: tui1 out: tui0 10.1.0.30:3030 -> "
            "10.0.0.40:443 TCP flags: ****S* len:52 ttl:64)\n";
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/log/traffic.log", s->fx.root) >=
            (int)sizeof(path)) {
        tap_ok(0, "traffic log path fits");
        return;
    }
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "a:drops only", "defaults to drops only");
    tap_int_eq("append queue in drops-only mode",
            write_test_file(path, queue, 1), 0);
    tap_ok(!tui_session_wait(s, "NFQUEUE https", 350),
            "default hides queued traffic");

    tui_session_send(s, "a");
    (void)tui_session_expect(
            s, "a:drops + queues", "a includes queued traffic");
    tui_session_quiet(s);
    s->raw_len = 0;
    tap_int_eq("append a forwarded NFQUEUE record",
            write_test_file(path, queue, 1), 0);
    (void)tui_session_expect(s, "NFQUEUE https  10.1.0.30 -> 10.0.0.40",
            "shows queued decision");
    (void)tui_session_expect(s, "Q dmz", "Q marks the ingress port");
    (void)tui_session_raw_contains(s, "\x1b[33m\x1b[44mQ", "Q is yellow");
    (void)tui_session_raw_contains(
            s, "\x1b[33m\x1b[44mt", "queue ingress rail is yellow");
    /* The egress rail has a vertical riser (x in xterm's ACS). */
    static const char yellow_riser[] = "\x1b[33m\x1b[44mx";
    tap_ok(memmem(s->raw, s->raw_len, yellow_riser, sizeof(yellow_riser) - 1) ==
                    NULL,
            "no yellow onward leg for a queued packet");
    (void)tui_session_expect_absent(s, "Q dmz", 4000, "queue flash expires");
    (void)tui_session_expect(
            s, "NFQUEUE https", "queue record outlives its flash");
    tap_int_eq("append accept in drops plus queues mode",
            write_test_file(path, accept, 1), 0);
    tap_ok(!tui_session_wait(s, "ACCEPT https", 350),
            "queue mode does not show accepts");

    tui_session_send(s, "a");
    (void)tui_session_expect(s, "a:all actions", "a includes accepts");
    tui_session_quiet(s);
    s->raw_len = 0;
    tap_int_eq(
            "append a forwarding accept", write_test_file(path, accept, 1), 0);
    (void)tui_session_expect(
            s, "ACCEPT https  10.1.0.30 -> 10.0.0.40", "accept is shown");
    (void)tui_session_expect(
            s, "(tui0)->", "accept arrow points out of the LAN port");
    (void)tui_session_raw_contains(
            s, "\x1b[32m\x1b[44m>", "accept arrow is green");
    (void)tui_session_raw_contains(
            s, "\x1b[32m\x1b[44mt", "accept ingress rail is green");
    (void)tui_session_raw_contains(
            s, "\x1b[32m\x1b[44mx", "accept egress rail is green");
    tap_int_eq("append an accept in the opposite direction",
            write_test_file(path,
                    "Oct  3 12:35:00: ACCEPT service https from 10.0.0.40 to "
                    "10.1.0.30, prefix: \"x\" (in: tui0 out: tui1 "
                    "10.0.0.40:3030 -> "
                    "10.1.0.30:443 TCP flags: ****S* len:52 ttl:64)\n",
                    1),
            0);
    (void)tui_session_expect(s, "<-dmz", "reverse accept arrow points left");

    tap_int_eq("append a local drop and another queue",
            write_test_file(path,
                    "Oct  3 12:35:00: DROP service https from 10.1.0.30 to "
                    "firewall(dmz), prefix: \"x\" (in: tui1 10.1.0.30:3030 -> "
                    "10.1.0.1:443 TCP flags: ****S* len:52 ttl:64)\n"
                    "Oct  3 12:35:00: NFQUEUE service https from 10.2.0.50 to "
                    "firewall(lan), prefix: \"x\" (in: tui0 10.2.0.50:3030 -> "
                    "10.0.0.1:443 TCP flags: ****S* len:52 ttl:64)\n",
                    1),
            0);
    tap_int_eq("refresh the overlapping accept",
            write_test_file(path, accept, 1), 0);
    (void)tui_session_expect(s, "X dmz", "drop wins their shared link");
    (void)tui_session_expect(s, "NFQUEUE https  10.2.0.50 -> firewall(lan)",
            "recent pane shows queue despite the overlapping traffic");
    (void)tui_session_expect_absent(
            s, "(tui0)->", 1000, "suppresses the entire conflicting accept");
    (void)tui_session_expect(s, "Q lan", "non-overlapping queue still shows");

    tui_session_send(s, "a");
    (void)tui_session_expect(s, "a:drops only", "a cycles back to drops only");
    (void)tui_session_expect_absent(
            s, "Q lan", 1000, "drops-only mode clears the queue flash");
    (void)tui_session_expect_absent(s, "ACCEPT https", 1000,
            "action filter also applies to the recent pane");
    (void)tui_session_expect(s, "DROP https  10.1.0.30 -> firewall(dmz)",
            "recent pane still displays the drop");
    (void)tui_session_expect(
            s, "X dmz", "mode change preserves the drop flash");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "quit returns to main menu");
}

static void case_topology_live_names(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    static const char peer[] = "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh."
                               "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn."
                               "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    _Static_assert(sizeof(peer) == 99, "maximum host.network.zone name");
    char path[PATH_MAX], record[256], row[160];
    if (snprintf(path, sizeof(path), "%s/log/traffic.log", s->fx.root) >=
            (int)sizeof(path)) {
        tap_ok(0, "traffic log path fits");
        return;
    }
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "FIREWALL", "topology opens");
    if (s->cols > 80) {
        tap_int_eq("widen the pane to fit the complete record",
                tui_session_resize(s, 40, 170), 0);
        (void)tui_session_expect(
                s, "Recent Traffic", "recent pane survives resize");
    }
    (void)snprintf(record, sizeof(record),
            "Oct  3 12:35:00: DROP service ICMP from %s to firewall(dmz), "
            "prefix: \"x\" (in: tui1 10.1.0.40 -> 10.1.0.1 ICMP len:64 "
            "ttl:64)\n",
            peer);
    tap_int_eq(
            "append full-length source", write_test_file(path, record, 1), 0);
    (void)snprintf(row, sizeof(row), "DROP ICMP  %s -> firewall(dmz)", peer);
    (void)tui_session_expect(s, s->cols == 80 ? "DROP ICMP  hhhh" : row,
            "reads a full-length source name");
    (void)tui_session_expect(s, "X dmz", "record maps to the DMZ port");

    (void)snprintf(record, sizeof(record),
            "Oct  3 12:35:01: REJECT service ICMP from firewall(dmz) to %s, "
            "prefix: \"x\" (out: tui1 10.1.0.1 -> 10.1.0.40 ICMP len:64 "
            "ttl:64)\n",
            peer);
    tap_int_eq("append full-length destination",
            write_test_file(path, record, 1), 0);
    (void)snprintf(row, sizeof(row), "REJECT ICMP  firewall(dmz) -> %s", peer);
    (void)tui_session_expect(s,
            s->cols == 80 ? "REJECT ICMP  firewall(dmz) -> hhhh" : row,
            "reads a full-length destination before the log comma");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "quit returns to main menu");
}

static void case_topology_zones_pane(
        struct tui_session *s, const char *tests_dir, int update)
{
    tui_session_send(s, TUI_F7);
    (void)tui_session_expect(s, "to enter the networks", "zone list opens");
    if (s->cols == 80) {
        tui_session_quiet(s);
        (void)tui_session_absolutely_not_contains(
                s, "Network Topology", "no pane at narrow size");
        tap_int_eq("widen the zone list", tui_session_resize(s, 40, 135), 0);
    }
    (void)tui_session_expect(s, "Network Topology",
            "pane opens beside the zone list by default");
    (void)tui_session_expect(s, "FIREWALL", "pane opens at the firewall");
    (void)tui_session_expect(
            s, "-dmz", "zone remains selected with the pane open");
    SNAP("topology-zones-pane");

    tui_session_send(s, "\t");
    (void)tui_session_expect(s, "Tab: list", "Tab focuses the topology pane");
    tui_session_send(s, TUI_END);
    (void)tui_session_expect(s, "!extra-12", "End scrolls the focused pane");
    (void)tui_session_expect(
            s, "-dmz", "scrolling the pane preserves the zone selection");
    tui_session_send(s, TUI_ENTER);
    tui_session_quiet(s);
    (void)tui_session_expect(
            s, "Tab: list", "focused pane does not open the zone");
    tui_session_send(s, "\t");
    (void)tui_session_expect(s, "Tab: focus", "Tab returns to the zone list");
    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect_absent(s, "Network Topology", 2000,
            "opening the networks list hides the pane");
    (void)tui_session_expect(s, "dmznet", "selected zone's networks open");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(
            s, "!extra-12", "return restores the pane and scroll position");

    tap_int_eq("narrow the zone list", tui_session_resize(s, 30, 100), 0);
    (void)tui_session_expect_absent(
            s, "Network Topology", 2000, "resize hides the pane");
    tap_int_eq("widen the zone list again", tui_session_resize(s, 40, 135), 0);
    (void)tui_session_expect(
            s, "Network Topology", "resize restores the enabled pane");
    tap_int_eq("shorten the wide terminal", tui_session_resize(s, 24, 135), 0);
    (void)tui_session_expect(
            s, "Hosts/groups hidden", "pane fits on a 24-row wide terminal");
    tui_session_send(s, "t");
    (void)tui_session_expect_absent(
            s, "Network Topology", 2000, "t closes the pane");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "zone list still closes normally");
}

static void case_topology_interfaces_pane(
        struct tui_session *s, const char *tests_dir, int update)
{
    tui_session_main_item(s, 3);
    if (s->cols == 80) {
        (void)tui_session_expect(s, "interface IP is dynamic",
                "narrow screen keeps the full interface list");
        tui_session_quiet(s);
        (void)tui_session_absolutely_not_contains(
                s, "Network Topology", "no pane at narrow size");
        tap_int_eq(
                "widen the interfaces list", tui_session_resize(s, 40, 135), 0);
    }
    (void)tui_session_expect(
            s, "Network Topology", "interface list opens the pane by default");
    (void)tui_session_expect(
            s, "FIREWALL", "interface pane contains the diagram");
    (void)tui_session_expect_absent(s, "interface IP is dynamic", 2000,
            "list gives up descriptions to fit the pane");
    SNAP("topology-interfaces-pane");

    tui_session_send(s, "t");
    (void)tui_session_expect_absent(
            s, "Network Topology", 2000, "t hides the pane");
    tui_session_quiet(s);
    char *before = tui_screen_snapshot(&s->scr);
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "Network Topology", "t shows the pane again");

    tap_int_eq("widen to fit descriptions beside the pane",
            tui_session_resize(s, 40, 170), 0);
    (void)tui_session_expect(
            s, "interface IP is dynamic", "room for full list and pane");
    (void)tui_session_expect(
            s, "Network Topology", "pane survives wider resize");
    tap_int_eq("return to the compact list", tui_session_resize(s, 40, 135), 0);
    (void)tui_session_expect_absent(
            s, "interface IP is dynamic", 2000, "compact list restored");

    tui_session_send(s, TUI_ENTER);
    (void)tui_session_expect(
            s, "Edit Interface", "editing from the compact list works");
    (void)tui_session_expect_absent(
            s, "Network Topology", 2000, "editor hides the pane");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(
            s, "Network Topology", "pane returns after editing");
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "interface IP is dynamic",
            "turning off the pane restores the full list");
    tui_session_quiet(s);
    char *after = tui_screen_snapshot(&s->scr);
    tap_str_eq("closing the pane restores the original interfaces screen",
            after, before);
    free(after);
    free(before);
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(
            s, "Main Menu", "interface list still closes normally");
}

static void case_topology_empty(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)update;
    (void)tests_dir;
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "FIREWALL", "firewall appears without zones");
    (void)tui_session_expect(
            s, "No zones configured", "empty topology is explained");
    (void)tui_session_expect(
            s, "Unassigned interfaces", "interfaces still shown without zones");
    (void)tui_session_expect(
            s, "4: 10.1.0.1", "unassigned DMZ address is listed");
    (void)tui_session_expect(
            s, "4: 10.0.0.1", "unassigned LAN address is listed");
    tui_session_send(s, TUI_ESC);
    (void)tui_session_expect(s, "Main Menu", "Escape closes topology");
}

static void case_topology_addresses(
        struct tui_session *s, const char *tests_dir, int update)
{
    tui_session_send(s, "t");
    if (s->cols > 80) {
        (void)tui_session_expect(
                s, "2001:db8::/64", "network shows its IPv6 prefix");
    } else {
        (void)tui_session_expect(s, "/64", "wrapped IPv6 prefix keeps /64 intact");
    }
    (void)tui_session_expect(
            s, "4: 10.1.0.1", "DMZ port has an IPv4 list entry");
    (void)tui_session_expect_occurrences(
            s, "6: 2001:db8::1", 1, "DMZ port has its own IPv6 list entry");
    (void)tui_session_expect_occurrences(s, "6: 2001:db8::2", 2,
            "both LAN links list the distinct LAN address");
    (void)tui_session_expect(s, "0.0.0.0/0", "all-zero mask renders as /0");
    (void)tui_session_expect(s, "10.2.0.1/32", "all-ones mask renders as /32");
    SNAP("topology-addresses");
    tui_session_send(s, TUI_F10);
    (void)tui_session_expect(s, "Main Menu", "address view closes");
}

#if defined(USE_WIDEC) && defined(ENABLE_NLS)
static int setup_topology_utf8(const char *root)
{
    (void)root;
    locale_t locale = newlocale(LC_CTYPE_MASK, "C.UTF-8", (locale_t)0);
    if (locale == (locale_t)0)
        return 0;
    locale_t previous = uselocale(locale);
    int usable = wcwidth(L'\u2022') == 1 && wcwidth(L'\u25c6') == 1;
    (void)uselocale(previous);
    freelocale(locale);
    return usable ? setenv("LC_ALL", "C.UTF-8", 1) : 0;
}

static void case_topology_utf8(
        struct tui_session *s, const char *tests_dir, int update)
{
    (void)tests_dir;
    (void)update;
    if (strcmp(getenv("LC_ALL"), "C.UTF-8") != 0) {
        (void)tap_ok(1, "UTF-8 badge test skipped: suitable C.UTF-8 locale "
                        "unavailable");
        return;
    }
    tui_session_send(s, "t");
    (void)tui_session_expect(s, "Network Topology", "UTF-8 topology opens");
    tui_session_quiet(s);
    /* The screen model is byte-oriented. Check the original PTY bytes for
     * the two badges, rather than snapshotting the miscounted columns. */
    (void)tui_session_raw_contains(s, "[\u2022", "UTF-8 host badge");
    (void)tui_session_raw_contains(s, "[\u25c6", "UTF-8 group badge");
    tui_session_send(s, "q");
    (void)tui_session_expect(s, "Main Menu", "UTF-8 topology closes");
}
#endif

static void case_connections(struct tui_session *s, const char *tests_dir,
        int update)
{
    const bool wide = s->cols >= 100;

    (void)update;
    (void)tests_dir;
    tui_session_send(s, "c");
    (void)tui_session_expect(s, "m:manage", "connections section opens");
    (void)tui_session_expect(s, "3: https", "connections panel groups flows");
    (void)tui_session_expect(s, "home.lan", "connections panel shows zone name");
    if (s->cols >= 135)
        (void)tui_session_expect(s, "pc1.dmznet.dmz",
                "connections panel shows host name");
    else
        (void)tui_session_expect(s, "pc~mz",
                "connections panel shortens host name on narrow width");
    (void)tui_session_expect_occurrences(
            s, "B/s", 6, "connections panel shows bytes/sec per direction");
    (void)tui_session_expect_occurrences(
            s, "0 B/s", 6, "connections panel first-sample rates are zero");
    if (wide) {
        (void)tui_session_expect_occurrences(s, "0 p/s", 6,
                "connections pps auto-enabled when space allows");
    } else {
        (void)tui_session_absolutely_not_contains(
                s, "p/s", "connections pps is hidden when space is tight");
    }
    (void)tui_session_absolutely_not_contains(
            s, "Press any key to continue...", "connections has no error popup");
    SNAP("connections-panel");

    if (wide) {
        tui_session_send(s, "r");
        (void)tui_session_wait_absent(s, "p/s", 2000);
        (void)tui_session_quiet(s);
        (void)tui_session_absolutely_not_contains(
                s, "p/s", "connections pps toggle hides packet rates");
        SNAP("connections-panel-nopss");
        tui_session_send(s, "r");
        (void)tui_session_expect_occurrences(
                s, "0 p/s", 6, "connections pps toggle restores packet rates");
    } else {
        tui_session_send(s, "r");
        (void)tui_session_expect_occurrences(
                s, "0 p/s", 6, "connections pps toggle shows packet rates");
        SNAP("connections-panel-pps");
        tui_session_send(s, "r");
        (void)tui_session_wait_absent(s, "p/s", 2000);
        (void)tui_session_quiet(s);
        (void)tui_session_absolutely_not_contains(
                s, "p/s", "connections pps toggles back off");
    }

    tui_session_send(s, "a");
    (void)tui_session_wait_absent(s, "B/s", 2000);
    (void)tui_session_quiet(s);
    (void)tui_session_absolutely_not_contains(
            s, "B/s", "account toggle hides totals and rates");
    if (wide) {
        (void)tui_session_absolutely_not_contains(
                s, "p/s", "account toggle hides packet rates");
    }
    tui_session_send(s, "a");
    (void)tui_session_expect_occurrences(
            s, "B/s", 6, "account toggle restores totals and rates");
    if (wide) {
        (void)tui_session_expect_occurrences(
                s, "0 p/s", 6, "account toggle restores packet rates");
    }
}

static void case_apply_error(struct tui_session *s, const char *tests_dir,
        int update)
{
    tui_session_send(s, TUI_F11);
    (void)tui_session_expect(s, "Error", "apply reports an error dialog");
    (void)tui_session_expect(
            s, "daemon not running", "apply names the missing daemon");
    (void)tui_session_expect(s, "Press any key to continue...",
            "apply error dialog waits for keypress");
    tui_session_send(s, TUI_ENTER);
}

struct tui_case {
    const char *name;
    void (*fn)(struct tui_session *, const char *, int);
    tui_session_setup_fn setup;
};

int main(void)
{
    static const struct tui_case cases[] = {
            {"viewers", case_viewers, NULL},
            {"logview", case_logview, NULL},
            {"logview-malformed", case_logview_malformed,
                    setup_logview_malformed},
            {"config", case_config, NULL},
            {"zones", case_zones, NULL},
            {"hosts-groups", case_hosts_groups, NULL},
            {"blocklist", case_blocklist, NULL},
            {"services", case_services, NULL},
            {"interfaces", case_interfaces, NULL},
            {"rules", case_rules, NULL},
            {"status", case_status, NULL},
            {"traffic-volume", case_traffic_volume, NULL},
            {"topology", case_topology, NULL},
            {"topology-via", case_topology_via, setup_topology_via},
            {"topology-via-sidebars", case_topology_via_sidebars,
                    setup_topology_via},
            {"topology-via-labels", case_topology_via_labels,
                    setup_topology_via_labels},
            {"topology-via-live", case_topology_via_live, setup_topology_via},
            {"topology-via-drop-transitive", case_topology_via_drop_transitive,
                    setup_topology_via_chain},
            {"topology-via-drop-ambiguous", case_topology_via_drop_ambiguous,
                    setup_topology_via_ambiguous},
            {"topology-via-drop-ambiguous-transit", case_topology_via_drop_ambiguous,
                    setup_topology_via_ambiguous_transit},
            {"topology-via-drop-ambiguous-endpoint", case_topology_via_drop_ambiguous,
                    setup_topology_via_ambiguous_endpoint},
            {"topology-via-chain", case_topology_via_chain,
                    setup_topology_via_chain},
            {"topology-via-branches", case_topology_via_branches,
                    setup_topology_via_branches},
            {"topology-overflow", case_topology_overflow, setup_topology_overflow},
            {"topology-dense", case_topology_dense, setup_topology_dense},
            {"topology-live", case_topology_live, setup_topology_live},
            {"topology-live-follow", case_topology_live_follow, setup_topology_addresses},
            {"topology-live-actions", case_topology_live_actions, setup_topology_live},
            {"topology-live-names", case_topology_live_names, setup_topology_live},
            {"topology-zones-pane", case_topology_zones_pane, setup_topology_overflow},
            {"topology-interfaces-pane", case_topology_interfaces_pane, NULL},
            {"topology-empty", case_topology_empty, setup_topology_empty},
            {"topology-addresses", case_topology_addresses, setup_topology_addresses},
#if defined(USE_WIDEC) && defined(ENABLE_NLS)
            {"topology-utf8", case_topology_utf8, setup_topology_utf8},
#endif
            {"connections", case_connections, NULL},
            {"connections-256", case_connections_256,
                    setup_connections_256},
            {"connections-long-name", case_connections_long_name,
                    setup_connections_long_name},
            {"apply-error", case_apply_error, NULL},
    };
    static const struct {
        int cols;
        int rows;
    } sizes[] = {{80, 24}, {135, 40}};
    const char *tests_dir = getenv("abs_srcdir");
    const char *bin = getenv("VUURMUUR_CONF_BIN");
    const char *update_env = getenv("UPDATE");
    const char *only_case = getenv("TUI_CASE");
    int update = update_env != NULL && strcmp(update_env, "--update") == 0;

    if (tests_dir == NULL) {
        (void)fprintf(stdout, "Bail out! abs_srcdir not set\n");
        return EXIT_FAILURE;
    }
    if (bin == NULL || bin[0] == '\0') {
        (void)fprintf(stdout, "Bail out! VUURMUUR_CONF_BIN not set\n");
        return EXIT_FAILURE;
    }

    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        if (only_case != NULL && strcmp(only_case, cases[c].name) != 0)
            continue;
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            struct tui_session s;
            char msg[160] = "";
            if (tui_session_start_setup(&s, tests_dir, bin, sizes[i].cols,
                        sizes[i].rows, cases[c].name, cases[c].setup) != 0) {
                (void)snprintf(msg, sizeof(msg), "%s-%dx%d: startup failed",
                        cases[c].name, sizes[i].cols, sizes[i].rows);
                (void)tap_ok(0, msg);
                continue;
            }
            cases[c].fn(&s, tests_dir, update);
            tui_session_close(&s);
        }
    }

    return tap_finish();
}
