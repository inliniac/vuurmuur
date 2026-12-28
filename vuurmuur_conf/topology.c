/***************************************************************************
 *   Copyright (C) 2003-2026 by Victor Julien                              *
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

#include "main.h"

#include <limits.h>

#define TOPO_FIREWALL_WIDTH 15
#define TOPO_FIREWALL_HEIGHT 5
#define TOPO_MIN_CANVAS_HEIGHT 11

static size_t topology_count_zones(const struct vrmr_zones *zones)
{
    const struct vrmr_list_node *node = NULL;
    size_t count = 0;

    if (zones == NULL)
        return 0;
    for (node = zones->list.top; node != NULL; node = node->next) {
        const struct vrmr_zone *zone = node->data;
        if (zone != NULL && zone->type == VRMR_TYPE_ZONE)
            count++;
    }
    return count;
}

static size_t topology_count_interfaces(const struct vrmr_interfaces *interfaces)
{
    const struct vrmr_list_node *node = NULL;
    size_t count = 0;

    if (interfaces == NULL)
        return 0;
    for (node = interfaces->list.top; node != NULL; node = node->next) {
        if (node->data != NULL)
            count++;
    }
    return count;
}

static size_t topology_count_children(const struct vrmr_zones *zones,
        const struct vrmr_zone *network)
{
    const struct vrmr_list_node *node = NULL;
    size_t count = 0;

    if (zones == NULL || network == NULL)
        return 0;
    for (node = zones->list.top; node != NULL; node = node->next) {
        const struct vrmr_zone *object = node->data;
        if (object != NULL && object->network_parent == network &&
                (object->type == VRMR_TYPE_HOST ||
                        object->type == VRMR_TYPE_GROUP))
            count++;
    }
    return count;
}

static size_t topology_count_network_interfaces(
        const struct vrmr_zone *network)
{
    const struct vrmr_list_node *node = NULL;
    size_t count = 0;

    if (network == NULL)
        return 0;
    for (node = network->InterfaceList.top; node != NULL; node = node->next) {
        if (node->data != NULL)
            count++;
    }
    return count;
}

static size_t topology_zone_height(const struct vrmr_zones *zones,
        const struct vrmr_zone *zone, int show_children)
{
    const struct vrmr_list_node *node = NULL;
    size_t height = 2;
    size_t networks = 0;

    if (zones == NULL || zone == NULL)
        return height;
    for (node = zones->list.top; node != NULL; node = node->next) {
        const struct vrmr_zone *network = node->data;
        size_t children = 0;
        if (network == NULL || network->type != VRMR_TYPE_NETWORK ||
                network->zone_parent != zone)
            continue;
        networks++;
        height++; /* network name */
        height += MAX(topology_count_network_interfaces(network), (size_t)1);
        children = topology_count_children(zones, network);
        if (show_children)
            height += children;
        else if (children > 0)
            height++;
    }
    if (networks == 0)
        height++;
    return height;
}

static size_t topology_measure_height(const struct vrmr_zones *zones,
        struct vrmr_zone **zone_array, size_t zone_count, int show_children,
        size_t unassigned_interfaces)
{
    size_t left = 2, right = 2;
    size_t i = 0;
    size_t height = 0;

    for (i = 0; i < zone_count; i++) {
        size_t card_height = topology_zone_height(
                zones, zone_array[i], show_children);
        if ((i % 2) == 0)
            left += card_height + 1;
        else
            right += card_height + 1;
    }
    height = MAX(left, right);
    if (height < TOPO_MIN_CANVAS_HEIGHT)
        height = TOPO_MIN_CANVAS_HEIGHT;
    if (unassigned_interfaces > 0)
        height += unassigned_interfaces + 1;
    return height;
}

static int topology_interface_assigned(const struct vrmr_zones *zones,
        const struct vrmr_interface *iface)
{
    const struct vrmr_list_node *node = NULL;

    if (zones == NULL || iface == NULL)
        return 0;
    for (node = zones->list.top; node != NULL; node = node->next) {
        const struct vrmr_zone *network = node->data;
        const struct vrmr_list_node *iface_node = NULL;
        if (network == NULL || network->type != VRMR_TYPE_NETWORK)
            continue;
        for (iface_node = network->InterfaceList.top; iface_node != NULL;
                iface_node = iface_node->next) {
            if (iface_node->data == iface)
                return 1;
        }
    }
    return 0;
}

static size_t topology_count_unassigned(const struct vrmr_zones *zones,
        const struct vrmr_interfaces *interfaces)
{
    const struct vrmr_list_node *node = NULL;
    size_t count = 0;

    if (interfaces == NULL)
        return 0;
    for (node = interfaces->list.top; node != NULL; node = node->next) {
        const struct vrmr_interface *iface = node->data;
        if (iface != NULL && !topology_interface_assigned(zones, iface))
            count++;
    }
    return count;
}

static void topology_draw_border(WINDOW *pad, int y, int x, int width)
{
    int i = 0;

    if (pad == NULL || width < 2)
        return;
    (void)mvwaddch(pad, y, x, '+');
    for (i = 1; i < width - 1; i++)
        (void)mvwaddch(pad, y, x + i, '-');
    (void)mvwaddch(pad, y, x + width - 1, '+');
}

static void topology_draw_card_line(WINDOW *pad, int y, int x, int width,
        const char *text)
{
    int inner = 0;
    int length = 0;

    if (pad == NULL || text == NULL || width < 3)
        return;
    inner = width - 2;
    length = (int)strlen(text);
    (void)mvwaddch(pad, y, x, '|');
    (void)mvwaddch(pad, y, x + 1, ' ');
    if (length > inner - 1 && inner >= 4) {
        (void)mvwaddnstr(pad, y, x + 2, text, inner - 4);
        (void)mvwaddstr(pad, y, x + width - 4, "...");
    } else if (length > 0) {
        (void)mvwaddnstr(pad, y, x + 2, text, inner - 1);
    }
    (void)mvwaddch(pad, y, x + width - 1, '|');
}

static void topology_draw_zone(WINDOW *pad, const struct vrmr_zones *zones,
        const struct vrmr_zone *zone, int x, int y, int width,
        int show_children)
{
    const struct vrmr_list_node *node = NULL;
    char line[512];
    size_t networks = 0;
    int row = y;

    (void)snprintf(line, sizeof(line), "zone: %s%s", zone->name,
            zone->active ? "" : " (inactive)");
    topology_draw_border(pad, row++, x, width);
    topology_draw_card_line(pad, row++, x, width, line);

    for (node = zones->list.top; node != NULL; node = node->next) {
        const struct vrmr_zone *network = node->data;
        const struct vrmr_list_node *iface_node = NULL;
        const struct vrmr_list_node *child_node = NULL;
        size_t children = 0;
        int iface_rows = 0;

        if (network == NULL || network->type != VRMR_TYPE_NETWORK ||
                network->zone_parent != zone)
            continue;
        networks++;
        (void)snprintf(line, sizeof(line), "network: %s%s", network->name,
                network->active ? "" : " (inactive)");
        topology_draw_card_line(pad, row++, x, width, line);

        iface_rows = 0;
        for (iface_node = network->InterfaceList.top; iface_node != NULL;
                iface_node = iface_node->next) {
            const struct vrmr_interface *iface = iface_node->data;
            if (iface == NULL)
                continue;
            if (iface->device[0] != '\0')
                (void)snprintf(line, sizeof(line), "interface: %s (%s)",
                        iface->name, iface->device);
            else
                (void)snprintf(line, sizeof(line), "interface: %s", iface->name);
            topology_draw_card_line(pad, row++, x, width, line);
            iface_rows++;
        }
        if (iface_rows == 0) {
            topology_draw_card_line(
                    pad, row++, x, width, "interface: (none)");
        }

        children = topology_count_children(zones, network);
        if (show_children) {
            for (child_node = zones->list.top; child_node != NULL;
                    child_node = child_node->next) {
                const struct vrmr_zone *child = child_node->data;
                if (child == NULL || child->network_parent != network ||
                        (child->type != VRMR_TYPE_HOST &&
                                child->type != VRMR_TYPE_GROUP))
                    continue;
                if (child->type == VRMR_TYPE_GROUP)
                    (void)snprintf(line, sizeof(line), "group: %s (%u member%s)",
                            child->host_name, child->group_member_count,
                            child->group_member_count == 1 ? "" : "s");
                else
                    (void)snprintf(line, sizeof(line), "host: %s",
                            child->host_name);
                topology_draw_card_line(pad, row++, x, width, line);
            }
        } else if (children > 0) {
            (void)snprintf(line, sizeof(line),
                    "hosts/groups: %zu (names hidden)", children);
            topology_draw_card_line(pad, row++, x, width, line);
        }
    }
    if (networks == 0)
        topology_draw_card_line(pad, row++, x, width, "no networks");
    topology_draw_border(pad, row, x, width);
}

static void topology_draw_firewall(WINDOW *pad, int x, int y,
        size_t zones, size_t interfaces)
{
    char line[64];

    topology_draw_border(pad, y, x, TOPO_FIREWALL_WIDTH);
    topology_draw_card_line(
            pad, y + 1, x, TOPO_FIREWALL_WIDTH, "FIREWALL");
    (void)snprintf(line, sizeof(line), "zones: %zu", zones);
    topology_draw_card_line(pad, y + 2, x, TOPO_FIREWALL_WIDTH, line);
    (void)snprintf(line, sizeof(line), "ifaces: %zu", interfaces);
    topology_draw_card_line(pad, y + 3, x, TOPO_FIREWALL_WIDTH, line);
    topology_draw_border(pad, y + 4, x, TOPO_FIREWALL_WIDTH);
}

static void topology_draw_connector(WINDOW *pad, int y, int left_x,
        int left_width, int right_x, int firewall_x)
{
    int start = 0;
    int end = 0;

    start = left_x + left_width;
    end = firewall_x;
    if (end > start) {
        (void)mvwhline(pad, y, start, '-', end - start);
        (void)mvwaddch(pad, y, end - 1, '>');
    }
    start = firewall_x + TOPO_FIREWALL_WIDTH;
    end = right_x;
    if (end > start) {
        (void)mvwhline(pad, y, start, '-', end - start);
        (void)mvwaddch(pad, y, start, '<');
    }
}

static void topology_render(WINDOW *pad, const struct vrmr_zones *zones,
        const struct vrmr_interfaces *interfaces,
        struct vrmr_zone **zone_array, size_t zone_count, int show_children,
        int canvas_height, int columns, size_t unassigned_count)
{
    const struct vrmr_list_node *iface_node = NULL;
    int left_y = 2, right_y = 2;
    int left_start = 2, right_start = 2;
    size_t left_extent = 0, right_extent = 0;
    int center_x = columns / 2;
    int firewall_x = center_x - TOPO_FIREWALL_WIDTH / 2;
    int firewall_y = canvas_height / 2 - TOPO_FIREWALL_HEIGHT / 2;
    int left_x = 1;
    int left_width = firewall_x - 4;
    int right_x = firewall_x + TOPO_FIREWALL_WIDTH + 3;
    int right_width = columns - right_x - 1;
    int *zone_y = NULL;
    int *zone_side = NULL;
    int i = 0;

    if (left_width < 8)
        left_width = 8;
    if (right_width < 8)
        right_width = 8;
    for (i = 0; (size_t)i < zone_count; i++) {
        size_t card_height = topology_zone_height(
                zones, zone_array[i], show_children);
        if ((i % 2) == 0)
            left_extent += card_height + 1;
        else
            right_extent += card_height + 1;
    }
    if (left_extent > 0)
        left_extent--;
    if (right_extent > 0)
        right_extent--;
    if (left_extent > 0) {
        left_start = canvas_height / 2 - (int)(left_extent / 2);
        if (left_start < 2)
            left_start = 2;
        if (left_start + (int)left_extent > canvas_height - 2)
            left_start = MAX(2, canvas_height - 2 - (int)left_extent);
    }
    if (right_extent > 0) {
        right_start = canvas_height / 2 - (int)(right_extent / 2);
        if (right_start < 2)
            right_start = 2;
        if (right_start + (int)right_extent > canvas_height - 2)
            right_start = MAX(2, canvas_height - 2 - (int)right_extent);
    }
    left_y = left_start;
    right_y = right_start;
    if (zone_count > 0) {
        zone_y = calloc(zone_count, sizeof(*zone_y));
        zone_side = calloc(zone_count, sizeof(*zone_side));
        vrmr_fatal_alloc("calloc", zone_y);
        vrmr_fatal_alloc("calloc", zone_side);
    }

    (void)werase(pad);
    (void)wbkgd(pad, vccnf.color_win);
    for (i = 0; (size_t)i < zone_count; i++) {
        size_t card_height = topology_zone_height(
                zones, zone_array[i], show_children);
        if ((i % 2) == 0) {
            zone_side[i] = 0;
            zone_y[i] = left_y;
            left_y += (int)card_height + 1;
        } else {
            zone_side[i] = 1;
            zone_y[i] = right_y;
            right_y += (int)card_height + 1;
        }
        topology_draw_connector(pad,
                zone_y[i] + (int)(card_height / 2), left_x, left_width,
                right_x, firewall_x);
    }

    for (i = 0; (size_t)i < zone_count; i++) {
        if (zone_side[i] == 0)
            topology_draw_zone(pad, zones, zone_array[i], left_x, zone_y[i],
                    left_width, show_children);
        else
            topology_draw_zone(pad, zones, zone_array[i], right_x, zone_y[i],
                    right_width, show_children);
    }
    topology_draw_firewall(pad, firewall_x, firewall_y, zone_count,
            topology_count_interfaces(interfaces));

    if (unassigned_count > 0) {
        int row = MAX(left_y, right_y) + 1;
        for (iface_node = interfaces->list.top; iface_node != NULL;
                iface_node = iface_node->next) {
            const struct vrmr_interface *iface = iface_node->data;
            char line[256];
            if (iface == NULL || topology_interface_assigned(zones, iface))
                continue;
            if (iface->device[0] != '\0')
                (void)snprintf(line, sizeof(line),
                        "unassigned interface: %s (%s)", iface->name,
                        iface->device);
            else
                (void)snprintf(line, sizeof(line),
                        "unassigned interface: %s", iface->name);
            (void)mvwaddnstr(pad, row++, 2, line, columns - 4);
        }
    }
    if (zone_count == 0)
        (void)mvwaddstr(pad, 1, 2, "No zones are configured.");
    free(zone_y);
    free(zone_side);
}

int topology_section(struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces)
{
    struct vrmr_zone **zone_array = NULL;
    const struct vrmr_list_node *node = NULL;
    size_t zone_count = topology_count_zones(zones);
    size_t unassigned_count = topology_count_unassigned(zones, interfaces);
    size_t i = 0;
    size_t base_height = 0;
    size_t full_height = 0;
    int show_children = 0;
    int scroll = -1;
    int done = 0;
    int result = 0;

    if (zone_count > 0) {
        zone_array = calloc(zone_count, sizeof(*zone_array));
        vrmr_fatal_alloc("calloc", zone_array);
        for (node = zones->list.top; node != NULL; node = node->next) {
            const struct vrmr_zone *zone = node->data;
            if (zone != NULL && zone->type == VRMR_TYPE_ZONE)
                zone_array[i++] = (struct vrmr_zone *)zone;
        }
    }
    base_height = topology_measure_height(
            zones, zone_array, zone_count, 0, unassigned_count);
    full_height = topology_measure_height(
            zones, zone_array, zone_count, 1, unassigned_count);

    while (!done) {
        WINDOW *win = NULL;
        WINDOW *pad = NULL;
        int rows = 0, columns = 0, visible = 0;
        int canvas_height = 0;
        size_t measured_height = 0;
        int firewall_y = 0;
        int ch = 0;

        getmaxyx(stdscr, rows, columns);
        if (rows < 1 || columns < 1)
            break;
        win = newwin(rows, columns, 0, 0);
        if (win == NULL) {
            result = -1;
            break;
        }
        (void)keypad(win, TRUE);
        (void)wbkgd(win, vccnf.color_win);
        (void)werase(win);
        if (rows >= 3 && columns >= 3)
            (void)box(win, 0, 0);
        if (columns > 6)
            (void)mvwprintw(win, 0, 2, " %s ", gettext("Network Topology"));

        visible = rows - 3;
        if (visible < 1)
            visible = 1;
        if (columns < 60 || rows < 14) {
            const char *small = gettext("Need at least 60 columns and 14 rows");
            if (rows > 2 && columns > 4)
                (void)mvwaddnstr(win, rows / 2, 2, small, columns - 4);
            if (rows >= 3)
                (void)mvwaddnstr(win, rows - 2, 2,
                        gettext("Press q or F10 to close"), columns - 4);
            (void)wnoutrefresh(win);
            doupdate();
            ch = wgetch(win);
            if (ch == KEY_RESIZE)
                scroll = -1;
            else if (ch == 'q' || ch == 'Q' || ch == 27 || ch == KEY_F(10))
                done = 1;
            (void)delwin(win);
            continue;
        }

        show_children = full_height <= (size_t)visible;
        measured_height = show_children ? full_height : base_height;
        if (measured_height > (size_t)(INT_MAX / 2)) {
            (void)mvwaddstr(win, rows / 2, 2,
                    gettext("Topology is too large to display."));
            (void)wnoutrefresh(win);
            doupdate();
            (void)delwin(win);
            break;
        }
        canvas_height = (int)measured_height;
        if (canvas_height < visible)
            canvas_height = visible;
        if (canvas_height < TOPO_MIN_CANVAS_HEIGHT)
            canvas_height = TOPO_MIN_CANVAS_HEIGHT;
        pad = newpad(canvas_height, columns - 2);
        if (pad == NULL) {
            (void)delwin(win);
            result = -1;
            break;
        }
        topology_render(pad, zones, interfaces, zone_array, zone_count,
                show_children, canvas_height, columns - 2, unassigned_count);

        firewall_y = canvas_height / 2 - TOPO_FIREWALL_HEIGHT / 2;
        if (scroll < 0) {
            scroll = firewall_y + TOPO_FIREWALL_HEIGHT / 2 - visible / 2;
            if (scroll < 0)
                scroll = 0;
        }
        if (canvas_height > visible && scroll > canvas_height - visible)
            scroll = canvas_height - visible;
        if (canvas_height <= visible)
            scroll = 0;

        if (rows >= 3 && columns > 4) {
            char footer[256];
            (void)snprintf(footer, sizeof(footer),
                    "q/F10 close  Up/Down scroll  PgUp/PgDn page%s",
                    show_children ? "" : "  hosts/groups shown when space allows");
            (void)mvwaddnstr(win, rows - 2, 2, footer, columns - 4);
        }
        (void)wnoutrefresh(win);
        (void)pnoutrefresh(pad, scroll, 0, 1, 1, rows - 3, columns - 2);
        doupdate();

        ch = wgetch(win);
        if (ch == KEY_RESIZE) {
            scroll = -1;
        } else if (ch == KEY_UP) {
            if (scroll > 0)
                scroll--;
        } else if (ch == KEY_DOWN) {
            if (canvas_height > visible && scroll < canvas_height - visible)
                scroll++;
        } else if (ch == KEY_PPAGE) {
            scroll -= visible;
            if (scroll < 0)
                scroll = 0;
        } else if (ch == KEY_NPAGE) {
            scroll += visible;
            if (canvas_height > visible && scroll > canvas_height - visible)
                scroll = canvas_height - visible;
        } else if (ch == KEY_HOME) {
            scroll = 0;
        } else if (ch == KEY_END) {
            if (canvas_height > visible)
                scroll = canvas_height - visible;
        } else if (ch == 'q' || ch == 'Q' || ch == 27 || ch == KEY_F(10)) {
            done = 1;
        }
        (void)delwin(pad);
        (void)delwin(win);
    }

    free(zone_array);
    return result;
}
