/***************************************************************************
 *   Copyright (C) 2003-2026 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,        *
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

#define FIREWALL_MIN_W 15
#define FIREWALL_MIN_H 3
#define ZONE_MIN_W 16
#define LINK_GAP 2
#define ZONE_GAP 1
#define LABEL_SIZE 64

struct topology_zone {
    const struct vrmr_list_node *first, *end;
    size_t y, height, first_link, last_link;
    int width, side;
};

struct topology_firewall {
    size_t top, bottom, unassigned;
    int x, width;
};

struct topology_view {
    const struct vrmr_zones *zones;
    const struct vrmr_interfaces *interfaces;
    WINDOW *window, *diagram;
    PANEL *panel;
    int width, height, visible, scroll;
    bool hosts_hidden;
    const char *host_marker, *group_marker;
    struct ui_topbar topbar;
    const char *keys[3], *cmds[3];
};

static bool is_endpoint(const struct vrmr_zone *object)
{
    return object->type == VRMR_TYPE_HOST || object->type == VRMR_TYPE_GROUP;
}

static void object_label(char label[LABEL_SIZE], const char *name, bool active)
{
    snprintf(label, LABEL_SIZE, "%s%s", active ? "" : "!", name);
}

static void interface_label(
        char label[LABEL_SIZE], const struct vrmr_interface *iface, int width)
{
    const char *inactive = iface->active ? "" : "!";
    size_t full =
            strlen(inactive) + strlen(iface->name) + strlen(iface->device) + 3;
    /* On narrow screens prefer the full configured name over the device. */
    if (iface->device[0] != '\0' && full <= (size_t)width)
        snprintf(label, LABEL_SIZE, "%s%s (%s)", inactive, iface->name,
                iface->device);
    else
        object_label(label, iface->name, iface->active);
}

/* Configured names are ASCII. Counting bytes also bounds the cells taken by a
 * translated label in a UTF-8 terminal. Leave a marker on truncated labels. */
static void label_at(WINDOW *win, int y, int x, int width, const char *label)
{
    if (width <= 0)
        return;
    size_t len = strlen(label);
    if (len <= (size_t)width) {
        mvwaddstr(win, y, x, label);
    } else {
        int bytes = width - 1;
        while (bytes > 0 && ((unsigned char)label[bytes] & 0xc0) == 0x80)
            bytes--;
        if (bytes > 0)
            mvwaddnstr(win, y, x, label, bytes);
        mvwaddch(win, y, x + width - 1, '~');
    }
}

static void horizontal_edge(
        WINDOW *win, int y, int x, int width, chtype left, chtype right)
{
    mvwhline(win, y, x + 1, ACS_HLINE, width - 2);
    mvwaddch(win, y, x, left);
    mvwaddch(win, y, x + width - 1, right);
}

static void edge_title(WINDOW *win, int y, int x, int width, const char *title,
        chtype color, bool centered)
{
    int len = MIN((int)strlen(title), width - 7);
    int col = centered ? x + (width - len) / 2 : x + 4;
    mvwaddch(win, y, col - 1, ' ');
    wattron(win, color | A_BOLD);
    label_at(win, y, col, len, title);
    wattroff(win, color | A_BOLD);
    mvwaddch(win, y, col + len, ' ');
}

static void box_sides(WINDOW *win, int y, int x, int width, int height)
{
    mvwvline(win, y, x, ACS_VLINE, height);
    mvwvline(win, y, x + width - 1, ACS_VLINE, height);
}

static void draw_link(WINDOW *win, const struct topology_firewall *fw,
        const struct vrmr_interface *iface, int row, int network_port,
        int zone_port, bool from_left)
{
    int fw_port = from_left ? fw->x : fw->x + fw->width - 1;
    int left = MIN(network_port, fw_port);
    int right = MAX(network_port, fw_port);
    chtype color =
            iface->active ? vccnf.color_bgd_cyan : vccnf.color_bgd_yellow;

    /* Each port owns a row on its side of the firewall. The other side
     * can use the same row without its label or link crossing this one. */
    wattron(win, color);
    mvwhline(win, row, left, ACS_HLINE, right - left + 1);
    mvwaddch(win, row, fw_port, from_left ? ACS_RTEE : ACS_LTEE);
    mvwaddch(win, row, zone_port, from_left ? ACS_LTEE : ACS_RTEE);
    mvwaddch(win, row, network_port, from_left ? ACS_LTEE : ACS_RTEE);
    wattroff(win, color);

    char label[LABEL_SIZE];
    int room = (fw->width - 5) / 2;
    interface_label(label, iface, room);
    int len = MIN((int)strlen(label), room);
    int col = from_left ? fw_port + 2 : fw_port - 1 - len;
    wattron(win, color | A_BOLD);
    label_at(win, row, col, len, label);
    wattroff(win, color | A_BOLD);
}

/* Zone objects are stored in hierarchy order: zone, network, hosts/groups,
 * next network, etc. Enumerate each object's span instead of scanning the
 * entire configuration for each card. */
static int zone_width(
        const struct topology_zone *card, bool show_hosts, bool *has_hosts)
{
    const struct vrmr_zone *zone = card->first->data;
    char label[LABEL_SIZE];
    object_label(label, zone->zone_name, zone->active);
    int width = MAX(ZONE_MIN_W, (int)strlen(label) + 7);
    int previous_badge = 0;

    for (const struct vrmr_list_node *node = card->first->next;
            node != card->end; node = node->next) {
        const struct vrmr_zone *object = node->data;
        if (object->type == VRMR_TYPE_NETWORK) {
            object_label(label, object->network_name, object->active);
            width = MAX(width, (int)strlen(label) + 11);
            if (object->InterfaceList.len == 0)
                width = MAX(width, (int)strlen(gettext("No interface")) + 8);
            previous_badge = 0;
        } else if (is_endpoint(object)) {
            *has_hosts = true;
            if (show_hosts) {
                int badge = (int)strlen(object->host_name) + 4;
                /* Give pairs room to share a row, not a full terminal column.
                 */
                width = MAX(width, badge + previous_badge + 9);
                previous_badge = badge;
            }
        }
    }
    return width;
}

/* Measurement uses the same rows as painting, including badge wrapping. */
static size_t zone_box(struct topology_zone *card, bool show_hosts,
        const struct topology_view *ctx, const struct topology_firewall *fw)
{
    const struct vrmr_zone *zone = card->first->data;
    WINDOW *win = ctx->diagram;
    bool from_left = card->side == 0;
    int w = card->width;
    int x = 0;
    if (fw != NULL)
        x = from_left ? fw->x - LINK_GAP - w : fw->x + fw->width + LINK_GAP;
    int nx = x + 2, nw = w - 4;
    size_t row = fw != NULL ? card->y : 0;
    size_t start = row++;
    char label[LABEL_SIZE];

    if (fw != NULL) {
        object_label(label, zone->zone_name, zone->active);
        horizontal_edge(win, (int)start, x, w, ACS_ULCORNER, ACS_URCORNER);
        edge_title(win, (int)start, x, w, label,
                zone->active ? vccnf.color_bgd_cyan : vccnf.color_bgd_yellow,
                false);
        box_sides(win, (int)row, x, w, (int)card->height - 2);
    } else {
        card->first_link = card->last_link = 0;
    }

    const struct vrmr_list_node *node = card->first->next;
    while (node != card->end) {
        const struct vrmr_zone *net = node->data;
        node = node->next;
        if (net->type != VRMR_TYPE_NETWORK || net->zone_parent != zone)
            continue;
        size_t net_top = row++;
        if (fw != NULL) {
            object_label(label, net->network_name, net->active);
            horizontal_edge(
                    win, (int)net_top, nx, nw, ACS_ULCORNER, ACS_URCORNER);
            edge_title(win, (int)net_top, nx, nw, label,
                    net->active ? vccnf.color_bgd_green
                                : vccnf.color_bgd_yellow,
                    false);
        }
        if (net->InterfaceList.len == 0) {
            if (fw != NULL)
                label_at(
                        win, (int)row, nx + 2, nw - 4, gettext("No interface"));
            row++;
        } else {
            if (fw == NULL && card->first_link == 0)
                card->first_link = row;
            row += net->InterfaceList.len;
            if (fw == NULL)
                card->last_link = row - 1;
        }

        int used = 0;
        while (node != card->end) {
            const struct vrmr_zone *host = node->data;
            if (host->type == VRMR_TYPE_NETWORK)
                break;
            node = node->next;
            if (!show_hosts || !is_endpoint(host) ||
                    host->network_parent != net)
                continue;
            int room = nw - 4;
            int len = MIN((int)strlen(host->host_name) + 4, room);
            if (used != 0 && used + 1 + len > room) {
                row++;
                used = 0;
            }
            if (used != 0)
                used++;
            if (fw != NULL) {
                int col = nx + 2 + used;
                bool group = host->type == VRMR_TYPE_GROUP;
                chtype color =
                        group ? vccnf.color_bgd_magenta : vccnf.color_bgd_green;
                wattron(win, color | A_BOLD);
                mvwaddch(win, (int)row, col, '[');
                mvwaddstr(win, (int)row, col + 1,
                        group ? ctx->group_marker : ctx->host_marker);
                mvwaddch(win, (int)row, col + 2, ' ');
                label_at(win, (int)row, col + 3, len - 4, host->host_name);
                mvwaddch(win, (int)row, col + len - 1, ']');
                wattroff(win, color | A_BOLD);
            }
            used += len;
        }
        if (used != 0)
            row++;
        if (fw != NULL) {
            box_sides(win, (int)net_top + 1, nx, nw, (int)(row - net_top - 1));
            int network_port = from_left ? nx + nw - 1 : nx;
            int zone_port = from_left ? x + w - 1 : x;
            int link_row = (int)net_top + 1;
            for (const struct vrmr_list_node *iface = net->InterfaceList.top;
                    iface != NULL; iface = iface->next, link_row++) {
                draw_link(win, fw, iface->data, link_row, network_port,
                        zone_port, from_left);
            }
            horizontal_edge(win, (int)row, nx, nw, ACS_LLCORNER, ACS_LRCORNER);
        }
        row++;
    }
    if (row == start + 1) {
        if (fw != NULL)
            label_at(win, (int)row, x + 2, w - 4, gettext("No networks"));
        row++;
    }
    if (fw != NULL)
        horizontal_edge(win, (int)row, x, w, ACS_LLCORNER, ACS_LRCORNER);
    return row - start + 1;
}

static size_t plan_diagram(struct topology_zone *cards, size_t count,
        const struct topology_view *ctx, struct topology_firewall *fw,
        size_t unassigned, bool show_hosts, bool *has_hosts)
{
    size_t height[2] = {0, 0};
    int max_width = (ctx->width - fw->width) / 2 - LINK_GAP - 1;
    for (size_t i = 0; i < count; i++) {
        struct topology_zone *card = &cards[i];
        int width = zone_width(card, show_hosts, has_hosts);
        card->width = MIN(width, max_width);
        card->height = zone_box(card, show_hosts, ctx, NULL);
        card->side = height[0] <= height[1] ? 0 : 1;
        size_t *bank = &height[card->side];
        if (*bank != 0)
            *bank += ZONE_GAP;
        card->y = *bank;
        *bank += card->height;
    }
    size_t graph_height =
            MAX((size_t)FIREWALL_MIN_H, MAX(height[0], height[1]));
    size_t first_link = graph_height, last_link = 0;
    for (size_t i = 0; i < count; i++) {
        struct topology_zone *card = &cards[i];
        card->y += (graph_height - height[card->side]) / 2;
        if (card->first_link != 0) {
            first_link = MIN(first_link, card->y + card->first_link);
            last_link = MAX(last_link, card->y + card->last_link);
        }
    }
    /* Span the connected rows only; a tall unconnected zone shouldn't
     * stretch the firewall box. Without links, center it between the banks. */
    size_t extra = unassigned > 0 ? unassigned + 1 : 0;
    if (last_link != 0) {
        fw->top = first_link - 1;
        fw->bottom = last_link + 1;
    } else {
        size_t fw_height = FIREWALL_MIN_H + extra;
        fw->top = graph_height > fw_height ? (graph_height - fw_height) / 2 : 0;
        fw->bottom = fw->top + FIREWALL_MIN_H - 1;
    }
    fw->unassigned = unassigned > 0 ? fw->bottom : 0;
    fw->bottom += extra;
    return MAX(graph_height, fw->bottom + 1) + (count == 0 ? 1 : 0);
}

static void draw_diagram(struct topology_view *ctx, struct topology_zone *cards,
        size_t count, const struct topology_firewall *fw)
{
    WINDOW *win = ctx->diagram;
    int x = fw->x, w = fw->width, top = (int)fw->top, bottom = (int)fw->bottom;
    horizontal_edge(win, top, x, w, ACS_ULCORNER, ACS_URCORNER);
    edge_title(win, top, x, w, gettext("FIREWALL"), vccnf.color_bgd, true);
    box_sides(win, top + 1, x, w, bottom - top - 1);
    horizontal_edge(win, bottom, x, w, ACS_LLCORNER, ACS_LRCORNER);

    if (fw->unassigned != 0) {
        int row = (int)fw->unassigned;
        horizontal_edge(win, row, x, w, ACS_LTEE, ACS_RTEE);
        edge_title(win, row++, x, w, gettext("Unassigned interfaces"),
                vccnf.color_bgd_yellow, false);
        for (const struct vrmr_list_node *node = ctx->interfaces->list.top;
                node != NULL; node = node->next) {
            const struct vrmr_interface *iface = node->data;
            if (iface->refcnt_network != 0)
                continue;
            char label[LABEL_SIZE];
            interface_label(label, iface, w - 4);
            chtype color = iface->active ? vccnf.color_bgd_cyan
                                         : vccnf.color_bgd_yellow;
            wattron(win, color | A_BOLD);
            label_at(win, row++, x + 2, w - 4, label);
            wattroff(win, color | A_BOLD);
        }
    }
    for (size_t i = 0; i < count; i++)
        zone_box(&cards[i], !ctx->hosts_hidden, ctx, fw);

    if (count == 0) {
        const char *msg = gettext("No zones configured");
        int len = MIN((int)strlen(msg), ctx->width);
        label_at(win, ctx->height - 1, (ctx->width - len) / 2, len, msg);
    }
}

static void topology_clear(struct topology_view *ctx)
{
    if (ctx->diagram != NULL) {
        ui_delwin(ctx->diagram);
        ctx->diagram = NULL;
    }
    if (ctx->panel != NULL) {
        del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->window != NULL) {
        ui_delwin(ctx->window);
        ctx->window = NULL;
    }
}

static void topology_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct topology_view *ctx = view->ctx;
    struct topology_firewall fw = {0};
    size_t count = 0, unassigned = 0;
    int preferred_width = FIREWALL_MIN_W;
    bool has_hosts = false;

    topology_clear(ctx);
    area = app->shell.main_r;
    ctx->window = create_newwin(
            area.h, area.w, area.y, area.x, NULL, vccnf.color_bgd);
    if (ctx->window == NULL)
        return;
    ctx->panel = new_panel(ctx->window);
    if (ctx->panel == NULL) {
        topology_clear(ctx);
        return;
    }
    keypad(ctx->window, TRUE);
    ctx->width = area.w - 2;
    ctx->visible = area.h - 2;

    for (const struct vrmr_list_node *node = ctx->interfaces->list.top;
            node != NULL; node = node->next) {
        const struct vrmr_interface *iface = node->data;
        char label[LABEL_SIZE];
        interface_label(label, iface, LABEL_SIZE - 1);
        int len = (int)strlen(label);
        if (iface->refcnt_network == 0) {
            preferred_width = MAX(preferred_width, len + 4);
            unassigned++;
        } else {
            preferred_width = MAX(preferred_width, 2 * len + 5);
        }
    }
    if (unassigned != 0)
        preferred_width = MAX(preferred_width,
                (int)strlen(gettext("Unassigned interfaces")) + 7);
    /* Reserve space for both zone banks even with very long interface names. */
    fw.width = MIN(preferred_width, ctx->width / 2);
    fw.x = (ctx->width - fw.width) / 2;
    for (const struct vrmr_list_node *node = ctx->zones->list.top; node != NULL;
            node = node->next) {
        const struct vrmr_zone *object = node->data;
        if (object->type == VRMR_TYPE_ZONE)
            count++;
    }
    struct topology_zone *cards = calloc(MAX((size_t)1, count), sizeof(*cards));
    vrmr_fatal_alloc("calloc", cards);
    size_t i = 0;
    for (const struct vrmr_list_node *node = ctx->zones->list.top; node != NULL;
            node = node->next) {
        const struct vrmr_zone *object = node->data;
        if (object->type != VRMR_TYPE_ZONE)
            continue;
        if (i > 0)
            cards[i - 1].end = node;
        cards[i++].first = node;
    }

    size_t height =
            plan_diagram(cards, count, ctx, &fw, unassigned, true, &has_hosts);
    ctx->hosts_hidden = has_hosts && height > (size_t)ctx->visible;
    if (ctx->hosts_hidden)
        height = plan_diagram(
                cards, count, ctx, &fw, unassigned, false, &has_hosts);
    if (height < (size_t)INT_MAX) {
        ctx->height = (int)height;
        ctx->diagram = newpad(ctx->height, ctx->width);
        if (ctx->diagram != NULL) {
            wbkgd(ctx->diagram, vccnf.color_bgd);
            draw_diagram(ctx, cards, count, &fw);
            ctx->scroll = MIN(ctx->scroll, MAX(0, ctx->height - ctx->visible));
        }
    }
    free(cards);
}

static void topology_draw(struct ui_view *view, struct ui_app *app)
{
    struct topology_view *ctx = view->ctx;
    if (ctx->diagram == NULL) {
        ui_shell_set_status(app, "%s", gettext("Unable to draw topology."));
        return;
    }
    int rows = MIN(ctx->height, ctx->visible);
    int y = 1 + (ctx->visible - rows) / 2;
    copywin(ctx->diagram, ctx->window, ctx->scroll, 0, y, 1, y + rows - 1,
            ctx->width, 0);

    if (ctx->hosts_hidden) {
        ui_shell_set_status(app, "%s",
                gettext("Hosts/groups hidden; enlarge terminal to show them."));
    } else {
        ui_shell_set_status(app,
                gettext("Links: interfaces   %s: host   %s: group   !: "
                        "inactive"),
                ctx->host_marker, ctx->group_marker);
    }
}

static int topology_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct topology_view *ctx = view->ctx;
    int limit = ctx->diagram != NULL
                        ? ctx->height - MIN(ctx->height, ctx->visible)
                        : 0;
    ctx->scroll = MAX(0, MIN(limit, ctx->scroll));
    switch (ch) {
        case KEY_UP:
            ctx->scroll = MAX(0, ctx->scroll - 1);
            break;
        case KEY_DOWN:
            if (ctx->scroll < limit)
                ctx->scroll++;
            break;
        case KEY_PPAGE:
            ctx->scroll = MAX(0, ctx->scroll - ctx->visible);
            break;
        case KEY_NPAGE:
            ctx->scroll += MIN(limit - ctx->scroll, ctx->visible);
            break;
        case KEY_HOME:
            ctx->scroll = 0;
            break;
        case KEY_END:
            ctx->scroll = limit;
            break;
        case 'q':
        case 'Q':
        case 27:
        case KEY_F(10):
            ui_app_pop(app);
            break;
    }
    return 0;
}

static const struct ui_topbar *topology_topbar(struct ui_view *view)
{
    struct topology_view *ctx = view->ctx;
    if (ctx->diagram != NULL && ctx->height > ctx->visible)
        ctx->topbar.n = 3;
    else
        ctx->topbar.n = 1;
    return &ctx->topbar;
}

static WINDOW *topology_focus(struct ui_view *view)
{
    struct topology_view *ctx = view->ctx;
    return ctx->window;
}

static void topology_destroy(struct ui_view *view)
{
    struct topology_view *ctx = view->ctx;
    topology_clear(ctx);
    free(ctx);
}

static const struct ui_view_ops topology_ops = {
        .name = "topology",
        .layout = topology_layout,
        .draw = topology_draw,
        .key = topology_key,
        .topbar = topology_topbar,
        .focus_win = topology_focus,
        .destroy = topology_destroy,
};

struct ui_view *topology_view_new(const struct vrmr_zones *zones,
        const struct vrmr_interfaces *interfaces)
{
    struct topology_view *ctx = calloc(1, sizeof(*ctx));
    vrmr_fatal_alloc("calloc", ctx);
    ctx->zones = zones;
    ctx->interfaces = interfaces;
    ctx->host_marker = "H";
    ctx->group_marker = "G";
#ifdef USE_WIDEC
    /* These badges occupy exactly the same columns as their ASCII forms. */
    if (utf8_mode && wcwidth(L'\u2022') == 1 && wcwidth(L'\u25c6') == 1) {
        ctx->host_marker = "\u2022";
        ctx->group_marker = "\u25c6";
    }
#endif
    ctx->keys[0] = "F10";
    ctx->cmds[0] = gettext("back");
    ctx->keys[1] = "Up/Down";
    ctx->cmds[1] = gettext("scroll");
    ctx->keys[2] = "PgUp/PgDn";
    ctx->cmds[2] = gettext("page");
    ctx->topbar = (struct ui_topbar){
            .title = gettext("Network Topology"),
            .keys = ctx->keys,
            .cmds = ctx->cmds,
    };
    return ui_view_new(&topology_ops, ctx, UI_LAYER_CONTENT);
}
