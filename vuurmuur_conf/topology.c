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

#define FIREWALL_W 15
#define FIREWALL_H 3
#define LINK_GAP 4
#define ZONE_GAP 1
#define LABEL_SIZE 64

struct topology_zone {
    const struct vrmr_list_node *first, *end;
    int width;
    size_t height;
    int side;
};

struct topology_side {
    size_t height;
    int y, rail, first_link, last_link;
};

struct topology_view {
    const struct vrmr_zones *zones;
    const struct vrmr_interfaces *interfaces;
    WINDOW *window, *diagram;
    PANEL *panel;
    int width, height, visible, scroll;
    bool hosts_hidden;
    struct ui_topbar topbar;
    const char *keys[3], *cmds[3];
};

static bool is_endpoint(const struct vrmr_zone *object)
{
    return object->type == VRMR_TYPE_HOST || object->type == VRMR_TYPE_GROUP;
}

static void interface_label(
        char label[LABEL_SIZE], const struct vrmr_interface *iface)
{
    if (iface->device[0] != '\0')
        snprintf(label, LABEL_SIZE, "%s (%s)", iface->name, iface->device);
    else
        snprintf(label, LABEL_SIZE, "%s", iface->name);
}

static void zone_label(char label[LABEL_SIZE], const char *name, bool active)
{
    snprintf(label, LABEL_SIZE, "%s%s", active ? "" : "!", name);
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

static void box_edge(WINDOW *win, int y, int x, int width, const char *title)
{
    mvwhline(win, y, x + 1, '-', width - 2);
    mvwaddch(win, y, x, '+');
    mvwaddch(win, y, x + width - 1, '+');
    if (title != NULL) {
        int len = MIN((int)strlen(title), width - 7);
        mvwaddch(win, y, x + 3, ' ');
        wattron(win, A_BOLD);
        label_at(win, y, x + 4, len, title);
        wattroff(win, A_BOLD);
        mvwaddch(win, y, x + 4 + len, ' ');
    }
}

static void box_sides(WINDOW *win, int y, int x, int width, int height)
{
    mvwvline(win, y, x, '|', height);
    mvwvline(win, y, x + width - 1, '|', height);
}

static void draw_link(WINDOW *win, struct topology_side *side, int row,
        int network_port, int zone_port)
{
    int left = MIN(network_port, side->rail);
    int right = MAX(network_port, side->rail);
    mvwhline(win, row, left, '-', right - left + 1);
    mvwaddch(win, row, side->rail, '+');
    mvwaddch(win, row, zone_port, '+');
    mvwaddch(win, row, network_port, '+');
    if (side->first_link < 0)
        side->first_link = row;
    side->last_link = row;
}

static void draw_rail(
        WINDOW *win, const struct topology_side *side, int fw_port, int fw_y)
{
    if (side->first_link < 0)
        return;

    /* Leave the junction for each individual network interface intact. */
    for (int y = MIN(side->first_link, fw_y); y <= MAX(side->last_link, fw_y);
            y++) {
        if ((mvwinch(win, y, side->rail) & A_CHARTEXT) == ' ')
            mvwaddch(win, y, side->rail, '|');
    }
    int left = MIN(fw_port, side->rail), right = MAX(fw_port, side->rail);
    mvwhline(win, fw_y, left, '-', right - left + 1);
    mvwaddch(win, fw_y, side->rail, '+');
    mvwaddch(win, fw_y, fw_port, '+');
}

/* Zone objects are stored in hierarchy order: zone, network, hosts/groups,
 * next network, etc. Enumerate each object's span instead of scanning the
 * entire configuration for each card. */
static int zone_width(
        const struct topology_zone *card, bool show_hosts, bool *has_hosts)
{
    const struct vrmr_zone *zone = card->first->data;
    char label[LABEL_SIZE];
    zone_label(label, zone->zone_name, zone->active);
    int width = MAX(16, (int)strlen(label) + 7);
    int previous_badge = 0;

    for (const struct vrmr_list_node *node = card->first->next;
            node != card->end; node = node->next) {
        const struct vrmr_zone *object = node->data;
        if (object->type == VRMR_TYPE_NETWORK) {
            zone_label(label, object->network_name, object->active);
            width = MAX(width, (int)strlen(label) + 11);
            if (object->InterfaceList.top == NULL)
                width = MAX(width, (int)strlen(gettext("No interface")) + 8);
            for (const struct vrmr_list_node *iface = object->InterfaceList.top;
                    iface != NULL; iface = iface->next) {
                interface_label(label, iface->data);
                width = MAX(width, (int)strlen(label) + 8);
            }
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
static size_t zone_box(const struct topology_zone *card, bool show_hosts,
        WINDOW *win, struct topology_side *side, int x)
{
    const struct vrmr_zone *zone = card->first->data;
    int w = card->width, nx = x + 2, nw = w - 4;
    size_t row = win != NULL ? (size_t)side->y : 0;
    size_t start = row++;
    char label[LABEL_SIZE];

    if (win != NULL) {
        zone_label(label, zone->zone_name, zone->active);
        box_edge(win, (int)start, x, w, label);
        box_sides(win, (int)row, x, w, (int)card->height - 2);
    }

    const struct vrmr_list_node *node = card->first->next;
    while (node != card->end) {
        const struct vrmr_zone *net = node->data;
        node = node->next;
        if (net->type != VRMR_TYPE_NETWORK || net->zone_parent != zone)
            continue;
        size_t net_top = row++;
        if (win != NULL) {
            zone_label(label, net->network_name, net->active);
            box_edge(win, (int)net_top, nx, nw, label);
        }
        if (net->InterfaceList.top == NULL) {
            if (win != NULL)
                label_at(
                        win, (int)row, nx + 2, nw - 4, gettext("No interface"));
            row++;
        }
        for (const struct vrmr_list_node *iface = net->InterfaceList.top;
                iface != NULL; iface = iface->next, row++) {
            if (win != NULL) {
                interface_label(label, iface->data);
                int len = MIN((int)strlen(label), nw - 4);
                int col = card->side == 0 ? nx + nw - 2 - len : nx + 2;
                label_at(win, (int)row, col, len, label);
            }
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
            if (win != NULL) {
                int col = nx + 2 + used;
                mvwaddstr(win, (int)row, col,
                        host->type == VRMR_TYPE_GROUP ? "[G " : "[H ");
                label_at(win, (int)row, col + 3, len - 4, host->host_name);
                mvwaddch(win, (int)row, col + len - 1, ']');
            }
            used += len;
        }
        if (used != 0)
            row++;
        if (win != NULL) {
            box_sides(win, (int)net_top + 1, nx, nw, (int)(row - net_top - 1));
            /* Each interface has its own port through both boxes to the
             * shared rail. A network without interfaces has no link. */
            int network_port = card->side == 0 ? nx + nw - 1 : nx;
            int zone_port = card->side == 0 ? x + w - 1 : x;
            for (size_t i = 0; i < net->InterfaceList.len; i++)
                draw_link(win, side, (int)(net_top + 1 + i), network_port,
                        zone_port);
            box_edge(win, (int)row, nx, nw, NULL);
        }
        row++;
    }
    if (row == start + 1) {
        if (win != NULL)
            label_at(win, (int)row, x + 2, w - 4, gettext("No networks"));
        row++;
    }
    if (win != NULL)
        box_edge(win, (int)row, x, w, NULL);
    return row - start + 1;
}

static size_t plan_zones(struct topology_zone *cards, size_t count,
        struct topology_side sides[2], int max_width, bool show_hosts,
        bool *has_hosts)
{
    sides[0].height = sides[1].height = 0;
    for (size_t i = 0; i < count; i++) {
        struct topology_zone *card = &cards[i];
        int width = zone_width(card, show_hosts, has_hosts);
        card->width = MIN(width, max_width);
        card->height = zone_box(card, show_hosts, NULL, NULL, 0);
        card->side = sides[0].height <= sides[1].height ? 0 : 1;
        struct topology_side *side = &sides[card->side];
        if (side->height != 0)
            side->height += ZONE_GAP;
        side->height += card->height;
    }
    return MAX((size_t)FIREWALL_H, MAX(sides[0].height, sides[1].height));
}

static void draw_diagram(struct topology_view *ctx,
        const struct topology_zone *cards, size_t count,
        struct topology_side sides[2], int graph_height, int unassigned_width)
{
    WINDOW *win = ctx->diagram;
    int fw_x = (ctx->width - FIREWALL_W) / 2;
    int fw_y = graph_height / 2;

    /* Center each bank around the firewall. The shorter bank is staggered
     * vertically against the taller one, leaving an open center for links. */
    sides[0].rail = fw_x - 2;
    sides[1].rail = fw_x + FIREWALL_W + 1;
    for (int i = 0; i < 2; i++) {
        sides[i].y = (graph_height - (int)sides[i].height) / 2;
        sides[i].first_link = -1;
    }
    for (size_t i = 0; i < count; i++) {
        const struct topology_zone *card = &cards[i];
        struct topology_side *side = &sides[card->side];
        int x = card->side == 0 ? fw_x - LINK_GAP - card->width
                                : fw_x + FIREWALL_W + LINK_GAP;
        zone_box(card, !ctx->hosts_hidden, win, side, x);
        side->y += (int)card->height + ZONE_GAP;
    }

    box_edge(win, fw_y - 1, fw_x, FIREWALL_W, NULL);
    box_sides(win, fw_y, fw_x, FIREWALL_W, 1);
    wattron(win, A_BOLD);
    const char *firewall = gettext("FIREWALL");
    int fw_label_width = MIN((int)strlen(firewall), FIREWALL_W - 4);
    label_at(win, fw_y, fw_x + (FIREWALL_W - fw_label_width) / 2,
            fw_label_width, firewall);
    wattroff(win, A_BOLD);
    box_edge(win, fw_y + 1, fw_x, FIREWALL_W, NULL);
    draw_rail(win, &sides[0], fw_x, fw_y);
    draw_rail(win, &sides[1], fw_x + FIREWALL_W - 1, fw_y);

    int row = graph_height;
    if (count == 0) {
        const char *msg = gettext("No zones configured");
        int len = MIN((int)strlen(msg), ctx->width);
        label_at(win, row++, (ctx->width - len) / 2, len, msg);
    }
    if (unassigned_width != 0) {
        char label[LABEL_SIZE];
        int width = MIN(ctx->width - 2, unassigned_width);
        int x = (ctx->width - width) / 2;
        int top = ++row;
        box_edge(win, row++, x, width, gettext("Unassigned interfaces"));
        for (const struct vrmr_list_node *node = ctx->interfaces->list.top;
                node != NULL; node = node->next) {
            const struct vrmr_interface *iface = node->data;
            if (iface->refcnt_network != 0)
                continue;
            interface_label(label, iface);
            label_at(win, row++, x + 2, width - 4, label);
        }
        box_sides(win, top + 1, x, width, row - top - 1);
        box_edge(win, row, x, width, NULL);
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
    struct topology_side sides[2] = {0};
    size_t count = 0, unassigned = 0;
    int unassigned_width = 0;
    bool has_hosts = false;

    (void)area;
    topology_clear(ctx);
    area = app->shell.main_r;
    ctx->window = create_newwin(
            area.h, area.w, area.y, area.x, NULL, vccnf.color_win);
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
        if (iface->refcnt_network == 0) {
            char label[LABEL_SIZE];
            interface_label(label, iface);
            unassigned_width = MAX(unassigned_width, (int)strlen(label) + 4);
            unassigned++;
        }
    }
    if (unassigned != 0)
        unassigned_width = MAX(unassigned_width,
                (int)strlen(gettext("Unassigned interfaces")) + 7);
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

    size_t extra = (count == 0 ? 1 : 0) + (unassigned > 0 ? unassigned + 3 : 0);
    int max_width = (ctx->width - FIREWALL_W) / 2 - LINK_GAP;
    size_t graph_height =
            plan_zones(cards, count, sides, max_width, true, &has_hosts);
    ctx->hosts_hidden =
            has_hosts && graph_height + extra > (size_t)ctx->visible;
    if (ctx->hosts_hidden)
        graph_height =
                plan_zones(cards, count, sides, max_width, false, &has_hosts);
    if (graph_height + extra < (size_t)INT_MAX) {
        ctx->height = (int)(graph_height + extra);
        ctx->diagram = newpad(ctx->height, ctx->width);
        if (ctx->diagram != NULL) {
            wbkgd(ctx->diagram, vccnf.color_win);
            draw_diagram(ctx, cards, count, sides, (int)graph_height,
                    unassigned_width);
            if (ctx->scroll < 0)
                ctx->scroll = MAX(0, (int)graph_height / 2 - ctx->visible / 2);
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

    const char *legend = ctx->hosts_hidden
                                 ? gettext("Hosts/groups hidden; enlarge "
                                           "terminal to show them.")
                                 : gettext("Links: interfaces   H: host   G: "
                                           "group   !: inactive zone/network");
    ui_shell_set_status(app, "%s", legend);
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
    ctx->scroll = -1;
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
