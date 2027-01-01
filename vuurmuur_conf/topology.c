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
#include "topology_log.h"

#define LOG_POLL_MS 100
#define FLASH_MS 1500
#define MAX_FLASHES 16
#define MAX_RECENT_ROWS 8
#define RECENT_CAPACITY 32

#define FIREWALL_MIN_W 15
#define ZONE_MIN_W 16
#define LINK_GAP 2
#define OUTER_GAP 2
#define LABEL_SIZE 64
#define ADDRESS_TAG_W 3
#define VIA_LABEL_SIZE (VRMR_MAX_HOST_NET_ZONE + LABEL_SIZE)
#define GRAPH_PORT_GAP 5
#define GRAPH_VIA_GAP 5
#define NO_NETWORK SIZE_MAX

struct topology_addresses {
    char v4[LABEL_SIZE], v6[LABEL_SIZE];
};

struct topology_link {
    const struct vrmr_zone *network;
    const struct vrmr_interface *iface;
    size_t from, to;
    int network_x, zone_x, bend_x, side;
};

struct topology_routes {
    struct topology_link *links;
    size_t used;
    bool compact;
};

struct topology_zone {
    const struct vrmr_list_node *first, *end;
    size_t y, height, first_link, end_link;
    int x, width, side;
};

struct topology_via_ref {
    const char *name;
    const struct vrmr_zone *target;
    size_t distance;
    int *wire;
    size_t wire_count;
};

struct topology_via_search {
    const struct vrmr_zone *net;
    size_t distance;
};

struct topology_network {
    const struct vrmr_zone *net;
    const struct vrmr_list_node *node;
    size_t first_via, via_count, depth;
    size_t parent, child, sibling, group;
    int top, left, right, bottom, bank;
};

struct topology_firewall {
    size_t top, bottom, unassigned;
    int x, width;
};

struct topology_pane {
    const struct vrmr_zones *zones;
    const struct vrmr_interfaces *interfaces;
    WINDOW *window, *diagram;
    PANEL *panel;
    struct topology_firewall firewall;
    struct topology_routes routes;
    struct topology_network *networks;
    struct topology_via_ref *via;
    size_t network_count, via_count;
    int width, height, visible, scroll;
    bool sidebar, integrated, hosts_hidden;
    const char *host_marker, *group_marker;
};

enum topology_mode
{
    TOPOLOGY_MODE_DROPS,
    TOPOLOGY_MODE_QUEUES,
    TOPOLOGY_MODE_ALL,
};

/* The configured association survives a resize, unlike its drawn coordinates.
 */
struct topology_link_id {
    const struct vrmr_zone *network;
    const struct vrmr_interface *iface;
    bool observed;
};

struct topology_flash {
    enum topology_action kind;
    struct topology_link_id from, to;
    uint64_t until, order;
};

struct topology_recent_record {
    struct log_record record;
    enum topology_action kind;
};

struct topology_recent {
    WINDOW *window, *row;
    PANEL *panel;
    struct topology_recent_record records[RECENT_CAPACITY];
    size_t next, count;
    bool hidden;
};

struct topology_fullscreen {
    struct topology_pane pane;
    struct topology_log log;
    struct topology_recent recent;
    struct topology_flash flashes[MAX_FLASHES];
    uint64_t next_poll, order;
    enum topology_mode mode;
    struct ui_topbar topbar;
    const char *keys[5], *cmds[5];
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

static void network_addresses(
        const struct vrmr_zone *net, struct topology_addresses *addr)
{
    struct in_addr v4, mask;
    struct in6_addr v6;
    char ip[INET6_ADDRSTRLEN];
    if (inet_pton(AF_INET, net->ipv4.network, &v4) == 1) {
        strlcpy(addr->v4, net->ipv4.network, sizeof(addr->v4));
        if (inet_pton(AF_INET, net->ipv4.netmask, &mask) == 1) {
            uint32_t bits = ntohl(mask.s_addr);
            unsigned int prefix = 0;
            while ((bits & UINT32_C(0x80000000)) != 0) {
                bits <<= 1;
                prefix++;
            }
            /* Noncontiguous masks have no CIDR equivalent. Show the mask
             * as configured instead of reporting a shorter prefix. */
            if (bits == 0)
                snprintf(addr->v4, sizeof(addr->v4), "%s/%u", net->ipv4.network,
                        prefix);
            else
                snprintf(addr->v4, sizeof(addr->v4), "%s/%s", net->ipv4.network,
                        net->ipv4.netmask);
        }
    }
    if (net->ipv6.cidr6 >= 0 && net->ipv6.cidr6 <= 128 &&
            inet_pton(AF_INET6, net->ipv6.net6, &v6) == 1 &&
            inet_ntop(AF_INET6, &v6, ip, sizeof(ip)) != NULL) {
        snprintf(addr->v6, sizeof(addr->v6), "%s/%d", ip, net->ipv6.cidr6);
    }
}

static void interface_addresses(
        const struct vrmr_interface *iface, struct topology_addresses *addr)
{
    struct in6_addr v6;
    strlcpy(addr->v4, iface->ipv4.ipaddress, sizeof(addr->v4));
    if (inet_pton(AF_INET6, iface->ipv6.ip6, &v6) == 1)
        (void)inet_ntop(AF_INET6, &v6, addr->v6, sizeof(addr->v6));
    else
        strlcpy(addr->v6, iface->ipv6.ip6, sizeof(addr->v6));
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

/* Prefer a separator to avoid splitting a hextet or a CIDR prefix length. */
static int address_chunk(const char *text, int remaining, int width)
{
    if (remaining <= width)
        return remaining;
    for (int i = width; i > 0; i--) {
        if (text[i] == '/' || text[i] == '.' ||
                (text[i] == ':' && text[i - 1] != ':'))
            return i;
    }
    return width;
}

/* Keep each family on its own line and wrap any continuation under the
 * address rather than under its tag. Right-side ports align the whole list
 * to the right, but the tags in a single list share a column. */
static size_t address_lines(WINDOW *win, int y, int x, int room, bool right,
        bool tagged, const struct topology_addresses *addr)
{
    const char *lines[] = {addr->v4, addr->v6};
    const char *tags[] = {"4: ", "6: "};
    const chtype colors[] = {vccnf.color_bgd_green, vccnf.color_bgd_magenta};
    int tag_width = tagged ? ADDRESS_TAG_W : 0;
    int width = room - tag_width;
    size_t rows = 0;
    if (width <= 0)
        return 0;
    int longest = (int)MAX(strlen(addr->v4), strlen(addr->v6));
    int col = x + tag_width + (right ? width - MIN(width, longest) : 0);
    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        const char *text = lines[i];
        int left = (int)strlen(text);
        if (left == 0)
            continue;
        chtype attr = colors[i] | A_BOLD;
        if (win != NULL) {
            wattron(win, attr);
            if (tagged)
                mvwaddstr(win, y + (int)rows, col - tag_width, tags[i]);
        }
        while (left > 0) {
            int take = address_chunk(text, left, width);
            if (win != NULL)
                mvwaddnstr(win, y + (int)rows, col, text, take);
            rows++;
            text += take;
            left -= take;
        }
        if (win != NULL)
            wattroff(win, attr);
    }
    return rows;
}

static size_t interface_lines(WINDOW *win, int y, int x, int room, bool right,
        const struct vrmr_interface *iface)
{
    struct topology_addresses addr = {0};
    interface_addresses(iface, &addr);
    if (win != NULL) {
        char label[LABEL_SIZE];
        interface_label(label, iface, room);
        int len = MIN((int)strlen(label), room);
        chtype attr = (iface->active ? vccnf.color_bgd_cyan
                                     : vccnf.color_bgd_yellow) |
                      A_BOLD;
        wattron(win, attr);
        label_at(win, y, right ? x + room - len : x, len, label);
        wattroff(win, attr);
    }
    return 1 + address_lines(win, y + 1, x, room, right, true, &addr);
}

static void horizontal_link(WINDOW *win, int row, int x1, int x2)
{
    mvwhline(win, row, MIN(x1, x2), ACS_HLINE, MAX(x1, x2) - MIN(x1, x2) + 1);
}

static int firewall_port(
        const struct topology_firewall *fw, const struct topology_link *link)
{
    return link->side == 0 ? fw->x : fw->x + fw->width - 1;
}

static void draw_link(WINDOW *win, const struct topology_firewall *fw,
        const struct topology_link *link)
{
    bool from_left = link->side == 0;
    int from = (int)link->from, to = (int)link->to;
    int fw_port = firewall_port(fw, link);
    chtype color =
            link->iface->active ? vccnf.color_bgd_cyan : vccnf.color_bgd_yellow;
    wattron(win, color);
    if (from != to) {
        int bend = link->bend_x;
        bool up = to < from;
        horizontal_link(win, from, link->network_x, bend);
        horizontal_link(win, to, bend, fw_port);
        if (abs(from - to) > 1)
            mvwvline(win, MIN(from, to) + 1, bend, ACS_VLINE,
                    abs(from - to) - 1);
        mvwaddch(win, from, bend,
                from_left ? (up ? ACS_LRCORNER : ACS_URCORNER)
                          : (up ? ACS_LLCORNER : ACS_ULCORNER));
        mvwaddch(win, to, bend,
                from_left ? (up ? ACS_ULCORNER : ACS_LLCORNER)
                          : (up ? ACS_URCORNER : ACS_LRCORNER));
    } else {
        horizontal_link(win, from, link->network_x, fw_port);
    }
    mvwaddch(win, to, fw_port, from_left ? ACS_RTEE : ACS_LTEE);
    mvwaddch(win, from, link->zone_x, from_left ? ACS_LTEE : ACS_RTEE);
    mvwaddch(win, from, link->network_x, from_left ? ACS_LTEE : ACS_RTEE);

    wattroff(win, color);
    int room = (fw->width - 5) / 2;
    interface_lines(win, to, from_left ? fw_port + 2 : fw_port - 1 - room,
            room, !from_left, link->iface);
}

/* The effective list is for reachability and traffic matching, not for
 * drawing physical attachments. */
static const struct vrmr_list *topology_ifaces(const struct vrmr_zone *net)
{
    return vrmr_zones_effective_interface_list((struct vrmr_zone *)net);
}

static bool has_iface(const struct vrmr_list *list,
        const struct vrmr_interface *iface)
{
    for (const struct vrmr_list_node *n = list == NULL ? NULL : list->top;
            n != NULL; n = n->next) {
        if (n->data == iface)
            return true;
    }
    return false;
}

static const struct vrmr_zone *via_target(const struct topology_pane *ctx,
        const char *name)
{
    if (name == NULL || name[0] == '\0')
        return NULL;
    const struct vrmr_zone *net = vrmr_search_zonedata(ctx->zones, name);
    return net != NULL && net->type == VRMR_TYPE_NETWORK && net->active
                   ? net : NULL;
}

/* Test a configured continuation without revisiting the dependent network.
 * Distance is for placing drawable cards, not for routing traffic. */
static size_t via_distance(const struct topology_pane *ctx,
        const struct vrmr_zone *source, const struct vrmr_zone *target,
        struct topology_via_search *queue)
{
    if (queue == NULL || target == NULL || target == source)
        return 0;
    size_t count = 1;
    queue[0] = (struct topology_via_search){target, 1};
    for (size_t i = 0; i < count; i++) {
        const struct vrmr_zone *net = queue[i].net;
        if (net->InterfaceList.top != NULL)
            return queue[i].distance;
        for (const struct vrmr_list_node *node = net->ViaList.top;
                node != NULL; node = node->next) {
            const struct vrmr_zone *next = via_target(ctx, node->data);
            if (next == NULL || next == source)
                continue;
            size_t j = 0;
            while (j < count && queue[j].net != next)
                j++;
            if (j == count && count < ctx->network_count) {
                queue[count++] = (struct topology_via_search){
                        next, queue[i].distance + 1};
            }
        }
    }
    return 0;
}

static void collect_networks(struct topology_pane *ctx, size_t count,
        size_t via_count)
{
    if (count == 0)
        return;
    ctx->networks = calloc(count, sizeof(*ctx->networks));
    vrmr_fatal_alloc("calloc", ctx->networks);
    ctx->network_count = count;
    if (via_count != 0) {
        ctx->via = calloc(via_count, sizeof(*ctx->via));
        vrmr_fatal_alloc("calloc", ctx->via);
    }
    struct topology_via_search *queue = via_count == 0 ? NULL :
            calloc(count, sizeof(*queue));
    if (via_count != 0)
        vrmr_fatal_alloc("calloc", queue);

    size_t i = 0, used = 0;
    for (const struct vrmr_list_node *node = ctx->zones->list.top; node != NULL;
            node = node->next) {
        const struct vrmr_zone *net = node->data;
        if (net->type != VRMR_TYPE_NETWORK)
            continue;
        struct topology_network *box = &ctx->networks[i];
        box->group = i++;
        box->net = net;
        box->node = node;
        box->top = -1;
        box->parent = box->child = box->sibling = NO_NETWORK;
        box->depth = net->InterfaceList.len == 0 ? NO_NETWORK : 0;
        box->first_via = used;
        if (ctx->via == NULL)
            continue;
        for (const struct vrmr_list_node *v = net->ViaList.top; v != NULL;
                v = v->next) {
            const char *name = v->data;
            if (name == NULL || name[0] == '\0')
                continue;
            struct topology_via_ref *ref = &ctx->via[used++];
            ref->name = name;
            ref->target = via_target(ctx, name);
            ref->distance = via_distance(ctx, net, ref->target, queue);
            if (ref->distance != 0) {
                box->depth = MIN(box->depth, ref->distance);
                ctx->integrated |= !ctx->sidebar;
            }
        }
        box->via_count = used - box->first_via;
    }
    ctx->via_count = used;
    free(queue);
}

static struct topology_network *network_box(const struct topology_pane *ctx,
        const struct vrmr_zone *net)
{
    for (size_t i = 0; i < ctx->network_count; i++) {
        if (ctx->networks[i].net == net)
            return &ctx->networks[i];
    }
    return NULL;
}

/* Keep names readable in narrow panes. Prefer a word boundary but don't
 * truncate a single long network name. Width counts bytes conservatively. */
static size_t wrapped_label(WINDOW *win, int y, int x, int width,
        const char *text, chtype color)
{
    size_t rows = 0;
    if (width <= 0)
        return 0;
    while (text[0] != '\0') {
        int left = (int)strlen(text);
        int take = MIN(left, width);
        if (take < left) {
            while (take > 0 && ((unsigned char)text[take] & 0xc0) == 0x80)
                take--;
            for (int j = take; j > 0; j--) {
                if (text[j] == ' ') {
                    take = j;
                    break;
                }
            }
        }
        if (take == 0)
            break;
        if (win != NULL) {
            wattron(win, color);
            mvwaddnstr(win, y + (int)rows, x, text, take);
            wattroff(win, color);
        }
        rows++;
        text += take;
        while (*text == ' ')
            text++;
    }
    return rows;
}

static size_t via_label(WINDOW *win, int y, int x, int width,
        const struct topology_via_ref *ref, size_t more)
{
    char text[VIA_LABEL_SIZE];
    char suffix[32] = "";
    if (more != 0)
        snprintf(suffix, sizeof(suffix), " +%zu", more);
    snprintf(text, sizeof(text), "%s%s%s", ref->name,
            ref->distance != 0 ? "" : gettext(" (unresolved)"), suffix);
    char label[sizeof(text) + LABEL_SIZE];
    snprintf(label, sizeof(label), gettext("via: %s"), text);
    return wrapped_label(win, y, x, width, label,
            ref->distance != 0 ? vccnf.color_bgd : vccnf.color_bgd_yellow);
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
            struct topology_addresses addr = {0};
            network_addresses(object, &addr);
            width = MAX(width, (int)MAX(strlen(addr.v4), strlen(addr.v6)) + 8);
            const struct vrmr_list *ifaces = topology_ifaces(object);
            if (ifaces == NULL || ifaces->len == 0)
                width = MAX(width, (int)strlen(gettext("No interface")) + 8);
            for (const struct vrmr_list_node *via = object->ViaList.top;
                    via != NULL; via = via->next) {
                const char *name = via->data;
                if (name != NULL)
                    width = MAX(width,
                            (int)(strlen(gettext("via: %s")) + strlen(name)) + 6);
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
        const struct topology_pane *ctx, int port_room, bool compact,
        struct topology_routes *routes, size_t *net_index)
{
    const struct vrmr_zone *zone = card->first->data;
    WINDOW *win = routes == NULL ? ctx->diagram : NULL;
    int w = card->width, x = routes == NULL ? card->x : 0;
    int nx = x + 2, nw = w - 4;
    size_t row = routes == NULL ? card->y : 0;
    size_t start = row++;
    char label[LABEL_SIZE];

    if (win != NULL) {
        object_label(label, zone->zone_name, zone->active);
        horizontal_edge(win, (int)start, x, w, ACS_ULCORNER, ACS_URCORNER);
        edge_title(win, (int)start, x, w, label,
                zone->active ? vccnf.color_bgd_cyan : vccnf.color_bgd_yellow,
                false);
        box_sides(win, (int)row, x, w, (int)card->height - 2);
    }

    const struct vrmr_list_node *node = card->first->next;
    while (node != card->end) {
        const struct vrmr_zone *net = node->data;
        node = node->next;
        if (net->type != VRMR_TYPE_NETWORK || net->zone_parent != zone)
            continue;
        size_t net_top = row++;
        /* Cards and the network table use the same zone order. */
        struct topology_network *box = *net_index < ctx->network_count &&
                        ctx->networks[*net_index].net == net
                ? &ctx->networks[(*net_index)++] : network_box(ctx, net);
        if (win != NULL) {
            if (box != NULL) {
                box->top = (int)net_top;
                box->left = nx;
                box->right = nx + nw - 1;
            }
            object_label(label, net->network_name, net->active);
            horizontal_edge(
                    win, (int)net_top, nx, nw, ACS_ULCORNER, ACS_URCORNER);
            edge_title(win, (int)net_top, nx, nw, label,
                    net->active ? vccnf.color_bgd_green
                                : vccnf.color_bgd_yellow,
                    false);
        }
        struct topology_addresses addr = {0};
        network_addresses(net, &addr);
        size_t longest = MAX(strlen(addr.v4), strlen(addr.v6));
        int inset = longest > (size_t)(nw - 4) ? 1 : 2;
        size_t addresses = address_lines(win, win != NULL ? (int)row : 0,
                nx + inset, nw - 2 * inset, false, false, &addr);
        size_t ports = 0;
        for (const struct vrmr_list_node *node_if = net->InterfaceList.top;
                node_if != NULL; node_if = node_if->next) {
            const struct vrmr_interface *iface = node_if->data;
            if (routes != NULL)
                routes->links[routes->used++] = (struct topology_link){
                        .network = net,
                        .iface = iface,
                        .from = row + ports,
                };
            ports += compact ? 1
                             : interface_lines(
                                       NULL, 0, 0, port_room, false, iface);
        }
        row += MAX(addresses, ports);
        const struct vrmr_list *effective = topology_ifaces(net);
        if (effective == NULL || effective->len == 0) {
            if (win != NULL)
                label_at(
                        win, (int)row, nx + 2, nw - 4, gettext("No interface"));
            row++;
        }
        if (box != NULL && box->via_count > 0) {
            for (size_t i = 0; i < box->via_count; i++) {
                const struct topology_via_ref *ref =
                        &ctx->via[box->first_via + i];
                /* A sidebar shows the first configured target and a count.
                 * All targets and their status are visible in fullscreen. */
                if (ctx->sidebar && i > 0)
                    break;
                row += via_label(win, (int)row, nx + 1, nw - 2, ref,
                        ctx->sidebar ? box->via_count - 1 : 0);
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
        if (win != NULL) {
            box_sides(win, (int)net_top + 1, nx, nw, (int)(row - net_top - 1));
            horizontal_edge(win, (int)row, nx, nw, ACS_LLCORNER, ACS_LRCORNER);
        }
        row++;
    }
    if (row == start + 1) {
        if (win != NULL)
            label_at(win, (int)row, x + 2, w - 4, gettext("No networks"));
        row++;
    }
    if (win != NULL)
        horizontal_edge(win, (int)row, x, w, ACS_LLCORNER, ACS_LRCORNER);
    return row - start + 1;
}

static bool route_bends(struct topology_routes *routes,
        const struct topology_firewall *fw, int width, const int widest[2])
{
    int outer[] = {OUTER_GAP + widest[0], width - OUTER_GAP - widest[1] - 1};
    int space[] = {fw->x - outer[0], outer[1] - (fw->x + fw->width) + 1};
    size_t up[2] = {0}, down[2] = {0};
    for (size_t i = 0; i < routes->used; i++) {
        const struct topology_link *link = &routes->links[i];
        if (link->to < link->from)
            up[link->side]++;
        else if (link->to > link->from)
            down[link->side]++;
    }
    for (int side = 0; side < 2; side++) {
        size_t used = MAX(up[side], down[side]);
        if (space[side] < 0 || used > (size_t)space[side])
            return false;
        int offset = (space[side] - (int)used) / 2;
        outer[side] += side == 0 ? offset : -offset;
        up[side] = 0;
    }

    /* Both ends are ordered top-to-bottom. Move successive upward bends
     * toward the firewall and downward bends away from it. Opposite shifts
     * have disjoint row ranges, so they can reuse the same columns. */
    for (size_t i = 0; i < routes->used; i++) {
        struct topology_link *link = &routes->links[i];
        if (link->from == link->to)
            continue;
        int side = link->side;
        size_t track = link->to < link->from ? up[side]++ : --down[side];
        link->bend_x = outer[side] + (side == 0 ? (int)track : -(int)track);
    }
    return true;
}

static size_t place_diagram(struct topology_zone *cards, size_t count,
        const struct topology_pane *ctx, struct topology_firewall *fw,
        size_t unassigned, bool show_hosts, bool *has_hosts,
        struct topology_routes *routes)
{
    size_t height[2] = {0}, packed[2] = {0}, net_index = 0;
    int widest[2] = {0};
    int max_width = (ctx->width - fw->width) / 2 - LINK_GAP - OUTER_GAP;
    int room = (fw->width - 5) / 2;
    size_t zone_gap = ctx->width >= 100 && ctx->visible >= 24 ? 2 : 1;
    routes->used = 0;
    for (size_t i = 0; i < count; i++) {
        struct topology_zone *card = &cards[i];
        int width = zone_width(card, show_hosts, has_hosts);
        card->width = MIN(width, max_width);
        card->first_link = routes->used;
        card->height = zone_box(card, show_hosts, ctx, room, routes->compact,
                routes, &net_index);
        card->end_link = routes->used;
        int side = height[0] <= height[1] ? 0 : 1;
        card->side = side;
        card->x = side == 0 ? OUTER_GAP : ctx->width - OUTER_GAP - card->width;
        widest[side] = MAX(widest[side], card->width);
        if (height[side] != 0)
            height[side] += zone_gap;
        card->y = height[side];
        height[side] += card->height;
    }

    size_t extra = unassigned > 0 ? unassigned + 1 : 0;
    if (routes->compact) {
        for (size_t i = 0; i < count; i++) {
            const struct topology_zone *card = &cards[i];
            for (size_t j = card->first_link; j < card->end_link; j++) {
                struct topology_link *link = &routes->links[j];
                link->to = packed[card->side];
                packed[card->side] +=
                        interface_lines(NULL, 0, 0, room, false, link->iface);
            }
        }
    }
    size_t fw_height = MAX((size_t)1, MAX(packed[0], packed[1])) + 2 + extra;
    size_t graph_height = MAX(fw_height, MAX(height[0], height[1]));
    fw->top = (graph_height - fw_height) / 2;
    fw->bottom = fw->top + fw_height - 1;

    size_t first_link = graph_height, port_end = 0;
    for (size_t i = 0; i < count; i++) {
        struct topology_zone *card = &cards[i];
        card->y += (graph_height - height[card->side]) / 2;
        for (size_t j = card->first_link; j < card->end_link; j++) {
            struct topology_link *link = &routes->links[j];
            link->side = card->side;
            link->zone_x =
                    card->side == 0 ? card->x + card->width - 1 : card->x;
            link->network_x = link->zone_x + (card->side == 0 ? -2 : 2);
            link->from += card->y;
            if (routes->compact) {
                link->to += fw->top + 1;
            } else {
                link->to = link->from;
                first_link = MIN(first_link, link->from);
                size_t end = link->from + interface_lines(NULL, 0, 0, room,
                                                  false, link->iface);
                port_end = MAX(port_end, end);
            }
        }
    }
    if (routes->compact) {
        if (!route_bends(routes, fw, ctx->width, widest))
            return 0;
    } else if (port_end != 0) {
        fw->top = first_link - 1;
        fw->bottom = port_end + extra;
    }
    fw->unassigned = unassigned > 0 ? fw->bottom - extra : 0;
    return MAX(graph_height, fw->bottom + 1) + (count == 0 ? 1 : 0);
}

static size_t plan_diagram(struct topology_zone *cards, size_t count,
        const struct topology_pane *ctx, struct topology_firewall *fw,
        size_t unassigned, bool show_hosts, bool *has_hosts,
        struct topology_routes *routes)
{
    routes->compact = true;
    size_t height = place_diagram(
            cards, count, ctx, fw, unassigned, show_hosts, has_hosts, routes);
    if (height == 0) {
        /* Too many bends for the available columns: preserve each route
         * by lining up the ports directly instead of crossing wires. */
        routes->compact = false;
        height = place_diagram(cards, count, ctx, fw, unassigned, show_hosts,
                has_hosts, routes);
    }
    return height;
}

/* Pick a primary parent for placement only. Strictly decreasing depth
 * makes a forest even when configuration describes multiple or cyclic paths.
 * Secondary references still belong to the same cards. */
static void graph_parents(struct topology_pane *ctx)
{
    for (size_t i = ctx->network_count; i-- > 0;) {
        struct topology_network *box = &ctx->networks[i];
        if (box->depth == 0 || box->depth == NO_NETWORK)
            continue;
        for (size_t j = 0; j < box->via_count; j++) {
            const struct topology_via_ref *ref = &ctx->via[box->first_via + j];
            if (ref->distance != box->depth)
                continue;
            struct topology_network *parent = network_box(ctx, ref->target);
            if (parent == NULL || parent->depth >= box->depth)
                continue;
            box->parent = (size_t)(parent - ctx->networks);
            box->sibling = parent->child;
            parent->child = i;
            break;
        }
    }
}

static size_t graph_group(struct topology_pane *ctx, size_t i)
{
    size_t root = i;
    while (ctx->networks[root].group != root)
        root = ctx->networks[root].group;
    while (i != root) {
        size_t next = ctx->networks[i].group;
        ctx->networks[i].group = root;
        i = next;
    }
    return root;
}

/* Roots with a shared direct interface belong on the same bank. This also
 * handles a network that indirectly joins two groups by attaching to both
 * interfaces. The placement is independent of VIA's reachability rules. */
static void graph_groups(struct topology_pane *ctx, size_t link_count)
{
    struct graph_port_owner {
        const struct vrmr_interface *iface;
        size_t network;
    };
    struct graph_port_owner *ports = calloc(MAX((size_t)1, link_count), sizeof(*ports));
    vrmr_fatal_alloc("calloc", ports);
    size_t used = 0;
    for (size_t i = 0; i < ctx->network_count; i++) {
        const struct vrmr_zone *net = ctx->networks[i].net;
        for (const struct vrmr_list_node *node = net->InterfaceList.top;
                node != NULL; node = node->next) {
            size_t j = 0;
            while (j < used && ports[j].iface != node->data)
                j++;
            if (j == used) {
                ports[used++] = (struct graph_port_owner){node->data, i};
            } else {
                size_t a = graph_group(ctx, i);
                size_t b = graph_group(ctx, ports[j].network);
                ctx->networks[a].group = b;
            }
        }
    }
    for (size_t i = 0; i < ctx->network_count; i++)
        (void)graph_group(ctx, i);
    free(ports);
}

static void graph_bank_bounds(const struct topology_pane *ctx,
        const struct topology_firewall *fw, int first[2], int end[2])
{
    first[0] = OUTER_GAP;
    end[0] = fw->x - GRAPH_PORT_GAP;
    first[1] = fw->x + fw->width + GRAPH_PORT_GAP;
    end[1] = ctx->width - OUTER_GAP;
}

static int graph_card_width(const struct topology_pane *ctx,
        const struct topology_network *box, int capacity)
{
    int width = (int)strlen(box->net->name) + !box->net->active;
    struct topology_addresses addr = {0};
    network_addresses(box->net, &addr);
    width = MAX(width, (int)MAX(strlen(addr.v4), strlen(addr.v6)));
    if (box->via_count != 0) {
        const struct topology_via_ref *ref = &ctx->via[box->first_via];
        /* Give short labels a single row, but don't let a long VIA label
         * make the rest of the chain wrap before its actual card needs to. */
        width = MAX(width, MIN(ZONE_MIN_W, (int)strlen(ref->name) + 5));
    }
    return MIN(capacity, MAX(ZONE_MIN_W, width + 4));
}

static size_t graph_card(const struct topology_pane *ctx,
        const struct topology_network *box, WINDOW *win, bool show_hosts,
        bool *has_hosts)
{
    const struct vrmr_zone *net = box->net;
    int w = box->right - box->left + 1, x = box->left + 2;
    int room = w - 4, top = box->top;
    char title[VRMR_MAX_HOST_NET_ZONE + 1];
    snprintf(title, sizeof(title), "%s%s", net->active ? "" : "!", net->name);
    size_t body = wrapped_label(win, top + 1, x, room, title,
            (net->active ? vccnf.color_bgd_green : vccnf.color_bgd_yellow) | A_BOLD);
    struct topology_addresses addr = {0};
    network_addresses(net, &addr);
    body += address_lines(win, top + 1 + (int)body, x, room, false, false, &addr);
    const struct vrmr_list *effective = topology_ifaces(net);
    if (effective == NULL || effective->len == 0)
        body += wrapped_label(win, top + 1 + (int)body, x, room,
                gettext("No interface"), vccnf.color_bgd_yellow);
    for (size_t i = 0; i < box->via_count; i++)
        body += via_label(win, top + 1 + (int)body, x, room,
                &ctx->via[box->first_via + i], 0);

    for (const struct vrmr_list_node *node = box->node->next; node != NULL;
            node = node->next) {
        const struct vrmr_zone *host = node->data;
        if (!is_endpoint(host) || host->network_parent != net)
            break;
        *has_hosts = true;
        if (!show_hosts)
            continue;
        char label[VRMR_MAX_HOST + 10];
        bool group = host->type == VRMR_TYPE_GROUP;
        snprintf(label, sizeof(label), "[%s %s]",
                group ? ctx->group_marker : ctx->host_marker, host->host_name);
        body += wrapped_label(win, top + 1 + (int)body, x, room, label,
                (group ? vccnf.color_bgd_magenta : vccnf.color_bgd_green) | A_BOLD);
    }
    body = MAX(body, net->InterfaceList.len);
    if (win != NULL) {
        horizontal_edge(win, top, box->left, w, ACS_ULCORNER, ACS_URCORNER);
        box_sides(win, top + 1, box->left, w, (int)body);
        horizontal_edge(win, top + 1 + (int)body, box->left, w,
                ACS_LLCORNER, ACS_LRCORNER);
    }
    return body + 2;
}

static void graph_attach(struct topology_routes *routes,
        const struct topology_firewall *fw, const struct topology_network *box,
        size_t *next_port)
{
    bool left = box->bank == 0;
    int edge = left ? box->right : box->left;
    int port = left ? fw->x : fw->x + fw->width - 1;
    size_t from = (size_t)box->top + 1;
    for (const struct vrmr_list_node *node = box->net->InterfaceList.top;
            node != NULL; node = node->next, from++) {
        const struct vrmr_interface *iface = node->data;
        size_t to = 0;
        int bend = port + (left ? -1 : 1) * (2 + (int)(routes->used % 3));
        for (size_t i = 0; i < routes->used; i++) {
            if (routes->links[i].iface == iface) {
                to = routes->links[i].to;
                bend = routes->links[i].bend_x;
                break;
            }
        }
        if (to == 0) {
            to = MAX(from, *next_port);
            *next_port = to + interface_lines(NULL, 0, 0, (fw->width - 5) / 2,
                                      !left, iface);
        }
        routes->links[routes->used++] = (struct topology_link){.network = box->net,
                .iface = iface, .from = from, .to = to, .network_x = edge,
                .zone_x = edge, .bend_x = bend, .side = box->bank};
    }
}

/* Pack the first child beside its parent when possible. A later branch or
 * a chain with no remaining columns starts on the next free row in the
 * same map. Parent links are routed after all card positions are final. */
static size_t graph_layout(struct topology_pane *ctx, struct topology_firewall *fw,
        struct topology_routes *routes, size_t unassigned, bool show_hosts,
        bool *has_hosts)
{
    int first[2], end[2];
    graph_bank_bounds(ctx, fw, first, end);
    size_t next_row[2] = {0, 0}, next_port[2] = {1, 1};
    routes->used = 0;
    fw->top = 0;
    for (size_t i = 0; i < ctx->network_count; i++)
        ctx->networks[i].bank = -1;
    for (int pass = 0; pass < 2; pass++) {
        for (size_t root = 0; root < ctx->network_count; root++) {
            const struct topology_network *r = &ctx->networks[root];
            if (r->parent != NO_NETWORK || (r->child != NO_NETWORK) != (pass == 0))
                continue;
            struct topology_network *group = &ctx->networks[r->group];
            if (group->bank < 0) {
                size_t left = MAX(next_row[0], next_port[0]);
                size_t right = MAX(next_row[1], next_port[1]);
                group->bank = left < right ? 0 : 1;
            }
            int bank = group->bank;
            size_t i = root;
            for (;;) {
                struct topology_network *box = &ctx->networks[i];
                int width = graph_card_width(ctx, box, end[bank] - first[bank]);
                box->bank = bank;
                box->left = bank == 0 ? end[0] - width : first[1];
                box->top = (int)next_row[bank];
                if (box->parent != NO_NETWORK) {
                    const struct topology_network *parent = &ctx->networks[box->parent];
                    int x = bank == 0 ? parent->left - GRAPH_VIA_GAP - width :
                            parent->right + 1 + GRAPH_VIA_GAP;
                    if (x >= first[bank] && x + width <= end[bank]) {
                        box->left = x;
                        if (parent->child == i)
                            box->top = parent->top;
                    }
                }
                box->right = box->left + width - 1;
                size_t height = graph_card(ctx, box, NULL, show_hosts, has_hosts);
                next_row[bank] = MAX(next_row[bank], (size_t)box->top + height + 1);
                if (next_row[bank] >= (size_t)INT_MAX)
                    return next_row[bank];
                box->bottom = box->top + (int)height - 1;
                graph_attach(routes, fw, box, &next_port[bank]);
                if (box->child != NO_NETWORK) {
                    i = box->child;
                    continue;
                }
                while (i != root && ctx->networks[i].sibling == NO_NETWORK)
                    i = ctx->networks[i].parent;
                if (i == root)
                    break;
                i = ctx->networks[i].sibling;
            }
        }
    }
    size_t port_end = MAX(next_port[0], next_port[1]);
    fw->unassigned = unassigned == 0 ? 0 : port_end;
    fw->bottom = MAX((size_t)2, port_end + (unassigned == 0 ? 0 : unassigned + 1));
    return MAX(MAX(next_row[0], next_row[1]), fw->bottom + 1);
}

struct graph_grid {
    int width, height;
    int *occupied, *previous, *queue;
};

struct graph_socket {
    int outer, border;
};

static int graph_cell(const struct graph_grid *grid, int x, int y)
{
    if (x < 0 || x >= grid->width || y < 0 || y >= grid->height)
        return -1;
    return y * grid->width + x;
}

static struct graph_socket graph_socket(const struct graph_grid *grid,
        int x, int y, int dx, int dy)
{
    return (struct graph_socket){graph_cell(grid, x + dx, y + dy),
            graph_cell(grid, x, y)};
}

static void graph_sockets(const struct graph_grid *grid,
        const struct topology_network *box, struct graph_socket sockets[4])
{
    sockets[0] = graph_socket(grid, box->right, box->top + 1, 1, 0);
    sockets[1] = graph_socket(grid, box->left, box->top + 1, -1, 0);
    sockets[2] = graph_socket(grid, box->left + 1, box->bottom, 0, 1);
    sockets[3] = graph_socket(grid, box->left + 1, box->top, 0, -1);
}

static bool graph_walkable(const struct graph_grid *grid, int cell, int owner)
{
    return cell >= 0 && (grid->occupied[cell] == 0 || grid->occupied[cell] == owner);
}

static void graph_mark(WINDOW *win, const struct graph_grid *grid, int cell,
        chtype mark)
{
    mvwaddch(win, cell / grid->width, cell % grid->width, mark);
}

/* Find an orthogonal path through blank cells. Other branches from the same
 * transit may share its dotted rail, but never cross a card or solid link.
 * If the canvas has no clear wire, keep the target visible in the card label. */
static void graph_wire(WINDOW *win, struct graph_grid *grid,
        const struct topology_network *transit, const struct topology_network *dependent,
        struct topology_via_ref *ref, int owner)
{
    struct graph_socket from[4], to[4];
    graph_sockets(grid, transit, from);
    graph_sockets(grid, dependent, to);
    size_t cells = (size_t)grid->width * (size_t)grid->height;
    memset(grid->previous, -1, cells * sizeof(*grid->previous));
    size_t count = 0;
    for (size_t k = 0; k < 4; k++) {
        int at = from[k].outer;
        if (graph_walkable(grid, at, owner) && grid->previous[at] == -1) {
            grid->previous[at] = at;
            grid->queue[count++] = at;
        }
    }
    for (size_t i = 0; i < count; i++) {
        int at = grid->queue[i];
        for (size_t k = 0; k < 4; k++) {
            if (at != to[k].outer)
                continue;
            size_t length = 3; /* first dot and the two junctions */
            int cursor = at;
            while (grid->previous[cursor] != cursor) {
                length++;
                cursor = grid->previous[cursor];
            }
            ref->wire = calloc(length, sizeof(*ref->wire));
            wattron(win, vccnf.color_bgd_cyan);
            size_t used = 0;
            cursor = at;
            while (true) {
                graph_mark(win, grid, cursor, '.');
                grid->occupied[cursor] = owner;
                if (ref->wire != NULL)
                    ref->wire[used++] = cursor;
                if (grid->previous[cursor] == cursor)
                    break;
                cursor = grid->previous[cursor];
            }
            for (size_t start = 0; start < 4; start++) {
                if (cursor == from[start].outer) {
                    graph_mark(win, grid, from[start].border, ACS_PLUS);
                    if (ref->wire != NULL)
                        ref->wire[used++] = from[start].border;
                    break;
                }
            }
            graph_mark(win, grid, to[k].border, ACS_PLUS);
            if (ref->wire != NULL)
                ref->wire[used++] = to[k].border;
            ref->wire_count = used;
            wattroff(win, vccnf.color_bgd_cyan);
            return;
        }
        int x = at % grid->width, y = at / grid->width;
        const int next[] = {graph_cell(grid, x + 1, y), graph_cell(grid, x, y + 1),
                graph_cell(grid, x - 1, y), graph_cell(grid, x, y - 1)};
        for (size_t k = 0; k < sizeof(next) / sizeof(next[0]); k++) {
            int n = next[k];
            if (graph_walkable(grid, n, owner) && grid->previous[n] == -1) {
                grid->previous[n] = at;
                grid->queue[count++] = n;
            }
        }
    }
}

static void graph_draw_via(struct topology_pane *ctx)
{
    if (ctx->width <= 0 || ctx->height <= 0 || ctx->height > INT_MAX / ctx->width)
        return;
    size_t cells = (size_t)ctx->width * (size_t)ctx->height;
    struct graph_grid grid = {.width = ctx->width, .height = ctx->height,
            .occupied = calloc(cells, sizeof(int)),
            .previous = calloc(cells, sizeof(int)),
            .queue = calloc(cells, sizeof(int))};
    if (grid.occupied == NULL || grid.previous == NULL || grid.queue == NULL)
        goto done;
    WINDOW *win = ctx->diagram;
    for (int y = 0; y < grid.height; y++) {
        for (int x = 0; x < grid.width; x++) {
            chtype ch = mvwinch(win, y, x) & A_CHARTEXT;
            if (ch != ' ' && ch != 0)
                grid.occupied[graph_cell(&grid, x, y)] = -1;
        }
    }
    /* Give the placement edges first choice of space. */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < ctx->network_count; i++) {
            const struct topology_network *dependent = &ctx->networks[i];
            for (size_t j = 0; j < dependent->via_count; j++) {
                struct topology_via_ref *ref = &ctx->via[dependent->first_via + j];
                if (ref->distance == 0)
                    continue;
                const struct topology_network *transit = network_box(ctx, ref->target);
                if (transit == NULL)
                    continue;
                size_t index = (size_t)(transit - ctx->networks);
                if ((index == dependent->parent) != (pass == 0))
                    continue;
                graph_wire(win, &grid, transit, dependent, ref, (int)index + 1);
            }
        }
    }

done:
    free(grid.occupied);
    free(grid.previous);
    free(grid.queue);
}

static void draw_diagram(struct topology_pane *ctx,
        const struct topology_zone *cards, size_t count,
        const struct topology_firewall *fw,
        const struct topology_routes *routes)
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
            row += (int)interface_lines(win, row, x + 2, w - 4, false, iface);
        }
    }
    if (ctx->integrated) {
        bool has_hosts = false;
        for (size_t i = 0; i < ctx->network_count; i++)
            (void)graph_card(ctx, &ctx->networks[i], win, !ctx->hosts_hidden,
                    &has_hosts);
        for (size_t i = 0; i < count; i++) {
            const struct topology_zone *card = &cards[i];
            if (card->height == 0)
                continue;
            const struct vrmr_zone *zone = card->first->data;
            int y = (int)card->y, x = card->x, w = card->width;
            char label[LABEL_SIZE];
            object_label(label, zone->zone_name, zone->active);
            horizontal_edge(win, y, x, w, ACS_ULCORNER, ACS_URCORNER);
            edge_title(win, y, x, w, label, vccnf.color_bgd_cyan, false);
            box_sides(win, y + 1, x, w, 1);
            label_at(win, y + 1, x + 2, w - 4, gettext("No networks"));
            horizontal_edge(win, y + 2, x, w, ACS_LLCORNER, ACS_LRCORNER);
        }
    } else {
        size_t net_index = 0;
        for (size_t i = 0; i < count; i++)
            zone_box(&cards[i], !ctx->hosts_hidden, ctx, (fw->width - 5) / 2,
                    routes->compact, NULL, &net_index);
    }
    for (size_t i = 0; i < routes->used; i++)
        draw_link(win, fw, &routes->links[i]);
    if (ctx->integrated)
        graph_draw_via(ctx);

    if (count == 0) {
        const char *msg = gettext("No zones configured");
        int len = MIN((int)strlen(msg), ctx->width);
        label_at(win, ctx->height - 1, (ctx->width - len) / 2, len, msg);
    }
}

static void topology_clear(struct topology_pane *ctx)
{
    free(ctx->routes.links);
    ctx->routes = (struct topology_routes){0};
    free(ctx->networks);
    for (size_t i = 0; i < ctx->via_count; i++)
        free(ctx->via[i].wire);
    free(ctx->via);
    ctx->networks = NULL;
    ctx->via = NULL;
    ctx->network_count = ctx->via_count = 0;
    ctx->integrated = false;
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

/* Networks have their own graph cards. Keep an empty zone as a single
 * unconnected box, not as a second container around any network card. */
static size_t graph_empty_zones(const struct topology_pane *ctx,
        const struct topology_firewall *fw, struct topology_zone *cards,
        size_t count, size_t height)
{
    if (height >= (size_t)INT_MAX)
        return height;
    int first[2], end[2];
    graph_bank_bounds(ctx, fw, first, end);
    size_t next_row[2] = {0, 0};
    for (size_t i = 0; i < ctx->network_count; i++) {
        const struct topology_network *box = &ctx->networks[i];
        if (box->bank >= 0)
            next_row[box->bank] = MAX(next_row[box->bank], (size_t)box->bottom + 2);
    }
    for (size_t i = 0; i < count && height < (size_t)INT_MAX; i++) {
        struct topology_zone *card = &cards[i];
        const struct vrmr_zone *zone = card->first->data;
        bool empty = true;
        for (const struct vrmr_list_node *node = card->first->next;
                node != card->end; node = node->next) {
            const struct vrmr_zone *net = node->data;
            if (net->type == VRMR_TYPE_NETWORK && net->zone_parent == zone) {
                empty = false;
                break;
            }
        }
        if (!empty)
            continue;
        int label = (int)MAX(strlen(zone->zone_name) + !zone->active,
                strlen(gettext("No networks")));
        int bank = next_row[0] <= next_row[1] ? 0 : 1;
        card->width = MIN(MAX(ZONE_MIN_W, label + 7), end[bank] - first[bank]);
        card->x = bank == 0 ? end[0] - card->width : first[1];
        card->y = next_row[bank];
        card->height = 3;
        next_row[bank] += card->height + 1;
        height = MAX(height, next_row[bank]);
    }
    return height;
}

static bool topology_pane_fits(struct ui_rect area)
{
    /* The diagram scrolls vertically, but needs room for both side banks. */
    return ui_rect_fits(area, 3, UI_MIN_COLS);
}

static void topology_layout_pane(struct topology_pane *ctx, struct ui_rect area)
{
    struct topology_firewall fw = {0};
    size_t count = 0, link_count = 0, network_count = 0, via_count = 0;
    bool has_unassigned = false;
    int preferred_width = FIREWALL_MIN_W, graph_width = FIREWALL_MIN_W;
    bool has_hosts = false;

    topology_clear(ctx);
    if (!topology_pane_fits(area))
        return;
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
        struct topology_addresses addr = {0};
        interface_addresses(iface, &addr);
        if (addr.v4[0] == '\0' && addr.v6[0] == '\0')
            interface_label(label, iface, LABEL_SIZE - 1);
        else
            object_label(label, iface->name, iface->active);
        int addr_width = (int)MAX(strlen(addr.v4), strlen(addr.v6));
        if (addr_width != 0)
            addr_width += ADDRESS_TAG_W;
        int len = MAX((int)strlen(label), addr_width);
        char port_label[LABEL_SIZE];
        interface_label(port_label, iface, LABEL_SIZE - 1);
        graph_width = MAX(graph_width, 2 * (int)strlen(port_label) + 5);
        if (iface->refcnt_network == 0) {
            preferred_width = MAX(preferred_width, len + 4);
            has_unassigned = true;
        } else {
            preferred_width = MAX(preferred_width, 2 * len + 5);
        }
    }
    if (has_unassigned)
        preferred_width = MAX(preferred_width,
                (int)strlen(gettext("Unassigned interfaces")) + 7);
    /* Use separate rows for long names/addresses instead of widening the
     * firewall at the expense of the zone banks and routing channels. */
    fw.width = MIN(preferred_width, ctx->width / 2);
    fw.x = (ctx->width - fw.width) / 2;
    size_t unassigned = 0;
    if (has_unassigned) {
        for (const struct vrmr_list_node *node = ctx->interfaces->list.top;
                node != NULL; node = node->next) {
            const struct vrmr_interface *iface = node->data;
            if (iface->refcnt_network == 0)
                unassigned +=
                        interface_lines(NULL, 0, 0, fw.width - 4, false, iface);
        }
    }
    for (const struct vrmr_list_node *node = ctx->zones->list.top; node != NULL;
            node = node->next) {
        const struct vrmr_zone *object = node->data;
        if (object->type == VRMR_TYPE_ZONE)
            count++;
        else if (object->type == VRMR_TYPE_NETWORK) {
            link_count += object->InterfaceList.len;
            network_count++;
            via_count += object->ViaList.len;
        }
    }
    collect_networks(ctx, network_count, via_count);
    if (ctx->integrated) {
        graph_parents(ctx);
        graph_groups(ctx, link_count);
        if (has_unassigned)
            graph_width = MAX(graph_width,
                    (int)strlen(gettext("Unassigned interfaces")) + 7);
        fw.width = MIN(graph_width, ctx->width / 3);
        fw.x = (ctx->width - fw.width) / 2;
        unassigned = 0;
        for (const struct vrmr_list_node *node = ctx->interfaces->list.top;
                node != NULL; node = node->next) {
            const struct vrmr_interface *iface = node->data;
            if (iface->refcnt_network == 0)
                unassigned += interface_lines(NULL, 0, 0, fw.width - 4, false, iface);
        }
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
    count = i;

    struct topology_routes routes = {
            .links = calloc(MAX((size_t)1, link_count), sizeof(*routes.links)),
    };
    vrmr_fatal_alloc("calloc", routes.links);
    size_t height = ctx->integrated
            ? graph_layout(ctx, &fw, &routes, unassigned, true, &has_hosts)
            : plan_diagram(cards, count, ctx, &fw, unassigned, true, &has_hosts, &routes);
    ctx->hosts_hidden = has_hosts && height > (size_t)ctx->visible;
    if (ctx->hosts_hidden) {
        height = ctx->integrated
                ? graph_layout(ctx, &fw, &routes, unassigned, false, &has_hosts)
                : plan_diagram(cards, count, ctx, &fw, unassigned, false, &has_hosts, &routes);
    }
    if (ctx->integrated)
        height = graph_empty_zones(ctx, &fw, cards, count, height);
    if (height < (size_t)INT_MAX) {
        ctx->height = (int)height;
        ctx->diagram = newpad(ctx->height, ctx->width);
        if (ctx->diagram != NULL) {
            wbkgd(ctx->diagram, vccnf.color_bgd);
            draw_diagram(ctx, cards, count, &fw, &routes);
            ctx->firewall = fw;
            ctx->routes = routes;
            routes.links = NULL;
            if (ctx->scroll < 0) {
                int height = (int)(fw.bottom - fw.top + 1);
                ctx->scroll = MAX(0, (int)fw.top - MAX(0, ctx->visible - height) / 2);
            }
            ctx->scroll = MIN(ctx->scroll, MAX(0, ctx->height - ctx->visible));
        }
    }
    free(routes.links);
    free(cards);
}

static void topology_paint(const struct topology_pane *ctx)
{
    if (ctx->diagram == NULL)
        return;
    int rows = MIN(ctx->height, ctx->visible);
    int y = 1 + (ctx->visible - rows) / 2;
    copywin(ctx->diagram, ctx->window, ctx->scroll, 0, y, 1, y + rows - 1,
            ctx->width, 0);
}

struct topology_ip {
    struct in_addr v4;
    struct in6_addr v6;
    int family;
};

static struct topology_ip topology_ip(const char *text)
{
    struct topology_ip addr = {0};
    if (inet_pton(AF_INET, text, &addr.v4) == 1)
        addr.family = AF_INET;
    else if (inet_pton(AF_INET6, text, &addr.v6) == 1)
        addr.family = AF_INET6;
    return addr;
}

static bool is_firewall_peer(const struct topology_pane *pane, const char *name)
{
    if (strcmp(name, "firewall") == 0 || (strncmp(name, "firewall(", 9) == 0 &&
                                                 name[strlen(name) - 1] == ')'))
        return true;

    /* The logger writes IPv6 peers as literals, including local addresses. */
    struct topology_ip addr = topology_ip(name);
    if (addr.family == 0)
        return false;
    for (const struct vrmr_list_node *node = pane->interfaces->list.top;
            node != NULL; node = node->next) {
        const struct vrmr_interface *iface = node->data;
        struct in_addr v4;
        struct in6_addr v6;
        if ((addr.family == AF_INET &&
                    inet_pton(AF_INET, iface->ipv4.ipaddress, &v4) == 1 &&
                    addr.v4.s_addr == v4.s_addr) ||
                (addr.family == AF_INET6 &&
                        inet_pton(AF_INET6, iface->ipv6.ip6, &v6) == 1 &&
                        memcmp(&addr.v6, &v6, sizeof(v6)) == 0))
            return true;
    }
    return false;
}

/* A matching prefix ranks above a device-only match, including /0. */
static int prefix_rank(
        const struct vrmr_zone *net, const struct topology_ip *ip)
{
    if (ip->family == AF_INET) {
        struct in_addr v4, mask;
        if (inet_pton(AF_INET, net->ipv4.network, &v4) != 1 ||
                inet_pton(AF_INET, net->ipv4.netmask, &mask) != 1 ||
                ((v4.s_addr ^ ip->v4.s_addr) & mask.s_addr) != 0)
            return -1;
        int rank = 1;
        for (uint32_t bits = mask.s_addr; bits != 0; bits &= bits - 1)
            rank++;
        return rank;
    }
    if (ip->family == AF_INET6) {
        struct in6_addr v6;
        int bits = net->ipv6.cidr6;
        if (bits < 0 || bits > 128 ||
                inet_pton(AF_INET6, net->ipv6.net6, &v6) != 1)
            return -1;
        /* Compare byte by byte with a constant bound so /128 never indexes
         * one past the 16-byte address. */
        for (int i = 0; i < 16; i++) {
            int remain = bits - i * 8;
            unsigned char mask;

            if (remain <= 0)
                break;
            mask = remain >= 8 ? 0xff : (unsigned char)(0xff << (8 - remain));
            if (((v6.s6_addr[i] ^ ip->v6.s6_addr[i]) & mask) != 0)
                return -1;
        }
        return bits + 1;
    }
    return -1;
}

static struct topology_link_id match_log_peer(
        const struct topology_pane *pane, const char *peer, const char *device)
{
    struct topology_ip ip = topology_ip(peer);
    const struct vrmr_zone *named =
            ip.family == 0 ? vrmr_search_zonedata(pane->zones, peer) : NULL;
    if (named != NULL && named->type == VRMR_TYPE_HOST)
        named = named->network_parent;

    struct topology_link_id best = {0};
    int best_rank = -1;
    bool ambiguous = false, observed = *device != '\0';
    for (size_t i = 0; i < pane->network_count; i++) {
        const struct vrmr_zone *net = pane->networks[i].net;
        if (pane->networks[i].top < 0)
            continue;
        int rank = net == named ? 130 : prefix_rank(net, &ip);
        if (rank < 0 && observed)
            rank = 0;
        if (rank < 0 || rank < best_rank)
            continue;
        const struct vrmr_list *effective = topology_ifaces(net);
        for (const struct vrmr_list_node *node =
                        effective != NULL ? effective->top : NULL;
                node != NULL; node = node->next) {
            const struct vrmr_interface *iface = node->data;
            if (observed && strcmp(device, iface->device) != 0)
                continue;
            if (rank > best_rank) {
                best_rank = rank;
                best = (struct topology_link_id){net, iface, observed};
                ambiguous = false;
            } else if (net != best.network) {
                /* A shared device alone doesn't identify the network. */
                ambiguous = true;
            } else if (best.iface != iface) {
                /* The network is known; the port is not. */
                best.iface = NULL;
            }
        }
    }
    if (ambiguous)
        return (struct topology_link_id){0};
    return best;
}

struct topology_ink {
    const struct topology_pane *pane;
    chtype color;
};

static void flash_cell(
        const struct topology_ink *ink, int row, int x, chtype glyph)
{
    const struct topology_pane *pane = ink->pane;
    int rows = MIN(pane->height, pane->visible);
    int visible_row = row - pane->scroll;
    if (visible_row < 0 || visible_row >= rows)
        return;
    int y = 1 + (pane->visible - rows) / 2 + visible_row;
    if (glyph == 0)
        glyph = mvwinch(pane->diagram, row, x);
    mvwaddch(pane->window, y, x + 1, (glyph & ~A_COLOR) | ink->color | A_BOLD);
}

static void flash_rail(
        const struct topology_ink *ink, const struct topology_link *link)
{
    int from = (int)link->from, to = (int)link->to;
    int port = firewall_port(&ink->pane->firewall, link);
    int bend = from == to ? port : link->bend_x;
    for (int x = MIN(link->network_x, bend); x <= MAX(link->network_x, bend);
            x++)
        flash_cell(ink, from, x, 0);
    for (int y = MIN(from, to) + 1; y < MAX(from, to); y++)
        flash_cell(ink, y, bend, 0);
    for (int x = MIN(bend, port); x <= MAX(bend, port); x++)
        flash_cell(ink, to, x, 0);
}

/* Join the two ports through the center gap, preserving the port labels. */
static void flash_forward(const struct topology_ink *ink,
        const struct topology_link *from, const struct topology_link *to,
        bool accepted)
{
    const struct topology_pane *pane = ink->pane;
    const struct topology_link *ends[] = {from, to};
    int mid = pane->firewall.x + pane->firewall.width / 2;
    int first = (int)MIN(from->to, to->to), last = (int)MAX(from->to, to->to);
    for (size_t i = 0; i < 2; i++) {
        int row = (int)ends[i]->to;
        bool left = ends[i]->side == 0;
        int step = left ? 1 : -1;
        int port = firewall_port(&pane->firewall, ends[i]);
        for (int x = port + step; x != mid; x += step) {
            chtype ch = mvwinch(pane->diagram, row, x);
            /* Older ncurses can report an untouched pad cell as NUL. */
            chtype text = ch & A_CHARTEXT;
            flash_cell(ink, row, x, text == 0 || text == ' ' ? ACS_HLINE : ch);
        }
        if (first != last)
            flash_cell(ink, row, mid,
                    row == first ? (left ? ACS_URCORNER : ACS_ULCORNER)
                                 : (left ? ACS_LRCORNER : ACS_LLCORNER));
    }
    for (int row = first + 1; row < last; row++)
        flash_cell(ink, row, mid, ACS_VLINE);
    if (!accepted)
        flash_cell(ink, first + (last - first) / 2, mid, 'X');
    else if (first == last)
        flash_cell(ink, first, mid, ACS_HLINE);
}

static bool same_id(struct topology_link_id a, struct topology_link_id b)
{
    return a.network == b.network && a.iface == b.iface &&
           a.observed == b.observed;
}

static const struct topology_link *resolve_link(
        const struct topology_pane *pane, struct topology_link_id id)
{
    if (id.network != NULL) {
        for (size_t i = 0; i < pane->routes.used; i++) {
            const struct topology_link *link = &pane->routes.links[i];
            if (link->network == id.network && link->iface == id.iface)
                return link;
        }
    }
    return NULL;
}

/* Treat the logged device as a filter, not evidence that a specific
 * configured next hop carried the packet. Count alternatives even when
 * the layout couldn't draw one of them. */
static bool via_hop_for(const struct topology_pane *pane,
        struct topology_link_id id, const struct topology_via_ref **only)
{
    *only = NULL;
    const struct topology_network *box = network_box(pane, id.network);
    if (box == NULL)
        return true;
    for (size_t i = 0; i < box->via_count; i++) {
        const struct topology_via_ref *ref = &pane->via[box->first_via + i];
        if (ref->distance == 0 || ref->target == NULL ||
                !has_iface(topology_ifaces(ref->target), id.iface))
            continue;
        if (*only != NULL && (*only)->target != ref->target)
            return false;
        if (*only == NULL || (*only)->wire_count == 0)
            *only = ref;
    }
    return true;
}

static const struct topology_link *via_drop_link(
        const struct topology_pane *pane, struct topology_link_id id)
{
    /* Do not paint half a route. Each hop must be unique and drawn, and
     * the walk must finish at an attachment with no other same-port hop. */
    for (size_t i = 0; i < pane->network_count; i++) {
        const struct topology_via_ref *ref;
        if (!via_hop_for(pane, id, &ref))
            return NULL;
        if (ref == NULL)
            return resolve_link(pane, id);
        if (has_iface(&id.network->InterfaceList, id.iface) || ref->wire_count == 0)
            return NULL;
        id.network = ref->target;
    }
    return NULL;
}

static const struct topology_link *resolve_flash_link(const struct topology_pane *pane,
        struct topology_link_id id, enum topology_action kind, bool *via)
{
    if (kind != TOPOLOGY_DROP || !pane->integrated || !id.observed ||
            id.network == NULL || id.iface == NULL || id.network->ViaList.len == 0)
        return resolve_link(pane, id);
    const struct topology_link *link = via_drop_link(pane, id);
    *via = link != NULL && link->network != id.network;
    return link;
}

static bool mode_shows(enum topology_mode mode, enum topology_action kind)
{
    return kind == TOPOLOGY_DROP || mode == TOPOLOGY_MODE_ALL ||
           (kind == TOPOLOGY_QUEUE && mode == TOPOLOGY_MODE_QUEUES);
}

static bool flash_precedes(
        const struct topology_flash *a, const struct topology_flash *b)
{
    return a->kind > b->kind || (a->kind == b->kind && a->order > b->order);
}

struct topology_poll {
    struct topology_fullscreen *view;
    uint64_t now;
    bool changed;
};

static void on_traffic(const struct topology_event *event, void *data)
{
    struct topology_poll *poll = data;
    struct topology_fullscreen *ctx = poll->view;
    const struct topology_pane *pane = &ctx->pane;
    if (!mode_shows(ctx->mode, event->kind))
        return;

    /* History is chronological, independent of flash lifetime/priority. */
    struct topology_recent *recent = &ctx->recent;
    recent->records[recent->next] = (struct topology_recent_record){
            .record = event->record, .kind = event->kind};
    recent->next = (recent->next + 1) % RECENT_CAPACITY;
    if (recent->count < RECENT_CAPACITY)
        recent->count++;
    poll->changed = true;

    const struct log_record *record = &event->record;
    bool in = event->in[0] != '\0', out = event->out[0] != '\0';
    /* With device information for only one leg, don't infer the other. */
    bool inbound = in || (!out && !is_firewall_peer(pane, record->from));
    bool outbound = out || (!in && !is_firewall_peer(pane, record->to));
    struct topology_link_id from = {0}, to = {0};
    if (inbound)
        from = match_log_peer(pane, record->from, event->in);
    /* A queued packet can have an out device, but has no verdict yet. */
    if (outbound && (event->kind != TOPOLOGY_QUEUE || !inbound))
        to = match_log_peer(pane, record->to, event->out);

    struct topology_flash *slot = NULL, *empty = NULL, *weakest = NULL;
    for (size_t i = 0; i < MAX_FLASHES; i++) {
        struct topology_flash *flash = &ctx->flashes[i];
        if (flash->until == 0) {
            if (empty == NULL)
                empty = flash;
        } else if (flash->kind == event->kind && same_id(flash->from, from) &&
                   same_id(flash->to, to)) {
            slot = flash;
            break;
        } else if (weakest == NULL || flash_precedes(weakest, flash)) {
            weakest = flash;
        }
    }
    if (slot == NULL)
        slot = empty;
    if (slot == NULL) {
        /* A busy lower-priority path cannot evict a drop. */
        if (weakest == NULL || weakest->kind > event->kind)
            return;
        slot = weakest;
    }
    *slot = (struct topology_flash){.kind = event->kind,
            .from = from,
            .to = to,
            .until = poll->now + FLASH_MS,
            .order = ++ctx->order};
}

struct topology_path {
    const struct topology_flash *flash;
    const struct topology_link *from, *to;
    bool from_via, to_via, painted;
};

static int compare_paths(const void *p, const void *q)
{
    const struct topology_path *a = p, *b = q;
    if (flash_precedes(a->flash, b->flash))
        return -1;
    return flash_precedes(b->flash, a->flash) ? 1 : 0;
}

static bool crosses_firewall(const struct topology_path *path, bool integrated)
{
    return path->from != NULL && path->to != NULL && path->from != path->to &&
           (!integrated || path->from->side != path->to->side);
}

static bool side_overlap(struct topology_link_id a,
        const struct topology_link *direct_a, struct topology_link_id b,
        const struct topology_link *direct_b)
{
    if (direct_a != NULL && direct_b != NULL &&
            (direct_a == direct_b || (direct_a->side == direct_b->side &&
                    direct_a->to == direct_b->to)))
        return true;
    if (a.network != NULL && a.network == b.network &&
            direct_a == NULL && direct_b == NULL)
        return true;
    return a.iface != NULL && a.iface == b.iface &&
           ((direct_a == NULL && a.observed) || (direct_b == NULL && b.observed));
}

static bool paths_overlap(const struct topology_path *a,
        const struct topology_path *b, bool integrated)
{
    if (side_overlap(a->flash->from, a->from, b->flash->from, b->from) ||
            side_overlap(a->flash->from, a->from, b->flash->to, b->to) ||
            side_overlap(a->flash->to, a->to, b->flash->from, b->from) ||
            side_overlap(a->flash->to, a->to, b->flash->to, b->to))
        return true;
    /* Forwarded paths can also collide inside the firewall's center gap. */
    return crosses_firewall(a, integrated) && crosses_firewall(b, integrated) &&
           MIN(a->from->to, a->to->to) <= MAX(b->from->to, b->to->to) &&
           MIN(b->from->to, b->to->to) <= MAX(a->from->to, a->to->to);
}

static chtype port_marker(bool accepted, bool queued, bool right)
{
    return accepted ? (right ? '>' : '<') : (queued ? 'Q' : 'X');
}

static void flash_graph_title(const struct topology_ink *ink,
        const struct topology_network *box, chtype mark)
{
    char title[VRMR_MAX_HOST_NET_ZONE + 1];
    snprintf(title, sizeof(title), "%s%s", box->net->active ? "" : "!", box->net->name);
    int room = box->right - box->left - 3;
    size_t rows = wrapped_label(NULL, 0, 0, room, title, 0);
    if (mark != 0)
        flash_cell(ink, box->top + 1, box->left + 1, mark);
    for (size_t y = 0; y < rows; y++) {
        for (int x = 0; x < room; x++)
            flash_cell(ink, box->top + 1 + (int)y, box->left + 2 + x, 0);
    }
}

/* The route was already validated by via_drop_link(). The coordinates are
 * from the current pad, so a resize never reuses a stale wire. */
static void flash_via_drop(const struct topology_ink *ink,
        struct topology_link_id id, const struct topology_link *direct)
{
    const struct topology_pane *pane = ink->pane;
    if (direct == NULL || pane->width <= 0)
        return;
    for (size_t hop = 0; hop < pane->network_count && id.network != direct->network; hop++) {
        const struct topology_via_ref *ref;
        if (!via_hop_for(pane, id, &ref) || ref == NULL || ref->wire_count == 0)
            return;
        for (size_t i = 0; i < ref->wire_count; i++) {
            int cell = ref->wire[i];
            flash_cell(ink, cell / pane->width, cell % pane->width, 0);
        }
        id.network = ref->target;
        const struct topology_network *transit = network_box(pane, id.network);
        if (transit != NULL && transit->top >= 0)
            flash_graph_title(ink, transit, 0);
    }
}

/* Mark the endpoint and any logged port even when the configured route is
 * unavailable or ambiguous. */
static void paint_indirect(const struct topology_ink *ink,
        struct topology_link_id id, bool outbound, bool accepted, bool queued)
{
    const struct topology_pane *pane = ink->pane;
    if (id.network == NULL || id.network->ViaList.len == 0)
        return;
    const struct topology_network *box = network_box(pane, id.network);
    if (box == NULL || box->top < 0)
        return;
    chtype mark = port_marker(accepted, queued, outbound);
    if (pane->integrated) {
        flash_graph_title(ink, box, mark);
    } else {
        int len = MIN((int)strlen(id.network->network_name) + !id.network->active,
                box->right - box->left - 6);
        for (int i = 0; i < len; i++)
            flash_cell(ink, box->top, box->left + 4 + i, 0);
        flash_cell(ink, box->top, box->left + 2, mark);
    }

    if (!id.observed || id.iface == NULL)
        return;
    for (size_t i = 0; i < pane->routes.used; i++) {
        const struct topology_link *link = &pane->routes.links[i];
        if (link->iface == id.iface)
            flash_cell(ink, (int)link->to, firewall_port(&pane->firewall, link),
                    port_marker(accepted, queued, (link->side == 1) == outbound));
    }
}

static void paint_path(
        const struct topology_pane *pane, const struct topology_path *path)
{
    bool accepted = path->flash->kind == TOPOLOGY_ACCEPT;
    bool queued = path->flash->kind == TOPOLOGY_QUEUE;
    struct topology_ink ink = {.pane = pane,
            .color = accepted ? vccnf.color_bgd_green
                              : (queued ? vccnf.color_bgd_yellow
                                        : vccnf.color_bgd_red)};
    if (path->from != NULL)
        flash_rail(&ink, path->from);
    if (path->from_via)
        flash_via_drop(&ink, path->flash->from, path->from);
    if (path->from == NULL || path->from_via)
        paint_indirect(&ink, path->flash->from, false, accepted, queued);
    if (!queued && path->to != NULL && path->to != path->from)
        flash_rail(&ink, path->to);
    if (path->to_via)
        flash_via_drop(&ink, path->flash->to, path->to);
    if (path->to == NULL || path->to_via)
        paint_indirect(&ink, path->flash->to, true, accepted, queued);
    if (crosses_firewall(path, pane->integrated)) {
        flash_forward(&ink, path->from, path->to, accepted);
        if (!accepted)
            return;
    }
    const struct topology_link *port = path->to != NULL ? path->to : path->from;
    if (port != NULL) {
        bool right = (port->side == 1) == (path->to != NULL);
        flash_cell(&ink, (int)port->to, firewall_port(&pane->firewall, port),
                port_marker(accepted, queued, right));
    }
}

static void topology_paint_flashes(const struct topology_fullscreen *ctx)
{
    const struct topology_pane *pane = &ctx->pane;
    struct topology_path paths[MAX_FLASHES];
    size_t count = 0;
    for (size_t i = 0; i < MAX_FLASHES; i++) {
        const struct topology_flash *flash = &ctx->flashes[i];
        if (flash->until == 0)
            continue;
        struct topology_path *path = &paths[count++];
        *path = (struct topology_path){.flash = flash};
        path->from = resolve_flash_link(pane, flash->from, flash->kind, &path->from_via);
        path->to = resolve_flash_link(pane, flash->to, flash->kind, &path->to_via);
    }
    if (count == 0)
        return;
    qsort(paths, count, sizeof(paths[0]), compare_paths);
    for (size_t i = 0; i < count; i++) {
        bool blocked = false;
        for (size_t j = 0; j < i; j++) {
            if (paths[j].painted && paths_overlap(&paths[j], &paths[i], pane->integrated)) {
                blocked = true;
                break;
            }
        }
        /* Don't paint just half a lower-priority path: that could suggest
         * the packet left through a link highlighted by a different event. */
        if (!blocked) {
            paint_path(pane, &paths[i]);
            paths[i].painted = true;
        }
    }
}

static int topology_enter(struct ui_view *view, struct ui_app *app)
{
    struct topology_fullscreen *ctx = view->ctx;
    topology_log_start(&ctx->log, app->vctx->conf.trafficlog_location);
    return 0;
}

static int topology_tick(struct ui_view *view, struct ui_app *app)
{
    struct topology_fullscreen *ctx = view->ctx;
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0)
        return 0;
    uint64_t now =
            (uint64_t)time.tv_sec * 1000 + (uint64_t)time.tv_nsec / 1000000;
    for (size_t i = 0; i < MAX_FLASHES; i++) {
        if (ctx->flashes[i].until != 0 && now >= ctx->flashes[i].until) {
            ctx->flashes[i].until = 0;
            ui_app_mark_dirty(app);
        }
    }
    if (now >= ctx->next_poll) {
        ctx->next_poll = now + LOG_POLL_MS;
        bool available = ctx->log.fd >= 0;
        struct topology_poll poll = {.view = ctx, .now = now};
        topology_log_poll(&ctx->log, on_traffic, &poll);
        if (poll.changed || available != (ctx->log.fd >= 0))
            ui_app_mark_dirty(app);
    }
    return 0;
}

static void recent_clear(struct topology_recent *recent)
{
    if (recent->panel != NULL) {
        del_panel(recent->panel);
        recent->panel = NULL;
    }
    if (recent->window != NULL) {
        ui_delwin(recent->window);
        recent->window = NULL;
    }
    if (recent->row != NULL) {
        ui_delwin(recent->row);
        recent->row = NULL;
    }
}

static int recent_layout(struct topology_recent *recent, struct ui_rect area)
{
    recent_clear(recent);
    /* Two rows at 80x24, one extra per four additional terminal rows. */
    int rows = MIN(MAX_RECENT_ROWS, 2 + MAX(0, area.h - (UI_MIN_ROWS - 6)) / 4);
    int height = rows + 2;
    if (recent->hidden || area.h < height + 3 || area.w < UI_MIN_COLS)
        return 0;
    recent->window = create_newwin(height, area.w, area.y + area.h - height,
            area.x, NULL, vccnf.color_bgd);
    if (recent->window == NULL)
        return 0;
    recent->panel = new_panel(recent->window);
    /* Render each row in isolation so clipping can't affect the frame. */
    recent->row = newpad(1, area.w - 2);
    if (recent->panel == NULL || recent->row == NULL) {
        recent_clear(recent);
        return 0;
    }
    wbkgd(recent->row, vccnf.color_bgd);
    return height;
}

static void recent_draw(
        const struct topology_recent *recent, enum topology_mode mode)
{
    WINDOW *window = recent->window;
    if (window == NULL)
        return;
    int h, w;
    getmaxyx(window, h, w);
    werase(window);
    box(window, 0, 0);
    edge_title(
            window, 0, 0, w, gettext("Recent Traffic"), vccnf.color_bgd, false);

    const struct log_record *rows[MAX_RECENT_ROWS];
    int count = 0, limit = MIN(MAX_RECENT_ROWS, h - 2);
    for (size_t i = 0; i < recent->count && count < limit; i++) {
        size_t index =
                (recent->next + RECENT_CAPACITY - 1 - i) % RECENT_CAPACITY;
        const struct topology_recent_record *entry = &recent->records[index];
        if (mode_shows(mode, entry->kind))
            rows[count++] = &entry->record;
    }
    if (count == 0) {
        label_at(window, 1, 2, w - 4, gettext("No recent matching traffic."));
        return;
    }
    for (int i = 0; i < count; i++) {
        werase(recent->row);
        vc_draw_traffic_log_row(
                recent->row, rows[count - 1 - i], (size_t)(w - 2));
        copywin(recent->row, window, 0, 0, i + 1, 1, i + 1, w - 2, 0);
    }
}

static void topology_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area ATTR_UNUSED)
{
    struct topology_fullscreen *ctx = view->ctx;
    struct ui_rect diagram_area = app->shell.main_r;
    diagram_area.h -= recent_layout(&ctx->recent, diagram_area);
    topology_layout_pane(&ctx->pane, diagram_area);
    /* On ncurses 6.2, incremental updates after replacing these panels can
     * shift the status text left. Repaint on layout, not on each flash. */
    clearok(curscr, TRUE);
}

static void topology_draw(struct ui_view *view, struct ui_app *app)
{
    const struct topology_fullscreen *full = view->ctx;
    const struct topology_pane *ctx = &full->pane;
    recent_draw(&full->recent, full->mode);
    if (ctx->diagram == NULL) {
        ui_shell_set_status(app, "%s", gettext("Unable to draw topology."));
        return;
    }
    topology_paint(ctx);
    topology_paint_flashes(full);

    if (full->log.fd < 0) {
        ui_shell_set_status(app, "%s",
                gettext("4: IPv4   6: IPv6   Traffic log unavailable."));
    } else if (ctx->hosts_hidden) {
        ui_shell_set_status(app, "%s",
                gettext("4: IPv4   6: IPv6   Hosts/groups hidden; enlarge "
                        "terminal to show them."));
    } else {
        ui_shell_set_status(app,
                gettext("4: IPv4   6: IPv6   %s: host   %s: group   !: "
                        "inactive"),
                ctx->host_marker, ctx->group_marker);
    }
}

static bool topology_scroll(struct topology_pane *ctx, int ch)
{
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
        default:
            return false;
    }
    return true;
}

static int topology_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct topology_fullscreen *ctx = view->ctx;
    if (ch == 'a' || ch == 'A') {
        ctx->mode = ctx->mode == TOPOLOGY_MODE_ALL ? TOPOLOGY_MODE_DROPS
                                                   : ctx->mode + 1;
        for (size_t i = 0; i < MAX_FLASHES; i++) {
            if (!mode_shows(ctx->mode, ctx->flashes[i].kind))
                ctx->flashes[i].until = 0;
        }
    } else if (ch == 'l' || ch == 'L') {
        ctx->recent.hidden = !ctx->recent.hidden;
        ui_app_request_layout(app);
    } else if (!topology_scroll(&ctx->pane, ch) &&
               (ch == 'q' || ch == 'Q' || ch == 27 || ch == KEY_F(10))) {
        ui_app_pop(app);
        return 0;
    }
    return topology_tick(view, app);
}

static const struct ui_topbar *topology_topbar(struct ui_view *view)
{
    struct topology_fullscreen *ctx = view->ctx;
    const struct topology_pane *pane = &ctx->pane;
    switch (ctx->mode) {
        case TOPOLOGY_MODE_DROPS:
            ctx->cmds[1] = gettext("drops only");
            break;
        case TOPOLOGY_MODE_QUEUES:
            ctx->cmds[1] = gettext("drops + queues");
            break;
        case TOPOLOGY_MODE_ALL:
            ctx->cmds[1] = gettext("all actions");
            break;
    }
    ctx->topbar.n =
            pane->diagram != NULL && pane->height > pane->visible ? 5 : 3;
    return &ctx->topbar;
}

static WINDOW *topology_focus(struct ui_view *view)
{
    struct topology_fullscreen *ctx = view->ctx;
    return ctx->pane.window;
}

static void topology_destroy(struct ui_view *view)
{
    struct topology_fullscreen *ctx = view->ctx;
    topology_log_close(&ctx->log);
    recent_clear(&ctx->recent);
    topology_clear(&ctx->pane);
    /* Clear the old status cells when the main menu comes back. */
    clearok(curscr, TRUE);
    free(ctx);
}

static const struct ui_view_ops topology_ops = {
        .name = "topology",
        .enter = topology_enter,
        .layout = topology_layout,
        .draw = topology_draw,
        .key = topology_key,
        .tick = topology_tick,
        .topbar = topology_topbar,
        .focus_win = topology_focus,
        .destroy = topology_destroy,
};

static void topology_init_pane(struct topology_pane *ctx,
        const struct vrmr_zones *zones,
        const struct vrmr_interfaces *interfaces)
{
    ctx->zones = zones;
    ctx->interfaces = interfaces;
    ctx->scroll = -1;
    ctx->host_marker = "H";
    ctx->group_marker = "G";
#ifdef USE_WIDEC
    /* These badges occupy exactly the same columns as their ASCII forms. */
    if (utf8_mode && wcwidth(L'\u2022') == 1 && wcwidth(L'\u25c6') == 1) {
        ctx->host_marker = "\u2022";
        ctx->group_marker = "\u25c6";
    }
#endif
}

struct ui_view *topology_view_new(const struct vrmr_zones *zones,
        const struct vrmr_interfaces *interfaces)
{
    struct topology_fullscreen *ctx = calloc(1, sizeof(*ctx));
    vrmr_fatal_alloc("calloc", ctx);
    topology_init_pane(&ctx->pane, zones, interfaces);
    ctx->log.fd = -1;
    ctx->keys[0] = "F10";
    ctx->cmds[0] = gettext("back");
    ctx->keys[1] = "a";
    ctx->keys[2] = "l";
    ctx->cmds[2] = gettext("traffic");
    ctx->keys[3] = "Up/Down";
    ctx->cmds[3] = gettext("scroll");
    ctx->keys[4] = "PgUp/PgDn";
    ctx->cmds[4] = gettext("page");
    ctx->topbar = (struct ui_topbar){
            .title = gettext("Network Topology"),
            .keys = ctx->keys,
            .cmds = ctx->cmds,
    };
    return ui_view_new(&topology_ops, ctx, UI_LAYER_CONTENT);
}

static struct ui_rect topology_sidebar_rect(
        const struct ui_app *app, int list_right)
{
    struct ui_rect area = ui_rect_inset(app->shell.main_r, 1, 1);
    int pane_x = list_right + 1;
    area.w -= pane_x - area.x;
    area.x = pane_x;
    return area;
}

bool topology_sidebar_fits(const struct ui_app *app, int list_right)
{
    return topology_pane_fits(topology_sidebar_rect(app, list_right));
}

static bool topology_sidebar_visible(const struct topology_sidebar *side)
{
    return side->pane != NULL && side->pane->window != NULL;
}

void topology_sidebar_layout(struct topology_sidebar *side, struct ui_app *app,
        int list_right, const struct vrmr_zones *zones,
        const struct vrmr_interfaces *interfaces)
{
    if (side->hidden) {
        topology_sidebar_destroy(side);
        return;
    }
    if (!topology_sidebar_fits(app, list_right)) {
        if (side->pane != NULL)
            topology_clear(side->pane);
        side->focused = false;
        return;
    }
    if (side->pane == NULL) {
        side->pane = calloc(1, sizeof(*side->pane));
        vrmr_fatal_alloc("calloc", side->pane);
        topology_init_pane(side->pane, zones, interfaces);
        side->pane->sidebar = true;
    }
    topology_layout_pane(side->pane, topology_sidebar_rect(app, list_right));
    if (!topology_sidebar_visible(side)) {
        side->focused = false;
        ui_shell_set_status(app, "%s", gettext("Unable to draw topology."));
    }
}

static size_t interface_summary(const struct topology_pane *pane,
        WINDOW *win, int row, const struct vrmr_interface *iface)
{
    const char *direct = NULL, *inherited = NULL;
    size_t direct_count = 0, inherited_count = 0;
    if (iface == NULL || pane->via_count == 0)
        return 0;
    for (size_t i = 0; i < pane->network_count; i++) {
        const struct vrmr_zone *net = pane->networks[i].net;
        if (has_iface(&net->InterfaceList, iface)) {
            if (direct_count++ == 0)
                direct = net->name;
        } else if (has_iface(topology_ifaces(net), iface)) {
            if (inherited_count++ == 0)
                inherited = net->name;
        }
    }
    if (inherited == NULL)
        return 0;

    char line[VIA_LABEL_SIZE + VRMR_MAX_INTERFACE], suffix[32] = "";
    if (direct_count > 1)
        snprintf(suffix, sizeof(suffix), " +%zu", direct_count - 1);
    snprintf(line, sizeof(line), gettext("%s: direct %s%s"), iface->name,
            direct != NULL ? direct : gettext("none"), suffix);
    size_t rows = wrapped_label(win, row, 2, pane->width - 2, line, vccnf.color_bgd);
    suffix[0] = '\0';
    if (inherited_count > 1)
        snprintf(suffix, sizeof(suffix), " +%zu", inherited_count - 1);
    snprintf(line, sizeof(line), gettext("via %s%s"), inherited, suffix);
    return rows + wrapped_label(win, row + (int)rows, 2, pane->width - 2,
                          line, vccnf.color_bgd);
}

void topology_sidebar_draw(struct topology_sidebar *side, bool active,
        const struct vrmr_interface *iface)
{
    if (!topology_sidebar_visible(side))
        return;
    struct topology_pane *pane = side->pane;
    if (!active) {
        hide_panel(pane->panel);
        return;
    }
    if (panel_hidden(pane->panel))
        show_panel(pane->panel);

    int w = pane->width + 2, footer = getmaxy(pane->window) - 1;
    int height = footer - 1;
    size_t summary = interface_summary(pane, NULL, 0, iface);
    if (summary >= (size_t)height)
        summary = 0;
    if (summary != 0 || pane->visible != height) {
        for (int row = 1; row < footer; row++)
            mvwhline(pane->window, row, 1, ' ', pane->width);
    }
    pane->visible = height - (int)summary;
    if (pane->diagram != NULL)
        pane->scroll = MIN(pane->scroll, MAX(0, pane->height - pane->visible));
    edge_title(pane->window, 0, 0, w, gettext("Network Topology"),
            side->focused ? vccnf.color_bgd_rev : vccnf.color_bgd, false);
    mvwhline(pane->window, footer, 1, ACS_HLINE, w - 2);
    const char *hint = gettext("Tab: focus    4: IPv4    6: IPv6");
    if (side->focused)
        hint = gettext("Tab: list    Up/Down / PgUp/PgDn: scroll");
    else if (pane->hosts_hidden)
        hint = gettext(
                "Tab: focus    4: IPv4    6: IPv6    Hosts/groups hidden");
    edge_title(pane->window, footer, 0, w, hint, vccnf.color_bgd, false);
    if (pane->diagram != NULL)
        topology_paint(pane);
    else
        label_at(
                pane->window, 1, 2, w - 4, gettext("Unable to draw topology."));
    if (summary != 0)
        (void)interface_summary(pane, pane->window, footer - (int)summary, iface);
}

bool topology_sidebar_key(struct topology_sidebar *side, struct ui_app *app,
        int min_list_right, int ch)
{
    if (ch == 't' || ch == 'T') {
        if (!topology_sidebar_fits(app, min_list_right))
            return true;
        side->hidden = !side->hidden;
        side->focused = false;
        ui_shell_set_status(app, "%s", gettext("Ready."));
        ui_app_request_layout(app);
        return true;
    }
    if (!topology_sidebar_visible(side))
        return false;
    if (ch == '\t') {
        side->focused = !side->focused;
        return true;
    }
    if (!side->focused)
        return false;

    /* Keep Back and Help available, but don't edit the list from the pane. */
    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            return false;
        default:
            (void)topology_scroll(side->pane, ch);
            return true;
    }
}

WINDOW *topology_sidebar_focus(
        const struct topology_sidebar *side, WINDOW *list)
{
    return side->focused && topology_sidebar_visible(side) ? side->pane->window
                                                           : list;
}

void topology_sidebar_destroy(struct topology_sidebar *side)
{
    if (side->pane != NULL) {
        topology_clear(side->pane);
        free(side->pane);
        side->pane = NULL;
    }
    side->focused = false;
}
