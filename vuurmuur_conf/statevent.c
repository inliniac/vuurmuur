/***************************************************************************
 *   Copyright (C) 2006-2019 by Victor Julien                              *
 *   victor@inliniac.net                                                   *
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

struct stat_event_generic {
    int type;
    int filtered;
};

struct stat_event_log {
    int type;
    int filtered;

    char ser[VRMR_MAX_SERVICE];
    char src[VRMR_MAX_HOST_NET_ZONE];
    char dst[VRMR_MAX_HOST_NET_ZONE];

    char src_ip[46];
    char dst_ip[46];
    int protocol;
    int dst_port;
    int src_port;

    /* specifics for logging */

    char timedate_str[32];

    char action[16];
    char prefix[32];
    char details[128];
};

struct stat_event_conn {
    int type;
    int filtered;

    char ser[VRMR_MAX_SERVICE];
    char src[VRMR_MAX_HOST_NET_ZONE];
    char dst[VRMR_MAX_HOST_NET_ZONE];

    char src_ip[46];
    char dst_ip[46];
    char orig_dst_ip[46];
    int protocol;
    int dst_port;
    int orig_dst_port;
    int src_port;

    /* specifics for connections */

    /* counter */
    int cnt;

    /* connection status - 0 for unused */
    int connect_status;
    /* do we use connect_status */
    int direction_status;

    /* accounting data */
    char use_acc;
    uint64_t to_src_packets;
    uint64_t to_src_bytes;
    uint64_t to_dst_packets;
    uint64_t to_dst_bytes;
};

struct stat_event_ctx {
    int type;

    void *data;

    /* "object" functions */
    char *(*print2str)(struct stat_event_generic *, size_t);
    void (*remove)(void *data);

    char (*convert)(struct stat_event_ctx *);
    /* ptr to interactive menu function */
    void (*menu)(struct vrmr_ctx *, struct vrmr_config *,
            struct stat_event_ctx *, struct conntrack *,
            struct vrmr_conntrack_request *, struct vrmr_zones *,
            struct vrmr_blocklist *, struct vrmr_interfaces *,
            struct vrmr_services *, struct stat_event_generic *);
    // build menu func?

    /* GUI names and texts */
    const char *title_str;
    const char *options_str;
    const char *warn_no_data_str;

    /* GUI helpfiles */
    const char *help_overview; /* menu with connections/logs overview */
    const char *help_actions;  /* actions menu */

    /* data storage */
    struct vrmr_list list;
};

/*
    functions
*/

static struct stat_event_conn *ATTR_RETURNS_NONNULL statevent_init_conn(void)
{
    struct stat_event_conn *conn = malloc(sizeof(struct stat_event_conn));
    vrmr_fatal_alloc("malloc", conn);
    memset(conn, 0, sizeof(struct stat_event_conn));

    conn->type = STATEVENTTYPE_CONN;
    return (conn);
}

static struct stat_event_log *ATTR_RETURNS_NONNULL statevent_init_log(void)
{
    struct stat_event_log *log = malloc(sizeof(struct stat_event_log));
    vrmr_fatal_alloc("malloc", log);
    memset(log, 0, sizeof(struct stat_event_log));

    log->type = STATEVENTTYPE_LOG;
    return (log);
}

static char *statevent_print2str_log(struct stat_event_generic *evt, size_t len)
{
    struct stat_event_log *log = (struct stat_event_log *)evt;

    vrmr_fatal_if_null(evt);
    vrmr_fatal_if(evt->type != STATEVENTTYPE_LOG);

    char *str =
            vrmr_get_len_string(len, "%s %s %s %s -> %s %s", log->timedate_str,
                    log->action, log->ser, log->src, log->dst, log->details);
    return (str);
}

static char *statevent_print2str_conn(
        struct stat_event_generic *evt, size_t len)
{
    struct stat_event_conn *conn = (struct stat_event_conn *)evt;
    char src[64] = "", dst[64] = "";
    char *str = NULL;

    vrmr_fatal_if_null(evt);
    vrmr_fatal_if(evt->type != STATEVENTTYPE_CONN);

    /* non TCP and UDP */
    if (conn->src_port == 0 && conn->dst_port == 0) {
        snprintf(src, sizeof(src), "%s", conn->src_ip);
        snprintf(dst, sizeof(dst), "%s", conn->dst_ip);
        /* group on dst port */
    } else if (conn->cnt > 1) {
        snprintf(src, sizeof(src), "%s", conn->src_ip);
        snprintf(dst, sizeof(dst), "%s:%d", conn->dst_ip, conn->dst_port);
        /* single TCP or UDP */
    } else {
        snprintf(src, sizeof(src), "%s:%d", conn->src_ip, conn->src_port);
        snprintf(dst, sizeof(dst), "%s:%d", conn->dst_ip, conn->dst_port);
    }

    /* get the string */
    str = vrmr_get_len_string(len, "[%3u] %s  %s -> %s  %s -> %s (%u)",
            conn->cnt, conn->ser, conn->src, conn->dst, src, dst,
            conn->protocol);
    return (str);
}

/* convert struct vrmr_conntrack_entry to struct stat_event_conn */
static char statevent_convert_conn(struct stat_event_ctx *ctl)
{
    struct conntrack *ct = ctl->data;

    /* conn_array is NULL when no connections were loaded or loading failed.
     * Do not walk a partial list without the array the draw path would guard. */
    if (ct->conn_array == NULL && ct->conn_list.len > 0)
        return FALSE;

    unsigned int array_size = ct->conn_list.len;
    for (unsigned int x = 0; x < array_size; x++) {
        struct vrmr_conntrack_entry *cd_ptr = ct->conn_array[x];
        struct stat_event_conn *conn = statevent_init_conn();
        vrmr_fatal_if_null(conn);

        strlcpy(conn->ser, cd_ptr->sername, sizeof(conn->ser));
        strlcpy(conn->src, cd_ptr->fromname, sizeof(conn->src));
        strlcpy(conn->dst, cd_ptr->toname, sizeof(conn->dst));
        strlcpy(conn->src_ip, cd_ptr->src_ip, sizeof(conn->src_ip));
        strlcpy(conn->dst_ip, cd_ptr->dst_ip, sizeof(conn->dst_ip));
        strlcpy(conn->orig_dst_ip, cd_ptr->orig_dst_ip,
                sizeof(conn->orig_dst_ip));
        conn->protocol = cd_ptr->protocol;
        conn->src_port = cd_ptr->src_port;
        conn->dst_port = cd_ptr->dst_port;
        conn->orig_dst_port = cd_ptr->orig_dst_port
                ? cd_ptr->orig_dst_port
                : cd_ptr->dst_port;
        conn->cnt = cd_ptr->cnt;
        conn->connect_status = cd_ptr->connect_status;
        conn->direction_status = cd_ptr->direction_status;

        vrmr_fatal_if(vrmr_list_append(&ctl->list, conn) == NULL);
    }

    return (TRUE);
}

static char parse_log_srcdst(const char *str_in, int has_ports, char *ret_ip,
        size_t ip_size, char *ret_mac, size_t mac_size, int *ret_port)
{
    char str[256] = "";
    char *s = str;

    vrmr_debug(MEDIUM, "str_in '%s'", str_in);
    if (str_in == NULL || ret_ip == NULL || ip_size == 0)
        return FALSE;

    strlcpy(str, str_in, sizeof(str));
    while (*s == '(')
        s++;
    size_t slen = strlen(s);
    while (slen > 0 && (s[slen - 1] == ')' || s[slen - 1] == '\n'))
        s[--slen] = '\0';
    ret_ip[0] = '\0';
    if (ret_mac != NULL && mac_size > 0)
        ret_mac[0] = '\0';
    if (ret_port != NULL)
        *ret_port = 0;
    if (*s == '\0')
        return FALSE;

    if (has_ports) {
        char *mac = strrchr(s, ')');
        char *port = strrchr(s, ':');
        if (port != NULL && (mac == NULL || port > mac)) {
            *port = '\0';
            port++;
            if (ret_port != NULL)
                *ret_port = atoi(port);
        }
    }

    char *mac_start = strchr(s, '(');
    if (mac_start != NULL) {
        *mac_start = '\0';
        mac_start++;
        char *mac_end = strchr(mac_start, ')');
        if (mac_end == NULL)
            return FALSE;
        *mac_end = '\0';
        if (ret_mac != NULL && mac_size > 0)
            strlcpy(ret_mac, mac_start, mac_size);
    }
    strlcpy(ret_ip, s, ip_size);
    return TRUE;
}

/* convert struct LogRule to struct stat_event_log
 */
static char statevent_convert_log(struct stat_event_ctx *ctl)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_list *loglist = ctl->data;

    for (d_node = loglist->top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        struct log_record *log_record = d_node->data;

        struct stat_event_log *log = statevent_init_log();
        vrmr_fatal_if_null(log);

        strlcpy(log->ser, log_record->service, sizeof(log->ser));
        strlcpy(log->src, log_record->from, sizeof(log->src));
        strlcpy(log->dst, log_record->to, sizeof(log->dst));
        strlcpy(log->details, log_record->details, sizeof(log->details));
        strlcpy(log->action, log_record->action, sizeof(log->action));
        strlcpy(log->prefix, log_record->prefix, sizeof(log->prefix));

        snprintf(log->timedate_str, sizeof(log->timedate_str), "%s %s %s",
                log_record->month, log_record->date, log_record->time);

        log->filtered = log_record->filtered;

        /* normalize leading/trailing parentheses and split into tokens */
        char details_norm[sizeof(log->details)] = "";
        strlcpy(details_norm, log_record->details, sizeof(details_norm));
        char *dstart = details_norm;
        while (*dstart == '(')
            dstart++;
        size_t dlen = strlen(dstart);
        while (dlen > 0 && (dstart[dlen - 1] == ')' ||
                                   dstart[dlen - 1] == '\n'))
            dstart[--dlen] = '\0';

#define MAX_TOK 32
#define MAX_TOK_LEN 128
        char store[MAX_TOK][MAX_TOK_LEN];
        memset(&store, 0, sizeof(store));
        int ntok = 0;
        for (int x = 0, z = 0;; x++) {
            char c = dstart[x];
            if (c == ' ' || c == '\0') {
                if (z > 0) {
                    store[ntok][z] = '\0';
                    ntok++;
                    z = 0;
                    if (ntok >= MAX_TOK)
                        break;
                }
                if (c == '\0')
                    break;
            } else if (z < MAX_TOK_LEN - 1) {
                store[ntok][z++] = c;
            }
        }

        int idx = 0;
        while (idx < ntok) {
            if (strcmp(store[idx], "in:") == 0 ||
                    strcmp(store[idx], "out:") == 0) {
                idx++;
                if (idx < ntok)
                    idx++;
                continue;
            }
            const char *tok = store[idx];
            size_t toklen = strlen(tok);
            if (idx + 2 < ntok && toklen > 0 &&
                    (strchr(tok, '>') != NULL ||
                            (tok[toklen - 1] == 's' &&
                                    isdigit((unsigned char)tok[0])))) {
                idx++;
                continue;
            }
            break;
        }

        if (idx + 3 < ntok) {
            char *src = store[idx++];
            char *dst = NULL;

            if (strcmp(store[idx], "->") == 0)
                idx++;
            if (idx < ntok)
                dst = store[idx++];
            if (dst == NULL) {
                vrmr_fatal_if(vrmr_list_append(&ctl->list, log) == NULL);
                continue;
            }
            const char *ptok = store[idx];
            int proto = 0;
            if (strcmp(ptok, "TCP") == 0)
                proto = 6;
            else if (strcmp(ptok, "UDP") == 0)
                proto = 17;
            else if (strcmp(ptok, "ICMP") == 0)
                proto = 1;
            else if (strcmp(ptok, "ICMPv6") == 0)
                proto = 58;
            else if (strcmp(ptok, "GRE") == 0)
                proto = 47;
            else if (strcmp(ptok, "ESP") == 0)
                proto = 50;
            else if (strcmp(ptok, "AH") == 0)
                proto = 51;
            else if (strcmp(ptok, "PROTO") == 0 && idx + 1 < ntok)
                proto = atoi(store[idx + 1]);

            log->protocol = proto;
            int has_ports = (proto == 6 || proto == 17);
            char mac[18] = "";

            (void)parse_log_srcdst(
                    src, has_ports, log->src_ip, sizeof(log->src_ip), mac,
                    sizeof(mac), &log->src_port);
            (void)parse_log_srcdst(
                    dst, has_ports, log->dst_ip, sizeof(log->dst_ip), mac,
                    sizeof(mac), &log->dst_port);
        }

        vrmr_fatal_if(vrmr_list_append(&ctl->list, log) == NULL);
    }

    return (TRUE);
}

/* wrapper around ip and name killing */
static int kill_connections(struct vrmr_conntrack_request *connreq,
        struct conntrack *ct, struct stat_event_conn *conn)
{
    if (connreq->unknown_ip_as_net) {
        return (kill_connections_by_name(
                ct, conn->src, conn->dst, conn->ser, conn->connect_status));
    } else {
        return (kill_connections_by_ip(ct, conn->src_ip, conn->dst_ip,
                conn->ser, conn->connect_status));
    }
}

static void se_win_free(struct vrmr_gui_win *win)
{
    if (win == NULL)
        return;
    if (win->p != NULL) {
        (void)del_panel(win->p);
        win->p = NULL;
    }
    if (win->w != NULL) {
        (void)ui_delwin(win->w);
        win->w = NULL;
    }
    free(win);
}

static void se_menu_free(struct vrmr_gui_menu *menu)
{
    size_t i = 0;

    if (menu == NULL)
        return;
    if (menu->m != NULL) {
        (void)unpost_menu(menu->m);
        (void)free_menu(menu->m);
        menu->m = NULL;
    }
    if (menu->dw != NULL) {
        (void)ui_delwin(menu->dw);
        menu->dw = NULL;
    }
    if (menu->i != NULL) {
        for (i = 0; i < menu->nitems; i++) {
            if (menu->i[i] != NULL)
                (void)free_item(menu->i[i]);
        }
        free(menu->i);
        menu->i = NULL;
    }
    if (menu->use_namelist == TRUE)
        vrmr_list_cleanup(&menu->name);
    if (menu->use_desclist == TRUE)
        vrmr_list_cleanup(&menu->desc);
    free(menu);
}

static void se_widgets_cleanup(
        struct vrmr_gui_win **pwin, struct vrmr_gui_menu **pmenu)
{
    if (pmenu != NULL && *pmenu != NULL) {
        se_menu_free(*pmenu);
        *pmenu = NULL;
    }
    if (pwin != NULL && *pwin != NULL) {
        se_win_free(*pwin);
        *pwin = NULL;
    }
}

static void se_menu_capture(
        struct vrmr_gui_menu *menu, int *sel_index, bool *has_sel)
{
    if (menu == NULL || menu->m == NULL)
        return;
    ITEM *cur = current_item(menu->m);
    if (cur == NULL)
        return;
    int idx = item_index(cur);
    if (idx >= 0) {
        *sel_index = idx;
        *has_sel = true;
    }
}

static void se_menu_restore(
        struct vrmr_gui_menu *menu, int sel_index, bool has_sel)
{
    if (menu == NULL || menu->m == NULL || !has_sel || menu->i == NULL)
        return;
    if (sel_index < 0 || (unsigned int)sel_index >= menu->nitems)
        return;
    if (menu->i[sel_index] == NULL)
        return;
    if (!(item_opts(menu->i[sel_index]) & O_SELECTABLE))
        return;
    (void)set_current_item(menu->m, menu->i[sel_index]);
}

struct se_conn_menu_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_config *cnf;
    struct stat_event_ctx *ctl;
    struct conntrack *ct;
    struct vrmr_conntrack_request *connreq;
    struct vrmr_zones *zones;
    struct vrmr_blocklist *blocklist;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    struct stat_event_conn *con;

    struct vrmr_gui_win *win;
    struct vrmr_gui_menu *menu;
    int menu_items;
    int width;
    const char *title;
    int sel_index;
    bool has_sel;
    bool have_geometry;
    int last_maxy;
    int last_maxx;

    char ungroup_conns;
    struct conntrack *privct;
    struct vrmr_list_node *zone_tail_before;

    struct ui_topbar topbar;
    const char *key_choices[2];
    const char *cmd_choices[2];
};

static void se_conn_menu_cleanup(struct se_conn_menu_ctx *ctx)
{
    if (ctx == NULL)
        return;
    se_widgets_cleanup(&ctx->win, &ctx->menu);
    if (ctx->ungroup_conns == TRUE) {
        ctx->connreq->group_conns = TRUE;
        conn_ct_clear_connections(ctx->privct);
        conn_free_ct(&ctx->privct, NULL);
        /* remove only the temporary firewall/broadcast zones this private
         * conntrack appended; outer zones remain valid for its own hash */
        while (ctx->zones->list.bot != ctx->zone_tail_before &&
                ctx->zones->list.bot != NULL) {
            struct vrmr_list_node *n = ctx->zones->list.bot;
            struct vrmr_zone *z = n->data;
            if (vrmr_list_remove_node(&ctx->zones->list, n) < 0)
                break;
            vrmr_zone_free(z);
        }
        ctx->ungroup_conns = FALSE;
    }
}

static int se_conn_menu_enter(struct ui_view *view, struct ui_app *app)
{
    struct se_conn_menu_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("back");
    ctx->title = gettext("Manage Connection");
    ctx->topbar.title = ctx->title;
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 2;
    ctx->menu_items = 10;
    ctx->width = 70;

    /* if needed get our own private ungrouped ct */
    if (ctx->connreq->group_conns == TRUE) {
        ctx->ungroup_conns = TRUE; /* we are ungrouping the list */
        ctx->connreq->group_conns = FALSE;

        ctx->zone_tail_before = ctx->zones->list.bot;
        ctx->privct =
                conn_init_ct(ctx->zones, ctx->interfaces, ctx->services);
        vrmr_fatal_if_null(ctx->privct);

        conn_ct_get_connections(ctx->cnf, ctx->privct, ctx->connreq);
        ctx->ct = ctx->privct;
    }
    return 0;
}

static void se_conn_menu_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct se_conn_menu_ctx *ctx = view->ctx;
    struct stat_event_conn *con = ctx->con;
    char *str = NULL;
    int maxy = 0, maxx = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, maxy, maxx);
    if (ctx->have_geometry && ctx->last_maxy == maxy &&
            ctx->last_maxx == maxx && ctx->win != NULL && ctx->menu != NULL) {
        if (ctx->win->p != NULL)
            (void)top_panel(ctx->win->p);
        return;
    }

    se_menu_capture(ctx->menu, &ctx->sel_index, &ctx->has_sel);
    se_widgets_cleanup(&ctx->win, &ctx->menu);
    ctx->last_maxy = maxy;
    ctx->last_maxx = maxx;
    ctx->have_geometry = true;

    /* create the window and put it in the middle of the screen */
    ctx->win = vrmr_gui_win_new(
            ctx->menu_items + 2, ctx->width, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    vrmr_gui_win_set_title(ctx->win, ctx->title);

    ctx->menu = vrmr_gui_menu_new(ctx->menu_items, ctx->width - 2, 1, 1,
            ctx->menu_items, vccnf.color_win, vccnf.color_win_rev);
    vrmr_fatal_if_null(ctx->menu);
    vrmr_gui_menu_set_desc_free_func(ctx->menu, free);
    vrmr_gui_menu_setup_name_list(ctx->menu);
    vrmr_gui_menu_setup_desc_list(ctx->menu);

    /* setup menu items */
    if (con->cnt == 1)
        str = vrmr_get_string(gettext("Kill this connection"));
    else
        str = vrmr_get_string(gettext("Kill all %u connections with this "
                                      "service/source/destination"),
                con->cnt);
    vrmr_gui_menu_add_item(ctx->menu, "1", str);

    str = vrmr_get_string("--- %s ---", gettext("Kill options"));
    vrmr_gui_menu_add_sep_item(ctx->menu, str);
    str = vrmr_get_string(
            gettext("Kill all connections with source %s"), con->src_ip);
    vrmr_gui_menu_add_item(ctx->menu, "2", str);
    str = vrmr_get_string(
            gettext("Kill all connections with destination %s"), con->dst_ip);
    vrmr_gui_menu_add_item(ctx->menu, "3", str);
    str = vrmr_get_string(gettext("Kill all connections of %s"), con->src_ip);
    vrmr_gui_menu_add_item(ctx->menu, "4", str);
    str = vrmr_get_string(gettext("Kill all connections of %s"), con->dst_ip);
    vrmr_gui_menu_add_item(ctx->menu, "5", str);
    str = vrmr_get_string("--- %s ---", gettext("BlockList options"));
    vrmr_gui_menu_add_sep_item(ctx->menu, str);
    str = vrmr_get_string(gettext("Add source %s to BlockList"), con->src_ip);
    vrmr_gui_menu_add_item(ctx->menu, "6", str);
    str = vrmr_get_string(
            gettext("Add destination %s to BlockList"), con->dst_ip);
    vrmr_gui_menu_add_item(ctx->menu, "7", str);
    str = vrmr_get_string(
            gettext("Add both source and destination to BlockList"));
    vrmr_gui_menu_add_item(ctx->menu, "8", str);
    vrmr_gui_menu_connect_to_win(ctx->menu, ctx->win);
    vrmr_gui_menu_post(ctx->menu);
    se_menu_restore(ctx->menu, ctx->sel_index, ctx->has_sel);
}

static int se_conn_menu_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct se_conn_menu_ctx *ctx = view->ctx;
    struct stat_event_conn *con = ctx->con;

    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->result = 0;
            view->done = true;
            break;

        case 10: {
            if (ctx->menu == NULL || ctx->menu->m == NULL)
                break;
            ITEM *cur = current_item(ctx->menu->m);
            vrmr_fatal_if_null(cur);
            int act = atoi((char *)item_name(cur));
            switch (act) {
                case 1: /* kill */
                {
                    /* confirm, then kill via the conntrack API */
                    if (con->cnt == 1) {
                        if (confirm(gettext("Kill connection"),
                                    gettext("Are you sure?"),
                                    vccnf.color_win_note,
                                    vccnf.color_win_note_rev | A_BOLD,
                                    1) == 1) {
                            const char *dip = con->orig_dst_ip[0] != '\0'
                                    ? con->orig_dst_ip
                                    : con->dst_ip;
                            int dport = con->orig_dst_port
                                    ? con->orig_dst_port
                                    : con->dst_port;
                            kill_connection(con->src_ip, dip, con->protocol,
                                    con->src_port, dport);
                        }
                    } else {
                        vrmr_debug(NONE,
                                "cnt %d, src %s srcip %s dst %s dstip %s "
                                "ser %s",
                                con->cnt, con->src, con->src_ip, con->dst,
                                con->dst_ip, con->ser);

                        if (confirm(gettext("Kill connections"),
                                    gettext("Are you sure?"),
                                    vccnf.color_win_note,
                                    vccnf.color_win_note_rev | A_BOLD,
                                    1) == 1) {
                            kill_connections(ctx->connreq, ctx->ct, con);
                        }
                    }
                    break;
                }

                case 2: /* kill all src ip */
                    /* confirm, then kill via the conntrack API */
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(ctx->ct, con->src_ip, NULL, NULL,
                                VRMR_CONN_UNUSED);
                    }
                    break;

                case 3: /* kill all dst ip */
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(ctx->ct, NULL, con->dst_ip, NULL,
                                VRMR_CONN_UNUSED);
                    }
                    break;

                case 4:
                    /* confirm, then kill via the conntrack API */
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(
                                ctx->ct, NULL, con->src_ip, NULL,
                                VRMR_CONN_UNUSED);
                        kill_connections_by_ip(
                                ctx->ct, con->src_ip, NULL, NULL,
                                VRMR_CONN_UNUSED);
                    }
                    break;

                case 5:
                    /* confirm, then kill via the conntrack API */
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(
                                ctx->ct, NULL, con->dst_ip, NULL,
                                VRMR_CONN_UNUSED);
                        kill_connections_by_ip(
                                ctx->ct, con->dst_ip, NULL, NULL,
                                VRMR_CONN_UNUSED);
                    }
                    break;

                case 6:
                    if (confirm(gettext("Add to BlockList and Apply "
                                        "Changes"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        block_and_kill(ctx->vctx, ctx->ct, ctx->zones,
                                ctx->blocklist, ctx->interfaces, con->src_ip);
                    }
                    break;

                case 7:
                    if (confirm(gettext("Add to BlockList and Apply "
                                        "Changes"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        block_and_kill(ctx->vctx, ctx->ct, ctx->zones,
                                ctx->blocklist, ctx->interfaces, con->dst_ip);
                    }
                    break;

                case 8:
                    if (confirm(gettext("Add to BlockList and Apply "
                                        "Changes"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        block_and_kill(ctx->vctx, ctx->ct, ctx->zones,
                                ctx->blocklist, ctx->interfaces, con->src_ip);
                        block_and_kill(ctx->vctx, ctx->ct, ctx->zones,
                                ctx->blocklist, ctx->interfaces, con->dst_ip);
                    }
                    break;

                default:
                    break;
            }
            break;
        }
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(ctx->ctl->help_actions);
            break;

        default:
            if (ctx->menu != NULL)
                (void)vrmr_gui_menu_default_navigation(ctx->menu, ch);
            break;
    }
    (void)app;
    return 0;
}

static const struct ui_topbar *se_conn_menu_topbar(struct ui_view *view)
{
    struct se_conn_menu_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *se_conn_menu_focus_win(struct ui_view *view)
{
    struct se_conn_menu_ctx *ctx = view->ctx;

    return ctx->win != NULL ? ctx->win->w : NULL;
}

static void se_conn_menu_destroy(struct ui_view *view)
{
    struct se_conn_menu_ctx *ctx = view->ctx;

    se_conn_menu_cleanup(ctx);
}

static const struct ui_view_ops se_conn_menu_ops = {
    .name = "statevent-conn-menu",
    .enter = se_conn_menu_enter,
    .layout = se_conn_menu_layout,
    .key = se_conn_menu_key,
    .topbar = se_conn_menu_topbar,
    .focus_win = se_conn_menu_focus_win,
    .destroy = se_conn_menu_destroy,
};

/*  Display the menu that allows the user to act
    on a connection.

*/
static void statevent_interactivemenu_conn(struct vrmr_ctx *vctx,
        struct vrmr_config *cnf, struct stat_event_ctx *ctl,
        struct conntrack *ct, struct vrmr_conntrack_request *connreq,
        struct vrmr_zones *zones, struct vrmr_blocklist *blocklist,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services,
        struct stat_event_generic *gen_ptr)
{
    struct ui_app *app = ui_app_current();
    struct se_conn_menu_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return;
    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.cnf = cnf;
    ctx.ctl = ctl;
    ctx.ct = ct;
    ctx.connreq = connreq;
    ctx.zones = zones;
    ctx.blocklist = blocklist;
    ctx.interfaces = interfaces;
    ctx.services = services;
    ctx.con = (struct stat_event_conn *)gen_ptr;
    view = ui_view_new(&se_conn_menu_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    se_conn_menu_cleanup(&ctx);
}

struct se_log_menu_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_config *cnf;
    struct stat_event_ctx *ctl;
    struct vrmr_zones *zones;
    struct vrmr_blocklist *blocklist;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    struct stat_event_log *log;

    struct vrmr_gui_win *win;
    struct vrmr_gui_menu *menu;
    int action;
    int menu_items;
    int width;
    const char *title;
    int sel_index;
    bool has_sel;
    bool have_geometry;
    int last_maxy;
    int last_maxx;

    struct conntrack *ctr;
    struct vrmr_conntrack_request connreq;
    bool connreq_ready;
    bool busy_shown;

    struct ui_topbar topbar;
    const char *key_choices[2];
    const char *cmd_choices[2];
};

static void se_log_menu_cleanup(struct se_log_menu_ctx *ctx)
{
    if (ctx == NULL)
        return;
    se_widgets_cleanup(&ctx->win, &ctx->menu);
    if (ctx->connreq_ready) {
        vrmr_connreq_cleanup(&ctx->connreq);
        ctx->connreq_ready = false;
    }
    if (ctx->ctr != NULL) {
        conn_ct_clear_connections(ctx->ctr);
        conn_free_ct(&ctx->ctr, ctx->zones);
        ctx->ctr = NULL;
    }
    if (ctx->busy_shown) {
        ui_busy_hide(ui_app_current());
        ctx->busy_shown = false;
    }
}

static int se_log_menu_enter(struct ui_view *view, struct ui_app *app)
{
    struct se_log_menu_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("back");
    ctx->title = gettext("Manage Log");
    ctx->topbar.title = ctx->title;
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 2;
    ctx->width = 70;
    ctx->menu_items = 10;

    ui_busy_show(app);
    ctx->busy_shown = true;

    /* init filter */
    vrmr_connreq_setup(&ctx->connreq);
    ctx->connreq_ready = true;
    ctx->connreq.group_conns = TRUE;
    ctx->connreq.unknown_ip_as_net = TRUE;
    /* sorting, relevant for grouping */
    ctx->connreq.sort_in_out_fwd = FALSE;
    ctx->connreq.sort_conn_status = FALSE;
    /* drawing */
    ctx->connreq.draw_acc_data = TRUE;
    ctx->connreq.draw_details = TRUE;

    /* get the connections for killing them later if the user chooses to */
    ctx->ctr = conn_init_ct(ctx->zones, ctx->interfaces, ctx->services);
    conn_ct_get_connections(ctx->cnf, ctx->ctr, &ctx->connreq);

    ctx->action = vrmr_rules_actiontoi(ctx->log->action);
    if (ctx->action == VRMR_AT_DROP || ctx->action == VRMR_AT_REJECT)
        ctx->menu_items--;
    return 0;
}

static void se_log_menu_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct se_log_menu_ctx *ctx = view->ctx;
    struct stat_event_log *log = ctx->log;
    char *str = NULL;
    int maxy = 0, maxx = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, maxy, maxx);
    if (ctx->have_geometry && ctx->last_maxy == maxy &&
            ctx->last_maxx == maxx && ctx->win != NULL && ctx->menu != NULL) {
        if (ctx->win->p != NULL)
            (void)top_panel(ctx->win->p);
        return;
    }

    se_menu_capture(ctx->menu, &ctx->sel_index, &ctx->has_sel);
    se_widgets_cleanup(&ctx->win, &ctx->menu);
    ctx->last_maxy = maxy;
    ctx->last_maxx = maxx;
    ctx->have_geometry = true;

    /* create the window and put it in the middle of the screen */
    ctx->win = vrmr_gui_win_new(
            ctx->menu_items + 2, ctx->width, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    vrmr_gui_win_set_title(ctx->win, ctx->title);

    ctx->menu = vrmr_gui_menu_new(ctx->menu_items, ctx->width - 2, 1, 1,
            ctx->menu_items, vccnf.color_win, vccnf.color_win_rev);
    vrmr_fatal_if_null(ctx->menu);
    vrmr_gui_menu_set_desc_free_func(ctx->menu, free);
    vrmr_gui_menu_setup_name_list(ctx->menu);
    vrmr_gui_menu_setup_desc_list(ctx->menu);

    if (ctx->action != VRMR_AT_DROP && ctx->action != VRMR_AT_REJECT) {
        /* setup menu items */
        str = vrmr_get_string(gettext("Kill this connection"));
        vrmr_gui_menu_add_item(ctx->menu, "1", str);
    }
    str = vrmr_get_string("--- %s ---", gettext("Kill options"));
    vrmr_gui_menu_add_sep_item(ctx->menu, str);
    str = vrmr_get_string(
            gettext("Kill all connections with source %s"), log->src_ip);
    vrmr_gui_menu_add_item(ctx->menu, "2", str);
    str = vrmr_get_string(
            gettext("Kill all connections with destination %s"), log->dst_ip);
    vrmr_gui_menu_add_item(ctx->menu, "3", str);
    str = vrmr_get_string(gettext("Kill all connections of %s"), log->src_ip);
    vrmr_gui_menu_add_item(ctx->menu, "4", str);
    str = vrmr_get_string(gettext("Kill all connections of %s"), log->dst_ip);
    vrmr_gui_menu_add_item(ctx->menu, "5", str);
    str = vrmr_get_string("--- %s ---", gettext("BlockList options"));
    vrmr_gui_menu_add_sep_item(ctx->menu, str);
    str = vrmr_get_string(gettext("Add source %s to BlockList"), log->src_ip);
    vrmr_gui_menu_add_item(ctx->menu, "6", str);
    str = vrmr_get_string(
            gettext("Add destination %s to BlockList"), log->dst_ip);
    vrmr_gui_menu_add_item(ctx->menu, "7", str);
    str = vrmr_get_string(
            gettext("Add both source and destination to BlockList"));
    vrmr_gui_menu_add_item(ctx->menu, "8", str);
    vrmr_gui_menu_connect_to_win(ctx->menu, ctx->win);
    vrmr_gui_menu_post(ctx->menu);
    se_menu_restore(ctx->menu, ctx->sel_index, ctx->has_sel);
}

static void se_log_menu_draw(struct ui_view *view, struct ui_app *app)
{
    struct se_log_menu_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->busy_shown) {
        ui_busy_hide(ui_app_current());
        ctx->busy_shown = false;
    }
}

static int se_log_menu_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct se_log_menu_ctx *ctx = view->ctx;
    struct stat_event_log *log = ctx->log;

    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->result = 0;
            view->done = true;
            break;

        case 10: {
            if (ctx->menu == NULL || ctx->menu->m == NULL)
                break;
            ITEM *cur = current_item(ctx->menu->m);
            vrmr_fatal_if_null(cur);
            int act = atoi((char *)item_name(cur));
            switch (act) {
                case 1: /* kill */
                {
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        if (log->src_ip[0] != '\0' && log->dst_ip[0] != '\0' &&
                                log->protocol != 0) {
                            kill_connection(log->src_ip, log->dst_ip,
                                    log->protocol, log->src_port,
                                    log->dst_port);
                        } else {
                            kill_connections_by_ip(ctx->ctr, log->src_ip,
                                    log->dst_ip, log->ser, VRMR_CONN_UNUSED);
                        }
                    }
                    break;
                }

                case 2: /* kill all src ip */
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(ctx->ctr, log->src_ip, NULL,
                                NULL, VRMR_CONN_UNUSED);
                    }
                    break;

                case 3: /* kill all dst ip */
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(ctx->ctr, NULL, log->dst_ip,
                                NULL, VRMR_CONN_UNUSED);
                    }
                    break;

                case 4:
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(ctx->ctr, NULL, log->src_ip,
                                NULL, VRMR_CONN_UNUSED);
                        kill_connections_by_ip(ctx->ctr, log->src_ip, NULL,
                                NULL, VRMR_CONN_UNUSED);
                    }
                    break;

                case 5:
                    if (confirm(gettext("Kill connections"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        kill_connections_by_ip(ctx->ctr, NULL, log->dst_ip,
                                NULL, VRMR_CONN_UNUSED);
                        kill_connections_by_ip(ctx->ctr, log->dst_ip, NULL,
                                NULL, VRMR_CONN_UNUSED);
                    }
                    break;

                case 6:
                    if (confirm(gettext("Add to BlockList and Apply "
                                        "Changes"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        block_and_kill(ctx->vctx, ctx->ctr, ctx->zones,
                                ctx->blocklist, ctx->interfaces, log->src_ip);
                    }
                    break;

                case 7:
                    if (confirm(gettext("Add to BlockList and Apply "
                                        "Changes"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        block_and_kill(ctx->vctx, ctx->ctr, ctx->zones,
                                ctx->blocklist, ctx->interfaces, log->dst_ip);
                    }
                    break;

                case 8:
                    if (confirm(gettext("Add to BlockList and Apply "
                                        "Changes"),
                                gettext("Are you sure?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 1) == 1) {
                        block_and_kill(ctx->vctx, ctx->ctr, ctx->zones,
                                ctx->blocklist, ctx->interfaces, log->src_ip);
                        block_and_kill(ctx->vctx, ctx->ctr, ctx->zones,
                                ctx->blocklist, ctx->interfaces, log->dst_ip);
                    }
                    break;

                default:
                    break;
            }
            break;
        }
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(ctx->ctl->help_actions);
            break;

        default:
            if (ctx->menu != NULL)
                (void)vrmr_gui_menu_default_navigation(ctx->menu, ch);
            break;
    }
    (void)app;
    return 0;
}

static const struct ui_topbar *se_log_menu_topbar(struct ui_view *view)
{
    struct se_log_menu_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *se_log_menu_focus_win(struct ui_view *view)
{
    struct se_log_menu_ctx *ctx = view->ctx;

    return ctx->win != NULL ? ctx->win->w : NULL;
}

static void se_log_menu_destroy(struct ui_view *view)
{
    struct se_log_menu_ctx *ctx = view->ctx;

    se_log_menu_cleanup(ctx);
}

static const struct ui_view_ops se_log_menu_ops = {
    .name = "statevent-log-menu",
    .enter = se_log_menu_enter,
    .layout = se_log_menu_layout,
    .draw = se_log_menu_draw,
    .key = se_log_menu_key,
    .topbar = se_log_menu_topbar,
    .focus_win = se_log_menu_focus_win,
    .destroy = se_log_menu_destroy,
};

/*  Display the menu that allows the user to act
    on a connection.

*/
static void statevent_interactivemenu_log(struct vrmr_ctx *vctx,
        struct vrmr_config *cnf, struct stat_event_ctx *ctl,
        struct conntrack *ct ATTR_UNUSED,
        struct vrmr_conntrack_request *connreqnull ATTR_UNUSED,
        struct vrmr_zones *zones, struct vrmr_blocklist *blocklist,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services,
        struct stat_event_generic *gen_ptr)
{
    struct ui_app *app = ui_app_current();
    struct se_log_menu_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return;
    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.cnf = cnf;
    ctx.ctl = ctl;
    ctx.zones = zones;
    ctx.blocklist = blocklist;
    ctx.interfaces = interfaces;
    ctx.services = services;
    ctx.log = (struct stat_event_log *)gen_ptr;
    view = ui_view_new(&se_log_menu_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    se_log_menu_cleanup(&ctx);
}

static struct stat_event_ctx *ATTR_RETURNS_NONNULL statevent_init_ctl(int type)
{
    struct stat_event_ctx *ctl = malloc(sizeof(struct stat_event_ctx));
    vrmr_fatal_alloc("malloc", ctl);
    memset(ctl, 0, sizeof(struct stat_event_ctx));

    ctl->type = type;

    if (ctl->type == STATEVENTTYPE_CONN) {
        ctl->print2str = statevent_print2str_conn;
        ctl->remove = free;
        ctl->menu = statevent_interactivemenu_conn;
        ctl->convert = statevent_convert_conn;
        ctl->title_str = gettext("Manage Connections");
        ctl->options_str = gettext("connection actions");
        ctl->warn_no_data_str = gettext("No connections to act on.");
        ctl->help_overview = ":[VUURMUUR:CONNECTIONS:MANAGE]:";
        ctl->help_actions = ":[VUURMUUR:CONNECTIONS:ACTIONS]:";
    } else if (ctl->type == STATEVENTTYPE_LOG) {
        ctl->print2str = statevent_print2str_log;
        ctl->remove = free;
        ctl->menu = statevent_interactivemenu_log;
        ctl->convert = statevent_convert_log;
        ctl->title_str = gettext("Manage Logging");
        ctl->options_str = gettext("logging actions");
        ctl->warn_no_data_str = gettext("No logs to act on.");
        ctl->help_overview = ":[VUURMUUR:LOGVIEW:MANAGE]:";
        ctl->help_actions = ":[VUURMUUR:LOGVIEW:ACTIONS]:";
    }

    vrmr_list_setup(&ctl->list, ctl->remove);
    return (ctl);
}

static void statevent_free_ctl(struct stat_event_ctx **ctl)
{
    vrmr_list_cleanup(&(*ctl)->list);
    memset(*ctl, 0, sizeof(struct stat_event_ctx));
    free(*ctl);
    *ctl = NULL;
}

struct se_list_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_config *cnf;
    struct stat_event_ctx *ctl;
    struct conntrack *ct;
    struct vrmr_conntrack_request *connreq;
    struct vrmr_zones *zones;
    struct vrmr_blocklist *blocklist;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;

    struct vrmr_gui_win *win;
    struct vrmr_gui_menu *menu;
    int sel_index;
    bool has_sel;
    bool have_geometry;
    int last_maxy;
    int last_maxx;
    bool busy_shown;

    struct ui_topbar topbar;
    const char *key_choices[3];
    const char *cmd_choices[3];
};

static void se_list_cleanup(struct se_list_ctx *ctx)
{
    if (ctx == NULL)
        return;
    se_widgets_cleanup(&ctx->win, &ctx->menu);
}

static int se_list_enter(struct ui_view *view, struct ui_app *app)
{
    struct se_list_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "enter";
    ctx->key_choices[2] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = ctx->ctl->options_str;
    ctx->cmd_choices[2] = gettext("back");
    ctx->topbar.title = ctx->ctl->title_str;
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 3;
    ctx->busy_shown = true;
    return 0;
}

static void se_list_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct se_list_ctx *ctx = view->ctx;
    struct stat_event_ctx *ctl = ctx->ctl;
    struct vrmr_list_node *d_node = NULL;
    struct stat_event_generic *gen_ptr = NULL;
    unsigned int num = 1;
    int maxy = 0, maxx = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, maxy, maxx);
    if (ctx->have_geometry && ctx->last_maxy == maxy &&
            ctx->last_maxx == maxx && ctx->win != NULL && ctx->menu != NULL) {
        if (ctx->win->p != NULL)
            (void)top_panel(ctx->win->p);
        return;
    }

    se_menu_capture(ctx->menu, &ctx->sel_index, &ctx->has_sel);
    se_widgets_cleanup(&ctx->win, &ctx->menu);
    ctx->last_maxy = maxy;
    ctx->last_maxx = maxx;
    ctx->have_geometry = true;

    ctx->win = vrmr_gui_win_new(maxy - 6, maxx - 2, 3, 1, vccnf.color_win_rev);
    vrmr_fatal_if_null(ctx->win);
    vrmr_gui_win_set_title(ctx->win, ctl->title_str);

    ctx->menu = vrmr_gui_menu_new(maxy - 8, maxx - 4, 1, 1, ctl->list.len,
            vccnf.color_win_rev, vccnf.color_win);
    vrmr_fatal_if_null(ctx->menu);
    vrmr_gui_menu_set_name_free_func(ctx->menu, free);
    vrmr_gui_menu_set_desc_free_func(ctx->menu, free);
    vrmr_gui_menu_setup_name_list(ctx->menu);
    vrmr_gui_menu_setup_desc_list(ctx->menu);

    for (d_node = ctl->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        gen_ptr = d_node->data;

        vrmr_debug(MEDIUM, "gen_ptr->filtered %d", gen_ptr->filtered);

        if (gen_ptr->filtered == 0) {
            char *desc_str = NULL;
            char *name_str = NULL;
            char strtmp[512] = "";
            size_t name_len = 0, desc_len = 0;

            if (ctl->list.len <= 9)
                snprintf(strtmp, sizeof(strtmp), "%u", num);
            else if (ctl->list.len <= 99)
                snprintf(strtmp, sizeof(strtmp), "%2u", num);
            else if (ctl->list.len <= 999)
                snprintf(strtmp, sizeof(strtmp), "%3u", num);
            else if (ctl->list.len <= 9999)
                snprintf(strtmp, sizeof(strtmp), "%4u", num);
            else if (ctl->list.len <= 99999)
                snprintf(strtmp, sizeof(strtmp), "%5u", num);
            else if (ctl->list.len <= 999999)
                snprintf(strtmp, sizeof(strtmp), "%6u", num);
            else
                snprintf(strtmp, sizeof(strtmp), "%10u", num);

            name_len = strlen(strtmp) + 1;
            name_str = malloc(name_len);
            vrmr_fatal_alloc("malloc", name_str);
            strlcpy(name_str, strtmp, name_len);

            /* get the str that will form the desc */
            desc_len = ctx->win->width - 2 - name_len;
            desc_str = ctl->print2str(gen_ptr, desc_len);
            vrmr_fatal_if_null(desc_str);

            num++;

            /* add the item to the menu */
            vrmr_gui_menu_add_item(ctx->menu, name_str, desc_str);
        }
    }

    vrmr_gui_menu_connect_to_win(ctx->menu, ctx->win);
    vrmr_gui_menu_post(ctx->menu);
    se_menu_restore(ctx->menu, ctx->sel_index, ctx->has_sel);
}

static void se_list_draw(struct ui_view *view, struct ui_app *app)
{
    struct se_list_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->busy_shown) {
        ui_busy_hide(ui_app_current());
        ctx->busy_shown = false;
    }
}

static int se_list_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct se_list_ctx *ctx = view->ctx;
    struct stat_event_ctx *ctl = ctx->ctl;

    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->result = 0;
            view->done = true;
            break;

        case 10: {
            if (ctx->menu == NULL || ctx->menu->m == NULL)
                break;
            ITEM *cur = current_item(ctx->menu->m);
            vrmr_fatal_if_null(cur);
            int i = atoi((char *)item_name(cur));
            unsigned int u = 1;
            struct stat_event_generic *gen_ptr = NULL;
            struct vrmr_list_node *d_node = NULL;

            /* get the current event: handle
             * filtered events as well
             */
            for (d_node = ctl->list.top; d_node; d_node = d_node->next, u++) {
                vrmr_fatal_if_null(d_node->data);
                gen_ptr = d_node->data;

                if (!gen_ptr->filtered) {
                    if (u == (unsigned int)i)
                        break;
                } else {
                    u--;
                }

                gen_ptr = NULL;
            }
            if (gen_ptr != NULL) {
                /* call the interactive menu function */
                ctl->menu(ctx->vctx, ctx->cnf, ctl, ctx->ct, ctx->connreq,
                        ctx->zones, ctx->blocklist, ctx->interfaces,
                        ctx->services, gen_ptr);

                /* when done, restore the title and options */
                ui_app_mark_dirty(app);
            }
            break;
        }
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(ctl->help_overview);
            break;

        default:
            if (ctx->menu != NULL)
                (void)vrmr_gui_menu_default_navigation(ctx->menu, ch);
            break;
    }
    return 0;
}

static const struct ui_topbar *se_list_topbar(struct ui_view *view)
{
    struct se_list_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *se_list_focus_win(struct ui_view *view)
{
    struct se_list_ctx *ctx = view->ctx;

    return ctx->win != NULL ? ctx->win->w : NULL;
}

static void se_list_destroy(struct ui_view *view)
{
    struct se_list_ctx *ctx = view->ctx;

    se_list_cleanup(ctx);
}

static const struct ui_view_ops se_list_ops = {
    .name = "statevent-list",
    .enter = se_list_enter,
    .layout = se_list_layout,
    .draw = se_list_draw,
    .key = se_list_key,
    .topbar = se_list_topbar,
    .focus_win = se_list_focus_win,
    .destroy = se_list_destroy,
};

static int statevent_menu(struct vrmr_ctx *vctx, struct vrmr_config *cnf,
        struct stat_event_ctx *ctl, struct conntrack *ct,
        struct vrmr_conntrack_request *connreq, struct vrmr_zones *zones,
        struct vrmr_blocklist *blocklist, struct vrmr_interfaces *interfaces,
        struct vrmr_services *services)
{
    struct ui_app *app = ui_app_current();
    struct se_list_ctx ctx;
    struct ui_view *view = NULL;
    struct vrmr_list_node *d_node = NULL;
    bool has_visible = false;

    /* print a warning if we have no data */
    if (ctl->list.len == 0) {
        vrmr_warning(VR_WARN, "%s", ctl->warn_no_data_str);
        return (0);
    }
    for (d_node = ctl->list.top; d_node; d_node = d_node->next) {
        struct stat_event_generic *gen_ptr = d_node->data;
        if (gen_ptr != NULL && gen_ptr->filtered == 0) {
            has_visible = true;
            break;
        }
    }
    if (!has_visible) {
        vrmr_warning(VR_WARN, "%s", ctl->warn_no_data_str);
        return (0);
    }

    if (app == NULL || !app->initialized)
        return (0);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.cnf = cnf;
    ctx.ctl = ctl;
    ctx.ct = ct;
    ctx.connreq = connreq;
    ctx.zones = zones;
    ctx.blocklist = blocklist;
    ctx.interfaces = interfaces;
    ctx.services = services;
    view = ui_view_new(&se_list_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    se_list_cleanup(&ctx);
    return (0);
}

void statevent(struct vrmr_ctx *vctx, struct vrmr_config *cnf, int type,
        struct vrmr_list *list, struct conntrack *ct,
        struct vrmr_conntrack_request *connreq, struct vrmr_zones *zones,
        struct vrmr_blocklist *blocklist, struct vrmr_interfaces *interfaces,
        struct vrmr_services *services)
{

    ui_busy_show(ui_app_current());

    struct stat_event_ctx *ctl = statevent_init_ctl(type);
    vrmr_fatal_if_null(ctl);
    if (ctl->type == STATEVENTTYPE_CONN)
        ctl->data = ct;
    else if (ctl->type == STATEVENTTYPE_LOG)
        ctl->data = list;

    /* convert datatypes list to our own type */
    if (ctl->convert(ctl) == FALSE) {
        vrmr_error(-1, VR_ERR, "loading data failed.");
    }

    statevent_menu(vctx, cnf, ctl, ct, connreq, zones, blocklist, interfaces,
            services);

    statevent_free_ctl(&ctl);

    // hide if not already hidden
    ui_busy_hide(ui_app_current());
}
