/***************************************************************************
 *   Copyright (C) 2003-2021 by Victor Julien                              *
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
#include "../lib/conn_rate.h"

#define CONN_SERVICE_NAME_SIZE 32
#define CONN_ZONE_NAME_SIZE 46
/* Minimum terminal width for automatically showing the pps columns. */
#define CONN_PPS_MIN_WIDTH 100

enum conn_pps_mode {
    CONN_PPS_AUTO,
    CONN_PPS_ON,
    CONN_PPS_OFF,
};

struct conntrack conntrack;

struct conn_view_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_config *cnf;
    struct vrmr_zones *zones;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    struct vrmr_blocklist *blocklist;
    struct conntrack *ct;

    struct vrmr_conntrack_request connreq;
    bool connreq_ready;

    WINDOW *conn_win;
    PANEL *panel;
    int max_height;
    int max_width;
    int max_onscreen;

    int fromzone_width;
    int tozone_width;
    int service_width;

    bool paused;
    bool draw_pps;
    enum conn_pps_mode pps_mode;
    bool cursor_hidden;
    bool have_geometry;
    int update_interval;
    int slept_us;
    int retval;

    struct vrmr_conn_rate_table *rate_table;

    struct ui_topbar topbar;
    const char *key_choices[11];
    const char *cmd_choices[11];
};

/* taken from suricata:src/util-device.c
 * turn long string abcdefghi into "abc~ghi"
 * if output_size is even (so available space odd because of nul byte,
 * we prefer the start: "abcd~ghi"
 */
static void shorten_name(
        const char *input, char *output, size_t output_size)
{
    size_t str_len = 0;
    size_t half = 0;
    size_t lhalf = 0;
    size_t rhalf = 0;

    if (output == NULL || output_size == 0)
        return;
    if (output_size == 1 || input == NULL) {
        output[0] = '\0';
        return;
    }
    str_len = StrLen(input);
    half = (output_size - 1) / 2;
    lhalf = half; // left half
    rhalf = half; // right half

    /* If the output size is an even number */
    if (half * 2 == (output_size - 1)) {
        lhalf--;
    }
    if (lhalf > str_len)
        lhalf = str_len;
    if (rhalf > str_len)
        rhalf = str_len;

    /* Add the first half to the new string */
    snprintf(output, lhalf + 1, "%s", input);

    /* Add the amount of spaces wanted */
    size_t length = strlcat(output, "~", output_size);
    if (length >= output_size)
        return;

    snprintf(output + length, rhalf + 1, "%s", input + (str_len - rhalf));
}

/* wrapper for strlcpy, that truncates a string a little nicer */
static void copy_name(char *dst, const char *src, size_t size)
{
    size_t srclen = 0;

    if (dst == NULL || size == 0)
        return;
    if (size == 1 || src == NULL) {
        dst[0] = '\0';
        return;
    }
    srclen = StrLen(src);
    if (srclen < size) {
        (void)strlcpy(dst, src, size);
        /* pad with spaces */
        size_t left = size - srclen + 1;
        while (left) {
            (void)strlcat(dst, " ", size);
            left--;
        }
    } else {
        shorten_name(src, dst, size);
    }
}

static int get_space(WINDOW *w, int size)
{
    int _y, x;
    getyx(w, _y, x);
    (void)_y;
    const int left = size - x;
    return left;
}

static void format_total_bytes(uint64_t bytes, char *buf, size_t size)
{
    if (bytes == 0)
        (void)snprintf(buf, size, "  0 b");
    /* 1 byte - 999 bytes */
    else if (bytes < 1000)
        (void)snprintf(buf, size, "%3u b", (unsigned int)bytes);
    /* 1kb - 999kb */
    else if (bytes < 1000000)
        (void)snprintf(buf, size, "%3.0f k", (float)bytes / 1024);
    /* 1mb - 10mb */
    else if (bytes < 10000000)
        (void)snprintf(buf, size, "%1.1f M",
                (float)bytes / (1024 * 1024));
    /* 10mb - 1000mb */
    else if (bytes < 1000000000)
        (void)snprintf(buf, size, "%3.0f M",
                (float)bytes / (1024 * 1024));
    else if (bytes < 10000000000ULL)
        (void)snprintf(buf, size, "%1.1f G",
                (float)bytes / (1024 * 1024 * 1024));
    else if (bytes < 100000000000ULL)
        (void)snprintf(buf, size, "%3.0f G",
                (float)bytes / (1024 * 1024 * 1024));
    else
        (void)snprintf(buf, size, "%3.0f G",
                (float)bytes / (1024 * 1024 * 1024));
}

static void format_rate_bps(uint64_t value, char *buf, size_t size)
{
    vrmr_conn_rate_format_bps(value, buf, size);
}

static void format_rate_pps(uint64_t value, char *buf, size_t size)
{
    vrmr_conn_rate_format_pps(value, buf, size);
}

/**
 *  \param acct print accounting is enabled
 */
static int print_connection(struct conn_view_ctx *ctx, WINDOW *local_win,
        struct vrmr_conntrack_entry *cd_ptr,
        struct vrmr_conntrack_request *connreq, int max_onscreen, int cnt,
        const int screen_width, int acct)
{
    int start_print = 0;
    char printline[256] = "";
    const int printline_max = MIN((int)sizeof(printline), screen_width);
    int printline_width = printline_max;
    char servicename[CONN_SERVICE_NAME_SIZE] = "";
    char zonename[CONN_ZONE_NAME_SIZE] = "";
    char total_str[16] = "";
    char rate_str[16] = "";
    char pps_str[16] = "";
    const bool start_with_service = (connreq->group_conns == FALSE);
    const bool show_pps = ctx->draw_pps;

    if (printline_max < 1)
        return 1;

    /* determine the position where we are going to write */
    if (connreq->sort_conn_status) {
        if (cd_ptr->connect_status == VRMR_CONN_CONNECTING) {
            start_print = (max_onscreen / 4) * 2 + 1 + cnt;
        } else if (cd_ptr->connect_status == VRMR_CONN_DISCONNECTING) {
            start_print = (max_onscreen / 4) * 3 + 1 + cnt;
        } else {
            start_print = cnt + 3;
        }
    } else if (connreq->sort_in_out_fwd) {
        if (cd_ptr->direction_status == VRMR_CONN_IN) {
            start_print = (max_onscreen / 3) + 3 + 1 + cnt;
        } else if (cd_ptr->direction_status == VRMR_CONN_OUT) {
            start_print = (max_onscreen / 3) * 2 + 2 + 1 + cnt;
        } else {
            start_print = cnt + 3;
        }
    } else {
        start_print = cnt;
    }

    if (connreq->group_conns == TRUE) {
        /* display count */
        wattron(local_win, vccnf.color_bgd_yellow | A_BOLD);
        snprintf(printline, printline_width, "%4d: ", cd_ptr->cnt);
        mvwprintw(local_win, start_print, 0, "%s", printline);
        wattroff(local_win, vccnf.color_bgd_yellow | A_BOLD);

        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);
    }

    /* SERVICE name */
    wattron(local_win, vccnf.color_bgd_cyan | A_BOLD);
    copy_name(servicename, cd_ptr->sername,
            MIN((size_t)ctx->service_width, sizeof(servicename)));
    strlcpy(printline, servicename, printline_width);
    if (start_with_service) {
        mvwprintw(local_win, start_print, 0, "%s ", printline);
    } else {
        wprintw(local_win, "%s ", printline);
    }
    wattroff(local_win, vccnf.color_bgd_cyan | A_BOLD);

    /* FROM name */
    printline_width = get_space(local_win, printline_max);
    if (printline_width <= 0)
        return (1);
    if (strncmp(cd_ptr->fromname, "firewall", 8) == 0)
        wattron(local_win, vccnf.color_bgd_yellow | A_BOLD);
    else
        wattron(local_win, vccnf.color_bgd | A_BOLD);
    copy_name(zonename, cd_ptr->fromname,
            MIN((size_t)ctx->fromzone_width, sizeof(zonename)));
    strlcpy(printline, zonename, printline_width);
    wprintw(local_win, "%s ", printline);
    if (strncmp(cd_ptr->fromname, "firewall", 8) == 0)
        wattroff(local_win, vccnf.color_bgd_yellow | A_BOLD);
    else
        wattroff(local_win, vccnf.color_bgd | A_BOLD);

    /* ARROW */
    printline_width = get_space(local_win, printline_max);
    if (printline_width <= 0)
        return (1);
    snprintf(printline, printline_width, "->");
    wprintw(local_win, "%s ", printline);

    /* TO name */
    printline_width = get_space(local_win, printline_max);
    if (printline_width <= 0)
        return (1);
    if (strncmp(cd_ptr->toname, "firewall", 8) == 0)
        wattron(local_win, vccnf.color_bgd_yellow | A_BOLD);
    else
        wattron(local_win, vccnf.color_bgd | A_BOLD);
    copy_name(zonename, cd_ptr->toname,
            MIN((size_t)ctx->tozone_width, sizeof(zonename)));
    strlcpy(printline, zonename, printline_width);
    wprintw(local_win, "%s ", printline);
    if (strncmp(cd_ptr->toname, "firewall", 8) == 0)
        wattroff(local_win, vccnf.color_bgd_yellow | A_BOLD);
    else
        wattroff(local_win, vccnf.color_bgd | A_BOLD);

    printline_width = get_space(local_win, printline_max);
    if (printline_width <= 0)
        return (1);

    /* Connection status */
    if (!connreq->sort_conn_status) {
        if (cd_ptr->connect_status == VRMR_CONN_CONNECTING) {
            wattron(local_win, vccnf.color_bgd_green | A_BOLD);

            /* TRANSLATORS: max 4 chars: CONNECTING, like building a new
             * connection. */
            snprintf(printline, printline_width, "%-4s", gettext("CONN"));
            wprintw(local_win, "%s ", printline);

            wattroff(local_win, vccnf.color_bgd_green | A_BOLD);
        } else if (cd_ptr->connect_status == VRMR_CONN_CONNECTED) {
            wattron(local_win, vccnf.color_bgd_yellow | A_BOLD);

            /* TRANSLATORS: max 4 chars: ESTABLISHED, an existing connection. */
            snprintf(printline, printline_width, "%-4s", gettext("ESTA"));
            wprintw(local_win, "%s ", printline);

            wattroff(local_win, vccnf.color_bgd_yellow | A_BOLD);
        } else if (cd_ptr->connect_status == VRMR_CONN_DISCONNECTING) {
            wattron(local_win, vccnf.color_bgd_red | A_BOLD);

            /* TRANSLATORS: max 4 chars: DISCONNECTING, an existing connection
             * is shutting down. */
            snprintf(printline, printline_width, "%-4s", gettext("DISC"));
            wprintw(local_win, "%s ", printline);

            wattroff(local_win, vccnf.color_bgd_red | A_BOLD);
        } else {
            wprintw(local_win, "%-4s ", "-");
        }
    }

    printline_width = get_space(local_win, printline_max);
    if (printline_width <= 0)
        return (1);

    if (!connreq->sort_in_out_fwd) {
        if (cd_ptr->direction_status == VRMR_CONN_IN) {
            wattron(local_win, vccnf.color_bgd_cyan | A_BOLD);

            /* TRANSLATORS: max 3 chars: INCOMING, an incoming connection. */
            snprintf(printline, printline_width, "%-4s", gettext("IN"));
            wprintw(local_win, "%s", printline);
            wattroff(local_win, vccnf.color_bgd_cyan | A_BOLD);
        } else if (cd_ptr->direction_status == VRMR_CONN_OUT) {
            wattron(local_win, vccnf.color_bgd_cyan | A_BOLD);
            /* TRANSLATORS: max 3 chars: OUTGOING, an outgoing connection. */
            snprintf(printline, printline_width, "%-4s", gettext("OUT"));
            wprintw(local_win, "%s", printline);
            wattroff(local_win, vccnf.color_bgd_cyan | A_BOLD);
        } else if (cd_ptr->direction_status == VRMR_CONN_FW) {
            wattron(local_win, vccnf.color_bgd_yellow | A_BOLD);
            /* TRANSLATORS: max 3 chars: FORWARDING, an forwarding connection.
             */
            snprintf(printline, printline_width, "%-4s", gettext("FWD"));
            wprintw(local_win, "%s", printline);
            wattroff(local_win, vccnf.color_bgd_yellow | A_BOLD);
        }
    }

    printline_width = get_space(local_win, printline_max);
    if (printline_width <= 0)
        return (1);

    if (connreq->draw_acc_data == TRUE && acct == TRUE) {
        if (cd_ptr->use_acc == FALSE) {
            (void)strlcpy(total_str, "  n/a", sizeof(total_str));
            (void)strlcpy(rate_str, "n/a", sizeof(rate_str));
            if (show_pps)
                (void)strlcpy(pps_str, "n/a", sizeof(pps_str));
        } else {
            format_total_bytes(cd_ptr->to_src_bytes, total_str,
                    sizeof(total_str));
            format_rate_bps(cd_ptr->to_src_bytes_sec, rate_str,
                    sizeof(rate_str));
            if (show_pps)
                format_rate_pps(cd_ptr->to_src_packets_sec, pps_str,
                        sizeof(pps_str));
        }

        (void)snprintf(printline, printline_width, "<- ");
        wprintw(local_win, "%s", printline);
        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        (void)snprintf(printline, printline_width, "%-5s", total_str);
        wattron(local_win, vccnf.color_bgd_total |
                (cd_ptr->to_src_changed ? A_BOLD : 0));
        wprintw(local_win, "%s", printline);
        wattroff(local_win, vccnf.color_bgd_total | A_BOLD);
        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        (void)snprintf(printline, printline_width, " ");
        wprintw(local_win, "%s", printline);
        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        (void)snprintf(printline, printline_width, "%-8s", rate_str);
        wattron(local_win, vccnf.color_bgd_rate |
                (cd_ptr->to_src_changed ? A_BOLD : 0));
        wprintw(local_win, "%s", printline);
        wattroff(local_win, vccnf.color_bgd_rate | A_BOLD);
        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        if (show_pps)
            (void)snprintf(printline, printline_width, " %-8s ", pps_str);
        else
            (void)snprintf(printline, printline_width, " ");
        if (show_pps)
            wattron(local_win, vccnf.color_bgd_pps |
                    (cd_ptr->to_src_pps_changed ? A_BOLD : 0));
        wprintw(local_win, "%s", printline);
        if (show_pps)
            wattroff(local_win, vccnf.color_bgd_pps | A_BOLD);

        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        if (cd_ptr->use_acc == FALSE) {
            (void)strlcpy(total_str, "  n/a", sizeof(total_str));
            (void)strlcpy(rate_str, "n/a", sizeof(rate_str));
            if (show_pps)
                (void)strlcpy(pps_str, "n/a", sizeof(pps_str));
        } else {
            format_total_bytes(cd_ptr->to_dst_bytes, total_str,
                    sizeof(total_str));
            format_rate_bps(cd_ptr->to_dst_bytes_sec, rate_str,
                    sizeof(rate_str));
            if (show_pps)
                format_rate_pps(cd_ptr->to_dst_packets_sec, pps_str,
                        sizeof(pps_str));
        }

        (void)snprintf(printline, printline_width, "%5s", total_str);
        wattron(local_win, vccnf.color_bgd_total |
                (cd_ptr->to_dst_changed ? A_BOLD : 0));
        wprintw(local_win, "%s", printline);
        wattroff(local_win, vccnf.color_bgd_total | A_BOLD);
        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        (void)snprintf(printline, printline_width, " ");
        wprintw(local_win, "%s", printline);
        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        (void)snprintf(printline, printline_width, "%8s", rate_str);
        wattron(local_win, vccnf.color_bgd_rate |
                (cd_ptr->to_dst_changed ? A_BOLD : 0));
        wprintw(local_win, "%s", printline);
        wattroff(local_win, vccnf.color_bgd_rate | A_BOLD);
        if (show_pps) {
            printline_width = get_space(local_win, printline_max);
            if (printline_width <= 0)
                return (1);
            (void)snprintf(printline, printline_width, " %8s", pps_str);
            wattron(local_win, vccnf.color_bgd_pps |
                    (cd_ptr->to_dst_pps_changed ? A_BOLD : 0));
            wprintw(local_win, "%s", printline);
            wattroff(local_win, vccnf.color_bgd_pps | A_BOLD);
        }
        printline_width = get_space(local_win, printline_max);
        if (printline_width <= 0)
            return (1);

        (void)snprintf(printline, printline_width, " -> ");
        wprintw(local_win, "%s", printline);
    }

    printline_width = get_space(local_win, printline_max);
    if (printline_width < 10) {
        return (1);
    }

    if (connreq->draw_details == TRUE) {
        if (cd_ptr->src_port == 0 && cd_ptr->dst_port == 0) {
            snprintf(printline, printline_width, "%s -> %s PROTO %d",
                    cd_ptr->src_ip, cd_ptr->dst_ip, cd_ptr->protocol);
        } else if (cd_ptr->cnt > 1) {
            snprintf(printline, printline_width, "%s -> %s:%d %s",
                    cd_ptr->src_ip, cd_ptr->dst_ip, cd_ptr->dst_port,
                    cd_ptr->protocol == IPPROTO_TCP ? "TCP" : "UDP");
        } else {
            if (cd_ptr->protocol == IPPROTO_TCP) {
                snprintf(printline, printline_width,
                        "%s:%d -> %s:%d TCP state:%s %s%s", cd_ptr->src_ip,
                        cd_ptr->src_port, cd_ptr->dst_ip, cd_ptr->dst_port,
                        cd_ptr->state_string,
                        strlen(cd_ptr->helper) ? "helper:" : "",
                        cd_ptr->helper);
            } else if (cd_ptr->protocol == IPPROTO_UDP) {
                snprintf(printline, printline_width, "%s:%d -> %s:%d UDP",
                        cd_ptr->src_ip, cd_ptr->src_port, cd_ptr->dst_ip,
                        cd_ptr->dst_port);
            } else {
                snprintf(printline, printline_width, "%s:%d -> %s:%d (%d) ",
                        cd_ptr->src_ip, cd_ptr->src_port, cd_ptr->dst_ip,
                        cd_ptr->dst_port, cd_ptr->protocol);
            }
        }
        wprintw(local_win, "%s", printline);
    }
    return (1);
}

static int clamp_name_width(int want, int request, int max_size)
{
    int w = MIN(want, request);

    if (w > max_size)
        w = max_size;
    if (w < 2)
        w = 2;
    return w;
}

static void update_draw_size(struct conn_view_ctx *ctx, int width,
        int service_request, int from_request, int to_request,
        bool account_visible)
{
    /* max: cnt sp ser sp from sp arrow sp to sp stat sp dir
     *        5  1   15 1   46  1     2  1 46  1    5  1   4 = 129 */
#define FIXED 20
#define ACCOUNT_BYTES_WIDTH 36
#define ACCOUNT_PPS_WIDTH 54
    int fixed = FIXED;
    int left = 0;
    int serw = 0, fromw = 0, tow = 0;

    if (account_visible)
        fixed += ctx->draw_pps ? ACCOUNT_PPS_WIDTH : ACCOUNT_BYTES_WIDTH;
    left = width - fixed;
    if (left < 0)
        left = 0;
    serw = clamp_name_width(
            (int)(left * 0.3), service_request, CONN_SERVICE_NAME_SIZE);
    left -= serw;
    if (left < 0)
        left = 0;
    fromw = clamp_name_width(
            (int)(left * 0.4), from_request, CONN_ZONE_NAME_SIZE);
    left -= fromw;
    if (left < 0)
        left = 0;
    tow = clamp_name_width(left, to_request, CONN_ZONE_NAME_SIZE);

    ctx->service_width = serw;
    ctx->fromzone_width = fromw;
    ctx->tozone_width = tow;
}

void conn_free_ct(struct conntrack **ct, struct vrmr_zones *zones)
{
    /* zones may be NULL if we have multiple ct's */
    if (zones != NULL) {
        /*  remove the interfaces inserted as VRMR_TYPE_FIREWALL's into the
           zonelist this also removes zones added by
           vrmr_add_broadcasts_zonelist()
        */
        vrmr_fatal_if(vrmr_rem_iface_from_zonelist(&zones->list) < 0);
    }

    /* cleanup */
    vrmr_list_cleanup(&(*ct)->network_list);
    /* destroy hashtables */
    vrmr_hash_cleanup(&(*ct)->zone_hash);
    vrmr_hash_cleanup(&(*ct)->service_hash);
    free(*ct);
}

struct conntrack *ATTR_RETURNS_NONNULL conn_init_ct(struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services)
{
    struct conntrack *ct = calloc(1, sizeof(*ct));
    vrmr_fatal_alloc("calloc", ct);

    /*  insert the interfaces as VRMR_TYPE_FIREWALL's into the zonelist
        as 'firewall', so this appears in to the connections */
    vrmr_fatal_if(
            vrmr_ins_iface_into_zonelist(&interfaces->list, &zones->list) < 0);

    /*  do the same for broadcasts. These are removed by:
        vrmr_rem_iface_from_zonelist() (see below) */
    vrmr_fatal_if(vrmr_add_broadcasts_zonelist(zones) < 0);

    /* create hashtables */
    vrmr_fatal_if(vrmr_init_zonedata_hashtable(zones->list.len * 3,
                          &zones->list, vrmr_hash_ipaddress,
                          vrmr_compare_ipaddress, &ct->zone_hash) < 0);

    /*  the hashtable size may seem very big, but some services have
        really a lot items. e.g. 137->1024:65535 */
    vrmr_fatal_if(vrmr_init_services_hashtable(services->list.len * 500,
                          &services->list, vrmr_hash_port, vrmr_compare_ports,
                          &ct->service_hash) < 0);

    /*  initialize this list with destroy is null, because it only
        points to zonedatalist nodes */
    vrmr_list_setup(&ct->network_list, NULL);
    vrmr_zonelist_to_networklist(zones, &ct->network_list);

    /* initialize the prev size because it is used in get_connections */
    ct->prev_list_size = 500;
    return (ct);
}

static int conn_sort_by_cnt(const void *a, const void *b)
{
    /* we're sorting an array of pointers, so we need to deref
     * our input to get to the good stuff. */
    const struct vrmr_conntrack_entry *s0 =
            *(const struct vrmr_conntrack_entry **)a;
    const struct vrmr_conntrack_entry *s1 =
            *(const struct vrmr_conntrack_entry **)b;
    if (s1->cnt == s0->cnt)
        return 0;
    else
        return s0->cnt > s1->cnt ? -1 : 1;
}

int conn_ct_get_connections(struct vrmr_config *cnf, struct conntrack *ct,
        struct vrmr_conntrack_request *req)
{
    ct->conn_stats.fromname_max = ct->conn_stats.toname_max =
            ct->conn_stats.sername_max = 0;

    vrmr_list_setup(&ct->conn_list, NULL);

#ifdef IPV6_ENABLED
    req->ipv6 = 1;
#endif

    /* get the connections from the proc */
    if (vrmr_conn_get_connections(cnf, ct->prev_list_size, &ct->service_hash,
                &ct->zone_hash, &ct->conn_list, &ct->network_list, req,
                &ct->conn_stats) < 0) {
        vrmr_error(-1, VR_ERR, "%s", gettext("getting the connections failed."));
        /* do not leave a partial list for the caller to walk without an
         * allocated conn_array */
        vrmr_conn_list_cleanup(&ct->conn_list);
        return (-1);
    }

    if (ct->conn_list.len == 0)
        return (0);

    /* fill the array and sort it */

    vrmr_fatal_if(ct->conn_array);
    ct->conn_array =
            calloc(ct->conn_list.len, sizeof(struct vrmr_conntrack_entry *));
    vrmr_fatal_alloc("calloc", ct->conn_array);

    struct vrmr_list_node *d_node;
    unsigned int x = 0;
    for (d_node = ct->conn_list.top; d_node != NULL; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        ct->conn_array[x] = d_node->data;
        x++;
    }
    qsort(ct->conn_array, ct->conn_list.len,
            sizeof(struct vrmr_conntrack_entry *), conn_sort_by_cnt);

    return (0);
}

void conn_ct_clear_connections(struct conntrack *ct)
{
    /* store prev list size */
    ct->prev_list_size = ct->conn_list.len;
    vrmr_conn_list_cleanup(&ct->conn_list);
    free(ct->conn_array);
    ct->conn_array = NULL;
}

static void connections_cleanup_window(struct conn_view_ctx *ctx)
{
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->conn_win != NULL) {
        (void)ui_delwin(ctx->conn_win);
        ctx->conn_win = NULL;
    }
}

static void connections_cleanup(struct conn_view_ctx *ctx)
{
    if (ctx == NULL)
        return;
    connections_cleanup_window(ctx);
    if (ctx->connreq_ready) {
        ctx->connreq.rate_table = NULL;
        vrmr_connreq_cleanup(&ctx->connreq);
        ctx->connreq_ready = false;
    }
    if (ctx->rate_table != NULL) {
        vrmr_conn_rate_cleanup(ctx->rate_table);
        ctx->rate_table = NULL;
    }
    if (ctx->ct != NULL) {
        conn_free_ct(&ctx->ct, ctx->zones);
        ctx->ct = NULL;
    }
    if (ctx->cursor_hidden) {
        curs_set(1);
        ctx->cursor_hidden = false;
    }
}

static void connections_refresh(struct conn_view_ctx *ctx, bool sample_rates)
{
    struct conntrack *ct = ctx->ct;
    struct vrmr_conntrack_request *connreq = &ctx->connreq;
    int max_onscreen = ctx->max_onscreen;
    int max_width = ctx->max_width;
    int connecting = 0, connected = 0, disconnecting = 0, max_connecting = 0,
        max_connected = 0, max_disconnecting = 0, incoming = 0, forwarding = 0,
        outgoing = 0, max_incoming = 0, max_forwarding = 0, max_outgoing = 0;
    int printed = 0;
    int print_accounting = 0;

    vrmr_debug(LOW, "now update: slept_us '%d'.", ctx->slept_us);
    ctx->slept_us = 0;

    ctx->connreq.sample_rates = sample_rates ? TRUE : FALSE;
    /* TODO retval */
    conn_ct_get_connections(ctx->cnf, ct, connreq);

    if (ct->conn_stats.accounting == 1)
        print_accounting = 1;
    else
        print_accounting = 0;

    update_draw_size(ctx, max_width - 2, ct->conn_stats.sername_max + 1,
            ct->conn_stats.fromname_max + 1, ct->conn_stats.toname_max + 1,
            print_accounting == 1 && ctx->connreq.draw_acc_data == TRUE);

    /* determine how many lines we can draw for each section */
    if (connreq->sort_conn_status) {
        /* connected get half the screen, connecting and disconnecting
         * both 1/4 */
        max_connecting = (max_onscreen / 4) - 1;
        max_connected = (max_onscreen / 4) * 2 - 1 - 2;
        max_disconnecting = (max_onscreen / 4) - 1;

        connecting = 0;
        connected = 0;
        disconnecting = 0;
    } else if (connreq->sort_in_out_fwd) {
        /* three equal parts */
        max_incoming = (max_onscreen / 3) - 2;
        max_forwarding = (max_onscreen / 3);
        max_outgoing = (max_onscreen / 3) - 3;

        incoming = 0;
        forwarding = 0;
        outgoing = 0;
    }

    /* clear screen */
    werase(ctx->conn_win);

    /* dump connections to screen */
    if (ct->conn_array != NULL) {
        const unsigned int array_size = ct->conn_list.len;
        unsigned int idx = 0;

        for (printed = 0; printed < max_onscreen && idx < array_size; idx++) {
            struct vrmr_conntrack_entry *cd_ptr = ct->conn_array[idx];
            vrmr_fatal_if_null(cd_ptr);

            if (connreq->sort_conn_status) {
                if (cd_ptr->connect_status == VRMR_CONN_CONNECTING) {
                    if (connecting < max_connecting) {
                        if (print_connection(ctx, ctx->conn_win, cd_ptr,
                                    connreq, max_onscreen, connecting,
                                    max_width - 2, print_accounting) == 1) {
                            connecting++;
                            printed++;
                        }
                    }
                } else if (cd_ptr->connect_status == VRMR_CONN_DISCONNECTING) {
                    if (disconnecting < max_disconnecting) {
                        if (print_connection(ctx, ctx->conn_win, cd_ptr,
                                    connreq, max_onscreen, disconnecting,
                                    max_width - 2, print_accounting) == 1) {
                            disconnecting++;
                            printed++;
                        }
                    }
                } else {
                    if (connected < max_connected) {
                        if (print_connection(ctx, ctx->conn_win, cd_ptr,
                                    connreq, max_onscreen, connected,
                                    max_width - 2, print_accounting) == 1) {
                            connected++;
                            printed++;
                        }
                    }
                }

                /* check if it usefull to continue the loop */
                if (connecting == max_connecting &&
                        disconnecting == max_disconnecting &&
                        connected == max_connected) {
                    break;
                }
            } else if (connreq->sort_in_out_fwd) {
                if (cd_ptr->direction_status == VRMR_CONN_IN) {
                    if (incoming < max_incoming) {
                        if (print_connection(ctx, ctx->conn_win, cd_ptr,
                                    connreq, max_onscreen, incoming,
                                    max_width - 2, print_accounting) == 1) {
                            incoming++;
                            printed++;
                        }
                    }
                } else if (cd_ptr->direction_status == VRMR_CONN_OUT) {
                    if (outgoing < max_outgoing) {
                        if (print_connection(ctx, ctx->conn_win, cd_ptr,
                                    connreq, max_onscreen, outgoing,
                                    max_width - 2, print_accounting) == 1) {
                            outgoing++;
                            printed++;
                        }
                    }
                } else {
                    if (forwarding < max_forwarding) {
                        if (print_connection(ctx, ctx->conn_win, cd_ptr,
                                    connreq, max_onscreen, forwarding,
                                    max_width - 2, print_accounting) == 1) {
                            forwarding++;
                            printed++;
                        }
                    }
                }

                /* check if it usefull to continue the loop */
                if (incoming == max_incoming && outgoing == max_outgoing &&
                        forwarding == max_forwarding) {
                    break;
                }
            } else {
                if (print_connection(ctx, ctx->conn_win, cd_ptr, connreq,
                            max_onscreen, printed, max_width - 2,
                            print_accounting) == 1) {
                    printed++;
                }

                /* check if it usefull to continue the loop */
                if (printed == max_onscreen)
                    break;
            }
        }
    }

    /* print the seperators */
    if (connreq->sort_conn_status) {
        int rval_x = (max_width <= 80) ? max_width - 6 : 78;
        int rlabel_x = (max_width <= 80) ? rval_x - 12 : 64;
        int rin_x = (max_width <= 80) ? rlabel_x - 5 : 58;

        wattron(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);
        mvwprintw(ctx->conn_win, 0, 4, "%s:", gettext("Connections"));
        mvwprintw(ctx->conn_win, 0, 20, "%s:", gettext("Total"));
        mvwprintw(ctx->conn_win, 0, 40, "%s:", gettext("Incoming"));
        mvwprintw(ctx->conn_win, 0, rlabel_x, "%s:", gettext("Forwarding"));
        mvwprintw(ctx->conn_win, 1, 40, "%s:", gettext("Outgoing"));

        mvwprintw(ctx->conn_win, 0, 34, "%4d", ct->conn_stats.conn_total);
        mvwprintw(ctx->conn_win, 0, rin_x, "%4d", ct->conn_stats.conn_in);
        mvwprintw(ctx->conn_win, 0, rval_x, "%4d", ct->conn_stats.conn_fw);
        mvwprintw(ctx->conn_win, 1, rin_x, "%4d", ct->conn_stats.conn_out);

        wattroff(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);

        //
        mvwhline(ctx->conn_win, 2, 0, ACS_HLINE, max_width - 2);
        wattron(ctx->conn_win, vccnf.color_bgd_yellow | A_BOLD);
        mvwprintw(ctx->conn_win, 2, 3, " %s ",
                gettext("Established Connections"));
        mvwprintw(ctx->conn_win, 2, max_width - 11, " (%d) ",
                ct->conn_stats.stat_estab);
        wattroff(ctx->conn_win, vccnf.color_bgd_yellow | A_BOLD);

        // print at the half of the screen
        mvwhline(ctx->conn_win, (max_onscreen / 4) * 2, 0, ACS_HLINE,
                max_width - 2);
        wattron(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);
        mvwprintw(ctx->conn_win, (max_onscreen / 4) * 2, 3, " %s ",
                gettext("Connections Initializing"));
        mvwprintw(ctx->conn_win, (max_onscreen / 4) * 2, max_width - 11,
                " (%d) ", ct->conn_stats.stat_connect);
        wattroff(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);

        mvwhline(ctx->conn_win, (max_onscreen / 4) * 3, 0, ACS_HLINE,
                max_width - 2);
        wattron(ctx->conn_win, vccnf.color_bgd_red | A_BOLD);
        mvwprintw(ctx->conn_win, (max_onscreen / 4) * 3, 3, " %s ",
                gettext("Connections Closing"));
        mvwprintw(ctx->conn_win, (max_onscreen / 4) * 3, max_width - 11,
                " (%d) ", ct->conn_stats.stat_closing);
        wattroff(ctx->conn_win, vccnf.color_bgd_red | A_BOLD);

        // move the cursor a bit out of sight
        mvwprintw(ctx->conn_win, max_onscreen - 1, max_width - 3, " ");
    }

    if (connreq->sort_in_out_fwd) {
        int rval_x = (max_width <= 80) ? max_width - 6 : 78;
        int rlabel_x = (max_width <= 80) ? rval_x - 12 : 64;
        int rin_x = (max_width <= 80) ? rlabel_x - 5 : 58;

        wattron(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);
        mvwprintw(ctx->conn_win, 0, 4, "%s:", gettext("Connections"));
        mvwprintw(ctx->conn_win, 0, 20, "%s:", gettext("Total"));
        mvwprintw(ctx->conn_win, 0, 40, "%s:", gettext("Connecting"));
        mvwprintw(ctx->conn_win, 0, rlabel_x, "%s:", gettext("Established"));
        mvwprintw(ctx->conn_win, 1, 40, "%s:", gettext("Disconnecting"));

        mvwprintw(ctx->conn_win, 0, 34, "%4d", ct->conn_stats.conn_total);
        mvwprintw(
                ctx->conn_win, 0, rin_x, "%4d", ct->conn_stats.stat_connect);
        mvwprintw(ctx->conn_win, 0, rval_x, "%4d", ct->conn_stats.stat_estab);
        mvwprintw(
                ctx->conn_win, 1, rin_x, "%4d", ct->conn_stats.stat_closing);
        wattroff(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);

        /* */
        mvwhline(ctx->conn_win, 2, 0, ACS_HLINE, max_width - 2);
        wattron(ctx->conn_win, vccnf.color_bgd_yellow | A_BOLD);
        mvwprintw(
                ctx->conn_win, 2, 3, " %s ", gettext("Forwarded Connections"));
        mvwprintw(
                ctx->conn_win, 2, max_width - 11, " (%d) ", ct->conn_stats.conn_fw);
        wattroff(ctx->conn_win, vccnf.color_bgd_yellow | A_BOLD);

        /* print at the one third of the screen */
        mvwhline(
                ctx->conn_win, (max_onscreen / 3) + 3, 0, ACS_HLINE, max_width - 2);
        wattron(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);
        mvwprintw(ctx->conn_win, (max_onscreen / 3) + 3, 3, " %s ",
                gettext("Incoming Connections"));
        mvwprintw(ctx->conn_win, (max_onscreen / 3) + 3, max_width - 11,
                " (%d) ", ct->conn_stats.conn_in);
        wattroff(ctx->conn_win, vccnf.color_bgd_green | A_BOLD);

        mvwhline(ctx->conn_win, (max_onscreen / 3) * 2 + 2, 0, ACS_HLINE,
                max_width - 2);
        wattron(ctx->conn_win, vccnf.color_bgd_red | A_BOLD);
        mvwprintw(ctx->conn_win, (max_onscreen / 3) * 2 + 2, 3, " %s ",
                gettext("Outgoing Connections"));
        mvwprintw(ctx->conn_win, (max_onscreen / 3) * 2 + 2, max_width - 11,
                " (%d) ", ct->conn_stats.conn_out);
        wattroff(ctx->conn_win, vccnf.color_bgd_red | A_BOLD);

        /* move the cursor a bit out of sight */
        mvwprintw(ctx->conn_win, max_onscreen - 1, max_width - 3, " ");
    }

    conn_ct_clear_connections(ct);
}

static int connections_enter(struct ui_view *view, struct ui_app *app)
{
    struct conn_view_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "m";
    ctx->key_choices[2] = "i";
    ctx->key_choices[3] = "c";
    ctx->key_choices[4] = "g";
    ctx->key_choices[5] = "u";
    ctx->key_choices[6] = "f";
    ctx->key_choices[7] = "a";
    ctx->key_choices[8] = "d";
    ctx->key_choices[9] = "r";
    ctx->key_choices[10] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("manage");
    ctx->cmd_choices[2] = gettext("in/out/fw");
    ctx->cmd_choices[3] = gettext("connect");
    ctx->cmd_choices[4] = gettext("grp");
    ctx->cmd_choices[5] = gettext("unknown ip");
    ctx->cmd_choices[6] = gettext("filter");
    ctx->cmd_choices[7] = gettext("account");
    ctx->cmd_choices[8] = gettext("details");
    ctx->cmd_choices[9] = gettext("pps");
    ctx->cmd_choices[10] = gettext("back");
    ctx->topbar.title = gettext("Connections");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 11;
    ctx->update_interval = 1000000;
    ctx->slept_us = 0;
    ctx->paused = false;
    ctx->draw_pps = false;
    ctx->pps_mode = CONN_PPS_AUTO;
    ctx->retval = 0;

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
    ctx->rate_table = vrmr_conn_rate_setup();
    vrmr_fatal_if_null(ctx->rate_table);
    ctx->connreq.rate_table = ctx->rate_table;
    ctx->connreq.sample_rates = FALSE;

    /* dont display the cursor */
    curs_set(0);
    ctx->cursor_hidden = true;

    ctx->ct = conn_init_ct(ctx->zones, ctx->interfaces, ctx->services);
    vrmr_fatal_if_null(ctx->ct);
    return 0;
}

static void connections_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct conn_view_ctx *ctx = view->ctx;
    int max_height = 0, max_width = 0, max_onscreen = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, max_height, max_width);
    max_onscreen = max_height - 8;
    if (ctx->pps_mode == CONN_PPS_AUTO)
        ctx->draw_pps = max_width >= CONN_PPS_MIN_WIDTH;

    if (ctx->have_geometry && ctx->max_height == max_height &&
            ctx->max_width == max_width)
        return;

    bool first_layout = !ctx->have_geometry;
    connections_cleanup_window(ctx);
    ctx->max_height = max_height;
    ctx->max_width = max_width;
    ctx->max_onscreen = max_onscreen;
    ctx->have_geometry = true;

    ctx->conn_win = newwin(max_height - 8, max_width - 2, 4, 1);
    if (ctx->conn_win == NULL) {
        ctx->retval = -1;
        view->result = -1;
        view->done = true;
        return;
    }
    wbkgd(ctx->conn_win, vccnf.color_bgd);
    keypad(ctx->conn_win, TRUE);
    ctx->panel = new_panel(ctx->conn_win);
    if (ctx->panel == NULL) {
        ctx->retval = -1;
        view->result = -1;
        view->done = true;
        return;
    }

    connections_refresh(ctx, first_layout);
}

static int connections_tick(struct ui_view *view, struct ui_app *app)
{
    struct conn_view_ctx *ctx = view->ctx;

    if (ctx->paused)
        return 0;
    if (ctx->slept_us < ctx->update_interval)
        ctx->slept_us += 100000;
    if (ctx->slept_us >= ctx->update_interval) {
        ctx->slept_us = 0;
        connections_refresh(ctx, true);
        ui_app_mark_dirty(app);
    }
    return 0;
}

static int connections_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct conn_view_ctx *ctx = view->ctx;
    bool no_sleep = false;
    bool sample_rates = false;

    switch (ch) {
        /* QUIT */
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->result = ctx->retval;
            view->done = true;
            no_sleep = true;
            break;

        case 'u':
            if (ctx->connreq.unknown_ip_as_net == TRUE) {
                ctx->connreq.unknown_ip_as_net = FALSE;
            } else {
                ctx->connreq.unknown_ip_as_net = TRUE;
            }
            no_sleep = true;
            break;

        case 'g':
            if (ctx->connreq.group_conns == TRUE) {
                ctx->connreq.group_conns = FALSE;
            } else {
                ctx->connreq.group_conns = TRUE;
            }
            no_sleep = true;
            break;

        case 'c':
            if (ctx->connreq.sort_conn_status == TRUE) {
                ctx->connreq.sort_conn_status = FALSE;
            } else {
                ctx->connreq.sort_conn_status = TRUE;
                ctx->connreq.sort_in_out_fwd = FALSE;
            }
            no_sleep = true;
            break;

        case 'i':
            if (ctx->connreq.sort_in_out_fwd == TRUE) {
                ctx->connreq.sort_in_out_fwd = FALSE;
            } else {
                ctx->connreq.sort_in_out_fwd = TRUE;
                ctx->connreq.sort_conn_status = FALSE;
            }
            no_sleep = true;
            break;

        case 'a':
            if (ctx->connreq.draw_acc_data == TRUE) {
                ctx->connreq.draw_acc_data = FALSE;
            } else {
                ctx->connreq.draw_acc_data = TRUE;
            }
            no_sleep = true;
            break;

        case 'd':
            if (ctx->connreq.draw_details == TRUE) {
                ctx->connreq.draw_details = FALSE;
            } else {
                ctx->connreq.draw_details = TRUE;
            }
            no_sleep = true;
            break;

        case 'r':
        case 'R':
            ctx->draw_pps = !ctx->draw_pps;
            ctx->pps_mode = ctx->draw_pps ? CONN_PPS_ON : CONN_PPS_OFF;
            no_sleep = true;
            break;

        // PAUSE
        case 'p':
        case 32: // space
            if (ctx->paused) {
                ui_status_print("%s", "");
                ctx->paused = false;
                vrmr_conn_rate_reset(ctx->rate_table);
                sample_rates = true;
            } else {
                ctx->paused = true;
                ui_status_print(
                        "*** PAUSED *** (press 'p' to continue)");
            }
            no_sleep = true;
            break;

        case 'f':
        case 'F':
        case 10:
            if (ch != 10) {
                filter_input_box(&ctx->connreq.filter);
            } else {
                vrmr_filter_cleanup(&ctx->connreq.filter);
            }

            if (ctx->connreq.filter.reg_active == TRUE) {
                ui_status_print(
                        gettext("Active filter: '%s' (press 'enter' to "
                                "clear)."),
                        ctx->connreq.filter.str);
                ctx->connreq.use_filter = TRUE;
            } else if (ctx->connreq.use_filter == TRUE &&
                       ctx->connreq.filter.reg_active == FALSE) {
                ui_status_print(gettext("Filter removed."));
                ctx->connreq.use_filter = FALSE;
            }
            break;

        /* manage / kill */
        case 'm':
        case 'M':
        case 'k': {
            char saved_sample_rates = ctx->connreq.sample_rates;

            ctx->connreq.sample_rates = FALSE;
            if (conn_ct_get_connections(ctx->cnf, ctx->ct,
                        &ctx->connreq) == 0) {
                statevent(ctx->vctx, ctx->cnf, STATEVENTTYPE_CONN,
                        &ctx->ct->conn_list, ctx->ct, &ctx->connreq,
                        ctx->zones, ctx->blocklist, ctx->interfaces,
                        ctx->services);
            }
            ctx->connreq.sample_rates = saved_sample_rates;
            conn_ct_clear_connections(ctx->ct);
            ui_app_mark_dirty(app);
            break;
        }

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:CONNECTIONS]:");
            break;

        default:
            break;
    }

    if (view->done)
        return 0;

    if (no_sleep) {
        ctx->slept_us = ctx->update_interval;
        if (!ctx->paused) {
            connections_refresh(ctx, sample_rates);
            ui_app_mark_dirty(app);
        }
    }
    return 0;
}

static const struct ui_topbar *connections_topbar(struct ui_view *view)
{
    struct conn_view_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *connections_focus_win(struct ui_view *view)
{
    struct conn_view_ctx *ctx = view->ctx;

    return ctx->conn_win;
}

static void connections_destroy(struct ui_view *view)
{
    struct conn_view_ctx *ctx = view->ctx;

    connections_cleanup(ctx);
}

static const struct ui_view_ops connections_ops = {
    .name = "connections-section",
    .enter = connections_enter,
    .layout = connections_layout,
    .key = connections_key,
    .tick = connections_tick,
    .topbar = connections_topbar,
    .focus_win = connections_focus_win,
    .destroy = connections_destroy,
};

int connections_section(struct vrmr_ctx *vctx, struct vrmr_config *cnf,
        struct vrmr_zones *zones, struct vrmr_interfaces *interfaces,
        struct vrmr_services *services, struct vrmr_blocklist *blocklist)
{
    struct ui_app *app = ui_app_current();
    struct conn_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.cnf = cnf;
    ctx.zones = zones;
    ctx.interfaces = interfaces;
    ctx.services = services;
    ctx.blocklist = blocklist;
    view = ui_view_new(&connections_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    connections_cleanup(&ctx);
    return ctx.retval;
}

/* protocol numbers */
enum
{
    VR_PROTO_ICMP = 1,
    VR_PROTO_TCP = 6,
    VR_PROTO_UDP = 17,
    VR_PROTO_GRE = 47,
    VR_PROTO_ESP = 50,
    VR_PROTO_AH = 51
};

int kill_connection(
        const char *srcip, const char *dstip, int proto, int sp, int dp)
{
    int family = AF_INET;
    const char *v6 = strchr(srcip, ':');
    if (v6)
        family = AF_INET6;

    int result =
            vrmr_conn_kill_connection_api(family, srcip, dstip, sp, dp, proto);

    /* TRANSLATORS: example "killed connection: 1.2.3.4:5678 -> 8.7.6.5:4321
     * (6)" */
    vrmr_audit("%s: %s:%d -> %s:%d (%d)",
            result ? gettext("failed to kill connection")
                   : gettext("killed connection"),
            srcip, sp, dstip, dp, proto);
    return result;
}

int kill_connections_by_name(struct conntrack *ct, char *srcname, char *dstname,
        char *sername, char connect_status)
{
    struct vrmr_list_node *d_node = NULL;
    int cnt = 0, failed = 0;

    for (d_node = ct->conn_list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        struct vrmr_conntrack_entry *cd_ptr = d_node->data;

        vrmr_debug(LOW, "ct: s:%s d:%s s:%s (%d)", cd_ptr->fromname,
                cd_ptr->toname, cd_ptr->sername, cd_ptr->cnt);

        if (srcname == NULL || strcmp(srcname, cd_ptr->fromname) == 0) {
            if (dstname == NULL || strcmp(dstname, cd_ptr->toname) == 0) {
                /* for DNATted connections we use the
                   orig_dst_ip */
                const char *dip = cd_ptr->orig_dst_ip[0] ? cd_ptr->orig_dst_ip
                                                         : cd_ptr->dst_ip;
                int dport = cd_ptr->orig_dst_port ? cd_ptr->orig_dst_port
                                                  : cd_ptr->dst_port;

                if (sername == NULL || strcmp(sername, cd_ptr->sername) == 0) {
                    if (connect_status == VRMR_CONN_UNUSED ||
                            connect_status == cd_ptr->connect_status) {
                        if (kill_connection(cd_ptr->src_ip, dip,
                                    cd_ptr->protocol, cd_ptr->src_port,
                                    dport) == -1) {
                            failed++;
                        }

                        cnt++;
                    }
                }
            }
        }
    }

    if (cnt == 0)
        vrmr_warning(
                VR_WARN, "%s", gettext("all connections already gone, none killed."));
    else if (failed > 0 && failed != cnt)
        vrmr_warning(VR_WARN,
                gettext("killing of %d out of %d connections failed."), failed,
                cnt);
    else if (failed > 0)
        vrmr_warning(VR_WARN, gettext("killing of all %d connections failed."),
                failed);
    else
        vrmr_info(VR_INFO, "%d connection(s) killed.", cnt);

    return (0);
}

int kill_connections_by_ip(struct conntrack *ct, char *srcip, char *dstip,
        char *sername, char connect_status)
{
    struct vrmr_list_node *d_node = NULL;
    int cnt = 0, failed = 0;

    for (d_node = ct->conn_list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        struct vrmr_conntrack_entry *cd_ptr = d_node->data;

        if (srcip == NULL || strcmp(srcip, cd_ptr->src_ip) == 0) {
            if (dstip == NULL || strcmp(dstip, cd_ptr->dst_ip) == 0 ||
                    (cd_ptr->orig_dst_ip[0] != '\0' &&
                            strcmp(dstip, cd_ptr->orig_dst_ip) == 0)) {
                /* for DNATted connections we use the orig_dst_ip */
                const char *dip = cd_ptr->orig_dst_ip[0] ? cd_ptr->orig_dst_ip
                                                         : cd_ptr->dst_ip;
                int dport = cd_ptr->orig_dst_port ? cd_ptr->orig_dst_port
                                                  : cd_ptr->dst_port;

                if (sername == NULL || strcmp(sername, cd_ptr->sername) == 0) {
                    if (connect_status == VRMR_CONN_UNUSED ||
                            connect_status == cd_ptr->connect_status) {
                        if (kill_connection(cd_ptr->src_ip, dip,
                                    cd_ptr->protocol, cd_ptr->src_port,
                                    dport) == -1) {
                            failed++;
                        }

                        cnt++;
                    }
                }
            }
        }
    }

    if (cnt == 0)
        vrmr_warning(
                VR_WARN, "%s", gettext("all connections already gone, none killed."));
    else if (failed > 0 && failed != cnt)
        vrmr_warning(VR_WARN,
                gettext("killing of %d out of %d connections failed."), failed,
                cnt);
    else if (failed > 0)
        vrmr_warning(VR_WARN, gettext("killing of all %d connections failed."),
                failed);
    else
        vrmr_info(VR_INFO, "%d connection(s) killed.", cnt);

    return (0);
}

/*
    Steps:
    1. check if the ipaddress doesn't belong to one of our own interfaces
    2. add ip to blocklist
    3. save blocklist
    4. apply changes so the newly saved blocklist gets into effect
    5. kill all connections for this ip

    We first add it to the blocklist and apply changes to prevent
    new connections to be established.
*/
int block_and_kill(struct vrmr_ctx *vctx, struct conntrack *ct,
        struct vrmr_zones *zones, struct vrmr_blocklist *blocklist,
        struct vrmr_interfaces *interfaces, char *ip)
{
    struct vrmr_interface *iface_ptr = NULL;
    struct ui_app *app = ui_app_current();

    ui_busy_show(app);

    if (vrmr_check_ipv4address(NULL, NULL, ip, 1) != 1 &&
            vrmr_check_ipv6address(NULL, NULL, ip, 1) != 1) {
        vrmr_error(-1, VR_ERR, gettext("'%s' is not a valid ipaddress."), ip);
        ui_busy_hide(app);
        return (-1);
    }

    iface_ptr = vrmr_search_interface_by_ip(interfaces, ip);
    if (iface_ptr != NULL) {
        vrmr_error(-1, VR_ERR,
                gettext("ipaddress belongs to "
                        "interface '%s'. It will not be added to the "
                        "blocklist."),
                iface_ptr->name);
        ui_busy_hide(app);
        return (-1);
    }

    /* merge backend changes made by other tools before editing */
    if (zones_blocklist_reload(vctx, blocklist, zones) < 0) {
        ui_busy_hide(app);
        return (-1);
    }

    bool already_blocked = false;
    for (struct vrmr_list_node *n = blocklist->list.top; n != NULL;
            n = n->next) {
        if (n->data != NULL && strcmp((const char *)n->data, ip) == 0) {
            already_blocked = true;
            break;
        }
    }

    if (!already_blocked) {
        /* add to list */
        if (vrmr_blocklist_add_one(zones, blocklist, /*load_ips*/ FALSE,
                    /*no_refcnt*/ FALSE, ip) < 0) {
            vrmr_error(-1, VR_INTERR, "blocklist_add_one() failed");
            ui_busy_hide(app);
            return (-1);
        }

        /* save the list */
        if (vrmr_blocklist_save_list(vctx, &vctx->conf, blocklist) < 0) {
            vrmr_error(-1, VR_INTERR, "blocklist_save_list() failed");
            (void)vrmr_blocklist_rem_one(zones, blocklist, ip);
            ui_busy_hide(app);
            return (-1);
        }

        /* audit logging */
        vrmr_audit("%s '%s' %s.", STR_IPADDRESS, ip,
                STR_HAS_BEEN_ADDED_TO_THE_BLOCKLIST);

        /* apply the changes */
        vc_apply_changes(vctx);
    }

    /* kill all connections for this ip */
    kill_connections_by_ip(ct, NULL, ip, NULL, VRMR_CONN_UNUSED);
    kill_connections_by_ip(ct, ip, NULL, NULL, VRMR_CONN_UNUSED);

    ui_busy_hide(app);
    return (0);
}
