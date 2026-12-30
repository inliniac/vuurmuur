/***************************************************************************
 *   Copyright (C) 2003-2019 by Victor Julien                              *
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

static void field_capture_text(FIELD *field, char *dst, size_t dstlen)
{
    const char *buf = NULL;

    if (dst == NULL || dstlen == 0)
        return;
    dst[0] = '\0';
    if (field == NULL)
        return;
    buf = field_buffer(field, 0);
    if (buf != NULL)
        (void)strlcpy(dst, buf, dstlen);
}

/*  edit_serv_portranges_new_validate

    Validates the new portrange and inserts it into the list at the right place.

    Returncodes:
        0: ok
        -1: error
*/
static int edit_serv_portranges_new_validate(struct vrmr_ctx *vctx,
        struct vrmr_service *ser_ptr, const struct vrmr_portdata *in_port_ptr)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_portdata *portlist_ptr = NULL;
    struct vrmr_portdata *port_ptr = NULL;
    int insert_now = 0;
    int insert_append = 0;

    /* safety */
    vrmr_fatal_if_null(in_port_ptr);
    vrmr_fatal_if_null(ser_ptr);

    /* check the protocol */
    if (in_port_ptr->protocol < 1 || in_port_ptr->protocol > 255) {
        vrmr_error(-1, VR_ERR,
                "%s", gettext("invalid protocol. Enter a number in the range "
                        "1-255."));
        return (-1);
    }

    port_ptr = calloc(1, sizeof(*port_ptr));
    vrmr_fatal_alloc("calloc", port_ptr);
    memcpy(port_ptr, in_port_ptr, sizeof(struct vrmr_portdata));

    /* if low and high are the same, only src is enough */
    if (port_ptr->src_low == port_ptr->src_high)
        port_ptr->src_high = 0;

    if (port_ptr->dst_low == port_ptr->dst_high) {
        if (port_ptr->protocol != 1)
            port_ptr->dst_high = 0;
    }

    /*  check the ports

        for tcp and udp
    */
    if (port_ptr->protocol == 6 || port_ptr->protocol == 17) {
        /* no value is allowed to be higher than 65535, src_low and dst_low are
         * not allowed to be smaller than 1 */
        if (port_ptr->src_low > 65535 || port_ptr->src_high > 65535 ||
                port_ptr->dst_low > 65535 || port_ptr->dst_high > 65535 ||
                port_ptr->src_low < 1 || port_ptr->dst_low < 1) {
            /* this is an error because of wrong user input, so no function name
             */
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("one of the ports is too low or too high. Valid "
                            "port values for tcp and udp are 1-65535."));
            free(port_ptr);
            return (-1);
        }

        /* check if the ranges are ok */
        if ((port_ptr->src_low > port_ptr->src_high &&
                    port_ptr->src_high > 0) ||
                (port_ptr->dst_low > port_ptr->dst_high &&
                        port_ptr->dst_high > 0)) {
            /* this is an error because of wrong user input, so no function name
             */
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("please make sure that the 'high'-port is actually "
                            "higher than the 'low'-port."));
            free(port_ptr);
            return (-1);
        }
    }
    /*
        for icmp
    */
    else if (port_ptr->protocol == 1) {
        if (port_ptr->dst_low > 255 || port_ptr->dst_high > 16) {
            /* this is an error because of wrong user input, so no function name
             */
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("one of the values is too high. Valid icmp-types "
                            "values are 1-255 (note that 41-255 are reserved). "
                            "Valid icmp-codes are 0-16 (note that not all "
                            "combinations of types and codes are valid. See "
                            "http://www.iana.org/assignments/icmp-parameters "
                            "for details)."));
            free(port_ptr);
            return (-1);
        }
    }

    /* in an empty list we insert now */
    if (ser_ptr->PortrangeList.len == 0) {
        insert_now = 1;
    } else {
        /* else set the initial d_node */
        vrmr_fatal_if_null(ser_ptr->PortrangeList.top);
        d_node = ser_ptr->PortrangeList.top;
    }

    /* now look for the place in the list to insert */
    while (!insert_now) {
        vrmr_fatal_if_null(d_node);
        vrmr_fatal_if_null(d_node->data);
        portlist_ptr = d_node->data;

        if (port_ptr->protocol < portlist_ptr->protocol)
            insert_now = 1;

        if (!(port_ptr->protocol == 1 || port_ptr->protocol == 6 ||
                    port_ptr->protocol == 17)) {
            if (port_ptr->protocol == portlist_ptr->protocol) {
                /* this is an error because of wrong user input, so no function
                 * name */
                vrmr_error(-1, VR_ERR,
                        gettext("only one protocol %d portrange is allowed."),
                        port_ptr->protocol);
                free(port_ptr);
                return (-1);
            }
        }

        if (!insert_now) {
            vrmr_debug(HIGH, "don't insert at this run.");

            if (vrmr_list_node_is_bot(d_node)) {
                /* if we reach the bot, insert now */
                insert_now = 1;
                insert_append = 1;
                break;
            } else {
                d_node = d_node->next;
            }
        }
    }

    /*
        insert now
    */
    if (insert_now) {
        /*  for appending at the bot we call vrmr_list_append because
           vrmr_list_insert_before is unable to insert at the bot.
        */
        if (!insert_append) {
            vrmr_fatal_if(vrmr_list_insert_before(&ser_ptr->PortrangeList,
                                  d_node, port_ptr) == NULL);
        } else {
            vrmr_fatal_if(vrmr_list_append(&ser_ptr->PortrangeList, port_ptr) ==
                          NULL);
        }
        port_ptr = NULL; /* now owned by ser_ptr->PortrangeList */

        ser_ptr->status = VRMR_ST_CHANGED;

        /* save the portranges */
        if (vrmr_services_save_portranges(vctx, ser_ptr) < 0) {
            vrmr_error(-1, VR_ERR, "%s", gettext("saving the portranges failed"));
            return (-1);
        }
    }

    return (0);
}

struct tcpudp_ctx {
    struct vrmr_portdata *port_ptr;
    FIELD *src_lo_fld, *src_hi_fld, *dst_lo_fld, *dst_hi_fld;
    FIELD *prev;
    FIELD **fields;
    FORM *form;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    int starty, startx;
    int sub_y, sub_x;
    int retval;
    char field_buf[4][8];
    int cur_idx;
    int cur_off;
    int built_rows;
    int built_cols;
};

static int parse_port_field(FIELD *fld, int allow_zero, int *out)
{
    char buf[16] = "", *end = NULL;
    long v = 0;
    const char *raw = field_buffer(fld, 0);

    if (raw == NULL)
        return (-1);
    while (*raw == ' ')
        raw++;
    size_t n = 0;
    while (raw[n] != '\0' && raw[n] != ' ') {
        if (!isdigit((unsigned char)raw[n]) || n >= sizeof(buf) - 1)
            return (-1);
        buf[n] = raw[n];
        n++;
    }
    buf[n] = '\0';
    if (n == 0) {
        if (!allow_zero)
            return (-1);
        *out = 0;
        return (0);
    }
    v = strtol(buf, &end, 10);
    if (end == buf || *end != '\0' || v < 0 || v > 65535)
        return (-1);
    if (v == 0 && !allow_zero)
        return (-1);
    *out = (int)v;
    return (0);
}

/* True when the form field holds only padding, i.e. no number was typed. */
static int port_field_is_blank(FIELD *fld)
{
    const char *raw = field_buffer(fld, 0);

    if (raw == NULL)
        return (1);
    while (*raw == ' ')
        raw++;
    return (*raw == '\0');
}

static int validate_portdata_fields(const struct vrmr_portdata *p)
{
    if (p->protocol < 1 || p->protocol > 255) {
        vrmr_error(-1, VR_ERR,
                "%s", gettext("invalid protocol. Enter a number in the range "
                        "1-255."));
        return (-1);
    }
    if (p->protocol == 6 || p->protocol == 17) {
        if (p->src_low > 65535 || p->src_high > 65535 ||
                p->dst_low > 65535 || p->dst_high > 65535 ||
                p->dst_low < 1 || p->src_low < 0 || p->src_high < 0 ||
                p->dst_high < 0) {
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("one of the ports is too low or too high. Valid "
                            "port values for tcp and udp are 1-65535."));
            return (-1);
        }
        if (p->src_low > p->src_high && p->src_high > 0) {
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("please make sure that the 'high'-port is actually "
                            "higher than the 'low'-port."));
            return (-1);
        }
        if (p->dst_low > p->dst_high && p->dst_high > 0) {
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("please make sure that the 'high'-port is actually "
                            "higher than the 'low'-port."));
            return (-1);
        }
    } else if (p->protocol == 1) {
        if (p->dst_low < 0 || p->dst_low > 255 || p->dst_high < -1 ||
                p->dst_high > 16) {
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("one of the values is too high. Valid icmp-types "
                            "values are 1-255 (note that 41-255 are reserved). "
                            "Valid icmp-codes are 0-16 (note that not all "
                            "combinations of types and codes are valid. See "
                            "http://www.iana.org/assignments/icmp-parameters "
                            "for details)."));
            return (-1);
        }
    }
    return (0);
}

static void tcpudp_cleanup(struct tcpudp_ctx *ctx)
{
    int i = 0;

    if (ctx->form != NULL) {
        (void)unpost_form(ctx->form);
        (void)free_form(ctx->form);
        ctx->form = NULL;
    }
    if (ctx->fields != NULL) {
        for (i = 0; i < 4; i++) {
            if (ctx->fields[i] != NULL)
                (void)free_field(ctx->fields[i]);
        }
        free(ctx->fields);
        ctx->fields = NULL;
        ctx->src_lo_fld = NULL;
        ctx->src_hi_fld = NULL;
        ctx->dst_lo_fld = NULL;
        ctx->dst_hi_fld = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
}

static void tcpudp_capture(struct tcpudp_ctx *ctx)
{
    int i = 0;
    FIELD *cur = NULL;

    if (ctx->form != NULL)
        form_driver_wrap(ctx->form, REQ_VALIDATION);
    for (i = 0; i < 4; i++)
        field_capture_text(
                ctx->fields[i], ctx->field_buf[i], sizeof(ctx->field_buf[i]));
    ctx->cur_idx = -1;
    ctx->cur_off = -1;
    if (ctx->form == NULL)
        return;
    pos_form_cursor(ctx->form);
    cur = current_field(ctx->form);
    if (cur == NULL)
        return;
    for (i = 0; i < 4; i++) {
        if (ctx->fields[i] == cur) {
            ctx->cur_idx = i;
            break;
        }
    }
    if (ctx->cur_idx >= 0 && ctx->sub != NULL) {
        int frows = 0, fcols = 0, frow = 0, fcol = 0, off = 0, nbuf = 0;
        if (field_info(cur, &frows, &fcols, &frow, &fcol, &off, &nbuf) ==
                E_OK) {
            int wx = getcurx(ctx->sub);
            ctx->cur_off = wx - fcol;
            if (ctx->cur_off < 0)
                ctx->cur_off = 0;
            if (ctx->cur_off > fcols)
                ctx->cur_off = fcols;
        }
    }
}

static void tcpudp_build(struct tcpudp_ctx *ctx, int height, int width,
        int starty, int startx, bool rebuild)
{
    struct vrmr_portdata *port_ptr = ctx->port_ptr;
    char port_str[6] = ""; /* 5 (65535) + \0 = 6 */
    int field_num = 0;
    int rows = 0, cols = 0;
    int x = 0;

    vrmr_debug(LOW,
            "max_height %d height %d, max_width %d width %d starty %d startx "
            "%d",
            getmaxy(stdscr), height, getmaxx(stdscr), width, starty, startx);

    if (port_ptr->protocol == 6)
        ctx->win = create_newwin(height, width, starty, startx,
                gettext("TCP Portrange"), vccnf.color_win);
    else
        ctx->win = create_newwin(height, width, starty, startx,
                gettext("UDP Portrange"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    keypad(ctx->win, TRUE);

    ctx->fields = (FIELD **)calloc(4 + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);

    ctx->src_lo_fld = (ctx->fields[field_num++] =
                               new_field_wrap(1, 5, 3, 3, 0, 0));
    if (rebuild) {
        set_field_buffer_wrap(ctx->src_lo_fld, 0, ctx->field_buf[0]);
    } else if (port_ptr->src_low > 0 && port_ptr->src_low <= 65535) {
        snprintf(port_str, sizeof(port_str), "%d", port_ptr->src_low);
        set_field_buffer_wrap(ctx->src_lo_fld, 0, port_str);
    }

    ctx->src_hi_fld = (ctx->fields[field_num++] =
                               new_field_wrap(1, 5, 3, 11, 0, 0));
    if (rebuild) {
        set_field_buffer_wrap(ctx->src_hi_fld, 0, ctx->field_buf[1]);
    } else if (port_ptr->src_high > 0 && port_ptr->src_high <= 65535) {
        snprintf(port_str, sizeof(port_str), "%d", port_ptr->src_high);
        set_field_buffer_wrap(ctx->src_hi_fld, 0, port_str);
    }

    ctx->dst_lo_fld = (ctx->fields[field_num++] =
                               new_field_wrap(1, 5, 3, 24, 0, 0));
    if (rebuild) {
        set_field_buffer_wrap(ctx->dst_lo_fld, 0, ctx->field_buf[2]);
    } else if (port_ptr->dst_low > 0 && port_ptr->dst_low <= 65535) {
        snprintf(port_str, sizeof(port_str), "%d", port_ptr->dst_low);
        set_field_buffer_wrap(ctx->dst_lo_fld, 0, port_str);
    }

    ctx->dst_hi_fld = (ctx->fields[field_num++] =
                               new_field_wrap(1, 5, 3, 32, 0, 0));
    if (rebuild) {
        set_field_buffer_wrap(ctx->dst_hi_fld, 0, ctx->field_buf[3]);
    } else if (port_ptr->dst_high > 0 && port_ptr->dst_high <= 65535) {
        snprintf(port_str, sizeof(port_str), "%d", port_ptr->dst_high);
        set_field_buffer_wrap(ctx->dst_hi_fld, 0, port_str);
    }
    vrmr_fatal_if(field_num != 4);

    for (int i = 0; i < 4; i++) {
        set_field_back(ctx->fields[i], vccnf.color_win_rev);
        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        set_field_status(ctx->fields[i], FALSE);
    }

    /* create form */
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    x = scale_form(ctx->form, &rows, &cols);
    vrmr_fatal_if(x != E_OK);
    vrmr_debug(NONE, "rows %d cols %d", rows, cols);
    x = set_form_win(ctx->form, ctx->win);
    vrmr_fatal_if(x != E_OK);
    ctx->sub = derwin(ctx->win, rows, cols, ctx->sub_y, ctx->sub_x);
    vrmr_fatal_if_null(ctx->sub);
    x = set_form_sub(ctx->form, ctx->sub);
    vrmr_fatal_if(x != E_OK);
    x = post_form(ctx->form);
    vrmr_fatal_if(x != E_OK);

    mvwprintw(ctx->win, 2, 5, gettext("Source"));
    mvwprintw(ctx->win, 3, 5, gettext("Low"));
    mvwprintw(ctx->win, 3, 13, gettext("High"));
    mvwprintw(ctx->win, 4, 21, "->");
    mvwprintw(ctx->win, 2, 26, gettext("Destination"));
    mvwprintw(ctx->win, 3, 26, gettext("Low"));
    mvwprintw(ctx->win, 3, 34, gettext("High"));

    if (rebuild) {
        if (ctx->cur_idx >= 0 && ctx->cur_idx < 4) {
            (void)set_current_field(ctx->form, ctx->fields[ctx->cur_idx]);
            if (ctx->cur_off > 0) {
                int k = 0;
                form_driver_wrap(ctx->form, REQ_BEG_LINE);
                for (k = 0; k < ctx->cur_off; k++)
                    form_driver_wrap(ctx->form, REQ_NEXT_CHAR);
            }
        }
    } else {
        pos_form_cursor(ctx->form);

        /* go to the 3rd field, so we focus on dst_low */
        form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
        form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
    }

    ctx->prev = NULL;
    ctx->starty = starty;
    ctx->startx = startx;
}

static void tcpudp_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct tcpudp_ctx *ctx = view->ctx;
    int height = 8, width = 44;
    int max_height = 0, max_width = 0;
    int starty = 0, startx = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, max_height, max_width);
    starty = (max_height - height) / 2;
    startx = (max_width - width) / 2;
    if (starty < 0)
        starty = 0;
    if (startx < 0)
        startx = 0;

    if (ctx->win == NULL) {
        ctx->sub_y = 1;
        ctx->sub_x = 2;
        tcpudp_build(ctx, height, width, starty, startx, false);
    } else if (max_height != ctx->built_rows ||
               max_width != ctx->built_cols || starty != ctx->starty ||
               startx != ctx->startx) {
        tcpudp_capture(ctx);
        tcpudp_cleanup(ctx);
        ctx->sub_y = 1;
        ctx->sub_x = 2;
        tcpudp_build(ctx, height, width, starty, startx, true);
    }
    ctx->built_rows = max_height;
    ctx->built_cols = max_width;
}

static void tcpudp_draw(struct ui_view *view, struct ui_app *app)
{
    struct tcpudp_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    if (ctx->form == NULL || ctx->win == NULL)
        return;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return;
    draw_field_active_mark(
            cur, ctx->prev, ctx->win, ctx->form, vccnf.color_win_mark | A_BOLD);
    ctx->prev = cur;

    if (cur == ctx->src_lo_fld)
        ui_shell_set_status(app, "%s",
                gettext("Enter a portnumber (1-65535)."));
    else if (cur == ctx->src_hi_fld)
        ui_shell_set_status(app, "%s",
                gettext("Enter a portnumber (1-65535). This is the high-end "
                        "of the range."));
    else if (cur == ctx->dst_lo_fld)
        ui_shell_set_status(app, "%s",
                gettext("Enter a portnumber (1-65535)."));
    else if (cur == ctx->dst_hi_fld)
        ui_shell_set_status(app, "%s",
                gettext("Enter a portnumber (1-65535). This is the high-end "
                        "of the range."));
}

static void tcpudp_accept(struct tcpudp_ctx *ctx)
{
    struct vrmr_portdata tmp = *ctx->port_ptr;

    form_driver_wrap(ctx->form, REQ_VALIDATION);
    if (parse_port_field(ctx->src_lo_fld, 1, &tmp.src_low) < 0 ||
            parse_port_field(ctx->src_hi_fld, 1, &tmp.src_high) < 0 ||
            parse_port_field(ctx->dst_lo_fld, 0, &tmp.dst_low) < 0 ||
            parse_port_field(ctx->dst_hi_fld, 1, &tmp.dst_high) < 0) {
        vrmr_error(-1, VR_ERR,
                "%s", gettext("one of the ports is not a valid number."));
        ctx->retval = -1;
    } else if (validate_portdata_fields(&tmp) < 0) {
        ctx->retval = -1;
    } else {
        *ctx->port_ptr = tmp;
        ctx->retval = 1;
    }
}

static int tcpudp_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct tcpudp_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->form == NULL)
        return 0;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return 0;

    if (ch == 27 || ch == 'q' || ch == 'Q') {
        ctx->retval = 0;
        view->result = 0;
        view->done = true;
        return 0;
    }
    if (ch == KEY_F(10)) {
        tcpudp_accept(ctx);
        view->result = ctx->retval;
        view->done = true;
        return 0;
    }
    if ((ch == 10 || ch == KEY_ENTER) && cur == ctx->dst_hi_fld) {
        tcpudp_accept(ctx);
        view->result = ctx->retval;
        view->done = true;
        return 0;
    }

    not_defined = !(nav_field_simpletext(ctx->form, ch));
    if (not_defined) {
        switch (ch) {
            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;
            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;

            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->form, REQ_PREV_CHAR) == E_OK)
                    form_driver_wrap(ctx->form, REQ_DEL_CHAR);
                break;

            case 127:
            case KEY_DC:
                form_driver_wrap(ctx->form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:SERVICE:EDIT:PORTRANGE:TCPUDP]:");
                break;

            default:
                // If this is a normal character, it gets printed
                form_driver_wrap(ctx->form, ch);
                break;
        }
    }
    return 0;
}

static void tcpudp_cursor(struct ui_view *view, struct ui_app *app)
{
    struct tcpudp_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        pos_form_cursor(ctx->form);
}

static WINDOW *tcpudp_focus(struct ui_view *view)
{
    struct tcpudp_ctx *ctx = view->ctx;

    return ctx->win;
}

static void tcpudp_destroy(struct ui_view *view)
{
    struct tcpudp_ctx *ctx = view->ctx;

    if (ctx != NULL)
        tcpudp_cleanup(ctx);
}

static const struct ui_view_ops tcpudp_ops = {
    .name = "tcpudp-portrange",
    .layout = tcpudp_layout,
    .draw = tcpudp_draw,
    .key = tcpudp_key,
    .cursor = tcpudp_cursor,
    .focus_win = tcpudp_focus,
    .destroy = tcpudp_destroy,
};

static int edit_tcpudp(struct vrmr_portdata *port_ptr)
{
    struct ui_app *app = ui_app_current();
    struct tcpudp_ctx ctx;
    struct ui_view *view = NULL;

    /* safety */
    vrmr_fatal_if_null(port_ptr);
    if (app == NULL || !app->initialized)
        return 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.port_ptr = port_ptr;
    view = ui_view_new(&tcpudp_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    tcpudp_cleanup(&ctx);
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return (ctx.retval);
}

struct icmp_choose_ctx {
    bool is_code;
    int icmp_type;
    char **names;
    char **descs;
    size_t n_items;
    ITEM **items;
    MENU *menu;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    int selected;
    int retval;
    int built_rows;
    int built_cols;
};

static void icmp_choose_cleanup_widgets(struct icmp_choose_ctx *ctx)
{
    size_t i = 0;

    if (ctx->menu != NULL) {
        (void)unpost_menu(ctx->menu);
        (void)free_menu(ctx->menu);
        ctx->menu = NULL;
    }
    if (ctx->items != NULL) {
        for (i = 0; i < ctx->n_items; ++i) {
            if (ctx->items[i] != NULL)
                (void)free_item(ctx->items[i]);
        }
        free(ctx->items);
        ctx->items = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
}

static void icmp_choose_free_data(struct icmp_choose_ctx *ctx)
{
    size_t i = 0;

    if (ctx->names != NULL) {
        for (i = 0; i < ctx->n_items; ++i)
            free(ctx->names[i]);
        free(ctx->names);
        ctx->names = NULL;
    }
    if (ctx->descs != NULL) {
        for (i = 0; i < ctx->n_items; ++i)
            free(ctx->descs[i]);
        free(ctx->descs);
        ctx->descs = NULL;
    }
}

static void icmp_choose_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct icmp_choose_ctx *ctx = view->ctx;
    int height = 0, width = 0, max_height = 0, max_width = 0;
    int startx = 0, starty = 0, sub_h = 0;
    const char *title = NULL;
    chtype bg = 0;
    size_t i = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, max_height, max_width);
    if (ctx->win != NULL && max_height == ctx->built_rows &&
            max_width == ctx->built_cols)
        return;

    if (ctx->menu != NULL) {
        ITEM *cur = current_item(ctx->menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0 && (size_t)idx < ctx->n_items)
                ctx->selected = idx;
        }
    }
    icmp_choose_cleanup_widgets(ctx);

    getmaxyx(stdscr, max_height, max_width);
    height = (int)ctx->n_items + 4;
    if (height > (max_height - 6))
        height = max_height - 6;
    if (height < 2)
        height = 2;
    width = 32 + 8 + 2;
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    if (startx < 0)
        startx = 0;
    if (starty < 0)
        starty = 0;

    ctx->items = (ITEM **)calloc(ctx->n_items + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->items);
    for (i = 0; i < ctx->n_items; i++) {
        ctx->items[i] = new_item(ctx->names[i], ctx->descs[i]);
        vrmr_fatal_if_null(ctx->items[i]);
    }
    ctx->items[ctx->n_items] = (ITEM *)NULL;

    ctx->menu = new_menu((ITEM **)ctx->items);
    vrmr_fatal_if_null(ctx->menu);

    ctx->win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(ctx->win);
    bg = ctx->is_code ? vccnf.color_win_rev : vccnf.color_win;
    (void)wbkgd(ctx->win, bg);
    keypad(ctx->win, TRUE);
    (void)box(ctx->win, 0, 0);
    title = ctx->is_code ? gettext("ICMP Codes") : gettext("ICMP Types");
    print_in_middle(ctx->win, 1, 0, width, title, bg);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    set_menu_win(ctx->menu, ctx->win);
    sub_h = height - 4;
    if (sub_h < 1)
        sub_h = 1;
    ctx->sub = derwin(ctx->win, sub_h, width - 2, 3, 1);
    vrmr_fatal_if_null(ctx->sub);
    set_menu_sub(ctx->menu, ctx->sub);
    set_menu_format(ctx->menu, sub_h, 1);

    mvwaddch(ctx->win, 2, 0, ACS_LTEE);
    mvwhline(ctx->win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(ctx->win, 2, width - 1, ACS_RTEE);

    set_menu_back(ctx->menu,
            ctx->is_code ? vccnf.color_win_rev : vccnf.color_win);
    set_menu_fore(ctx->menu,
            ctx->is_code ? vccnf.color_win : vccnf.color_win_rev);
    post_menu(ctx->menu);
    if (ctx->n_items > 0) {
        if (ctx->selected < 0 || (size_t)ctx->selected >= ctx->n_items)
            ctx->selected = 0;
        (void)set_current_item(ctx->menu, ctx->items[ctx->selected]);
    }
    ctx->built_rows = max_height;
    ctx->built_cols = max_width;
}

static int icmp_choose_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct icmp_choose_ctx *ctx = view->ctx;
    ITEM *cur = NULL;

    (void)app;
    if (ctx->menu == NULL)
        return 0;
    switch (ch) {
        case KEY_DOWN:
            menu_driver(ctx->menu, REQ_DOWN_ITEM);
            break;

        case KEY_UP:
            menu_driver(ctx->menu, REQ_UP_ITEM);
            break;

        case KEY_RIGHT:
        case 32: /* space */
        case 10: /* enter */
            cur = current_item(ctx->menu);
            vrmr_fatal_if_null(cur);
            ctx->retval = atoi((char *)item_name(cur));
            view->result = ctx->retval;
            view->done = true;
            break;

        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            ctx->retval = -1;
            view->result = -1;
            view->done = true;
            break;
    }
    return 0;
}

static void icmp_choose_cursor(struct ui_view *view, struct ui_app *app)
{
    struct icmp_choose_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->menu != NULL)
        pos_menu_cursor(ctx->menu);
}

static WINDOW *icmp_choose_focus(struct ui_view *view)
{
    struct icmp_choose_ctx *ctx = view->ctx;

    return ctx->win;
}

static void icmp_choose_destroy(struct ui_view *view)
{
    struct icmp_choose_ctx *ctx = view->ctx;

    if (ctx == NULL)
        return;
    icmp_choose_cleanup_widgets(ctx);
    icmp_choose_free_data(ctx);
}

static const struct ui_view_ops icmp_choose_ops = {
    .name = "icmp-chooser",
    .layout = icmp_choose_layout,
    .key = icmp_choose_key,
    .cursor = icmp_choose_cursor,
    .focus_win = icmp_choose_focus,
    .destroy = icmp_choose_destroy,
};

/*  icmp_choose_type

    returns:
        selected icmptype or -1 on error
*/
static int icmp_choose_type(void)
{
    struct ui_app *app = ui_app_current();
    struct icmp_choose_ctx ctx;
    struct ui_view *view = NULL;
    char *name = NULL;
    size_t name_size = 32; /* max size of icmp name */
    size_t type_size = 4;  /* max size of icmp type string */
    int icmp_type = 0, icmp_type_has_code = 0, icmp_type_num = 0;
    size_t type_cnt = 0;

    if (app == NULL || !app->initialized)
        return -1;
    memset(&ctx, 0, sizeof(ctx));
    ctx.is_code = false;

    /* count the number of icmp types (maybe this could be a fixed number?) */
    while (vrmr_list_icmp_types(1, &icmp_type, &icmp_type_has_code,
                   &icmp_type_num) == 1)
        ctx.n_items++;

    ctx.names = calloc(ctx.n_items + 1, sizeof(char *));
    vrmr_fatal_alloc("calloc", ctx.names);
    ctx.descs = calloc(ctx.n_items + 1, sizeof(char *));
    vrmr_fatal_alloc("calloc", ctx.descs);

    /* init */
    icmp_type_num = 0;
    while (vrmr_list_icmp_types(1, &icmp_type, &icmp_type_has_code,
                   &icmp_type_num) == 1) {
        /* set itemnames and itemnumbers */
        name = malloc(name_size);
        vrmr_fatal_alloc("malloc", name);
        vrmr_fatal_if(vrmr_get_icmp_name_short(
                              1, icmp_type, -1, name, name_size, 0) < 0);
        ctx.descs[type_cnt] = name;

        /* now the typenumber string */
        name = malloc(type_size);
        vrmr_fatal_alloc("malloc", name);
        snprintf(name, type_size, "%d", icmp_type);
        ctx.names[type_cnt] = name;

        /* update cnt */
        type_cnt++;
    }
    vrmr_fatal_if(type_cnt != ctx.n_items);
    ctx.selected = 0;
    ctx.retval = 0;

    view = ui_view_new(&icmp_choose_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    icmp_choose_cleanup_widgets(&ctx);
    icmp_choose_free_data(&ctx);
    return (ctx.retval);
}

static int icmp_choose_code(const int icmp_type)
{
    struct ui_app *app = ui_app_current();
    struct icmp_choose_ctx ctx;
    struct ui_view *view = NULL;
    char *name = NULL;
    size_t name_size = 32;
    size_t code_size = 4; /* max size of icmp-number code string */
    int icmp_code = 0, icmp_code_num = 0;
    size_t code_cnt = 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.is_code = true;
    ctx.icmp_type = icmp_type;

    /* count the number of icmp types (maybe this could be a fixed number?) */
    while (vrmr_list_icmp_codes(1, icmp_type, &icmp_code, &icmp_code_num) == 1)
        ctx.n_items++;

    if (ctx.n_items == 0) {
        vrmr_warning(VR_WARN,
                gettext("no ICMP-codes with selected ICMP-type (%d)."),
                icmp_type);
        return (0);
    }
    if (app == NULL || !app->initialized)
        return 0;

    ctx.names = calloc(ctx.n_items + 1, sizeof(char *));
    vrmr_fatal_alloc("calloc", ctx.names);
    ctx.descs = calloc(ctx.n_items + 1, sizeof(char *));
    vrmr_fatal_alloc("calloc", ctx.descs);

    /* init */
    icmp_code_num = 0;
    while (vrmr_list_icmp_codes(1, icmp_type, &icmp_code, &icmp_code_num) ==
            1) {
        /* set itemnames and itemnumbers */
        name = malloc(name_size);
        vrmr_fatal_alloc("malloc", name);

        vrmr_fatal_if(vrmr_get_icmp_name_short(
                              1, icmp_type, icmp_code, name, name_size, 1) <
                0);
        ctx.descs[code_cnt] = name;

        name = malloc(code_size);
        vrmr_fatal_alloc("malloc", name);
        snprintf(name, code_size, "%d", icmp_code);
        ctx.names[code_cnt] = name;

        /* update cnt */
        code_cnt++;
    }
    vrmr_fatal_if(code_cnt != ctx.n_items);
    ctx.selected = 0;
    ctx.retval = 0;

    view = ui_view_new(&icmp_choose_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    icmp_choose_cleanup_widgets(&ctx);
    icmp_choose_free_data(&ctx);
    return (ctx.retval);
}

struct icmp_edit_ctx {
    struct vrmr_portdata *port_ptr;
    FIELD *typefld, *codefld;
    FIELD *prev;
    FIELD **fields;
    FORM *form;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    int starty, startx;
    int sub_y, sub_x;
    int retval;
    char field_buf[2][8];
    int cur_idx;
    int cur_off;
    int built_rows;
    int built_cols;
};

static void icmp_edit_cleanup(struct icmp_edit_ctx *ctx)
{
    int i = 0;

    if (ctx->form != NULL) {
        (void)unpost_form(ctx->form);
        (void)free_form(ctx->form);
        ctx->form = NULL;
    }
    if (ctx->fields != NULL) {
        for (i = 0; i < 2; i++) {
            if (ctx->fields[i] != NULL)
                (void)free_field(ctx->fields[i]);
        }
        free(ctx->fields);
        ctx->fields = NULL;
        ctx->typefld = NULL;
        ctx->codefld = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
}

static void icmp_edit_capture(struct icmp_edit_ctx *ctx)
{
    int i = 0;
    FIELD *cur = NULL;

    if (ctx->form != NULL)
        form_driver_wrap(ctx->form, REQ_VALIDATION);
    for (i = 0; i < 2; i++)
        field_capture_text(
                ctx->fields[i], ctx->field_buf[i], sizeof(ctx->field_buf[i]));
    ctx->cur_idx = -1;
    ctx->cur_off = -1;
    if (ctx->form == NULL)
        return;
    pos_form_cursor(ctx->form);
    cur = current_field(ctx->form);
    if (cur == NULL)
        return;
    for (i = 0; i < 2; i++) {
        if (ctx->fields[i] == cur) {
            ctx->cur_idx = i;
            break;
        }
    }
    if (ctx->cur_idx >= 0 && ctx->sub != NULL) {
        int frows = 0, fcols = 0, frow = 0, fcol = 0, off = 0, nbuf = 0;
        if (field_info(cur, &frows, &fcols, &frow, &fcol, &off, &nbuf) ==
                E_OK) {
            int wx = getcurx(ctx->sub);
            ctx->cur_off = wx - fcol;
            if (ctx->cur_off < 0)
                ctx->cur_off = 0;
            if (ctx->cur_off > fcols)
                ctx->cur_off = fcols;
        }
    }
}

static void icmp_edit_build(struct icmp_edit_ctx *ctx, int height, int width,
        int starty, int startx, bool rebuild)
{
    struct vrmr_portdata *port_ptr = ctx->port_ptr;
    char port_str[4] = "";
    int i = 0, rows = 0, cols = 0;

    ctx->win = create_newwin(
            height, width, starty, startx, "ICMP", vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    keypad(ctx->win, TRUE);

    ctx->fields = (FIELD **)calloc(2 + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);

    ctx->typefld = (ctx->fields[0] = new_field_wrap(1, 3, 2, 5, 0, 0));
    if (rebuild) {
        set_field_buffer_wrap(ctx->typefld, 0, ctx->field_buf[0]);
    } else if (port_ptr->dst_low >= 0 && port_ptr->dst_low <= 255) {
        snprintf(port_str, sizeof(port_str), "%d", port_ptr->dst_low);
        set_field_buffer_wrap(ctx->typefld, 0, port_str);
    }

    ctx->codefld = (ctx->fields[1] = new_field_wrap(1, 3, 2, 12, 0, 0));
    if (rebuild) {
        set_field_buffer_wrap(ctx->codefld, 0, ctx->field_buf[1]);
    } else if (port_ptr->dst_high >= 0 && port_ptr->dst_high <= 16) {
        snprintf(port_str, sizeof(port_str), "%d", port_ptr->dst_high);
        set_field_buffer_wrap(ctx->codefld, 0, port_str);
    }

    for (i = 0; i < 2; i++) {
        set_field_back(ctx->fields[i], vccnf.color_win_rev);
        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        set_field_status(ctx->fields[i], FALSE);
    }

    // create form
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    (void)scale_form(ctx->form, &rows, &cols);
    (void)set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, ctx->sub_y, ctx->sub_x);
    vrmr_fatal_if_null(ctx->sub);
    (void)set_form_sub(ctx->form, ctx->sub);
    (void)post_form(ctx->form);

    mvwprintw(ctx->win, 2, 6, gettext("Type"));
    mvwprintw(ctx->win, 2, 13, gettext("Code"));

    if (rebuild) {
        if (ctx->cur_idx >= 0 && ctx->cur_idx < 2) {
            (void)set_current_field(ctx->form, ctx->fields[ctx->cur_idx]);
            if (ctx->cur_off > 0) {
                int k = 0;
                form_driver_wrap(ctx->form, REQ_BEG_LINE);
                for (k = 0; k < ctx->cur_off; k++)
                    form_driver_wrap(ctx->form, REQ_NEXT_CHAR);
            }
        }
    } else {
        pos_form_cursor(ctx->form);
    }
    ctx->prev = NULL;
    ctx->starty = starty;
    ctx->startx = startx;
}

static void icmp_edit_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct icmp_edit_ctx *ctx = view->ctx;
    int height = 7, width = 24;
    int max_height = 0, max_width = 0, starty = 0, startx = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, max_height, max_width);
    starty = (max_height - height) / 2;
    startx = (max_width - width) / 2;
    if (starty < 0)
        starty = 0;
    if (startx < 0)
        startx = 0;

    if (ctx->win == NULL) {
        ctx->sub_y = 1;
        ctx->sub_x = 2;
        icmp_edit_build(ctx, height, width, starty, startx, false);
    } else if (max_height != ctx->built_rows ||
               max_width != ctx->built_cols || starty != ctx->starty ||
               startx != ctx->startx) {
        icmp_edit_capture(ctx);
        icmp_edit_cleanup(ctx);
        ctx->sub_y = 1;
        ctx->sub_x = 2;
        icmp_edit_build(ctx, height, width, starty, startx, true);
    }
    ctx->built_rows = max_height;
    ctx->built_cols = max_width;
}

static void icmp_edit_draw(struct ui_view *view, struct ui_app *app)
{
    struct icmp_edit_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    if (ctx->form == NULL || ctx->win == NULL)
        return;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return;
    draw_field_active_mark(
            cur, ctx->prev, ctx->win, ctx->form, vccnf.color_win_mark | A_BOLD);
    ctx->prev = cur;

    if (cur == ctx->typefld)
        ui_shell_set_status(app, "%s",
                gettext("Press SPACE to select an ICMP-type."));
    else if (cur == ctx->codefld)
        ui_shell_set_status(app, "%s",
                gettext("Press SPACE to select an ICMP-code."));
}

static void icmp_edit_accept(struct icmp_edit_ctx *ctx)
{
    struct vrmr_portdata tmp = *ctx->port_ptr;

    form_driver_wrap(ctx->form, REQ_VALIDATION);
    if (parse_port_field(ctx->typefld, 1, &tmp.dst_low) < 0 ||
            parse_port_field(ctx->codefld, 1, &tmp.dst_high) < 0) {
        vrmr_error(-1, VR_ERR,
                "%s", gettext("type/code must be valid numbers."));
        ctx->retval = -1;
    } else {
        /* an empty code field means any code, not code 0 */
        if (port_field_is_blank(ctx->codefld))
            tmp.dst_high = -1;
        tmp.src_low = 0;
        tmp.src_high = 0;
        if (validate_portdata_fields(&tmp) < 0) {
            ctx->retval = -1;
        } else {
            *ctx->port_ptr = tmp;
            ctx->retval = 1;
        }
    }
}

static int icmp_edit_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct icmp_edit_ctx *ctx = view->ctx;
    FIELD *cur_field = NULL;
    int result = 0;
    char icmp_type[4] = "", icmp_code[4] = "";

    (void)app;
    if (ctx->form == NULL)
        return 0;
    cur_field = current_field(ctx->form);
    if (cur_field == NULL)
        return 0;

    switch (ch) {
        case 32: { // space
            bool on_type = (cur_field == ctx->typefld);
            if (on_type) {
                result = icmp_choose_type();
                if (result >= 0 && ctx->typefld != NULL) {
                    (void)snprintf(icmp_type, sizeof(icmp_type), "%u",
                            (uint8_t)result);
                    set_field_buffer_wrap(ctx->typefld, 0, icmp_type);
                }
            } else if (ctx->typefld != NULL && ctx->codefld != NULL) {
                const char *typebuf = field_buffer(ctx->typefld, 0);
                if (typebuf != NULL)
                    (void)strlcpy(
                            icmp_type, typebuf, sizeof(icmp_type));

                result = icmp_choose_code(atoi(icmp_type));
                if (result >= 0) {
                    (void)snprintf(icmp_code, sizeof(icmp_code), "%u",
                            (uint8_t)result);
                    set_field_buffer_wrap(ctx->codefld, 0, icmp_code);
                }
            }
            break;
        }

        case KEY_DOWN:
            form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
            form_driver_wrap(ctx->form, REQ_END_LINE);
            break;

        case 10: // enter
            if (cur_field == ctx->codefld) {
                icmp_edit_accept(ctx);
                view->result = ctx->retval;
                view->done = true;
            } else {
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
            }
            break;

        case 9: // tab
            form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
            form_driver_wrap(ctx->form, REQ_END_LINE);
            break;

        case KEY_UP:
            form_driver_wrap(ctx->form, REQ_PREV_FIELD);
            form_driver_wrap(ctx->form, REQ_END_LINE);
            break;

        case KEY_BACKSPACE:
            if (form_driver_wrap(ctx->form, REQ_PREV_CHAR) == E_OK)
                form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;

        case 127:
        case KEY_DC:
            form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;

        case KEY_F(10):
            icmp_edit_accept(ctx);
            view->result = ctx->retval;
            view->done = true;
            break;

        case 27:
        case 'q':
        case 'Q':
            ctx->retval = 0;
            view->result = 0;
            view->done = true;
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:SERVICE:EDIT:PORTRANGE:ICMP]:");
            break;

        default:
            /* If this is a normal character, it gets printed */
            if (isdigit(ch)) {
                form_driver_wrap(ctx->form, ch);
            }
            break;
    }
    return 0;
}

static void icmp_edit_cursor(struct ui_view *view, struct ui_app *app)
{
    struct icmp_edit_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        pos_form_cursor(ctx->form);
}

static WINDOW *icmp_edit_focus(struct ui_view *view)
{
    struct icmp_edit_ctx *ctx = view->ctx;

    return ctx->win;
}

static void icmp_edit_destroy(struct ui_view *view)
{
    struct icmp_edit_ctx *ctx = view->ctx;

    if (ctx != NULL)
        icmp_edit_cleanup(ctx);
}

static const struct ui_view_ops icmp_edit_ops = {
    .name = "icmp-portrange",
    .layout = icmp_edit_layout,
    .draw = icmp_edit_draw,
    .key = icmp_edit_key,
    .cursor = icmp_edit_cursor,
    .focus_win = icmp_edit_focus,
    .destroy = icmp_edit_destroy,
};

static int edit_icmp(struct vrmr_portdata *port_ptr)
{
    struct ui_app *app = ui_app_current();
    struct icmp_edit_ctx ctx;
    struct ui_view *view = NULL;

    /* safety */
    vrmr_fatal_if_null(port_ptr);
    if (app == NULL || !app->initialized)
        return 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.port_ptr = port_ptr;
    view = ui_view_new(&icmp_edit_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    icmp_edit_cleanup(&ctx);
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return (ctx.retval);
}

static void create_portrange_string(
        struct vrmr_portdata *portrange_ptr, char *buf, size_t size)
{
    char proto[5] = "", src[12] = "", dst[24] = "", icmp_name[32] = "";

    if (portrange_ptr->protocol == 1) {
        strcpy(proto, "ICMP");
        snprintf(src, sizeof(src), "TYPE=%2d", portrange_ptr->dst_low);
        if (portrange_ptr->dst_high < 0) {
            snprintf(dst, sizeof(dst), "CODE= -");
        } else {
            snprintf(dst, sizeof(dst), "CODE=%2d", portrange_ptr->dst_high);
        }

        vrmr_get_icmp_name_short(portrange_ptr->protocol,
                portrange_ptr->dst_low, portrange_ptr->dst_high, icmp_name,
                sizeof(icmp_name), 0);
        if (portrange_ptr->dst_high < 0)
            snprintf(buf, size, "ICMP: T:%d, C:any (%s)",
                    portrange_ptr->dst_low, icmp_name);
        else
            snprintf(buf, size, "ICMP: T:%d, C:%d (%s)",
                    portrange_ptr->dst_low, portrange_ptr->dst_high,
                    icmp_name);
    } else if (portrange_ptr->protocol == 6)
        strcpy(proto, "TCP");
    else if (portrange_ptr->protocol == 17)
        strcpy(proto, "UDP");
    else if (portrange_ptr->protocol == 47) {
        /* no ports */
        snprintf(buf, size, "GRE");
    } else if (portrange_ptr->protocol == 50) {
        /* no ports */
        snprintf(buf, size, "ESP");
    } else if (portrange_ptr->protocol == 51) {
        /* no ports */
        snprintf(buf, size, "AH");
    } else {
        /* no ports */
        snprintf(buf, size, "Protocol=%d", portrange_ptr->protocol);
    }

    if (portrange_ptr->protocol == 6 || portrange_ptr->protocol == 17) {
        if (portrange_ptr->src_high == 0)
            snprintf(src, sizeof(src), "%d", portrange_ptr->src_low);
        else
            snprintf(src, sizeof(src), "%d:%d", portrange_ptr->src_low,
                    portrange_ptr->src_high);

        if (portrange_ptr->dst_high == 0)
            snprintf(dst, sizeof(dst), "%d", portrange_ptr->dst_low);
        else
            snprintf(dst, sizeof(dst), "%d:%d", portrange_ptr->dst_low,
                    portrange_ptr->dst_high);

        snprintf(buf, size, "%s: %s -> %s", proto, src, dst);
    }
}

static int edit_serv_portranges_new(
        struct vrmr_ctx *vctx, struct vrmr_service *ser_ptr)
{
    int retval = 0;
    char str[64] = "";

    /* select protocol setup */
    char *choice_ptr = NULL;
    const char *choices[] = {"TCP", "UDP", "ICMP", "GRE", "AH", "ESP", "Other"};
    size_t n_choices = 7;

    struct vrmr_portdata portrange_s = {0, 0, 0, 0, 0};
    struct vrmr_portdata *portrange_ptr = &portrange_s;
    int dialog_result = 0;

    /* safety */
    vrmr_fatal_if_null(ser_ptr);

    /* get the new portrange protocol */
    choice_ptr = selectbox(gettext("New portrange"),
            gettext("Select a Protocol"), n_choices, choices, 1, NULL);
    if (choice_ptr == NULL)
        return 0;

    if (strncmp(choice_ptr, "TCP", 3) == 0) {
        portrange_ptr->protocol = 6;
        portrange_ptr->src_low = 1024;
        portrange_ptr->src_high = 65535;
        portrange_ptr->dst_low = 0;
        portrange_ptr->dst_high = 0;

        dialog_result = edit_tcpudp(portrange_ptr);
        if (dialog_result <= 0) {
            free(choice_ptr);
            return (dialog_result < 0 ? -1 : 0);
        }
    } else if (strncmp(choice_ptr, "UDP", 3) == 0) {
        portrange_ptr->protocol = 17;
        portrange_ptr->src_low = 1024;
        portrange_ptr->src_high = 65535;
        portrange_ptr->dst_low = 0;
        portrange_ptr->dst_high = 0;

        dialog_result = edit_tcpudp(portrange_ptr);
        if (dialog_result <= 0) {
            free(choice_ptr);
            return (dialog_result < 0 ? -1 : 0);
        }
    } else if (strncmp(choice_ptr, "ICMP", 4) == 0) {
        portrange_ptr->protocol = 1;
        portrange_ptr->src_low = 0;
        portrange_ptr->src_high = 0;
        portrange_ptr->dst_low = 0;
        portrange_ptr->dst_high = 0;

        dialog_result = edit_icmp(portrange_ptr);
        if (dialog_result <= 0) {
            free(choice_ptr);
            return (dialog_result < 0 ? -1 : 0);
        }
    } else if (strncmp(choice_ptr, "GRE", 3) == 0) {
        /* gre has no ports */
        portrange_ptr->protocol = 47;
        portrange_ptr->src_low = 0;
        portrange_ptr->src_high = 0;
        portrange_ptr->dst_low = 0;
        portrange_ptr->dst_high = 0;
    } else if (strncmp(choice_ptr, "ESP", 3) == 0) {
        /* gre has no ports */
        portrange_ptr->protocol = 50;
        portrange_ptr->src_low = 0;
        portrange_ptr->src_high = 0;
        portrange_ptr->dst_low = 0;
        portrange_ptr->dst_high = 0;
    } else if (strncmp(choice_ptr, "AH", 2) == 0) {
        /* gre has no ports */
        portrange_ptr->protocol = 51;
        portrange_ptr->src_low = 0;
        portrange_ptr->src_high = 0;
        portrange_ptr->dst_low = 0;
        portrange_ptr->dst_high = 0;
    } else if (strncmp(choice_ptr, "Other", 5) == 0) {
        char *protostr = input_box(
                4, gettext("Protocol"), gettext("Enter protocol number"));
        if (protostr == NULL) {
            free(choice_ptr);
            return (0);
        }
        char *end = NULL;
        long proto = 0;

        errno = 0;
        proto = strtol(protostr, &end, 10);
        if (errno != 0 || end == protostr || *end != '\0' || proto < 1 ||
                proto > 255) {
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("invalid protocol. Enter a number in the range "
                            "1-255."));
            retval = -1;
        } else {
            portrange_ptr->protocol = (int)proto;
            portrange_ptr->src_low = 0;
            portrange_ptr->src_high = 0;
            portrange_ptr->dst_low = 0;
            portrange_ptr->dst_high = 0;
        }
        free(protostr);
    } else {
        vrmr_fatal("undefined protocol");
    }

    /* free the choiceptr */
    free(choice_ptr);

    if (retval == 0) {
        if (edit_serv_portranges_new_validate(vctx, ser_ptr, portrange_ptr) <
                0) {
            retval = -1;
        } else {
            retval = 1;
        }
    }

    if (retval == 1) {
        create_portrange_string(portrange_ptr, str, sizeof(str));

        /* example: "service 'X-5' has been changed: portrange 'TCP: 1024:65535
         * -> 6005' was added." */
        vrmr_audit("%s '%s' %s: %s '%s' %s.", STR_SERVICE, ser_ptr->name,
                STR_HAS_BEEN_CHANGED, STR_PORTRANGE, str, STR_HAS_BEEN_ADDED);
    }

    return (retval);
}

/*  edit_serv_portranges_edit

    Edit a portrange at place.

    Returncodes:
        -1: error
         0: ok, not editted (e.g. GRE, which cannot be editted)
         1: ok, editted
*/
static int edit_serv_portranges_edit(int place, struct vrmr_service *ser_ptr)
{
    int i = 0;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_portdata *port_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(ser_ptr);

    /* loop trough the list until we are at 'place'. */
    for (i = 1, d_node = ser_ptr->PortrangeList.top; d_node;
            d_node = d_node->next, i++) {
        if (place != i)
            continue;

        vrmr_fatal_if_null(d_node->data);
        port_ptr = d_node->data;

        if (port_ptr->protocol == 6 || port_ptr->protocol == 17) {
            struct vrmr_portdata tmp = *port_ptr;
            int changed = edit_tcpudp(&tmp);

            if (changed <= 0)
                return (changed < 0 ? -1 : 0);
            if (validate_portdata_fields(&tmp) < 0)
                return (-1);
            *port_ptr = tmp;
            ser_ptr->status = VRMR_ST_CHANGED;
            /* return 1 so the caller knows we editted it! */
            return (1);
        } else if (port_ptr->protocol == 1) {
            struct vrmr_portdata tmp = *port_ptr;
            int changed = edit_icmp(&tmp);

            if (changed <= 0)
                return (changed < 0 ? -1 : 0);
            if (validate_portdata_fields(&tmp) < 0)
                return (-1);
            *port_ptr = tmp;
            ser_ptr->status = VRMR_ST_CHANGED;
            /* return 1 so the caller knows we editted it! */
            return (1);
        } else if (port_ptr->protocol == 41 || port_ptr->protocol == 47 ||
                   port_ptr->protocol == 50 || port_ptr->protocol == 51) {
            vrmr_warning(VR_WARN,
                    "%s", gettext("this protocol can only be removed or added."));
            return (0);
        } else {
            vrmr_warning(VR_WARN, gettext("edit of protocol %d not supported."),
                    port_ptr->protocol);
            return (0);
        }
    }

    vrmr_fatal("should be unreachable");
}

/*  edit_serv_portranges_del

    Removes a portrange at place from a service.

    Returncodes:
        -1: error
         0: not removed, user canceled
         1: removed
*/
static int edit_serv_portranges_del(
        struct vrmr_ctx *vctx, int place, struct vrmr_service *ser_ptr)
{
    int i = 0;
    struct vrmr_list_node *d_node = NULL;
    char str[64] = "";
    struct vrmr_portdata *portrange_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(ser_ptr);

    /* get user confimation */
    if (confirm(gettext("Delete portrange"), gettext("Are you sure?"),
                vccnf.color_win_note, vccnf.color_win_note_rev | A_BOLD,
                0) == 0)
        return (0);

    /* loop trough the list until we are at 'place'. */
    for (i = 1, d_node = ser_ptr->PortrangeList.top; d_node;
            d_node = d_node->next, i++) {
        /* here we are */
        if (place != i)
            continue;

        vrmr_fatal_if_null(d_node->data);
        portrange_ptr = d_node->data;

        create_portrange_string(portrange_ptr, str, sizeof(str));

        /* remove */
        vrmr_fatal_if(
                vrmr_list_remove_node(&ser_ptr->PortrangeList, d_node) < 0);

        /* save */
        if (vrmr_services_save_portranges(vctx, ser_ptr) < 0) {
            vrmr_error(-1, VR_ERR, "%s", gettext("saving the portranges failed"));
            return (-1);
        }

        /* TRANSLATORS: example: "service 'http' has been changed: portrange
         * 'TCP: 1024:65535->80' was removed." */
        vrmr_audit("%s '%s' %s: %s '%s' %s.", STR_SERVICE, ser_ptr->name,
                STR_HAS_BEEN_CHANGED, STR_PORTRANGE, str, STR_HAS_BEEN_REMOVED);

        /* return 1 so the caller knows we removed it! */
        return (1);
    }

    vrmr_fatal("should be unreachable");
}

struct portrange_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_service *ser_ptr;
    const int *edit_se_xre;

    WINDOW *win;
    WINDOW *win_top;
    WINDOW *win_bot;
    WINDOW *menu_sub;
    PANEL *panel;
    PANEL *panel_top;
    PANEL *panel_bot;
    MENU *menu;
    ITEM **items;
    size_t n_items;
    ITEM *top, *bot;
    struct vrmr_list item_list;
    struct vrmr_list item_number_list;

    int selected;
    bool reset_selection;
    int built_rows;
    int built_cols;

    struct ui_topbar topbar;
    const char *keys[5];
    const char *cmds[5];
};

static void portrange_cleanup(struct portrange_ctx *ctx)
{
    size_t i = 0;

    if (ctx->menu != NULL) {
        (void)unpost_menu(ctx->menu);
        (void)free_menu(ctx->menu);
        ctx->menu = NULL;
    }
    if (ctx->items != NULL) {
        for (i = 0; i < ctx->n_items; i++) {
            if (ctx->items[i] != NULL)
                (void)free_item(ctx->items[i]);
        }
        free(ctx->items);
        ctx->items = NULL;
    }
    if (ctx->menu_sub != NULL) {
        (void)ui_delwin(ctx->menu_sub);
        ctx->menu_sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->panel_top != NULL) {
        (void)del_panel(ctx->panel_top);
        ctx->panel_top = NULL;
    }
    if (ctx->panel_bot != NULL) {
        (void)del_panel(ctx->panel_bot);
        ctx->panel_bot = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
    if (ctx->win_top != NULL) {
        (void)ui_delwin(ctx->win_top);
        ctx->win_top = NULL;
    }
    if (ctx->win_bot != NULL) {
        (void)ui_delwin(ctx->win_bot);
        ctx->win_bot = NULL;
    }
    vrmr_list_cleanup(&ctx->item_list);
    vrmr_list_cleanup(&ctx->item_number_list);
    ctx->n_items = 0;
    ctx->top = NULL;
    ctx->bot = NULL;
}

static void portrange_build(struct portrange_ctx *ctx)
{
    struct vrmr_service *ser_ptr = ctx->ser_ptr;
    struct vrmr_list_node *d_node = NULL;
    int i = 0;
    int height = 30,
        width = 64, // max width of host_name (32) + box (2) + 4 + 16
            startx = 5, starty = 5, max_height = 0;
    struct vrmr_portdata *portrange_ptr = NULL;
    char *port_string_ptr = NULL, *item_number_ptr = NULL, proto[5] = "",
         src[12] = "", dst[24] = "", icmp_name[32] = "";
    size_t rangestr_size = 80; /* max formatted range string */
    size_t itemnr_size = 16;   /* max length of the itemnr str */
    int sub_h = 0;

    /* get number of items and calloc them */
    ctx->n_items = ser_ptr->PortrangeList.len;

    /* get some mem for the menu items */
    ctx->items = (ITEM **)calloc(ctx->n_items + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->items);

    max_height = getmaxy(stdscr);
    /* get window height */
    height = (int)ctx->n_items +
             8; /* 8 because: 3 above the list, 5 below */
    if ((height + 8) > max_height)
        height = max_height - 8;
    if (height < 8)
        height = 8;
    /* place on the same y as "edit service" */
    vrmr_gui_win_get_offset(-1, -1, height, width,
            4, (*ctx->edit_se_xre) + 1, &starty, &startx);

    // string item list
    vrmr_list_setup(&ctx->item_list, free);
    // number item list
    vrmr_list_setup(&ctx->item_number_list, free);

    for (i = 0, d_node = ser_ptr->PortrangeList.top; d_node;
            d_node = d_node->next, i++) {
        vrmr_fatal_if_null(d_node->data);
        portrange_ptr = d_node->data;

        /* item number */
        item_number_ptr = malloc(itemnr_size);
        vrmr_fatal_alloc("malloc", item_number_ptr);
        snprintf(item_number_ptr, itemnr_size, "%3d", i + 1);

        /* range string */
        port_string_ptr = malloc(rangestr_size);
        vrmr_fatal_alloc("malloc", port_string_ptr);

        if (portrange_ptr->protocol == 1) {
            strcpy(proto, "ICMP");
            snprintf(src, sizeof(src), "TYPE=%2d", portrange_ptr->dst_low);
            if (portrange_ptr->dst_high < 0) {
                snprintf(dst, sizeof(dst), "CODE= -");
            } else {
                snprintf(dst, sizeof(dst), "CODE=%2d",
                        portrange_ptr->dst_high);
            }

            vrmr_get_icmp_name_short(portrange_ptr->protocol,
                    portrange_ptr->dst_low, portrange_ptr->dst_high, icmp_name,
                    sizeof(icmp_name), 0);
            if (portrange_ptr->dst_high < 0)
                snprintf(port_string_ptr, rangestr_size,
                        "ICMP: T:%2d, C:any (%s)", portrange_ptr->dst_low,
                        icmp_name);
            else
                snprintf(port_string_ptr, rangestr_size,
                        "ICMP: T:%2d, C:%2d (%s)", portrange_ptr->dst_low,
                        portrange_ptr->dst_high, icmp_name);
        } else if (portrange_ptr->protocol == 6) {
            strcpy(proto, "TCP");
        } else if (portrange_ptr->protocol == 17) {
            strcpy(proto, "UDP");
        } else if (portrange_ptr->protocol == 47) {
            /* no ports */
            snprintf(port_string_ptr, rangestr_size, "GRE : %s",
                    STR_PROTO_NO_PORTS);
        } else if (portrange_ptr->protocol == 50) {
            /* no ports */
            snprintf(port_string_ptr, rangestr_size, "ESP : %s",
                    STR_PROTO_NO_PORTS);
        } else if (portrange_ptr->protocol == 51) {
            /* no ports */
            snprintf(port_string_ptr, rangestr_size, "AH  : %s",
                    STR_PROTO_NO_PORTS);
        } else {
            /* no ports */
            snprintf(port_string_ptr, rangestr_size, "%d  : %s",
                    portrange_ptr->protocol, STR_PROTO_NO_PORTS);
        }

        if (portrange_ptr->protocol == 6 || portrange_ptr->protocol == 17) {
            if (portrange_ptr->src_high == 0)
                snprintf(src, sizeof(src), "%d", portrange_ptr->src_low);
            else
                snprintf(src, sizeof(src), "%d:%d", portrange_ptr->src_low,
                        portrange_ptr->src_high);

            if (portrange_ptr->dst_high == 0)
                snprintf(dst, sizeof(dst), "%d", portrange_ptr->dst_low);
            else
                snprintf(dst, sizeof(dst), "%d:%d", portrange_ptr->dst_low,
                        portrange_ptr->dst_high);

            snprintf(port_string_ptr, rangestr_size, "%-4s: %-12s -> %-12s",
                    proto, src, dst);
        }

        /* load all into item array */
        ctx->items[i] = new_item(item_number_ptr, port_string_ptr);
        vrmr_fatal_if_null(ctx->items[i]);

        /* store in list */
        vrmr_fatal_if(vrmr_list_append(&ctx->item_list, port_string_ptr) ==
                      NULL);
        vrmr_fatal_if(vrmr_list_append(
                              &ctx->item_number_list, item_number_ptr) ==
                      NULL);
    }
    ctx->items[ctx->n_items] = (ITEM *)NULL;

    if (ctx->n_items > 0) {
        ctx->top = ctx->items[0];
        ctx->bot = ctx->items[ctx->n_items - 1];
    } else {
        ctx->top = NULL;
        ctx->bot = NULL;
    }

    /* create win and panel */
    ctx->win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(ctx->win);
    (void)wbkgd(ctx->win, vccnf.color_win);
    keypad(ctx->win, TRUE);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    ctx->menu = new_menu((ITEM **)ctx->items);
    vrmr_fatal_if_null(ctx->menu);

    set_menu_win(ctx->menu, ctx->win);
    sub_h = height - 8;
    if (sub_h < 0)
        sub_h = 0;
    ctx->menu_sub = derwin(ctx->win, sub_h, width - 2, 3, 1);
    vrmr_fatal_if_null(ctx->menu_sub);
    set_menu_sub(ctx->menu, ctx->menu_sub);
    set_menu_format(ctx->menu, sub_h, 1);

    (void)box(ctx->win, 0, 0);
    print_in_middle(ctx->win, 1, 0, width, STR_CPORTRANGES, vccnf.color_win);
    mvwaddch(ctx->win, 2, 0, ACS_LTEE);
    mvwhline(ctx->win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(ctx->win, 2, width - 1, ACS_RTEE);

    set_menu_back(ctx->menu, vccnf.color_win);
    set_menu_fore(ctx->menu, vccnf.color_win_rev);
    post_menu(ctx->menu);
    if (ctx->n_items > 0) {
        if (ctx->selected < 0 || (size_t)ctx->selected >= ctx->n_items)
            ctx->selected = (int)ctx->n_items - 1;
        (void)set_current_item(ctx->menu, ctx->items[ctx->selected]);
    }

    mvwaddch(ctx->win, height - 5, 0, ACS_LTEE);
    mvwhline(ctx->win, height - 5, 1, ACS_HLINE, width - 2);
    mvwaddch(ctx->win, height - 5, width - 1, ACS_RTEE);

    mvwprintw(ctx->win, height - 4, 2, "<INS> %s", STR_NEW);
    mvwprintw(ctx->win, height - 3, 2, "<DEL> %s", STR_REMOVE);
    mvwprintw(ctx->win, height - 2, 2, "<RET> %s", STR_EDIT);

    /* create the top and bottom fields */
    ctx->win_top = newwin(1, 6, starty + 2, startx + width - 8);
    vrmr_fatal_if_null(ctx->win_top);
    (void)wbkgd(ctx->win_top, vccnf.color_win);
    ctx->panel_top = new_panel(ctx->win_top);
    vrmr_fatal_if_null(ctx->panel_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(ctx->win_top, "(%s)", gettext("more"));
    hide_panel(ctx->panel_top);

    ctx->win_bot = newwin(1, 6, starty + height - 5, startx + width - 8);
    vrmr_fatal_if_null(ctx->win_bot);
    (void)wbkgd(ctx->win_bot, vccnf.color_win);
    ctx->panel_bot = new_panel(ctx->win_bot);
    vrmr_fatal_if_null(ctx->panel_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(ctx->win_bot, "(%s)", gettext("more"));
    hide_panel(ctx->panel_bot);
}

static int portrange_enter(struct ui_view *view, struct ui_app *app)
{
    struct portrange_ctx *ctx = view->ctx;

    (void)app;
    ctx->keys[0] = "F12";
    ctx->keys[1] = "INS";
    ctx->keys[2] = "RET";
    ctx->keys[3] = "DEL";
    ctx->keys[4] = "F10";
    ctx->cmds[0] = gettext("help");
    ctx->cmds[1] = gettext("new");
    ctx->cmds[2] = gettext("edit");
    ctx->cmds[3] = gettext("del");
    ctx->cmds[4] = gettext("back");
    ctx->topbar.title = gettext("Edit Portrange");
    ctx->topbar.keys = (const char **)ctx->keys;
    ctx->topbar.cmds = (const char **)ctx->cmds;
    ctx->topbar.n = 5;
    return 0;
}

static void portrange_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct portrange_ctx *ctx = view->ctx;
    int rows = 0, cols = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, rows, cols);
    if (ctx->win != NULL && !ctx->reset_selection && rows == ctx->built_rows &&
            cols == ctx->built_cols)
        return;
    if (ctx->reset_selection) {
        ctx->selected = 0;
        ctx->reset_selection = false;
    } else if (ctx->menu != NULL) {
        ITEM *cur = current_item(ctx->menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0 && (size_t)idx < ctx->n_items)
                ctx->selected = idx;
        }
    }
    portrange_cleanup(ctx);
    portrange_build(ctx);
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void portrange_draw(struct ui_view *view, struct ui_app *app)
{
    struct portrange_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->panel_top != NULL) {
        if (ctx->top != NULL && !item_visible(ctx->top))
            (void)show_panel(ctx->panel_top);
        else
            (void)hide_panel(ctx->panel_top);
    }
    if (ctx->panel_bot != NULL) {
        if (ctx->bot != NULL && !item_visible(ctx->bot))
            (void)show_panel(ctx->panel_bot);
        else
            (void)hide_panel(ctx->panel_bot);
    }
}

static void portrange_request_reload(struct ui_app *app,
        struct portrange_ctx *ctx)
{
    ctx->reset_selection = true;
    ui_app_request_layout(app);
}

static int portrange_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct portrange_ctx *ctx = view->ctx;
    ITEM *cur = NULL;

    if (ctx->menu == NULL)
        return 0;
    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10): /* quit */
            view->result = 0;
            view->done = true;
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            if (edit_serv_portranges_new(ctx->vctx, ctx->ser_ptr) == 1)
                portrange_request_reload(app, ctx);
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            cur = current_item(ctx->menu);
            if (cur) {
                edit_serv_portranges_del(
                        ctx->vctx, atoi(item_name(cur)), ctx->ser_ptr);
                portrange_request_reload(app, ctx);
            }
            break;

        case 10:
        case 'e':
        case 'E':
            cur = current_item(ctx->menu);
            if (cur) {
                edit_serv_portranges_edit(
                        atoi(item_name(cur)), ctx->ser_ptr);
                portrange_request_reload(app, ctx);
            }
            break;

        case KEY_DOWN:
            menu_driver(ctx->menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(ctx->menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(ctx->menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(ctx->menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(ctx->menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(ctx->menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(ctx->menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(ctx->menu, REQ_LAST_ITEM);
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:SERVICE:EDIT:PORTRANGE]:");
            break;
    }
    return 0;
}

static void portrange_cursor(struct ui_view *view, struct ui_app *app)
{
    struct portrange_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->menu != NULL)
        pos_menu_cursor(ctx->menu);
}

static WINDOW *portrange_focus(struct ui_view *view)
{
    struct portrange_ctx *ctx = view->ctx;

    return ctx->win;
}

static const struct ui_topbar *portrange_topbar(struct ui_view *view)
{
    struct portrange_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static void portrange_destroy(struct ui_view *view)
{
    struct portrange_ctx *ctx = view->ctx;

    if (ctx != NULL)
        portrange_cleanup(ctx);
}

static const struct ui_view_ops portrange_ops = {
    .name = "service-portranges",
    .enter = portrange_enter,
    .layout = portrange_layout,
    .draw = portrange_draw,
    .key = portrange_key,
    .topbar = portrange_topbar,
    .focus_win = portrange_focus,
    .cursor = portrange_cursor,
    .destroy = portrange_destroy,
};

static void edit_serv_portranges(struct vrmr_ctx *vctx,
        struct vrmr_service *ser_ptr, const int *edit_se_xre)
{
    struct ui_app *app = ui_app_current();
    struct portrange_ctx ctx;
    struct ui_view *view = NULL;

    /* safety */
    vrmr_fatal_if_null(ser_ptr);
    if (app == NULL || !app->initialized)
        return;

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.ser_ptr = ser_ptr;
    ctx.edit_se_xre = edit_se_xre;
    view = ui_view_new(&portrange_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    portrange_cleanup(&ctx);
}

struct service_edit_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_service *ser_ptr;
    const int *sl_xre;

    WINDOW *win;
    WINDOW *form_sub;
    PANEL *panel;
    FIELD **fields;
    size_t n_fields;
    FORM *form;

    FIELD *activelabelfld, *activefld, *broadcastlabelfld, *broadcastfld,
            *commentlabelfld, *commentfld, *helperlabelfld, *helperfld,
            *norangewarningfld, *portrangesfld;

    int portranges_lines;
    int se_xre;
    int se_yle;
    bool fields_loaded;
    int cur_idx;
    int cur_row_off;
    int cur_col_off;
    bool restore_cur_idx;
    int built_rows;
    int built_cols;
    char active_buf[16];
    char broadcast_buf[16];
    char helper_buf[64];
    char comment_buf[512];
    bool field_changed[10];
    int retval;

    struct ui_topbar topbar;
    const char *keys[3];
    const char *cmds[3];
};

static int edit_service_save(struct service_edit_ctx *ctx)
{
    struct vrmr_ctx *vctx = ctx->vctx;
    struct vrmr_service *ser_ptr = ctx->ser_ptr;
    int retval = 0, result = 0, active = 0, broadcast = 0;
    char helper[sizeof(ser_ptr->helper)] = "";
    char comment[512] = "";
    size_t i = 0;
    struct vrmr_service tmp = *ser_ptr;

    vrmr_fatal_if_null(ser_ptr);
    config_audit_clear();

    for (i = 0; i < ctx->n_fields; i++) {
        if (field_status(ctx->fields[i]) == FALSE)
            continue;

        if (ctx->fields[i] == ctx->activefld) {
            active = tmp.active;
            if (strncasecmp(field_buffer(ctx->fields[i], 0), STR_YES,
                        StrLen(STR_YES)) == 0) {
                tmp.active = 1;
            } else {
                tmp.active = 0;
            }

            result = vctx->sf->tell(vctx->serv_backend, tmp.name, "ACTIVE",
                    tmp.active ? "Yes" : "No", 1, VRMR_TYPE_SERVICE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", gettext("saving to backend failed"));
                retval = -1;
                goto fail;
            }
            tmp.status = VRMR_ST_CHANGED;
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').",
                    STR_SERVICE, tmp.name, STR_HAS_BEEN_CHANGED, STR_ACTIVE,
                    STR_IS_NOW_SET_TO, tmp.active ? "Yes" : "No", STR_WAS,
                    active ? "Yes" : "No");
        } else if (ctx->fields[i] == ctx->broadcastfld) {
            broadcast = tmp.broadcast;
            if (strncasecmp(field_buffer(ctx->fields[i], 0), STR_YES,
                        StrLen(STR_YES)) == 0) {
                tmp.broadcast = 1;
            } else {
                tmp.broadcast = 0;
            }

            result = vctx->sf->tell(vctx->serv_backend, tmp.name, "BROADCAST",
                    tmp.broadcast ? "Yes" : "No", 1, VRMR_TYPE_SERVICE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", gettext("saving to backend failed"));
                retval = -1;
                goto fail;
            }
            tmp.status = VRMR_ST_CHANGED;
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').",
                    STR_SERVICE, tmp.name, STR_HAS_BEEN_CHANGED, STR_BROADCAST,
                    STR_IS_NOW_SET_TO, tmp.broadcast ? "Yes" : "No", STR_WAS,
                    broadcast ? "Yes" : "No");
        } else if (ctx->fields[i] == ctx->helperfld) {
            (void)strlcpy(helper, tmp.helper, sizeof(helper));
            copy_field2buf(
                    tmp.helper, field_buffer(ctx->fields[i], 0),
                    sizeof(tmp.helper));

            if (vrmr_validate_helper(tmp.helper) < 0) {
                vrmr_error(-1, VR_ERR,
                        gettext("invalid value for protocol helper"));
                retval = -1;
                goto fail;
            }

            if (vctx->sf->tell(vctx->serv_backend, tmp.name, "HELPER",
                        tmp.helper, 1, VRMR_TYPE_SERVICE) < 0) {
                vrmr_error(-1, VR_ERR, "%s", gettext("saving to backend failed"));
                retval = -1;
                goto fail;
            }
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').",
                    STR_SERVICE, tmp.name, STR_HAS_BEEN_CHANGED, STR_PROTOHELP,
                    STR_IS_NOW_SET_TO, tmp.helper, STR_WAS, helper);
        } else if (ctx->fields[i] == ctx->commentfld) {
            (void)field_buffer_trimmed(
                    ctx->fields[i], comment, sizeof(comment));
            result = vctx->sf->tell(vctx->serv_backend, tmp.name, "COMMENT",
                    comment, 1, VRMR_TYPE_SERVICE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", gettext("saving to backend failed"));
                retval = -1;
                goto fail;
            }
            config_audit_queue("%s '%s' %s: %s.", STR_SERVICE, tmp.name,
                    STR_HAS_BEEN_CHANGED, STR_COMMENT_CHANGED);
        }
    }
    *ser_ptr = tmp;
    config_audit_commit();
    return (retval);
fail:
    config_audit_clear();
    return (retval);
}

#define MAX_RANGES 4

static void edit_service_update_portrangesfld(struct service_edit_ctx *ctx)
{
    struct vrmr_service *ser_ptr = ctx->ser_ptr;
    struct vrmr_portdata *portrange_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    int i;
    const int lines = ctx->portranges_lines;
    int bsize = lines * 48;
    size_t x;

    if (ctx->portranges_lines == 0 || bsize == 0 || ctx->portrangesfld == NULL)
        return;

    char buffer[bsize];
    memset(buffer, 0, bsize);

    for (d_node = ser_ptr->PortrangeList.top, i = 1; d_node;
            d_node = d_node->next, i++) {
        vrmr_fatal_if_null(d_node->data);
        portrange_ptr = d_node->data;

        char line[49] = "";
        int size = 49;
        size_t len;

        if (i == MAX_RANGES && ser_ptr->PortrangeList.len > MAX_RANGES) {
            snprintf(line, sizeof(line),
                    gettext("%d more portrange(s). Press F6 to manage."),
                    ser_ptr->PortrangeList.len - (i - 1));
            goto finalize;
        }

        if (portrange_ptr->protocol == 6)
            strlcat(line, "TCP : ", size);
        else if (portrange_ptr->protocol == 17)
            strlcat(line, "UDP : ", size);
        else if (portrange_ptr->protocol == 1)
            strlcat(line, "ICMP: ", size);
        else if (portrange_ptr->protocol == 47)
            strlcat(line, "GRE : ", size);
        else if (portrange_ptr->protocol == 50)
            strlcat(line, "ESP : ", size);
        else if (portrange_ptr->protocol == 51)
            strlcat(line, "AH  : ", size);
        else {
            char proto[7];
            snprintf(proto, sizeof(proto), "%03d : ", portrange_ptr->protocol);
            strlcat(line, proto, size);
        }

        if (portrange_ptr->protocol == 6 || portrange_ptr->protocol == 17) {
            char range[64];

            if (portrange_ptr->src_high == 0 && portrange_ptr->dst_high == 0) {
                snprintf(range, sizeof(range), "%11d -> %d",
                        portrange_ptr->src_low, portrange_ptr->dst_low);
            } else if (portrange_ptr->src_high != 0 &&
                       portrange_ptr->dst_high == 0) {
                snprintf(range, sizeof(range),
                        "%5d:%5d -> %d                              ",
                        portrange_ptr->src_low, portrange_ptr->src_high,
                        portrange_ptr->dst_low);
            } else if (portrange_ptr->src_high == 0 &&
                       portrange_ptr->dst_high != 0) {
                snprintf(range, sizeof(range), "%11d -> %d:%d",
                        portrange_ptr->src_low, portrange_ptr->dst_low,
                        portrange_ptr->dst_high);
            } else {
                snprintf(range, sizeof(range), "%5d:%5d -> %d:%d",
                        portrange_ptr->src_low, portrange_ptr->src_high,
                        portrange_ptr->dst_low, portrange_ptr->dst_high);
            }
            strlcat(line, range, size);
        } else if (portrange_ptr->protocol == 1) {
            char range[64];
            if (portrange_ptr->dst_high < 0)
                snprintf(range, sizeof(range), "type: %d, code: any.",
                        portrange_ptr->dst_low);
            else
                snprintf(range, sizeof(range), "type: %d, code: %d.",
                        portrange_ptr->dst_low, portrange_ptr->dst_high);
            strlcat(line, range, size);
        } else {
            strlcat(line, gettext("uses no ports."), size);
        }
    finalize:
        /* pad line with spaces */
        len = StrMemLen(line);
        for (x = len; x < sizeof(line); x++) {
            line[x] = ' ';
            if (x == sizeof(line) - 1)
                line[x] = '\0';
        }
        strlcat(buffer, line, bsize);
        if (i == MAX_RANGES)
            break;
    }
    set_field_buffer_wrap(ctx->portrangesfld, 0, buffer);
}

static void service_edit_cleanup(struct service_edit_ctx *ctx)
{
    size_t i = 0;

    if (ctx->form != NULL) {
        (void)unpost_form(ctx->form);
        (void)free_form(ctx->form);
        ctx->form = NULL;
    }
    if (ctx->fields != NULL) {
        for (i = 0; i < ctx->n_fields; i++) {
            if (ctx->fields[i] != NULL)
                (void)free_field(ctx->fields[i]);
        }
        free(ctx->fields);
        ctx->fields = NULL;
        ctx->n_fields = 0;
        ctx->activelabelfld = NULL;
        ctx->activefld = NULL;
        ctx->broadcastlabelfld = NULL;
        ctx->broadcastfld = NULL;
        ctx->commentlabelfld = NULL;
        ctx->commentfld = NULL;
        ctx->helperlabelfld = NULL;
        ctx->helperfld = NULL;
        ctx->norangewarningfld = NULL;
        ctx->portrangesfld = NULL;
    }
    if (ctx->form_sub != NULL) {
        (void)ui_delwin(ctx->form_sub);
        ctx->form_sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
}

static void service_edit_build(struct service_edit_ctx *ctx, bool rebuild)
{
    struct vrmr_ctx *vctx = ctx->vctx;
    struct vrmr_service *ser_ptr = ctx->ser_ptr;
    int rows = 0, cols = 0, comment_y = 0, comment_x = 0;
    int height = 0, width = 0, starty = 0, startx = 0, max_height = 0;
    size_t field_num = 0, i = 0;
    int portranges_lines = 0;
    int compact = 0;

    /* get the screen dimentions for dynamically
     * sizing the window */
    max_height = getmaxy(stdscr);
    height = 24;
    if (height > max_height - 6)
        height = max_height - 6;
    if (height < 8)
        height = 8;
    width = 54;
    if (height >= 24)
        portranges_lines = height - 20;
    else if (height >= 18)
        portranges_lines = 1;
    ctx->portranges_lines = portranges_lines;

    /* place on the same y as "edit service" */
    vrmr_gui_win_get_offset(-1, -1, height, width,
            4, (*ctx->sl_xre) + 1, &starty, &startx);
    ctx->se_xre = startx + width;
    ctx->se_yle = starty + height;

    if (!ctx->fields_loaded) {
        (void)strlcpy(ctx->active_buf,
                ser_ptr->active ? STR_YES : STR_NO, sizeof(ctx->active_buf));
        (void)strlcpy(ctx->broadcast_buf,
                ser_ptr->broadcast ? STR_YES : STR_NO,
                sizeof(ctx->broadcast_buf));
        (void)strlcpy(
                ctx->helper_buf, ser_ptr->helper, sizeof(ctx->helper_buf));
        ctx->comment_buf[0] = '\0';
        /* load the comment from the backend */
        if (vctx->sf->ask(vctx->serv_backend, ser_ptr->name, "COMMENT",
                    ctx->comment_buf, sizeof(ctx->comment_buf),
                    VRMR_TYPE_SERVICE, 0) < 0)
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("error while loading the comment."));
        ctx->fields_loaded = true;
    }

    ctx->n_fields = 10;
    ctx->fields = (FIELD **)calloc(ctx->n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);

    /* active */
    ctx->activelabelfld = (ctx->fields[field_num++] =
                                  new_field_wrap(1, 10, 2, 0, 0, 0));
    set_field_buffer_wrap(ctx->activelabelfld, 0, gettext("Active"));
    field_opts_off(ctx->activelabelfld, O_ACTIVE);

    ctx->activefld = (ctx->fields[field_num++] =
                             new_field_wrap(1, 3, 3, 1, 0, 0));
    set_field_buffer_wrap(ctx->activefld, 0, ctx->active_buf);

    /* broadcast */
    ctx->broadcastlabelfld = (ctx->fields[field_num++] =
                                     new_field_wrap(1, 16, 5, 0, 0, 0));
    set_field_buffer_wrap(
            ctx->broadcastlabelfld, 0, gettext("Broadcast"));
    field_opts_off(ctx->broadcastlabelfld, O_ACTIVE);

    ctx->broadcastfld = (ctx->fields[field_num++] =
                                new_field_wrap(1, 3, 6, 1, 0, 0));
    set_field_buffer_wrap(ctx->broadcastfld, 0, ctx->broadcast_buf);

    /* helper */
    ctx->helperlabelfld = (ctx->fields[field_num++] =
                                  new_field_wrap(1, 16, 2, 16, 0, 0));
    set_field_buffer_wrap(
            ctx->helperlabelfld, 0, gettext("Protocol helper"));
    field_opts_off(ctx->helperlabelfld, O_ACTIVE);

    ctx->helperfld = (ctx->fields[field_num++] =
                             new_field_wrap(1, 32, 3, 17, 0, 0));
    set_field_buffer_wrap(ctx->helperfld, 0, ctx->helper_buf);

    ctx->commentlabelfld = (ctx->fields[field_num++] =
                                   new_field_wrap(1, 16, 8, 0, 0, 0));
    set_field_buffer_wrap(ctx->commentlabelfld, 0, gettext("Comment"));
    field_opts_off(ctx->commentlabelfld, O_ACTIVE);

    /* comment field size: compact on short terminals so portranges fit */
    comment_y = (height < 20) ? 4 : 5;
    comment_x = 48;
    ctx->commentfld = (ctx->fields[field_num++] =
                              new_field_wrap(comment_y, comment_x, 9, 1, 0, 0));
    set_field_buffer_wrap(ctx->commentfld, 0, ctx->comment_buf);

    {
        compact = (height < 20);
        int warn_row = compact ? 13 : 14;

        ctx->norangewarningfld = (ctx->fields[field_num++] =
                                         new_field_wrap(1, 48, warn_row, 1, 0, 0));
    }
    set_field_buffer_wrap(ctx->norangewarningfld, 0,
            gettext("Warning: no port(range)s defined!"));
    field_opts_off(ctx->norangewarningfld, O_VISIBLE | O_ACTIVE);
    set_field_just(ctx->norangewarningfld, JUSTIFY_CENTER);

    {
        int pport_rows = portranges_lines > 0 ? portranges_lines : 1;
        int pport_row = compact ? 15 : 17;
        ctx->portrangesfld = (ctx->fields[field_num++] =
                                     new_field_wrap(pport_rows, 48, pport_row,
                                             1, 0, 0));
    }
    field_opts_off(ctx->portrangesfld, O_ACTIVE);
    set_field_just(ctx->portrangesfld, JUSTIFY_CENTER);

    vrmr_fatal_if(ctx->n_fields != field_num);
    /* terminate */
    ctx->fields[ctx->n_fields] = NULL;

    for (i = 0; i < ctx->n_fields; i++) {
        // set field options
        set_field_back(ctx->fields[i], vccnf.color_win_rev);
        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        // restore status (new fields start clean)
        set_field_status(
                ctx->fields[i],
                (rebuild && ctx->field_changed[i]) ? TRUE : FALSE);
    }

    set_field_back(ctx->activelabelfld, vccnf.color_win);
    set_field_back(ctx->broadcastlabelfld, vccnf.color_win);
    set_field_back(ctx->helperlabelfld, vccnf.color_win);
    set_field_back(ctx->commentlabelfld, vccnf.color_win);
    set_field_back(ctx->portrangesfld, vccnf.color_win);

    set_field_back(ctx->norangewarningfld, vccnf.color_win);
    set_field_fore(ctx->norangewarningfld, vccnf.color_win_warn | A_BOLD);

    /* create window and panel */
    ctx->win = create_newwin(height, width, starty, startx,
            gettext("Edit Service"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    keypad(ctx->win, TRUE);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    /* create and post form */
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    (void)scale_form(ctx->form, &rows, &cols);
    (void)set_form_win(ctx->form, ctx->win);
    ctx->form_sub = derwin(ctx->win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->form_sub);
    (void)set_form_sub(ctx->form, ctx->form_sub);
    (void)post_form(ctx->form);

    if (rebuild && ctx->restore_cur_idx && ctx->cur_idx >= 0 &&
            (size_t)ctx->cur_idx < ctx->n_fields) {
        (void)set_current_field(ctx->form, ctx->fields[ctx->cur_idx]);
        for (i = 0; (int)i < ctx->cur_row_off; i++)
            form_driver_wrap(ctx->form, REQ_DOWN_CHAR);
        if (ctx->cur_col_off > 0) {
            form_driver_wrap(ctx->form, REQ_BEG_LINE);
            for (i = 0; (int)i < ctx->cur_col_off; i++)
                form_driver_wrap(ctx->form, REQ_NEXT_CHAR);
        }
    }

    /* print labels */
    mvwprintw(ctx->win, 1, 2, "%s: %s", gettext("Name"), ser_ptr->name);
    {
        int hint_row = compact ? 14 : 16;
        if (!compact || ser_ptr->PortrangeList.len > 0)
            mvwprintw(ctx->win, hint_row, 1,
                    gettext("Press <F6> to manage the portranges of this "
                            "service."));
    }

    edit_service_update_portrangesfld(ctx);
    if (ser_ptr->PortrangeList.len == 0)
        field_opts_on(ctx->norangewarningfld, O_VISIBLE);

    /* position the cursor in the active field */
    pos_form_cursor(ctx->form);
}

static int service_edit_enter(struct ui_view *view, struct ui_app *app)
{
    struct service_edit_ctx *ctx = view->ctx;

    (void)app;
    ctx->keys[0] = "F12";
    ctx->keys[1] = "F6";
    ctx->keys[2] = "F10";
    ctx->cmds[0] = gettext("help");
    ctx->cmds[1] = gettext("portranges");
    ctx->cmds[2] = gettext("back");
    ctx->topbar.title = gettext("Edit Service");
    ctx->topbar.keys = (const char **)ctx->keys;
    ctx->topbar.cmds = (const char **)ctx->cmds;
    ctx->topbar.n = 3;
    return 0;
}

static void service_edit_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct service_edit_ctx *ctx = view->ctx;
    bool rebuild = (ctx->form != NULL);
    size_t i = 0;
    int rows = 0, cols = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, rows, cols);
    if (rebuild && rows == ctx->built_rows && cols == ctx->built_cols)
        return;
    if (rebuild && ctx->fields != NULL) {
        form_driver_wrap(ctx->form, REQ_VALIDATION);
        for (i = 0; i < ctx->n_fields; i++)
            ctx->field_changed[i] =
                    (field_status(ctx->fields[i]) != FALSE);
        ctx->restore_cur_idx = false;
        ctx->cur_row_off = 0;
        ctx->cur_col_off = 0;
        pos_form_cursor(ctx->form);
        FIELD *cur = current_field(ctx->form);
        if (cur != NULL) {
            for (i = 0; i < ctx->n_fields; i++) {
                if (ctx->fields[i] == cur) {
                    int frows = 0, fcols = 0, frow = 0, fcol = 0, off = 0,
                        nbuf = 0;
                    ctx->cur_idx = (int)i;
                    ctx->restore_cur_idx = true;
                    if (ctx->form_sub != NULL &&
                            field_info(cur, &frows, &fcols, &frow, &fcol,
                                    &off, &nbuf) == E_OK) {
                        int wy = getcury(ctx->form_sub);
                        int wx = getcurx(ctx->form_sub);
                        ctx->cur_row_off = wy - frow;
                        ctx->cur_col_off = wx - fcol;
                        if (ctx->cur_row_off < 0)
                            ctx->cur_row_off = 0;
                        if (ctx->cur_row_off >= frows)
                            ctx->cur_row_off = frows - 1;
                        if (ctx->cur_col_off < 0)
                            ctx->cur_col_off = 0;
                        if (ctx->cur_col_off > fcols)
                            ctx->cur_col_off = fcols;
                    }
                    break;
                }
            }
        }
        field_capture_text(
                ctx->activefld, ctx->active_buf, sizeof(ctx->active_buf));
        field_capture_text(ctx->broadcastfld, ctx->broadcast_buf,
                sizeof(ctx->broadcast_buf));
        field_capture_text(
                ctx->helperfld, ctx->helper_buf, sizeof(ctx->helper_buf));
        field_capture_text(
                ctx->commentfld, ctx->comment_buf, sizeof(ctx->comment_buf));
    }
    service_edit_cleanup(ctx);
    service_edit_build(ctx, rebuild);
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void service_edit_draw(struct ui_view *view, struct ui_app *app)
{
    struct service_edit_ctx *ctx = view->ctx;

    if (ctx->win == NULL || ctx->form == NULL)
        return;

    /* print or erase warning about the group being empty. */
    if (ctx->ser_ptr->PortrangeList.len == 0)
        field_opts_on(ctx->norangewarningfld, O_VISIBLE);
    else
        field_opts_off(ctx->norangewarningfld, O_VISIBLE);

    if (ui_app_top(app) == view)
        (void)wrefresh(ctx->win);
}

static int service_edit_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct service_edit_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    if (ctx->form == NULL)
        return 0;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return 0;

    if (cur == ctx->commentfld) {
        not_defined = !(nav_field_comment(ctx->form, ch));
    } else if (cur == ctx->helperfld) {
        not_defined = !(nav_field_simpletext(ctx->form, ch));
    } else if (cur == ctx->activefld || cur == ctx->broadcastfld) {
        not_defined = !(nav_field_yesno(ctx->form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined == 1) {
        switch (ch) {
            case KEY_F(6):
            case 'e':
            case 'E':
                /* open portranges window */
                edit_serv_portranges(
                        ctx->vctx, ctx->ser_ptr, &ctx->se_xre);
                edit_service_update_portrangesfld(ctx);
                break;

            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                if (edit_service_save(ctx) < 0) {
                    vrmr_error(-1, "Error", "saving the service failed");
                    ctx->retval = -1;
                }
                if (vrmr_services_save_portranges(ctx->vctx, ctx->ser_ptr) <
                        0) {
                    vrmr_error(-1, "Error",
                            "saving the portranges failed");
                    ctx->retval = -1;
                }
                view->result = ctx->retval;
                view->done = true;
                break;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;

            case KEY_UP:
                form_driver_wrap(ctx->form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:SERVICE:EDIT]:");
                break;
        }
    }
    (void)app;
    return 0;
}

static void service_edit_cursor(struct ui_view *view, struct ui_app *app)
{
    struct service_edit_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        pos_form_cursor(ctx->form);
}

static WINDOW *service_edit_focus(struct ui_view *view)
{
    struct service_edit_ctx *ctx = view->ctx;

    return ctx->win;
}

static const struct ui_topbar *service_edit_topbar(struct ui_view *view)
{
    struct service_edit_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static void service_edit_destroy(struct ui_view *view)
{
    struct service_edit_ctx *ctx = view->ctx;

    if (ctx != NULL)
        service_edit_cleanup(ctx);
}

static const struct ui_view_ops service_edit_ops = {
    .name = "service-edit",
    .enter = service_edit_enter,
    .layout = service_edit_layout,
    .draw = service_edit_draw,
    .key = service_edit_key,
    .topbar = service_edit_topbar,
    .focus_win = service_edit_focus,
    .cursor = service_edit_cursor,
    .destroy = service_edit_destroy,
};

static int edit_service(struct vrmr_ctx *vctx,
        struct vrmr_services *services, const char *name,
        const int *sl_xre)
{
    struct ui_app *app = ui_app_current();
    struct service_edit_ctx ctx;
    struct ui_view *view = NULL;
    struct vrmr_service *ser_ptr = NULL;

    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(services);

    /* search the service */
    if (!(ser_ptr = vrmr_search_service(services, name))) {
        vrmr_error(-1, VR_INTERR, "service '%s' was not found", name);
        return (-1);
    }
    if (app == NULL || !app->initialized)
        return 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.ser_ptr = ser_ptr;
    ctx.sl_xre = sl_xre;
    view = ui_view_new(&service_edit_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    service_edit_cleanup(&ctx);
    return (ctx.retval);
}

static int rename_service(struct vrmr_ctx *vctx, struct vrmr_services *services,
        struct vrmr_rules *rules, char *cur_name_ptr, char *new_name_ptr)
{
    int result = 0;
    struct vrmr_service *ser_ptr = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    int changed = 0;
    char old_ser_name[VRMR_MAX_SERVICE] = "";

    vrmr_fatal_if_null(cur_name_ptr);
    vrmr_fatal_if_null(new_name_ptr);
    vrmr_fatal_if_null(services);
    vrmr_fatal_if_null(rules);

    (void)strlcpy(old_ser_name, cur_name_ptr, sizeof(old_ser_name));

    if (strcmp(old_ser_name, new_name_ptr) == 0 ||
            vrmr_search_service(services, new_name_ptr) != NULL) {
        vrmr_error(-1, VR_ERR, gettext("service '%s' already exists."),
                new_name_ptr);
        return (-1);
    }

    ser_ptr = vrmr_search_service(services, old_ser_name);
    if (ser_ptr == NULL) {
        vrmr_error(-1, VR_INTERR, "service not found");
        return (-1);
    }
    if (strlen(new_name_ptr) >= sizeof(ser_ptr->name)) {
        vrmr_error(-1, VR_INTERR, "buffer overflow");
        return (-1);
    }

    result = vctx->sf->rename(
            vctx->serv_backend, old_ser_name, new_name_ptr, VRMR_TYPE_SERVICE);
    if (result != 0)
        return (-1);

    (void)strlcpy(ser_ptr->name, new_name_ptr, sizeof(ser_ptr->name));

    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        if (strcmp(rule_ptr->service, old_ser_name) == 0) {
            strlcpy(rule_ptr->service, new_name_ptr, sizeof(rule_ptr->service));
            changed = 1;
        }
    }
    if (changed == 1) {
        if (vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR, "%s", gettext("saving rules failed."));
            goto rollback;
        }
    }

    vrmr_audit("%s '%s' %s '%s'.", STR_SERVICE, old_ser_name,
            STR_HAS_BEEN_RENAMED_TO, new_name_ptr);
    return (0);

rollback:
    if (changed == 1) {
        for (d_node = rules->list.top; d_node; d_node = d_node->next) {
            rule_ptr = d_node->data;
            if (rule_ptr != NULL &&
                    strcmp(rule_ptr->service, new_name_ptr) == 0) {
                strlcpy(rule_ptr->service, old_ser_name,
                        sizeof(rule_ptr->service));
            }
        }
        if (vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("rolling back service rename in rules failed."));
        }
    }
    (void)strlcpy(ser_ptr->name, old_ser_name, sizeof(ser_ptr->name));
    if (vctx->sf->rename(vctx->serv_backend, new_name_ptr, old_ser_name,
                VRMR_TYPE_SERVICE) != 0) {
        vrmr_error(-1, VR_ERR, "%s", gettext("rolling back service rename failed."));
    }
    return (-1);
}

struct services_view_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_services *services;
    struct vrmr_rules *rules;
    struct vrmr_regex *reg;

    WINDOW *win;
    WINDOW *win_top;
    WINDOW *win_bot;
    WINDOW *menu_sub;
    PANEL *panel;
    PANEL *panel_top;
    PANEL *panel_bot;
    MENU *menu;
    ITEM **items;
    unsigned int list_items;
    ITEM *top, *bot;

    int sl_xre;
    int sl_yle;
    int selected;
    char sel_name[VRMR_MAX_SERVICE];
    bool reset_selection;
    int built_rows;
    int built_cols;

    struct ui_topbar topbar;
    const char *keys[6];
    const char *cmds[6];
};

static void services_list_cleanup(struct services_view_ctx *ctx)
{
    unsigned int i = 0;

    if (ctx->menu != NULL) {
        (void)unpost_menu(ctx->menu);
        (void)free_menu(ctx->menu);
        ctx->menu = NULL;
    }
    if (ctx->items != NULL) {
        for (i = 0; i < ctx->list_items; ++i) {
            if (ctx->items[i] != NULL)
                (void)free_item(ctx->items[i]);
        }
        free(ctx->items);
        ctx->items = NULL;
    }
    if (ctx->menu_sub != NULL) {
        (void)ui_delwin(ctx->menu_sub);
        ctx->menu_sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->panel_top != NULL) {
        (void)del_panel(ctx->panel_top);
        ctx->panel_top = NULL;
    }
    if (ctx->panel_bot != NULL) {
        (void)del_panel(ctx->panel_bot);
        ctx->panel_bot = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
    if (ctx->win_top != NULL) {
        (void)ui_delwin(ctx->win_top);
        ctx->win_top = NULL;
    }
    if (ctx->win_bot != NULL) {
        (void)ui_delwin(ctx->win_bot);
        ctx->win_bot = NULL;
    }
    ctx->list_items = 0;
    ctx->top = NULL;
    ctx->bot = NULL;
}

static void services_list_build(struct services_view_ctx *ctx)
{
    struct vrmr_services *services = ctx->services;
    int i = 0;
    int height = 0, width = 34, startx = 0, starty = 0;
    struct vrmr_service *ser_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    height = getmaxy(stdscr) - 8;
    /* place on the same y as "edit service" */
    vrmr_gui_win_get_offset(-1, -1, height, width, 4, 1, &starty, &startx);
    ctx->sl_xre = startx + width;
    ctx->sl_yle = starty + height;

    ctx->list_items = services->list.len;
    ctx->items = (ITEM **)calloc(ctx->list_items + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->items);

    for (i = 0, d_node = services->list.top; d_node;
            d_node = d_node->next, i++) {
        vrmr_fatal_if_null(d_node->data);
        ser_ptr = d_node->data;
        ctx->items[i] = new_item(ser_ptr->name, NULL);
    }
    ctx->items[ctx->list_items] = (ITEM *)NULL;

    if (ctx->list_items > 0) {
        ctx->top = ctx->items[0];
        ctx->bot = ctx->items[ctx->list_items - 1];
    } else {
        ctx->top = NULL;
        ctx->bot = NULL;
    }

    ctx->win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(ctx->win);
    (void)wbkgd(ctx->win, vccnf.color_win);
    keypad(ctx->win, TRUE);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    ctx->menu = new_menu((ITEM **)ctx->items);
    vrmr_fatal_if_null(ctx->menu);
    set_menu_win(ctx->menu, ctx->win);
    ctx->menu_sub = derwin(ctx->win, height - 7, width - 2, 3, 1);
    vrmr_fatal_if_null(ctx->menu_sub);
    set_menu_sub(ctx->menu, ctx->menu_sub);
    set_menu_format(ctx->menu, height - 8, 1);
    (void)box(ctx->win, 0, 0);
    print_in_middle(
            ctx->win, 1, 0, width, gettext("Services"), vccnf.color_win);

    mvwaddch(ctx->win, 2, 0, ACS_LTEE);
    mvwhline(ctx->win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(ctx->win, 2, width - 1, ACS_RTEE);

    set_menu_back(ctx->menu, vccnf.color_win);
    set_menu_fore(ctx->menu, vccnf.color_win_rev);
    post_menu(ctx->menu);

    if (ctx->list_items > 0) {
        int idx = ctx->selected;
        if (idx < 0 || (unsigned int)idx >= ctx->list_items)
            idx = 0;
        if (ctx->sel_name[0] != '\0') {
            for (i = 0; i < (int)ctx->list_items; i++) {
                if (strcmp((char *)item_name(ctx->items[i]),
                            ctx->sel_name) == 0) {
                    idx = i;
                    break;
                }
            }
        }
        (void)set_current_item(ctx->menu, ctx->items[idx]);
    }

    mvwaddch(ctx->win, height - 5, 0, ACS_LTEE);
    mvwhline(ctx->win, height - 5, 1, ACS_HLINE, width - 2);
    mvwaddch(ctx->win, height - 5, width - 1, ACS_RTEE);

    mvwprintw(ctx->win, height - 4, 2, "<RET> %s", STR_EDIT);
    mvwprintw(ctx->win, height - 3, 2, "<INS> %s", STR_NEW);
    mvwprintw(ctx->win, height - 2, 2, "<DEL> %s", STR_REMOVE);

    /* create the top and bottom fields */
    ctx->win_top = newwin(1, 6, 6, 27);
    vrmr_fatal_if_null(ctx->win_top);
    (void)wbkgd(ctx->win_top, vccnf.color_win);
    ctx->panel_top = new_panel(ctx->win_top);
    vrmr_fatal_if_null(ctx->panel_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(ctx->win_top, "(%s)", gettext("more"));
    hide_panel(ctx->panel_top);

    ctx->win_bot = newwin(1, 6, height - 1, 27);
    vrmr_fatal_if_null(ctx->win_bot);
    (void)wbkgd(ctx->win_bot, vccnf.color_win);
    ctx->panel_bot = new_panel(ctx->win_bot);
    vrmr_fatal_if_null(ctx->panel_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(ctx->win_bot, "(%s)", gettext("more"));
    hide_panel(ctx->panel_bot);
}

static int services_list_enter(struct ui_view *view, struct ui_app *app)
{
    struct services_view_ctx *ctx = view->ctx;

    (void)app;
    ctx->keys[0] = "F12";
    ctx->keys[1] = "INS";
    ctx->keys[2] = "DEL";
    ctx->keys[3] = "r";
    ctx->keys[4] = "RET";
    ctx->keys[5] = "F10";
    ctx->cmds[0] = gettext("help");
    ctx->cmds[1] = gettext("new");
    ctx->cmds[2] = gettext("del");
    ctx->cmds[3] = gettext("rename");
    ctx->cmds[4] = gettext("edit");
    ctx->cmds[5] = gettext("back");
    ctx->topbar.title = gettext("Services");
    ctx->topbar.keys = (const char **)ctx->keys;
    ctx->topbar.cmds = (const char **)ctx->cmds;
    ctx->topbar.n = 6;
    return 0;
}

static void services_list_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct services_view_ctx *ctx = view->ctx;
    int rows = 0, cols = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, rows, cols);
    if (ctx->win != NULL && !ctx->reset_selection && rows == ctx->built_rows &&
            cols == ctx->built_cols)
        return;
    if (ctx->reset_selection) {
        ctx->selected = 0;
        ctx->sel_name[0] = '\0';
        ctx->reset_selection = false;
    } else if (ctx->menu != NULL) {
        ITEM *cur = current_item(ctx->menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            const char *name = item_name(cur);
            if (idx >= 0 && (unsigned int)idx < ctx->list_items) {
                ctx->selected = idx;
                if (name != NULL)
                    (void)strlcpy(ctx->sel_name, name,
                            sizeof(ctx->sel_name));
            }
        }
    }
    services_list_cleanup(ctx);
    services_list_build(ctx);
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void services_list_draw(struct ui_view *view, struct ui_app *app)
{
    struct services_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->panel_top != NULL) {
        if (ctx->top != NULL && !item_visible(ctx->top))
            (void)show_panel(ctx->panel_top);
        else
            (void)hide_panel(ctx->panel_top);
    }
    if (ctx->panel_bot != NULL) {
        if (ctx->bot != NULL && !item_visible(ctx->bot))
            (void)show_panel(ctx->panel_bot);
        else
            (void)hide_panel(ctx->panel_bot);
    }
}

static void services_list_request_reload(struct ui_app *app,
        struct services_view_ctx *ctx)
{
    ctx->reset_selection = true;
    ui_app_request_layout(app);
}

static int services_list_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct services_view_ctx *ctx = view->ctx;
    int result = 0;
    char *new_name_ptr = NULL;
    char save_ser_name[VRMR_MAX_SERVICE] = "";
    char target_name[VRMR_MAX_SERVICE] = "";
    ITEM *cur = NULL;

    if (ctx->menu == NULL)
        return 0;
    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10): // quit
            view->result = 0;
            view->done = true;
            break;

        case 'r':
        case 'R':
            cur = current_item(ctx->menu);
            target_name[0] = '\0';
            if (cur != NULL) {
                const char *n = item_name(cur);
                if (n != NULL)
                    (void)strlcpy(
                            target_name, n, sizeof(target_name));
            }
            new_name_ptr = input_box(32, gettext("Rename Service"),
                    STR_PLEASE_ENTER_THE_NAME);
            if (target_name[0] != '\0' && new_name_ptr != NULL) {
                if (vrmr_validate_servicename(
                            new_name_ptr, ctx->reg->servicename) == 0) {
                    result = rename_service(ctx->vctx, ctx->services,
                            ctx->rules, target_name, new_name_ptr);
                    if (result == 0) {
                        services_list_request_reload(app, ctx);
                    } else {
                        vrmr_error(-1, VR_ERR, "%s", STR_RENAME_FAILED);
                    }
                }
            }
            free(new_name_ptr);
            break;

        case KEY_IC: // insert
        case 'i':
        case 'I':
            new_name_ptr = input_box(32, gettext("New Service"),
                    gettext("Please enter the name of the new "
                            "service"));
            if (new_name_ptr != NULL) {
                if (vrmr_validate_servicename(
                            new_name_ptr, ctx->reg->servicename) == 0) {
                    if ((vrmr_search_service(
                                 ctx->services, new_name_ptr) != NULL)) {
                        vrmr_error(-1, VR_ERR,
                                gettext("service %s already exists."),
                                new_name_ptr);
                    } else {
                        result = vrmr_new_service(ctx->vctx, ctx->services,
                                new_name_ptr, VRMR_TYPE_SERVICE);
                        if (result == 0) {
                            /* example: "service 'X-5' has been created" */
                            vrmr_audit("%s '%s' %s.", STR_SERVICE,
                                    new_name_ptr, STR_HAS_BEEN_CREATED);

                            edit_service(ctx->vctx, ctx->services,
                                    new_name_ptr, &ctx->sl_xre);
                            services_list_request_reload(app, ctx);
                        } else {
                            vrmr_error(-1, VR_ERR,
                                    "%s", gettext("creating new service "
                                            "failed."));
                        }
                    }
                } else {
                    vrmr_error(-1, VR_ERR,
                            gettext("service name %s is invalid."),
                            new_name_ptr);
                }
                free(new_name_ptr);
            }
            break;

        case KEY_DC: // delete
        case 'd':
        case 'D': {
            bool has_cur = false;
            cur = current_item(ctx->menu);
            save_ser_name[0] = '\0';
            if (cur != NULL) {
                const char *n = item_name(cur);
                has_cur = true;
                if (n != NULL)
                    (void)strlcpy(
                            save_ser_name, n, sizeof(save_ser_name));
            }
            if (has_cur &&
                    confirm(gettext("Delete"), gettext("Are you sure?"),
                            vccnf.color_win_note,
                            vccnf.color_win_note_rev | A_BOLD, 0) == 1) {
                result = vrmr_delete_service(ctx->vctx, ctx->services,
                        save_ser_name, VRMR_TYPE_SERVICE);
                if (result < 0) {
                    vrmr_error(-1, VR_ERR, "%s.", STR_DELETE_FAILED);
                } else {
                    /* example: "service 'X-5' has been deleted." */
                    vrmr_audit("%s '%s' %s.", STR_SERVICE, save_ser_name,
                            STR_HAS_BEEN_DELETED);
                    services_list_request_reload(app, ctx);
                }
            }
            break;
        }

        case KEY_DOWN:
            menu_driver(ctx->menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(ctx->menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(ctx->menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(ctx->menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(ctx->menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(ctx->menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(ctx->menu, REQ_FIRST_ITEM); // page up
            break;
        case KEY_END:
            menu_driver(ctx->menu, REQ_LAST_ITEM); // end
            break;

        case KEY_RIGHT:
        case 10: // enter
        case 'e':
        case 'E':
            cur = current_item(ctx->menu);
            if (cur) {
                (void)edit_service(ctx->vctx, ctx->services,
                        item_name(cur), &ctx->sl_xre);
            }
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:SERVICES]:");
            break;
    }
    return 0;
}

static void services_list_cursor(struct ui_view *view, struct ui_app *app)
{
    struct services_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->menu != NULL)
        pos_menu_cursor(ctx->menu);
}

static WINDOW *services_list_focus(struct ui_view *view)
{
    struct services_view_ctx *ctx = view->ctx;

    return ctx->win;
}

static const struct ui_topbar *services_list_topbar(struct ui_view *view)
{
    struct services_view_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static void services_list_destroy(struct ui_view *view)
{
    struct services_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        services_list_cleanup(ctx);
}

static const struct ui_view_ops services_list_ops = {
    .name = "services-list",
    .enter = services_list_enter,
    .layout = services_list_layout,
    .draw = services_list_draw,
    .key = services_list_key,
    .topbar = services_list_topbar,
    .focus_win = services_list_focus,
    .cursor = services_list_cursor,
    .destroy = services_list_destroy,
};

void services_section(struct vrmr_ctx *vctx, struct vrmr_services *services,
        struct vrmr_rules *rules, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct services_view_ctx ctx;
    struct ui_view *view = NULL;

    /* safety */
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(services);
    vrmr_fatal_if_null(rules);
    if (app == NULL || !app->initialized)
        return;

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.services = services;
    ctx.rules = rules;
    ctx.reg = reg;
    view = ui_view_new(&services_list_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    services_list_cleanup(&ctx);
}
