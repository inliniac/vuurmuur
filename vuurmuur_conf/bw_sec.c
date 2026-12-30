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

struct trafvol_ctx {
    struct vrmr_config *conf;
    struct vrmr_interfaces *interfaces;
    PANEL *panel;
    WINDOW *win;
    WINDOW *sub;
    FIELD **fields;
    FORM *form;
    size_t n_fields;
    unsigned int ifac_num;
    int height;
    int width;
    int starty;
    int startx;
    int max_height;
    int max_onscreen;
    bool have_geometry;
    int update_interval;
    int slept_us;
    int retval;
    struct ui_topbar topbar;
    const char *key_choices[2];
    const char *cmd_choices[2];
};

/*  bandwidth_get_iface

    Sum the daemon's hourly traffic records for one interface over a date
    range. `days' == 0 means the rest of the start month.

    Returncodes:
        1: data found
        0: no data
       -1: error
*/
static int bandwidth_get_iface(struct vrmr_config *conf, const char *device,
        unsigned int year, int month, int start_day, int days,
        struct vrmr_traffic_counters *sum)
{
    return vrmr_traffic_read_days(
            conf, device, (int)year, month, start_day, days, sum);
}

static void create_bw_string(unsigned int mb, char *str, size_t len);

static void create_bw_string_bytes(
        uint64_t bytes, char *str, size_t len)
{
    uint64_t mb = bytes / (1024 * 1024);

    if (mb > UINT_MAX)
        mb = UINT_MAX;
    create_bw_string((unsigned int)mb, str, len);
}

static void fill_bw_cells(struct trafvol_ctx *ctx, unsigned int iface_idx,
        unsigned int col_in, unsigned int col_out, struct vrmr_config *conf,
        const struct vrmr_interface *iface_ptr, unsigned int year, int month,
        int start_day, int days)
{
    struct vrmr_traffic_counters sum;
    char bw_str[6] = "";
    int result;

    result = bandwidth_get_iface(
            conf, iface_ptr->device, year, month, start_day, days, &sum);
    if (result == 1) {
        create_bw_string_bytes(sum.rx_bytes, bw_str, sizeof(bw_str));
        set_field_buffer_wrap(
                ctx->fields[(11 * iface_idx) + col_in], 0, bw_str);
        create_bw_string_bytes(sum.tx_bytes, bw_str, sizeof(bw_str));
        set_field_buffer_wrap(
                ctx->fields[(11 * iface_idx) + col_out], 0, bw_str);
    } else if (result == 0) {
        set_field_buffer_wrap(
                ctx->fields[(11 * iface_idx) + col_in], 0, "  -  ");
        set_field_buffer_wrap(
                ctx->fields[(11 * iface_idx) + col_out], 0, "  -  ");
    } else {
        set_field_buffer_wrap(ctx->fields[(11 * iface_idx) + col_in], 0,
                gettext("error"));
        set_field_buffer_wrap(ctx->fields[(11 * iface_idx) + col_out], 0,
                gettext("error"));
    }
}

/*  trafvol_section_init

    This function creates the trafvol section window and the fields inside it.
*/
static void trafvol_section_init(struct trafvol_ctx *ctx, int height,
        int width, int starty, int startx, unsigned int ifac_num)
{
    size_t i = 0;
    int rows = 0, cols = 0;
    int max_height = 0, max_width = 0, toprow = 0, num_rows = (int)ifac_num;
    unsigned int ifacs = 0, ifac_fields = 0, ifac_start = 4;

    /* get and check the screen dimentions */
    getmaxyx(stdscr, max_height, max_width);
    vrmr_fatal_if(width > max_width || height > max_height);

    /* set the number of fields:

        interfacename,
        today in, today out,
        yesterday in, yesterday out,
        7 days in, 7 days out,
        this month in, this month out,
        last month in, last month out
    */
    ctx->n_fields = 11 * (size_t)ifac_num;

    /* alloc the needed memory */
    ctx->fields =
            (FIELD **)calloc(ctx->n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);

    /* create iface stats fields */
    for (ifacs = 0, ifac_fields = 0; ifacs < ifac_num; ifacs++) {
        toprow = (int)(ifac_start + ifacs);

        /* interface name */
        ctx->fields[ifac_fields] =
                new_field_wrap(1, 15, toprow, 0, 0, 1);
        set_field_buffer_wrap(
                ctx->fields[ifac_fields], 1, "ifacname");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 16, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "t-in");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 22, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "t-ou");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 28, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "y-in");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 34, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "y-ou");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 40, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "7-in");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 46, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "7-ou");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 52, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "t-in");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 58, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "t-ou");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 64, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "l-in");
        ifac_fields++;

        ctx->fields[ifac_fields] =
                new_field_wrap(1, 5, toprow, 70, 0, 1);
        set_field_buffer_wrap(ctx->fields[ifac_fields], 1, "l-ou");
        ifac_fields++;
    }

    /* terminate the field array */
    ctx->fields[ctx->n_fields] = NULL;

    /* create the window and the panel */
    ctx->win = create_newwin(height, width, starty, startx,
            gettext("Traffic Volume Section"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);

    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    /* field options */
    for (i = 0; i < ctx->n_fields; i++) {
        set_field_back(ctx->fields[i], vccnf.color_win);
        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        set_field_status(ctx->fields[i], FALSE);
    }

    /* Create the form and post it */
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    /* Calculate the area required for the form */
    scale_form(ctx->form, &rows, &cols);
    keypad(ctx->win, TRUE);
    /* Set main window and sub window */
    set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->sub);
    set_form_sub(ctx->form, ctx->sub);
    vrmr_fatal_if(post_form(ctx->form) != E_OK);

    mvwprintw(ctx->win, 3, 2, gettext("Interface"));
    mvwprintw(ctx->win, 2, 18, gettext("Today"));
    mvwprintw(ctx->win, 3, 18, gettext("In"));
    mvwprintw(ctx->win, 3, 24, gettext("Out"));
    mvwprintw(ctx->win, 2, 30, gettext("Yesterday"));
    mvwprintw(ctx->win, 3, 30, gettext("In"));
    mvwprintw(ctx->win, 3, 36, gettext("Out"));
    mvwprintw(ctx->win, 2, 42, gettext("7-days"));
    mvwprintw(ctx->win, 3, 42, gettext("In"));
    mvwprintw(ctx->win, 3, 48, gettext("Out"));
    mvwprintw(ctx->win, 2, 54, gettext("This month"));
    mvwprintw(ctx->win, 3, 54, gettext("In"));
    mvwprintw(ctx->win, 3, 60, gettext("Out"));
    mvwprintw(ctx->win, 2, 66, gettext("Last month"));
    mvwprintw(ctx->win, 3, 66, gettext("In"));
    mvwprintw(ctx->win, 3, 72, gettext("Out"));
    mvwhline(ctx->win, 4, 1, ACS_HLINE, 76);
    mvwaddch(ctx->win, 4, 0, ACS_LTEE);
    mvwaddch(ctx->win, 4, 77, ACS_RTEE);

    mvwvline(ctx->win, 5, 17, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 17, ACS_TTEE);
    mvwvline(ctx->win, 5, 23, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 23, ACS_TTEE);
    mvwvline(ctx->win, 5, 29, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 29, ACS_TTEE);
    mvwvline(ctx->win, 5, 35, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 35, ACS_TTEE);
    mvwvline(ctx->win, 5, 41, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 41, ACS_TTEE);
    mvwvline(ctx->win, 5, 47, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 47, ACS_TTEE);
    mvwvline(ctx->win, 5, 53, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 53, ACS_TTEE);
    mvwvline(ctx->win, 5, 59, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 59, ACS_TTEE);
    mvwvline(ctx->win, 5, 65, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 65, ACS_TTEE);
    mvwvline(ctx->win, 5, 71, ACS_VLINE, num_rows);
    mvwaddch(ctx->win, 4, 71, ACS_TTEE);

    /* don't print this line if it overlaps with the window border */
    if (5 + num_rows + 1 < height) {
        mvwhline(ctx->win, 5 + num_rows, 1, ACS_HLINE, 76);
        mvwaddch(ctx->win, 5 + num_rows, 0, ACS_LTEE);
        mvwaddch(ctx->win, 5 + num_rows, 77, ACS_RTEE);
    }

    mvwaddch(ctx->win, 5 + num_rows, 17, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 23, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 29, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 35, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 41, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 47, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 53, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 59, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 65, ACS_BTEE);
    mvwaddch(ctx->win, 5 + num_rows, 71, ACS_BTEE);
}

static void trafvol_section_cleanup_widgets(struct trafvol_ctx *ctx)
{
    if (ctx == NULL)
        return;
    if (ctx->form != NULL) {
        (void)unpost_form(ctx->form);
        (void)free_form(ctx->form);
        ctx->form = NULL;
    }
    if (ctx->fields != NULL) {
        for (size_t i = 0; i < ctx->n_fields; i++) {
            if (ctx->fields[i] != NULL)
                (void)free_field(ctx->fields[i]);
        }
        free(ctx->fields);
        ctx->fields = NULL;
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
    ctx->n_fields = 0;
}

static void create_bw_string(unsigned int mb, char *str, size_t len)
{
    vrmr_fatal_if_null(str);

    if (mb == 0)
        snprintf(str, len, "  0 M");
    else if (mb > 0 && mb < 10)
        snprintf(str, len, "%u.0 M", mb);
    else if (mb >= 10 && mb < 100)
        snprintf(str, len, " %u M", mb);
    else if (mb >= 100 && mb < 1000)
        snprintf(str, len, "%u M", mb);
    else if (mb >= 1000 && mb < 10000)
        snprintf(str, len, "%2.2fG", (float)mb / 1024);
    else if (mb >= 10000 && mb < 100000)
        snprintf(str, len, "%2.1fG", (float)mb / 1024);
    else if (mb >= 100000 && mb < 1000000)
        snprintf(str, len, "%uG", mb / 1024);
    else if (mb >= 1000000UL && mb < 10000000UL)
        snprintf(str, len, "%2.2fT", (float)mb / (1024 * 1024));
    else if (mb >= 10000000UL && mb < 100000000UL)
        snprintf(str, len, "%2.1fT", (float)mb / (1024 * 1024));
    else
        snprintf(str, len, "%uT", mb / (1024 * 1024));
}

/*  trafvol_section

    This section shows bandwidth usage of the system.

    Returncodes:
        0: ok
        -1: error
*/
static void trafvol_section_refresh(struct trafvol_ctx *ctx)
{
    unsigned int i = 0;
    struct vrmr_interface *iface_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    int year = 0, month = 0;
    time_t cur_time, yesterday_time, lastweek_time;
    struct tm cur_tm, yesterday_tm, lastweek_tm;

    ctx->slept_us = 0;
    vrmr_debug(LOW, "slept_us: %d, update_interval: %d.", ctx->slept_us,
            ctx->update_interval);
    vrmr_debug(HIGH, "slept_so_far: %d -> now print.", ctx->slept_us);

    /* get the time */
    cur_time = time(NULL);
    vrmr_fatal_if(cur_time == -1);
    yesterday_time = cur_time - 86400;
    lastweek_time = cur_time - (86400 * 7);

    vrmr_fatal_if(localtime_r(&cur_time, &cur_tm) == NULL);
    vrmr_fatal_if(localtime_r(&yesterday_time, &yesterday_tm) == NULL);
    vrmr_fatal_if(localtime_r(&lastweek_time, &lastweek_tm) == NULL);

    /* update data here */
    for (d_node = ctx->interfaces->list.top, i = 0;
            d_node && i < ctx->ifac_num; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        iface_ptr = d_node->data;

        if (iface_ptr->device_virtual == TRUE)
            continue;

        /* interface name */
        set_field_buffer_wrap(ctx->fields[11 * i], 0, iface_ptr->name);

        fill_bw_cells(ctx, i, 1, 2, ctx->conf, iface_ptr,
                (unsigned int)(cur_tm.tm_year + 1900), cur_tm.tm_mon + 1,
                cur_tm.tm_mday, 1);

        fill_bw_cells(ctx, i, 3, 4, ctx->conf, iface_ptr,
                (unsigned int)(yesterday_tm.tm_year + 1900),
                yesterday_tm.tm_mon + 1, yesterday_tm.tm_mday, 1);

        fill_bw_cells(ctx, i, 5, 6, ctx->conf, iface_ptr,
                (unsigned int)(lastweek_tm.tm_year + 1900),
                lastweek_tm.tm_mon + 1, lastweek_tm.tm_mday, 7);

        fill_bw_cells(ctx, i, 7, 8, ctx->conf, iface_ptr,
                (unsigned int)(cur_tm.tm_year + 1900), cur_tm.tm_mon + 1, 1,
                0);

        year = cur_tm.tm_year + 1900;
        month = cur_tm.tm_mon;
        if (month == 0) {
            month = 12;
            year = year - 1;
        }
        fill_bw_cells(ctx, i, 9, 10, ctx->conf, iface_ptr,
                (unsigned int)year, month, 1, 0);

        /* update the line */
        i++;
    }
}

static int trafvol_section_enter(struct ui_view *view, struct ui_app *app)
{
    struct trafvol_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("back");
    ctx->topbar.title = gettext("Traffic Volume");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 2;
    ctx->update_interval = 10000000;
    ctx->slept_us = 0;
    return 0;
}

static void trafvol_section_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct trafvol_ctx *ctx = view->ctx;
    struct vrmr_interface *iface_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    unsigned int ifac_num = 0;
    int max_height = 0, max_onscreen = 0;
    int height = 0, width = 78, starty = 4, startx = 1;

    (void)app;
    (void)area;

    max_height = getmaxy(stdscr);
    max_onscreen = max_height - 8 - 6;

    /* count the number of non virtual interfaces */
    for (d_node = ctx->interfaces->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        iface_ptr = d_node->data;

        if (iface_ptr->device_virtual == FALSE) {
            ifac_num++;
        }
    }
    if (ifac_num > (unsigned int)max_onscreen)
        ifac_num = (unsigned int)max_onscreen;
    height = max_height - 8;

    if (ctx->have_geometry && ctx->max_height == max_height &&
            ctx->max_onscreen == max_onscreen && ctx->height == height &&
            ctx->width == width && ctx->starty == starty &&
            ctx->startx == startx && ctx->ifac_num == ifac_num)
        return;

    trafvol_section_cleanup_widgets(ctx);
    ctx->max_height = max_height;
    ctx->max_onscreen = max_onscreen;
    ctx->height = height;
    ctx->width = width;
    ctx->starty = starty;
    ctx->startx = startx;
    ctx->ifac_num = ifac_num;
    ctx->have_geometry = true;

    trafvol_section_init(ctx, height, width, starty, startx, ifac_num);
    if (ctx->win == NULL) {
        ctx->retval = -1;
        view->result = -1;
        view->done = true;
        return;
    }
    keypad(ctx->win, TRUE);
    trafvol_section_refresh(ctx);
}

static int trafvol_section_tick(struct ui_view *view, struct ui_app *app)
{
    struct trafvol_ctx *ctx = view->ctx;

    if (ctx->slept_us < ctx->update_interval)
        ctx->slept_us += 100000;
    if (ctx->slept_us >= ctx->update_interval) {
        ctx->slept_us = 0;
        trafvol_section_refresh(ctx);
        ui_app_mark_dirty(app);
    }
    return 0;
}

static int trafvol_section_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct trafvol_ctx *ctx = view->ctx;

    (void)app;
    switch (ch) {
        /* quit */
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->result = ctx->retval;
            view->done = true;
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:TRAFVOL]:");
            break;
        default:
            break;
    }
    return 0;
}

static const struct ui_topbar *trafvol_section_topbar(struct ui_view *view)
{
    struct trafvol_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *trafvol_section_focus_win(struct ui_view *view)
{
    struct trafvol_ctx *ctx = view->ctx;

    return ctx->win;
}

static void trafvol_section_destroy(struct ui_view *view)
{
    struct trafvol_ctx *ctx = view->ctx;

    trafvol_section_cleanup_widgets(ctx);
}

static const struct ui_view_ops trafvol_section_ops = {
    .name = "traffic-volume-section",
    .enter = trafvol_section_enter,
    .layout = trafvol_section_layout,
    .key = trafvol_section_key,
    .tick = trafvol_section_tick,
    .topbar = trafvol_section_topbar,
    .focus_win = trafvol_section_focus_win,
    .destroy = trafvol_section_destroy,
};

/*  trafvol_section

    This section shows bandwidth usage of the system.

    Returncodes:
        0: ok
        -1: error
*/
int trafvol_section(
        struct vrmr_config *conf, struct vrmr_interfaces *interfaces)
{
    struct ui_app *app = ui_app_current();
    struct trafvol_ctx ctx;
    struct ui_view *view = NULL;

    if (interfaces->list.len == 0) {
        vrmr_warning(VR_WARN, "%s", gettext("no interfaces found. Please define an "
                                      "interface first."));
        return (0);
    }

    if (app == NULL || !app->initialized)
        return (-1);

    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.interfaces = interfaces;
    view = ui_view_new(&trafvol_section_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    trafvol_section_cleanup_widgets(&ctx);
    return ctx.retval;
}
