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

struct filter_ctx {
    struct vrmr_filter *filter;
    char edit_str[48];
    bool edit_neg;
    int cur_index;
    FIELD **fields;
    FIELD *string_fld;
    FIELD *check_fld;
    FIELD *prev;
    FORM *form;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    bool accepted;
};

static void filter_cleanup(struct filter_ctx *ctx)
{
    size_t i = 0;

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
        ctx->string_fld = NULL;
        ctx->check_fld = NULL;
        ctx->prev = NULL;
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

static void filter_capture(struct filter_ctx *ctx)
{
    if (ctx->form == NULL)
        return;
    (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    FIELD *cur = current_field(ctx->form);
    if (cur == ctx->check_fld)
        ctx->cur_index = 1;
    else if (cur == ctx->string_fld)
        ctx->cur_index = 0;
    if (ctx->string_fld != NULL) {
        char *buf = field_buffer(ctx->string_fld, 0);
        if (buf != NULL)
            copy_field2buf(ctx->edit_str, buf, sizeof(ctx->edit_str));
    }
    if (ctx->check_fld != NULL) {
        char *buf = field_buffer(ctx->check_fld, 0);
        if (buf != NULL)
            ctx->edit_neg = strncmp(buf, "X", 1) == 0;
    }
}

static int filter_save(struct vrmr_filter *filter, struct filter_ctx *ctx)
{
    char new_str[48] = "", new_neg = FALSE;
    char filter_str[64] = "";
    regex_t new_reg;

    vrmr_fatal_if_null(filter);
    vrmr_fatal_if_null(ctx);

    if (ctx->form == NULL)
        return (0);
    vrmr_fatal_if(ctx->string_fld == NULL || ctx->check_fld == NULL);
    new_neg = strncmp(field_buffer(ctx->check_fld, 0), "X", 1) == 0 ? TRUE
                                                                    : FALSE;
    copy_field2buf(new_str, field_buffer(ctx->string_fld, 0), sizeof(new_str));

    if (StrMemLen(new_str) > 0) {
        snprintf(filter_str, sizeof(filter_str), ".*%s.*", new_str);
        if (regcomp(&new_reg, filter_str, REG_EXTENDED) != 0) {
            vrmr_error(-1, VR_INTERR,
                    "setting up the regular expression with regcomp failed. "
                    "Keeping previous filter.");
            return (-1);
        }
        if (filter->reg_active == TRUE)
            regfree(&filter->reg);
        filter->reg = new_reg;
        filter->reg_active = TRUE;
    } else {
        if (filter->reg_active == TRUE) {
            regfree(&filter->reg);
            filter->reg_active = FALSE;
        }
    }
    (void)strlcpy(filter->str, new_str, sizeof(filter->str));
    filter->neg = new_neg;
    return (0);
}

static void filter_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct filter_ctx *ctx = view->ctx;
    int height, width, startx, starty, max_height, max_width, rows, cols;

    (void)app;
    (void)area;
    filter_capture(ctx);
    filter_cleanup(ctx);

    getmaxyx(stdscr, max_height, max_width);
    height = 9;
    width = 48;
    starty = (max_height - height) / 2;
    startx = (max_width - width) / 2;

    ctx->win = create_newwin(
            height, width, starty, startx, gettext("Filter"), vccnf.color_win);
    if (ctx->win == NULL) {
        view->done = true;
        return;
    }
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    ctx->fields = calloc(2 + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);
    ctx->string_fld = (ctx->fields[0] = new_field_wrap(1, 31, 3, 4, 0, 0));
    ctx->check_fld = (ctx->fields[1] = new_field_wrap(1, 1, 5, 5, 0, 0));
    ctx->fields[2] = NULL;

    set_field_back(ctx->string_fld, vccnf.color_win_rev);
    field_opts_off(ctx->string_fld, O_AUTOSKIP);
    set_field_status(ctx->string_fld, FALSE);
    set_field_buffer_wrap(ctx->string_fld, 0, ctx->edit_str);

    set_field_back(ctx->check_fld, vccnf.color_win);
    field_opts_off(ctx->check_fld, O_AUTOSKIP);
    set_field_status(ctx->check_fld, FALSE);
    set_field_buffer_wrap(ctx->check_fld, 0, ctx->edit_neg ? "X" : " ");

    ctx->form = new_form(ctx->fields);
    scale_form(ctx->form, &rows, &cols);
    keypad(ctx->win, TRUE);
    set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->sub);
    set_form_sub(ctx->form, ctx->sub);
    post_form(ctx->form);
    if (ctx->cur_index == 1)
        (void)set_current_field(ctx->form, ctx->check_fld);
    else
        (void)set_current_field(ctx->form, ctx->string_fld);
    ctx->prev = NULL;

    const char *s = gettext("Enter filter (leave empty for no filter)");
    mvwprintw(ctx->win, 2, (width - (int)StrLen(s)) / 2, "%s", s);
    mvwprintw(ctx->win, 6, 6, "[");
    mvwprintw(ctx->win, 6, 8, "]");
    mvwprintw(ctx->win, 6, 11, gettext("show lines that don't match"));
}

static void filter_draw(struct ui_view *view, struct ui_app *app)
{
    struct filter_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->form == NULL)
        return;
    cur = current_field(ctx->form);
    vrmr_fatal_if_null(cur);
    draw_field_active_mark(
            cur, ctx->prev, ctx->win, ctx->form, vccnf.color_win_mark | A_BOLD);
    ctx->prev = cur;
}

static int filter_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct filter_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->form == NULL)
        return 0;
    if (ch == KEY_RESIZE)
        return 0;
    cur = current_field(ctx->form);
    vrmr_fatal_if_null(cur);

    if (cur == ctx->check_fld)
        not_defined = !(nav_field_toggleX(ctx->form, ch));
    else if (cur == ctx->string_fld)
        not_defined = !(nav_field_simpletext(ctx->form, ch));
    else
        not_defined = 1;

    if (not_defined) {
        switch (ch) {
            case KEY_UP:
                form_driver_wrap(ctx->form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;
            case KEY_DOWN:
            case 9:
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;
            case 10:
                if (cur == ctx->check_fld) {
                    ctx->accepted = true;
                    (void)filter_save(ctx->filter, ctx);
                    view->done = true;
                } else {
                    form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                    form_driver_wrap(ctx->form, REQ_END_LINE);
                }
                break;
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                ctx->accepted = false;
                view->done = true;
                break;
        }
    }
    return 0;
}

static void filter_cursor(struct ui_view *view, struct ui_app *app)
{
    struct filter_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        pos_form_cursor(ctx->form);
}

static WINDOW *filter_focus(struct ui_view *view)
{
    struct filter_ctx *ctx = view->ctx;

    return ctx->win;
}

static void filter_destroy(struct ui_view *view)
{
    struct filter_ctx *ctx = view->ctx;

    if (ctx != NULL) {
        filter_capture(ctx);
        filter_cleanup(ctx);
    }
}

static const struct ui_view_ops filter_ops = {
    .name = "filter",
    .layout = filter_layout,
    .draw = filter_draw,
    .key = filter_key,
    .cursor = filter_cursor,
    .focus_win = filter_focus,
    .destroy = filter_destroy,
};

int filter_input_box(struct vrmr_filter *filter)
{
    struct ui_app *app = ui_app_current();
    struct filter_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return 0;
    memset(&ctx, 0, sizeof(ctx));
    ctx.filter = filter;
    (void)strlcpy(ctx.edit_str, filter->str, sizeof(ctx.edit_str));
    ctx.edit_neg = filter->neg ? true : false;
    ctx.cur_index = 0;
    view = ui_view_new(&filter_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    filter_cleanup(&ctx);
    return (0);
}
