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

struct sysopt_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    PANEL *panel;
    WINDOW *win;
    WINDOW *sub;
    FIELD *fields[2];
    FORM *form;
    char buf[2][16];
    bool changed[2];
    int cur_field;
    FIELD *prev_draw;
    int result;
    bool done;
};

static void edit_sysopt_cleanup(struct sysopt_view_ctx *ctx)
{
    size_t i = 0;

    if (ctx->form != NULL) {
        (void)unpost_form(ctx->form);
        (void)free_form(ctx->form);
        ctx->form = NULL;
    }
    for (i = 0; i < 2; i++) {
        if (ctx->fields[i] != NULL) {
            (void)free_field(ctx->fields[i]);
            ctx->fields[i] = NULL;
        }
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

static void edit_sysopt_capture(struct sysopt_view_ctx *ctx)
{
    FIELD *cur = NULL;
    size_t i = 0;

    if (ctx->form == NULL)
        return;
    cur = current_field(ctx->form);
    if (cur != NULL) {
        int idx = field_index(cur);
        if (idx >= 0 && idx < 2)
            ctx->cur_field = idx;
    }
    for (i = 0; i < 2; i++) {
        if (ctx->fields[i] == NULL)
            continue;
        (void)field_buffer_trimmed(
                ctx->fields[i], ctx->buf[i], sizeof(ctx->buf[i]));
        ctx->changed[i] = (field_status(ctx->fields[i]) == TRUE);
    }
}

static void edit_sysopt_restore(struct sysopt_view_ctx *ctx)
{
    size_t i = 0;

    if (ctx->form == NULL)
        return;
    for (i = 0; i < 2; i++) {
        if (ctx->fields[i] == NULL)
            continue;
        set_field_buffer_wrap(ctx->fields[i], 0, ctx->buf[i]);
        set_field_status(
                ctx->fields[i], ctx->changed[i] ? TRUE : FALSE);
    }
    if (ctx->cur_field >= 0 && ctx->cur_field < 2 &&
            ctx->fields[ctx->cur_field] != NULL) {
        (void)set_current_field(
                ctx->form, ctx->fields[ctx->cur_field]);
    }
}

static int edit_sysopt_init(struct sysopt_view_ctx *ctx, int height, int width,
        int starty, int startx)
{
    int retval = 0, rows = 0, cols = 0;
    size_t i = 0;

    ctx->fields[0] = new_field_wrap(1, 1, 1, 2, 0, 1); // syn-flood
    set_field_buffer_wrap(ctx->fields[0], 1, "s");
    set_field_buffer_wrap(
            ctx->fields[0], 0, ctx->conf->protect_syncookie ? "X" : " ");

    ctx->fields[1] = new_field_wrap(1, 1, 3, 2, 0, 1); // echo-broadcast
    set_field_buffer_wrap(ctx->fields[1], 1, "e");
    set_field_buffer_wrap(
            ctx->fields[1], 0, ctx->conf->protect_echobroadcast ? "X" : " ");

    ctx->win = create_newwin(height, width, starty, startx,
            gettext("System Protection"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    for (i = 0; i < 2; i++) {
        // set field options
        set_field_back(ctx->fields[i], vccnf.color_win);
        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        // set status to false
        set_field_status(ctx->fields[i], FALSE);
    }

    // Create the form and post it
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    // Calculate the area required for the form
    scale_form(ctx->form, &rows, &cols);
    keypad(ctx->win, TRUE);
    // Set main window and sub window
    set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->sub);
    set_form_sub(ctx->form, ctx->sub);

    post_form(ctx->form);

    // print labels
    mvwprintw(ctx->win, 2, 3, "[");
    mvwprintw(ctx->win, 2, 5, "]");
    mvwprintw(ctx->win, 2, 8, gettext("Syn-flood protection"));

    mvwprintw(ctx->win, 4, 3, "[");
    mvwprintw(ctx->win, 4, 5, "]");
    mvwprintw(ctx->win, 4, 8, gettext("Echo-broadcast protect"));

    return (retval);
}

/*
    return codes:
        -1 error
        0: no changes
        1: changes
*/
static int edit_sysopt_save(struct sysopt_view_ctx *ctx, struct vrmr_config *conf)
{
    int retval = 0;
    size_t i = 0;

    /* check for changed fields */
    for (i = 0; i < 2; i++) {
        if (ctx->fields[i] == NULL)
            continue;
        // we only act if a field is changed
        if (field_status(ctx->fields[i]) == TRUE) {
            vrmr_debug(HIGH, "field[%d] was changed.", (int)i);

            /*
                handle only 's' (syn-flood) and 'e' (echo-broadcast) fields
            */
            if (strncmp(field_buffer(ctx->fields[i], 1), "s", 1) == 0) {
                if (strncmp(field_buffer(ctx->fields[i], 0), "X", 1) == 0)
                    conf->protect_syncookie = 1;
                else
                    conf->protect_syncookie = 0;

                config_audit_queue("'protect against synflood' %s '%s'.",
                        STR_IS_NOW_SET_TO,
                        conf->protect_syncookie ? STR_YES : STR_NO);

                retval = 1;
            } else if (strncmp(field_buffer(ctx->fields[i], 1), "e", 1) ==
                       0) {
                if (strncmp(field_buffer(ctx->fields[i], 0), "X", 1) == 0)
                    conf->protect_echobroadcast = 1;
                else
                    conf->protect_echobroadcast = 0;

                config_audit_queue("'protect against echo broadcast' %s '%s'.",
                        STR_IS_NOW_SET_TO,
                        conf->protect_echobroadcast ? STR_YES : STR_NO);

                retval = 1;
            }
        }
    }

    return (retval);
}

static void edit_sysopt_finish(struct sysopt_view_ctx *ctx)
{
    if (ctx->done)
        return;
    ctx->result = 0;
    // save the field to a draft config; apply only after a successful write
    if (edit_sysopt_save(ctx, &ctx->draft) < 0) {
        config_audit_clear();
        ctx->result = -1;
    } else if (memcmp(&ctx->draft, ctx->conf, sizeof(ctx->draft)) != 0) {
        if (vrmr_write_configfile(ctx->draft.configfile, &ctx->draft) < 0) {
            vrmr_error(-1, VR_ERR, gettext("writing configfile failed."));
            config_audit_clear();
            ctx->result = -1;
        } else {
            *ctx->conf = ctx->draft;
            config_audit_commit();
        }
    } else {
        config_audit_clear();
    }
    ctx->done = true;
}

static void sysopt_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct sysopt_view_ctx *ctx = view->ctx;
    bool had_form = (ctx->form != NULL);
    int height = 18, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (had_form)
        edit_sysopt_capture(ctx);
    edit_sysopt_cleanup(ctx);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    (void)edit_sysopt_init(ctx, height, width, starty, startx);
    if (had_form)
        edit_sysopt_restore(ctx);
    ctx->prev_draw = NULL;
}

static void sysopt_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct sysopt_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->form == NULL)
        return;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return;
    draw_field_active_mark(cur, ctx->prev_draw, ctx->win, ctx->form,
            vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;
}

static int sysopt_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct sysopt_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->form == NULL)
        return 0;
    if (ch == KEY_RESIZE)
        return 0;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return 0;

    switch (ch) {
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            edit_sysopt_finish(ctx);
            view->result = ctx->result;
            view->done = true;
            return 0;

        case KEY_DOWN:
        case 10: // enter
        case 9:  // tab
            // Go to next field
            form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
            // Go to the end of the present buffer
            // Leaves nicely at the last character
            form_driver_wrap(ctx->form, REQ_END_LINE);
            break;

        case KEY_UP:
            // Go to previous field
            form_driver_wrap(ctx->form, REQ_PREV_FIELD);
            form_driver_wrap(ctx->form, REQ_END_LINE);
            break;

        case 127:
        case KEY_BACKSPACE:
            if (form_driver_wrap(ctx->form, REQ_PREV_CHAR) == E_OK)
                form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;

        case KEY_DC:
            form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;

        case 32: {
            if (strncmp(field_buffer(cur, 1), "s", 1) == 0 ||
                    strncmp(field_buffer(cur, 1), "e", 1) == 0) {
                if (strncasecmp(field_buffer(cur, 0), "X", 1) == 0) {
                    set_field_buffer_wrap(cur, 0, " ");
                } else {
                    set_field_buffer_wrap(cur, 0, "X");
                }
            } else {
                form_driver_wrap(ctx->form, ch);
            }
            break;
        }

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:CONFIG:SYSSEC]:");
            break;
    }
    return 0;
}

static void sysopt_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct sysopt_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        pos_form_cursor(ctx->form);
}

static WINDOW *sysopt_view_focus(struct ui_view *view)
{
    struct sysopt_view_ctx *ctx = view->ctx;

    return ctx->win;
}

static void sysopt_view_destroy(struct ui_view *view)
{
    struct sysopt_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        edit_sysopt_cleanup(ctx);
}

static const struct ui_view_ops sysopt_view_ops = {
    .name = "config-sysopt",
    .layout = sysopt_view_layout,
    .draw = sysopt_view_draw,
    .key = sysopt_view_key,
    .cursor = sysopt_view_cursor,
    .focus_win = sysopt_view_focus,
    .destroy = sysopt_view_destroy,
};

static int sysopt_run_modal(struct ui_app *app, struct ui_view *view)
{
    int legacy_depth = 0;
    int result = -1;

    if (app == NULL)
        return -1;
    legacy_depth = app->legacy_depth;
    app->legacy_depth = 0;
    result = ui_app_modal_run(app, view);
    app->legacy_depth = legacy_depth;
    return result;
}

int edit_sysopt(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct sysopt_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = *conf;
    curs_set(0);
    view = ui_view_new(&sysopt_view_ops, &ctx, UI_LAYER_MODAL);
    (void)sysopt_run_modal(app, view);
    curs_set(1);
    return (ctx.result);
}
