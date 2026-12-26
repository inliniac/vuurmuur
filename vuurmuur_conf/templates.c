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

#ifdef USE_WIDEC
#ifdef HAVE_NC_WIDE_HEADERS
#include <ncursesw/ncurses.h>
#include <ncursesw/panel.h>
#endif /* HAVE_NC_WIDE_HEADERS */
#if defined(NCURSES_VERSION_PATCH) && (NCURSES_VERSION_PATCH < 20071013)
#error "upgrade your ncurses to something recent please"
#endif
#endif /* USE_WIDEC */
#include "main.h"

/*

    returns 1 if yes, 0 if no
*/
struct confirm_ctx {
    const char *title;
    const char *text;
    chtype forecolor;
    chtype backcolor;
    int selected;
    int retval;
    ITEM **menu_items;
    size_t n_choices;
    MENU *confirm_menu;
    WINDOW *confirm_win;
    WINDOW *dw;
    PANEL *panel;
    char *print_title;
};

static void confirm_cleanup(struct confirm_ctx *ctx)
{
    size_t i = 0;

    if (ctx->confirm_menu != NULL) {
        (void)unpost_menu(ctx->confirm_menu);
        (void)free_menu(ctx->confirm_menu);
        ctx->confirm_menu = NULL;
    }
    if (ctx->menu_items != NULL) {
        for (i = 0; i < ctx->n_choices; i++) {
            if (ctx->menu_items[i] != NULL)
                (void)free_item(ctx->menu_items[i]);
        }
        free(ctx->menu_items);
        ctx->menu_items = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->dw != NULL) {
        (void)ui_delwin(ctx->dw);
        ctx->dw = NULL;
    }
    if (ctx->confirm_win != NULL) {
        (void)ui_delwin(ctx->confirm_win);
        ctx->confirm_win = NULL;
    }
    free(ctx->print_title);
    ctx->print_title = NULL;
}

static void confirm_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct confirm_ctx *ctx = view->ctx;
    const char *choices[] = {STR_YES, STR_NO};
    int height = 7, width = 25, startx = 5, starty = 5, max_x = 0, max_y = 0;
    size_t i = 0;

    (void)app;
    (void)area;
    if (ctx->confirm_menu != NULL) {
        ITEM *cur = current_item(ctx->confirm_menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0 && (size_t)idx < ctx->n_choices)
                ctx->selected = idx;
        }
    }
    confirm_cleanup(ctx);

    if (width - 4 < (int)StrLen(ctx->text))
        width = (int)StrLen(ctx->text) + 4;
    if (width - 6 < (int)StrLen(ctx->title))
        width = (int)StrLen(ctx->title) + 6;
    getmaxyx(stdscr, max_y, max_x);
    if (max_x < 1 || max_y < 1) {
        view->done = true;
        return;
    }
    if (width > max_x)
        width = max_x;
    if (height > max_y)
        height = max_y;
    if (height < 4)
        height = (max_y < 4) ? max_y : 4;
    startx = (max_x - width) / 2;
    starty = (max_y - height) / 2;
    if (startx < 0) startx = 0;
    if (starty < 0) starty = 0;

    ctx->print_title = malloc(StrMemLen(ctx->title) + 3);
    vrmr_fatal_alloc("malloc", ctx->print_title);
    (void)snprintf(ctx->print_title, StrMemLen(ctx->title) + 3, " %s ",
            ctx->title);

    ctx->n_choices = 2;
    ctx->menu_items = calloc(ctx->n_choices + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->menu_items);
    for (i = 0; i < ctx->n_choices; ++i)
        ctx->menu_items[i] = new_item(choices[i], NULL);
    ctx->menu_items[ctx->n_choices] = NULL;
    ctx->confirm_menu = new_menu((ITEM **)ctx->menu_items);
    vrmr_fatal_if_null(ctx->confirm_menu);
    ctx->confirm_win = newwin(height, width, starty, startx);
    if (ctx->confirm_win == NULL) {
        confirm_cleanup(ctx);
        view->done = true;
        return;
    }
    (void)wbkgd(ctx->confirm_win, ctx->backcolor);
    keypad(ctx->confirm_win, TRUE);
    ctx->panel = new_panel(ctx->confirm_win);
    set_menu_win(ctx->confirm_menu, ctx->confirm_win);
    int dw_h = height - 4, dw_w = 10, dw_y = 4, dw_x = (width) / 2 - 5;
    if (dw_h < 1) dw_h = 1;
    if (dw_y + dw_h > height) dw_y = height > dw_h ? height - dw_h : 0;
    if (dw_x < 0) dw_x = 0;
    if (dw_x + dw_w > width) dw_w = width - dw_x;
    if (dw_w < 1) dw_w = 1;
    ctx->dw = derwin(ctx->confirm_win, dw_h, dw_w, dw_y, dw_x);
    if (ctx->dw == NULL) {
        confirm_cleanup(ctx);
        view->done = true;
        return;
    }
    set_menu_sub(ctx->confirm_menu, ctx->dw);
    set_menu_format(ctx->confirm_menu, height - 4, 2);
    (void)box(ctx->confirm_win, 0, 0);
    print_in_middle(ctx->confirm_win, 0, 0, width, ctx->print_title,
            ctx->backcolor);
    print_in_middle(ctx->confirm_win, 2, 0, width, ctx->text,
            ctx->backcolor);
    set_menu_back(ctx->confirm_menu, ctx->backcolor);
    set_menu_fore(ctx->confirm_menu, ctx->forecolor);
    post_menu(ctx->confirm_menu);
    if (ctx->selected >= 0 && (size_t)ctx->selected < ctx->n_choices)
        (void)set_current_item(ctx->confirm_menu,
                ctx->menu_items[ctx->selected]);
}

static int confirm_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct confirm_ctx *ctx = view->ctx;

    (void)app;
    switch (ch) {
        case KEY_DOWN:
            menu_driver(ctx->confirm_menu, REQ_LEFT_ITEM);
            break;
        case KEY_UP:
            menu_driver(ctx->confirm_menu, REQ_RIGHT_ITEM);
            break;
        case KEY_LEFT:
            menu_driver(ctx->confirm_menu, REQ_LEFT_ITEM);
            break;
        case KEY_RIGHT:
            menu_driver(ctx->confirm_menu, REQ_RIGHT_ITEM);
            break;
        case 10: {
            ITEM *cur = current_item(ctx->confirm_menu);
            vrmr_fatal_if_null(cur);
            ctx->retval = strcmp((char *)item_name(cur), STR_YES) == 0;
            view->result = ctx->retval;
            view->done = true;
            break;
        }
        case 'y':
        case 'Y':
            ctx->retval = 1;
            view->result = 1;
            view->done = true;
            break;
        case 'n':
        case 'N':
            ctx->retval = 0;
            view->result = 0;
            view->done = true;
            break;
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            ctx->retval = 0;
            view->result = 0;
            view->done = true;
            break;
        case KEY_RESIZE:
            break;
    }
    return 0;
}

static WINDOW *confirm_focus(struct ui_view *view)
{
    struct confirm_ctx *ctx = view->ctx;

    return ctx->confirm_win;
}

static void confirm_destroy(struct ui_view *view)
{
    struct confirm_ctx *ctx = view->ctx;

    if (ctx != NULL)
        confirm_cleanup(ctx);
}

static const struct ui_view_ops confirm_ops = {
    .name = "confirm",
    .layout = confirm_layout,
    .key = confirm_key,
    .focus_win = confirm_focus,
    .destroy = confirm_destroy,
};

int confirm(const char *title, const char *text, chtype forecolor,
        chtype backcolor, int def)
{
    struct ui_app *app = ui_app_current();
    struct confirm_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(title);
    vrmr_fatal_if_null(text);
    if (app == NULL || !app->initialized)
        return 0;
    memset(&ctx, 0, sizeof(ctx));
    ctx.title = title;
    ctx.text = text;
    ctx.forecolor = forecolor;
    ctx.backcolor = backcolor;
    ctx.selected = def ? 0 : 1;
    view = ui_view_new(&confirm_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    confirm_cleanup(&ctx);
    return ctx.retval;
}

int input_box_cancelled = 0;

struct input_box_ctx {
    size_t length;
    const char *title;
    const char *description;
    char *edit;
    char *result;
    bool cancelled;
    FIELD **fields;
    FIELD *field;
    FORM *form;
    WINDOW *ib_win;
    WINDOW *sub;
    PANEL *panel;
};

static void input_box_cleanup(struct input_box_ctx *ctx)
{
    if (ctx->form != NULL) {
        (void)unpost_form(ctx->form);
        (void)free_form(ctx->form);
        ctx->form = NULL;
    }
    if (ctx->fields != NULL) {
        if (ctx->fields[0] != NULL)
            (void)free_field(ctx->fields[0]);
        free(ctx->fields);
        ctx->fields = NULL;
        ctx->field = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->ib_win != NULL) {
        (void)ui_delwin(ctx->ib_win);
        ctx->ib_win = NULL;
    }
}

static void input_box_capture(struct input_box_ctx *ctx)
{
    if (ctx->form != NULL)
        (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    if (ctx->field != NULL) {
        const char *buf = field_buffer(ctx->field, 0);
        if (buf != NULL)
            (void)strlcpy(ctx->edit, buf, ctx->length + 1);
    }
}

static void input_box_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct input_box_ctx *ctx = view->ctx;
    int height, width, startx, starty, max_height, max_width, rows, cols;

    (void)app;
    (void)area;
    input_box_capture(ctx);
    input_box_cleanup(ctx);

    getmaxyx(stdscr, max_height, max_width);
    if (max_height < 4 || max_width < 4) {
        view->done = true;
        return;
    }
    height = 8;
    if (height > max_height)
        height = max_height;
    if (ctx->length < 16) {
        width = 37;
    } else {
        width = (int)ctx->length + 8;
        if ((int)StrLen(ctx->title) + 8 > width)
            width = (int)StrLen(ctx->title) + 8;
        if ((int)StrLen(ctx->description) + 8 > width)
            width = (int)StrLen(ctx->description) + 8;
    }
    if (width > max_width)
        width = max_width;
    if (width < 4)
        width = 4;
    starty = (max_height - height) / 2;
    startx = (max_width - width) / 2;
    if (starty < 0) starty = 0;
    if (startx < 0) startx = 0;

    ctx->ib_win = create_newwin(
            height, width, starty, startx, ctx->title, vccnf.color_win);
    if (ctx->ib_win == NULL) {
        view->done = true;
        return;
    }
    ctx->panel = new_panel(ctx->ib_win);
    ctx->fields = calloc(1 + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);
    int field_w = (int)ctx->length - 1;
    int field_x = (int)(((width - (int)ctx->length) / 2) - 2);
    if (field_w > width - 6)
        field_w = width - 6;
    if (field_w < 1)
        field_w = 1;
    if (field_x < 1)
        field_x = 1;
    if (field_x + field_w > width - 2)
        field_x = width - 2 - field_w;
    if (field_x < 1)
        field_x = 1;
    ctx->fields[0] = new_field_wrap(1, field_w, 3, field_x, 0, 0);
    ctx->field = ctx->fields[0];
    set_field_back(ctx->field, vccnf.color_win_rev);
    field_opts_off(ctx->field, O_AUTOSKIP);
    set_field_status(ctx->field, FALSE);
    set_field_buffer_wrap(ctx->field, 0, ctx->edit);
    ctx->form = new_form(ctx->fields);
    scale_form(ctx->form, &rows, &cols);
    keypad(ctx->ib_win, TRUE);
    set_form_win(ctx->form, ctx->ib_win);
    ctx->sub = derwin(ctx->ib_win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->sub);
    set_form_sub(ctx->form, ctx->sub);
    (void)post_form(ctx->form);
    (void)set_current_field(ctx->form, ctx->field);

    if (height > 3)
        mvwprintw(ctx->ib_win, 2, 4 < width ? 4 : 0, "%.*s",
                width - 5 < 0 ? 0 : width - 5, ctx->description);
    if (height > 6)
        mvwprintw(ctx->ib_win, 6, 4 < width ? 4 : 0, "%.*s",
                width - 5 < 0 ? 0 : width - 5,
                gettext("Note: whitespaces not allowed."));
}

static void input_box_commit(struct input_box_ctx *ctx)
{
    char *temp_ptr = NULL;
    int i = 0;

    if (ctx->cancelled)
        return;
    input_box_cancelled = 0;
    input_box_capture(ctx);
    temp_ptr = strdup(ctx->edit);
    if (temp_ptr == NULL) {
        vrmr_error(-1, VR_ERR, gettext("malloc failed: %s"),
                strerror(errno));
        return;
    }
    i = (int)strlen(temp_ptr);
    while (i--) {
        if (isspace((unsigned char)temp_ptr[i]))
            temp_ptr[i] = '\0';
        else
            break;
    }
    ctx->result = strdup(temp_ptr);
    if (ctx->result == NULL) {
        vrmr_error(-1, VR_ERR, gettext("malloc failed: %s"),
                strerror(errno));
    } else if (ctx->result[0] == '\0') {
        free(ctx->result);
        ctx->result = NULL;
    }
    free(temp_ptr);
}

static int input_box_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct input_box_ctx *ctx = view->ctx;

    (void)app;
    switch (ch) {
        case 27:
        case KEY_F(10):
            ctx->cancelled = true;
            input_box_cancelled = 1;
            view->done = true;
            break;
        case 10:
            form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
            form_driver_wrap(ctx->form, REQ_END_LINE);
            input_box_commit(ctx);
            view->done = true;
            break;
        case KEY_BACKSPACE:
        case 127:
            if (form_driver_wrap(ctx->form, REQ_PREV_CHAR) == E_OK)
                form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;
        case KEY_DC:
            form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;
        case KEY_RESIZE:
            break;
        default:
            form_driver_wrap(ctx->form, ch);
            break;
    }
    return 0;
}

static void input_box_cursor(struct ui_view *view, struct ui_app *app)
{
    struct input_box_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        pos_form_cursor(ctx->form);
}

static WINDOW *input_box_focus(struct ui_view *view)
{
    struct input_box_ctx *ctx = view->ctx;

    return ctx->ib_win;
}

static void input_box_destroy(struct ui_view *view)
{
    struct input_box_ctx *ctx = view->ctx;

    if (ctx != NULL) {
        input_box_capture(ctx);
        input_box_cleanup(ctx);
    }
}

static const struct ui_view_ops input_box_ops = {
    .name = "input-box",
    .layout = input_box_layout,
    .key = input_box_key,
    .cursor = input_box_cursor,
    .focus_win = input_box_focus,
    .destroy = input_box_destroy,
};

char *input_box(size_t length, const char *title, const char *description)
{
    struct ui_app *app = ui_app_current();
    struct input_box_ctx ctx;
    struct ui_view *view = NULL;
    char *result = NULL;

    if (app == NULL || !app->initialized)
        return NULL;
    memset(&ctx, 0, sizeof(ctx));
    ctx.length = length;
    ctx.title = title;
    ctx.description = description;
    ctx.edit = calloc(1, length + 2);
    if (ctx.edit == NULL) {
        vrmr_error(-1, VR_ERR, gettext("malloc failed: %s"),
                strerror(errno));
        return NULL;
    }
    input_box_cancelled = 1;
    view = ui_view_new(&input_box_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    result = ctx.result;
    free(ctx.edit);
    return result;
}

struct msg_ctx {
    char long_str[512];
    char full[640];
    const char *title;
    bool is_error;
    WINDOW *err_win;
    WINDOW *print_err_win;
    PANEL *err_panel;
    PANEL *print_panel;
};

static void msg_cleanup(struct msg_ctx *ctx)
{
    if (ctx->print_panel != NULL) {
        (void)del_panel(ctx->print_panel);
        ctx->print_panel = NULL;
    }
    if (ctx->err_panel != NULL) {
        (void)del_panel(ctx->err_panel);
        ctx->err_panel = NULL;
    }
    if (ctx->print_err_win != NULL) {
        (void)ui_delwin(ctx->print_err_win);
        ctx->print_err_win = NULL;
    }
    if (ctx->err_win != NULL) {
        (void)ui_delwin(ctx->err_win);
        ctx->err_win = NULL;
    }
}

static void msg_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct msg_ctx *ctx = view->ctx;
    int height = 8, width = 0, startx, starty, max_height, max_width;

    (void)app;
    (void)area;
    msg_cleanup(ctx);
    getmaxyx(stdscr, max_height, max_width);
    if (ctx->is_error)
        width = (int)StrLen(ctx->long_str) + 13;
    else
        width = (int)StrLen(ctx->long_str) + 15;
    if (width > max_width - 4)
        width = max_width - 4;
    if (width < 12)
        width = 12;
    if (width > max_width)
        width = max_width;
    if (height > max_height)
        height = max_height;
    if (height < 5)
        height = 5;
    if (max_height < 5 || max_width < 10) {
        view->done = true;
        return;
    }
    starty = (max_height - height) / 2;
    startx = (max_width - width) / 2;
    if (startx < 0) startx = 0;
    if (starty < 0) starty = 0;
    ctx->err_win = create_newwin(height, width, starty, startx, ctx->title,
            ctx->is_error ? (vccnf.color_win_warn | A_BOLD) : vccnf.color_win);
    if (ctx->err_win == NULL) {
        view->done = true;
        return;
    }
    int pew_h = height - 4, pew_w = width - 6;
    if (pew_h < 1) pew_h = 1;
    if (pew_w < 1) pew_w = 1;
    int pew_y = starty + 2;
    int pew_x = startx + 3;
    if (pew_y + pew_h > max_height) pew_y = max_height - pew_h;
    if (pew_x + pew_w > max_width) pew_x = max_width - pew_w;
    if (pew_y < 0) pew_y = 0;
    if (pew_x < 0) pew_x = 0;
    ctx->print_err_win = newwin(pew_h, pew_w, pew_y, pew_x);
    if (ctx->print_err_win == NULL) {
        msg_cleanup(ctx);
        view->done = true;
        return;
    }
    (void)wbkgd(ctx->print_err_win,
            ctx->is_error ? (vccnf.color_win_warn | A_BOLD) : vccnf.color_win);
    ctx->err_panel = new_panel(ctx->err_win);
    ctx->print_panel = new_panel(ctx->print_err_win);
    (void)keypad(ctx->print_err_win, TRUE);
    (void)wprintw(ctx->print_err_win, "%s", ctx->full);
    mvwprintw(ctx->err_win, height - 2, 2,
            gettext("Press any key to continue..."));
}

static int msg_key(struct ui_view *view, struct ui_app *app, int ch)
{
    (void)app;
    if (ch == KEY_RESIZE)
        return 0;
    view->result = 0;
    view->done = true;
    return 0;
}

static WINDOW *msg_focus(struct ui_view *view)
{
    struct msg_ctx *ctx = view->ctx;

    return ctx->print_err_win;
}

static void msg_destroy(struct ui_view *view)
{
    struct msg_ctx *ctx = view->ctx;

    if (ctx != NULL)
        msg_cleanup(ctx);
}

static const struct ui_view_ops msg_ops = {
    .name = "message",
    .layout = msg_layout,
    .key = msg_key,
    .focus_win = msg_focus,
    .destroy = msg_destroy,
};

int vuumuurconf_print_warning(const char *title, char *fmt, ...)
{
    struct ui_app *app = ui_app_current();
    struct msg_ctx ctx;
    va_list ap;

    if (app == NULL || !app->initialized)
        return 0;
    memset(&ctx, 0, sizeof(ctx));
    ctx.title = title;
    ctx.is_error = false;
    va_start(ap, fmt);
    (void)vsnprintf(ctx.long_str, sizeof(ctx.long_str), fmt, ap);
    va_end(ap);
    (void)snprintf(ctx.full, sizeof(ctx.full), "%s: %s",
            gettext("Warning"), ctx.long_str);
    (void)ui_app_modal_run(
            app, ui_view_new(&msg_ops, &ctx, UI_LAYER_MODAL));
    msg_cleanup(&ctx);
    return 0;
}

int vuumuurconf_print_error(int error_no, const char *title, char *fmt, ...)
{
    struct ui_app *app = ui_app_current();
    struct msg_ctx ctx;
    va_list ap;

    if (app == NULL || !app->initialized)
        return 0;
    memset(&ctx, 0, sizeof(ctx));
    ctx.title = title;
    ctx.is_error = true;
    va_start(ap, fmt);
    (void)vsnprintf(ctx.long_str, sizeof(ctx.long_str), fmt, ap);
    va_end(ap);
    (void)snprintf(ctx.full, sizeof(ctx.full), "%s: %s (%d)",
            gettext("Error"), ctx.long_str, error_no);
    (void)ui_app_modal_run(
            app, ui_view_new(&msg_ops, &ctx, UI_LAYER_MODAL));
    msg_cleanup(&ctx);
    return 0;
}

int vuumuurconf_print_info(const char *title ATTR_UNUSED, char *fmt, ...)
{
    va_list ap;
    char long_str[512] = "";

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);

    wprintw(mainlog_win, "%s\n", long_str);

    update_panels();
    doupdate();
    return (0);
}

struct selectbox_ctx {
    const char *title;
    const char *text;
    size_t n_choices;
    const char **choices;
    unsigned int cols;
    unsigned int eff_cols;
    const char *set_to_name;
    char *print_title;
    char *result;
    ITEM **menu_items;
    ITEM *top;
    ITEM *bot;
    MENU *confirm_menu;
    WINDOW *confirm_win;
    WINDOW *sub;
    WINDOW *win_top;
    WINDOW *win_bot;
    PANEL *panel_main;
    PANEL *panel_top;
    PANEL *panel_bot;
    int selected;
};

static void selectbox_cleanup(struct selectbox_ctx *ctx)
{
    size_t i = 0;

    if (ctx->confirm_menu != NULL) {
        (void)unpost_menu(ctx->confirm_menu);
        (void)free_menu(ctx->confirm_menu);
        ctx->confirm_menu = NULL;
    }
    if (ctx->menu_items != NULL) {
        for (i = 0; i < ctx->n_choices; i++) {
            if (ctx->menu_items[i] != NULL)
                (void)free_item(ctx->menu_items[i]);
        }
        free(ctx->menu_items);
        ctx->menu_items = NULL;
    }
    if (ctx->panel_main != NULL) {
        (void)del_panel(ctx->panel_main);
        ctx->panel_main = NULL;
    }
    if (ctx->panel_top != NULL) {
        (void)del_panel(ctx->panel_top);
        ctx->panel_top = NULL;
    }
    if (ctx->panel_bot != NULL) {
        (void)del_panel(ctx->panel_bot);
        ctx->panel_bot = NULL;
    }
    if (ctx->win_top != NULL) {
        (void)ui_delwin(ctx->win_top);
        ctx->win_top = NULL;
    }
    if (ctx->win_bot != NULL) {
        (void)ui_delwin(ctx->win_bot);
        ctx->win_bot = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->confirm_win != NULL) {
        (void)ui_delwin(ctx->confirm_win);
        ctx->confirm_win = NULL;
    }
    free(ctx->print_title);
    ctx->print_title = NULL;
}

static void selectbox_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct selectbox_ctx *ctx = view->ctx;
    int height = 0, width = 0, startx = 0, starty = 0, max_height = 0,
        max_width = 0;
    size_t len = 0, i = 0, x = 0, item_len = 0, min_len = 0;
    unsigned int cols = ctx->cols;
    unsigned int col_n = 1, first_col = 0;

    (void)app;
    (void)area;
    if (ctx->confirm_menu != NULL) {
        ITEM *cur = current_item(ctx->confirm_menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0 && (size_t)idx < ctx->n_choices)
                ctx->selected = idx;
        }
    }
    selectbox_cleanup(ctx);

    getmaxyx(stdscr, max_height, max_width);
    if (max_height < 5 || max_width < 10) {
        view->done = true;
        return;
    }
    len = StrLen(ctx->title);
    if (StrLen(ctx->text) > len)
        len = StrLen(ctx->text);
    for (i = 0; i < ctx->n_choices; i++) {
        if (StrLen(ctx->choices[i]) > item_len)
            item_len = StrLen(ctx->choices[i]);
    }
    if ((int)(item_len * cols + 8) > max_width)
        cols = 1;
    ctx->eff_cols = cols;
    min_len = len + 8;
    if (cols == 1)
        width = (int)item_len + 8;
    else
        width = (int)item_len * cols + 8;
    if (width < (int)min_len)
        width = (int)min_len;
    height = 6 + (int)(ctx->n_choices / cols);
    if (height > max_height - 8 && max_height > 10)
        height = max_height - 8;
    if (height > max_height - 2)
        height = max_height - 2;
    if (height < 5)
        height = 5;
    if (height > max_height)
        height = max_height;
    if (width > max_width - 2 && max_width > 4)
        width = max_width - 2;
    if (width < 10)
        width = 10;
    if (width > max_width)
        width = max_width;
    starty = (max_height - height) / 2;
    startx = (max_width - width) / 2;
    if (starty < 0) starty = 0;
    if (startx < 0) startx = 0;

    ctx->print_title = malloc(StrMemLen(ctx->title) + 3);
    vrmr_fatal_alloc("malloc", ctx->print_title);
    (void)snprintf(ctx->print_title, StrMemLen(ctx->title) + 3, " %s ",
            ctx->title);

    ctx->menu_items = calloc(ctx->n_choices + 1, sizeof(ITEM *));
    vrmr_fatal_if_null(ctx->menu_items);
    for (i = 0; i < ctx->n_choices; ++i)
        ctx->menu_items[i] = new_item(ctx->choices[i], NULL);
    ctx->menu_items[ctx->n_choices] = NULL;

    ctx->top = ctx->menu_items[0];
    if (cols == 1) {
        ctx->bot = ctx->menu_items[ctx->n_choices - 1];
    } else {
        for (x = 0; x < ctx->n_choices; x++) {
            if (col_n == 1)
                first_col++;
            if (col_n == cols)
                col_n = 0;
            col_n++;
        }
        ctx->bot = ctx->menu_items[first_col - 1];
    }

    ctx->confirm_menu = new_menu((ITEM **)ctx->menu_items);
    ctx->confirm_win = newwin(height, width, starty, startx);
    if (ctx->confirm_win == NULL) {
        selectbox_cleanup(ctx);
        view->done = true;
        return;
    }
    (void)wbkgd(ctx->confirm_win, vccnf.color_win);
    keypad(ctx->confirm_win, TRUE);
    ctx->panel_main = new_panel(ctx->confirm_win);
    set_menu_win(ctx->confirm_menu, ctx->confirm_win);
    int sub_h = height - 5;
    int sub_w = width - 3;
    if (sub_h < 1) sub_h = 1;
    if (sub_w < 1) sub_w = 1;
    ctx->sub = derwin(ctx->confirm_win, sub_h, sub_w, 4, 2);
    if (ctx->sub == NULL) {
        selectbox_cleanup(ctx);
        view->done = true;
        return;
    }
    set_menu_sub(ctx->confirm_menu, ctx->sub);
    set_menu_format(ctx->confirm_menu, sub_h, (int)cols);
    (void)box(ctx->confirm_win, 0, 0);
    print_in_middle(ctx->confirm_win, 0, 0, width, ctx->print_title,
            vccnf.color_win);
    print_in_middle(ctx->confirm_win, 2, 0, width, ctx->text, vccnf.color_win);
    set_menu_back(ctx->confirm_menu, vccnf.color_win);
    set_menu_fore(ctx->confirm_menu, vccnf.color_win_rev);
    menu_opts_off(ctx->confirm_menu, O_ROWMAJOR);
    post_menu(ctx->confirm_menu);

    if (ctx->selected < 0 || (size_t)ctx->selected >= ctx->n_choices ||
            ctx->menu_items[ctx->selected] == NULL) {
        ctx->selected = 0;
        if (ctx->set_to_name != NULL) {
            for (i = 0; i < ctx->n_choices; i++) {
                if (strcmp(ctx->set_to_name,
                            (char *)item_name(ctx->menu_items[i])) == 0) {
                    ctx->selected = (int)i;
                    break;
                }
            }
        }
    }
    (void)set_current_item(ctx->confirm_menu,
            ctx->menu_items[ctx->selected]);

    ctx->win_top = newwin(1, 6, starty + 3, startx + width - 8);
    vrmr_fatal_if_null(ctx->win_top);
    (void)wbkgd(ctx->win_top, vccnf.color_win);
    ctx->panel_top = new_panel(ctx->win_top);
    (void)wprintw(ctx->win_top, "(%s)", gettext("more"));
    (void)hide_panel(ctx->panel_top);
    ctx->win_bot = newwin(1, 6, starty + height - 1, startx + width - 8);
    vrmr_fatal_if_null(ctx->win_bot);
    (void)wbkgd(ctx->win_bot, vccnf.color_win);
    ctx->panel_bot = new_panel(ctx->win_bot);
    (void)wprintw(ctx->win_bot, "(%s)", gettext("more"));
    (void)hide_panel(ctx->panel_bot);
}

static void selectbox_draw(struct ui_view *view, struct ui_app *app)
{
    struct selectbox_ctx *ctx = view->ctx;

    (void)app;
    if (!item_visible(ctx->top))
        (void)show_panel(ctx->panel_top);
    else
        (void)hide_panel(ctx->panel_top);
    if (!item_visible(ctx->bot))
        (void)show_panel(ctx->panel_bot);
    else
        (void)hide_panel(ctx->panel_bot);
}

static void selectbox_cursor(struct ui_view *view, struct ui_app *app)
{
    struct selectbox_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->confirm_menu != NULL)
        pos_menu_cursor(ctx->confirm_menu);
}

static WINDOW *selectbox_focus(struct ui_view *view)
{
    struct selectbox_ctx *ctx = view->ctx;

    return ctx->confirm_win;
}

static int selectbox_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct selectbox_ctx *ctx = view->ctx;

    (void)app;
    switch (ch) {
        case KEY_DOWN:
            menu_driver(ctx->confirm_menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(ctx->confirm_menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(ctx->confirm_menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(ctx->confirm_menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(ctx->confirm_menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(ctx->confirm_menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(ctx->confirm_menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(ctx->confirm_menu, REQ_LAST_ITEM);
            break;
        case KEY_LEFT:
            if (ctx->eff_cols > 1)
                menu_driver(ctx->confirm_menu, REQ_LEFT_ITEM);
            else {
                view->done = true;
                view->result = 0;
            }
            break;
        case KEY_RIGHT:
            if (ctx->eff_cols > 1) {
                menu_driver(ctx->confirm_menu, REQ_RIGHT_ITEM);
                break;
            }
            /* fall through */
        case 32:
        case 10: {
            ITEM *cur = current_item(ctx->confirm_menu);
            if (cur != NULL) {
                ctx->result = strdup((char *)item_name(cur));
                vrmr_fatal_alloc("strdup", ctx->result);
            }
            view->done = true;
            view->result = ctx->result != NULL ? 0 : -1;
            break;
        }
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            view->done = true;
            view->result = 0;
            break;
        case KEY_RESIZE:
            break;
    }
    return 0;
}

static void selectbox_destroy(struct ui_view *view)
{
    struct selectbox_ctx *ctx = view->ctx;

    if (ctx != NULL)
        selectbox_cleanup(ctx);
}

static const struct ui_view_ops selectbox_ops = {
    .name = "selectbox",
    .layout = selectbox_layout,
    .draw = selectbox_draw,
    .key = selectbox_key,
    .cursor = selectbox_cursor,
    .focus_win = selectbox_focus,
    .destroy = selectbox_destroy,
};

char *selectbox(const char *title, const char *text, size_t n_choices,
        const char **choices, unsigned int cols,
        const char *set_to_name)
{
    struct ui_app *app = ui_app_current();
    struct selectbox_ctx ctx;
    struct ui_view *view = NULL;
    char *result = NULL;

    vrmr_fatal_if(n_choices == 0);
    vrmr_fatal_if(cols == 0);
    if (app == NULL || !app->initialized)
        return NULL;
    memset(&ctx, 0, sizeof(ctx));
    ctx.title = title;
    ctx.text = text;
    ctx.n_choices = n_choices;
    ctx.choices = choices;
    ctx.cols = cols;
    ctx.eff_cols = cols;
    ctx.set_to_name = set_to_name;
    ctx.selected = 0;
    if (set_to_name != NULL) {
        for (size_t i = 0; i < n_choices; i++) {
            if (strcmp(set_to_name, choices[i]) == 0) {
                ctx.selected = (int)i;
                break;
            }
        }
    }
    view = ui_view_new(&selectbox_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    result = ctx.result;
    return result;
}

int status_print(WINDOW *local_win, const char *fmt, ...)
{
    va_list ap;
    char long_str[256] = ""; /*  this must be bigger than the
                                 screen so wide chars also fit */

    vrmr_fatal_if_null(local_win);
    vrmr_fatal_if_null(fmt);

    werase(local_win);

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);

    wattron(local_win, vccnf.color_bgd | A_BOLD);
    mvwprintw(local_win, 0, 0, "%s", long_str);
    wattroff(local_win, vccnf.color_bgd | A_BOLD);
    wrefresh(local_win);

    struct ui_app *app = ui_app_current();
    if (app != NULL && local_win == status_win) {
        (void)strlcpy(app->shell.status_text, long_str,
                sizeof(app->shell.status_text));
    }
    return (0);
}

/*
    wrapper around set_field_buffer so we always send only 'printable'
   characters.
*/
void set_field_buffer_wrap(FIELD *field, int bufnum, const char *value)
{
    char buffer[512] = "";
    int field_rows = 0, field_cols = 0, field_size = 0, i = 0, x = 0;
    size_t value_size = 0;
    int result = 0;

    /* safety */
    vrmr_fatal_if_null(field);
    vrmr_fatal_if_null(value);

    vrmr_debug(HIGH, "value: '%s'.", value);

    /* get info about the field */
    result = field_info(field, &field_rows, &field_cols, &i, &i, &i, &i);
    if (result != E_OK) {
        vrmr_error(-1, VR_INTERR, "field_info failed, see debug.log.");

        if (result == E_SYSTEM_ERROR)
            vrmr_debug(
                    NONE, "field_info: E_SYSTEM_ERROR: %s.", strerror(errno));
        else if (result == E_BAD_ARGUMENT)
            vrmr_debug(NONE, "field_info: E_BAD_ARGUMENT");
        else
            vrmr_debug(NONE, "field_info: unknown returncode %d", result);

        return;
    }

    /* calc the total field size */
    field_size = field_rows * field_cols;
    if (field_size >= (int)sizeof(buffer))
        field_size = (int)sizeof(buffer) - 1;

    vrmr_debug(HIGH, "field_size: '%d', field_rows: '%d', field_cols: '%d'.",
            field_size, field_rows, field_cols);

#ifdef USE_WIDEC
    wchar_t wbuffer[512];
    memset(wbuffer, 0, sizeof(wbuffer));
    size_t mbslen = mbstowcs(NULL, value, 0);
    if (mbslen == (size_t)-1) {
        vrmr_error(-1, VR_INTERR, "mbstowcs(): %s", strerror(errno));
        return;
    }
    if (mbslen >= 512) {
        vrmr_debug(NONE, "mbslen %" PRIuMAX, (uintmax_t) mbslen);
        return;
    }
    mbstowcs(wbuffer, value, mbslen);
    value_size = wcslen(wbuffer);

    /* clear the remaining buffer with whitespaces */
    for (i = value_size; i < field_size; i++)
        wbuffer[i] = L' ';

    wcstombs(buffer, wbuffer, sizeof(buffer));
#else
    /* narrow build pads bytes, so use the byte length */
    value_size = StrMemLen(value);
    if (value_size >= sizeof(buffer))
        value_size = sizeof(buffer) - 1;

    vrmr_debug(HIGH, "value_size: '%d'.", (int)value_size);

    /* copy the string into the new buffer */
    (void)strlcpy(buffer, value, sizeof(buffer));

    vrmr_debug(HIGH, "buffer: '%s'.", buffer);

    /* clear the remaining buffer with whitespaces */
    for (i = (int)value_size; i < field_size; i++)
        buffer[i] = ' ';
#endif /* USE_WIDEC */

    /* now finally run the set_field_buffer */
    result = set_field_buffer(field, bufnum, buffer);

    /* now see if we were successful. */
    if (result != E_OK) {
        vrmr_error(-1, VR_INTERR, "set_field_buffer failed, see debug.log.");

        if (result == E_SYSTEM_ERROR)
            vrmr_debug(NONE, "set_field_buffer: E_SYSTEM_ERROR: %s.",
                    strerror(errno));
        else if (result == E_BAD_ARGUMENT) {
            vrmr_debug(NONE, "set_field_buffer: E_BAD_ARGUMENT");

            for (x = 0; x < (int)sizeof(buffer) && buffer[x] != '\0' &&
                        buffer[x] != '\n';
                    x++) {
                vrmr_debug(NONE, "set_field_buffer: '%c' is %s", buffer[x],
                        isprint(buffer[x]) ? "printable" : "NOT printable");
            }
        } else
            vrmr_debug(NONE, "set_field_buffer: unknown returncode %d", result);
    }
}

/* wrapper around new field to make sure O_ACTIVE and O_AUTOSKIP are
 * always set. In some conditions that are unclear to me, a very small
 * screen will create fields w/o these set. */
FIELD *new_field_wrap(
        int rows, int cols, int frow, int fcol, int nrow, int nbuf)
{
    FIELD *f = new_field(rows, cols, frow, fcol, nrow, nbuf);
    if (f == NULL)
        return (NULL);
    int set_opts = O_ACTIVE | O_AUTOSKIP;
#ifdef O_DYNAMIC_JUSTIFY
    set_opts |= O_DYNAMIC_JUSTIFY;
#endif
    field_opts_on(f, set_opts);
    const int opts = field_opts(f);
    vrmr_debug(LOW, "field %p opts %x", f, opts);
    return (f);
}

int form_driver_wrap(FORM *form, int key)
{
    const int ch = form_driver(form, key);
    if (ch == E_OK)
        return E_OK;

    if (ch == E_REQUEST_DENIED)
        vrmr_debug(NONE, "form_driver (%d): %d, E_REQUEST_DENIED", key, ch);
    else if (ch == E_INVALID_FIELD)
        vrmr_debug(NONE, "form_driver (%d): %d, E_INVALID_FIELD", key, ch);
    else if (ch == E_UNKNOWN_COMMAND)
        vrmr_debug(NONE, "form_driver (%d): %d, E_UNKNOWN_COMMAND", key, ch);
    else if (ch == E_NOT_POSTED)
        vrmr_debug(NONE, "form_driver (%d): %d, E_NOT_POSTED", key, ch);
    else if (ch == E_BAD_STATE)
        vrmr_debug(NONE, "form_driver (%d): %d, E_BAD_STATE", key, ch);
    else if (ch == E_BAD_ARGUMENT)
        vrmr_debug(NONE, "form_driver (%d): %d, E_BAD_ARGUMENT", key, ch);
    else if (ch == E_SYSTEM_ERROR)
        vrmr_debug(NONE, "form_driver (%d): %d, E_SYSTEM_ERROR", key, ch);
    else
        vrmr_debug(NONE, "form_driver (%d): %d, unknown", key, ch);
    return ch;
}
