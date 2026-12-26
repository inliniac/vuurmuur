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

#include <assert.h>
#include <stddef.h>

struct shape_unit_ctx {
    int anchor_y, anchor_x;
    int bps;
    int selected;
    char *result;
    ITEM **items;
    size_t n_items;
    MENU *menu;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    int height, width, y, x;
};

static void shape_unit_cleanup(struct shape_unit_ctx *ctx)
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

static void shape_unit_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct shape_unit_ctx *ctx = view->ctx;
    static const char *const names[] = {"kbit", "mbit", "kbps", "mbps"};
    unsigned int maxy = 0, maxx = 0;
    int height = 0, width = 8, y = 0, x = 0, i = 0;
    size_t n = ctx->bps ? 4 : 2;

    (void)app;
    (void)area;
    if (ctx->menu != NULL) {
        ITEM *cur = current_item(ctx->menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0 && (size_t)idx < n)
                ctx->selected = idx;
        }
    }

    getmaxyx(stdscr, maxy, maxx);
    if (maxy < 1 || maxx < 1) {
        view->done = true;
        return;
    }
    height = (int)n + 2;
    if (height > (int)maxy)
        height = (int)maxy;
    if (width > (int)maxx)
        width = (int)maxx;
    y = ctx->anchor_y;
    x = ctx->anchor_x;
    if (y == 0)
        y = ((int)maxy - height) / 2;
    if (x == 0)
        x = ((int)maxx - width) / 2;
    if (y < 0)
        y = 0;
    if (x < 0)
        x = 0;
    if (y + height > (int)maxy)
        y = (int)maxy - height;
    if (x + width > (int)maxx)
        x = (int)maxx - width;

    if (ctx->win != NULL && ctx->height == height && ctx->width == width &&
            ctx->y == y && ctx->x == x) {
        (void)top_panel(ctx->panel);
        return;
    }
    shape_unit_cleanup(ctx);
    ctx->height = height;
    ctx->width = width;
    ctx->y = y;
    ctx->x = x;

    ctx->win = newwin(height, width, y, x);
    if (ctx->win == NULL) {
        view->done = true;
        return;
    }
    (void)box(ctx->win, 0, 0);
    (void)wbkgd(ctx->win, vccnf.color_win);
    keypad(ctx->win, TRUE);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    ctx->n_items = n;
    ctx->items = calloc(n + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->items);
    for (i = 0; i < (int)n; i++)
        ctx->items[i] = new_item(names[i], NULL);
    ctx->items[n] = NULL;
    ctx->menu = new_menu(ctx->items);
    vrmr_fatal_if_null(ctx->menu);
    (void)set_menu_win(ctx->menu, ctx->win);
    int sub_h = height - 2;
    int sub_w = width - 2;
    if (sub_h < 1)
        sub_h = 1;
    if (sub_w < 1)
        sub_w = 1;
    ctx->sub = derwin(ctx->win, sub_h, sub_w, 1, 1);
    vrmr_fatal_if_null(ctx->sub);
    (void)set_menu_sub(ctx->menu, ctx->sub);
    (void)set_menu_format(ctx->menu, sub_h, 1);
    set_menu_back(ctx->menu, vccnf.color_win);
    set_menu_grey(ctx->menu, vccnf.color_win);
    set_menu_fore(ctx->menu, vccnf.color_win_rev);
    (void)post_menu(ctx->menu);
    if (ctx->selected >= 0 && (size_t)ctx->selected < n &&
            ctx->items[ctx->selected] != NULL)
        (void)set_current_item(ctx->menu, ctx->items[ctx->selected]);
    (void)top_panel(ctx->panel);
}

static int shape_unit_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct shape_unit_ctx *ctx = view->ctx;

    (void)app;
    switch (ch) {
        case KEY_RESIZE:
            break;
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->done = true;
            break;
        case 10: {
            ITEM *cur = current_item(ctx->menu);
            if (cur != NULL) {
                free(ctx->result);
                ctx->result = strdup((char *)item_name(cur));
                view->done = true;
            }
            break;
        }
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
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
        case 9:
            menu_driver(ctx->menu, REQ_NEXT_ITEM);
            break;
        default:
            break;
    }
    return 0;
}

static WINDOW *shape_unit_focus(struct ui_view *view)
{
    struct shape_unit_ctx *ctx = view->ctx;

    return ctx->win;
}

static void shape_unit_destroy(struct ui_view *view)
{
    struct shape_unit_ctx *ctx = view->ctx;

    if (ctx != NULL)
        shape_unit_cleanup(ctx);
}

static const struct ui_view_ops shape_unit_ops = {
    .name = "shape-unit-menu",
    .layout = shape_unit_layout,
    .key = shape_unit_key,
    .focus_win = shape_unit_focus,
    .destroy = shape_unit_destroy,
};

char *VrShapeUnitMenu(char *unit, int y, int x, char bps)
{
    struct ui_app *app = ui_app_current();
    struct shape_unit_ctx ctx;
    struct ui_view *view = NULL;

    /* default to unit -- dup because we free at the caller */
    if (app == NULL || !app->initialized)
        return strdup(unit);
    memset(&ctx, 0, sizeof(ctx));
    ctx.anchor_y = y;
    ctx.anchor_x = x;
    ctx.bps = bps ? 1 : 0;
    ctx.result = strdup(unit);
    ctx.selected = 0;
    view = ui_view_new(&shape_unit_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return ctx.result;
}

struct shape_rule_cnf {
    struct vrmr_rule_options *opt;

    char in_min[10], out_min[10], in_max[10], out_max[10], prio[4];
    char in_min_unit[5], out_min_unit[5], in_max_unit[5], out_max_unit[5];
};

static void VrShapeRuleSetup(
        struct shape_rule_cnf *c, struct vrmr_rule_options *opt)
{
    vrmr_fatal_if_null(c);
    vrmr_fatal_if_null(opt);

    c->opt = opt;

    snprintf(c->in_min, sizeof(c->in_min), "%u", c->opt->bw_in_min);
    snprintf(c->in_max, sizeof(c->in_max), "%u", c->opt->bw_in_max);
    snprintf(c->out_min, sizeof(c->out_min), "%u", c->opt->bw_out_min);
    snprintf(c->out_max, sizeof(c->out_max), "%u", c->opt->bw_out_max);

    if (strcmp(c->opt->bw_in_min_unit, "") == 0)
        strlcpy(c->in_min_unit, "kbit", sizeof(c->in_min_unit));
    else
        snprintf(c->in_min_unit, sizeof(c->in_min_unit), "%s",
                c->opt->bw_in_min_unit);

    if (strcmp(c->opt->bw_in_max_unit, "") == 0)
        strlcpy(c->in_max_unit, "kbit", sizeof(c->in_max_unit));
    else
        snprintf(c->in_max_unit, sizeof(c->in_max_unit), "%s",
                c->opt->bw_in_max_unit);

    if (strcmp(c->opt->bw_out_min_unit, "") == 0)
        strlcpy(c->out_min_unit, "kbit", sizeof(c->out_min_unit));
    else
        snprintf(c->out_min_unit, sizeof(c->out_min_unit), "%s",
                c->opt->bw_out_min_unit);

    if (strcmp(c->opt->bw_out_max_unit, "") == 0)
        strlcpy(c->out_max_unit, "kbit", sizeof(c->out_max_unit));
    else
        snprintf(c->out_max_unit, sizeof(c->out_max_unit), "%s",
                c->opt->bw_out_max_unit);

    snprintf(c->prio, sizeof(c->prio), "%u", c->opt->prio);
    return;
}

static int VrShapeRuleSave(void *ctx, char *name, char *value)
{
    struct shape_rule_cnf *c = (struct shape_rule_cnf *)ctx;

    vrmr_debug(NONE, "%s:%s", name, value);

    if (strcmp(name, "in_min") == 0) {
        c->opt->bw_in_min = atoi(value);
    } else if (strcmp(name, "in_max") == 0) {
        c->opt->bw_in_max = atoi(value);
    } else if (strcmp(name, "out_min") == 0) {
        c->opt->bw_out_min = atoi(value);
    } else if (strcmp(name, "out_max") == 0) {
        c->opt->bw_out_max = atoi(value);
    } else if (strcmp(name, "unit1") == 0) {
        strlcpy(c->opt->bw_in_min_unit, value, sizeof(c->opt->bw_in_min_unit));
    } else if (strcmp(name, "unit2") == 0) {
        strlcpy(c->opt->bw_in_max_unit, value, sizeof(c->opt->bw_in_max_unit));
    } else if (strcmp(name, "unit3") == 0) {
        strlcpy(c->opt->bw_out_min_unit, value,
                sizeof(c->opt->bw_out_min_unit));
    } else if (strcmp(name, "unit4") == 0) {
        strlcpy(c->opt->bw_out_max_unit, value,
                sizeof(c->opt->bw_out_max_unit));
    } else if (strcmp(name, "prio") == 0) {
        c->opt->prio = atoi(value);
    }

    return (0);
}

struct shape_rule_ctx {
    struct shape_rule_cnf config;
    FIELD **fields;
    size_t n_fields;
    FORM *form;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    FIELD *prev;
    int cur_index;
    int height, width, y, x;
    bool redraw_under;
};

enum shape_rule_field {
    SHAPE_FLD_IN_MIN_LABEL = 0,
    SHAPE_FLD_IN_MIN,
    SHAPE_FLD_UNIT1,
    SHAPE_FLD_IN_MAX_LABEL,
    SHAPE_FLD_IN_MAX,
    SHAPE_FLD_UNIT2,
    SHAPE_FLD_OUT_MIN_LABEL,
    SHAPE_FLD_OUT_MIN,
    SHAPE_FLD_UNIT3,
    SHAPE_FLD_OUT_MAX_LABEL,
    SHAPE_FLD_OUT_MAX,
    SHAPE_FLD_UNIT4,
    SHAPE_FLD_PRIO_LABEL,
    SHAPE_FLD_PRIO,
    SHAPE_FLD_OK,
    SHAPE_FLD_CANCEL,
    SHAPE_FLD_COUNT
};

static void shape_rule_cleanup(struct shape_rule_ctx *ctx)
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
    ctx->prev = NULL;
}

static void shape_rule_capture(struct shape_rule_ctx *ctx)
{
    size_t i = 0;

    if (ctx->fields == NULL)
        return;
    (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    copy_field2buf(ctx->config.in_min,
            field_buffer(ctx->fields[SHAPE_FLD_IN_MIN], 0),
            sizeof(ctx->config.in_min));
    copy_field2buf(ctx->config.in_min_unit,
            field_buffer(ctx->fields[SHAPE_FLD_UNIT1], 0),
            sizeof(ctx->config.in_min_unit));
    copy_field2buf(ctx->config.in_max,
            field_buffer(ctx->fields[SHAPE_FLD_IN_MAX], 0),
            sizeof(ctx->config.in_max));
    copy_field2buf(ctx->config.in_max_unit,
            field_buffer(ctx->fields[SHAPE_FLD_UNIT2], 0),
            sizeof(ctx->config.in_max_unit));
    copy_field2buf(ctx->config.out_min,
            field_buffer(ctx->fields[SHAPE_FLD_OUT_MIN], 0),
            sizeof(ctx->config.out_min));
    copy_field2buf(ctx->config.out_min_unit,
            field_buffer(ctx->fields[SHAPE_FLD_UNIT3], 0),
            sizeof(ctx->config.out_min_unit));
    copy_field2buf(ctx->config.out_max,
            field_buffer(ctx->fields[SHAPE_FLD_OUT_MAX], 0),
            sizeof(ctx->config.out_max));
    copy_field2buf(ctx->config.out_max_unit,
            field_buffer(ctx->fields[SHAPE_FLD_UNIT4], 0),
            sizeof(ctx->config.out_max_unit));
    copy_field2buf(ctx->config.prio,
            field_buffer(ctx->fields[SHAPE_FLD_PRIO], 0),
            sizeof(ctx->config.prio));
    FIELD *cur = current_field(ctx->form);
    if (cur != NULL) {
        for (i = 0; i < ctx->n_fields; i++) {
            if (ctx->fields[i] == cur) {
                ctx->cur_index = (int)i;
                break;
            }
        }
    }
}

static FIELD *shape_rule_add_label(struct shape_rule_ctx *ctx, int width,
        int row, int col, const char *value)
{
    FIELD *f = new_field_wrap(1, width, row, col, 0, 2);
    vrmr_fatal_if_null(f);
    set_field_buffer_wrap(f, 0, value);
    set_field_buffer_wrap(f, 1, "lbl");
    set_field_buffer_wrap(f, 2, "lbl");
    field_opts_off(f, O_ACTIVE);
    (void)set_field_back(f, vccnf.color_win);
    ctx->fields[ctx->n_fields++] = f;
    return f;
}

static FIELD *shape_rule_add_text(struct shape_rule_ctx *ctx, int width,
        int row, int col, const char *name, const char *value)
{
    FIELD *f = new_field_wrap(1, width, row, col, 0, 2);
    vrmr_fatal_if_null(f);
    set_field_buffer_wrap(f, 0, value);
    set_field_buffer_wrap(f, 1, name);
    set_field_buffer_wrap(f, 2, "txt");
    (void)set_field_back(f, vccnf.color_win_rev | A_BOLD);
    ctx->fields[ctx->n_fields++] = f;
    return f;
}

static void shape_rule_build(struct shape_rule_ctx *ctx)
{
    int height = 16, width = 51, y = 0, x = 0, rows = 0, cols = 0;
    int maxy = 0, maxx = 0;
    char window_title[32] = "";

    getmaxyx(stdscr, maxy, maxx);
    if (height > maxy)
        height = maxy;
    if (width > maxx)
        width = maxx;
    if (height < 1)
        height = 1;
    if (width < 1)
        width = 1;
    y = (maxy - height) / 2;
    x = (maxx - width) / 2;
    if (y < 0)
        y = 0;
    if (x < 0)
        x = 0;

    ctx->n_fields = 0;
    ctx->fields = calloc(SHAPE_FLD_COUNT + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);

    (void)shape_rule_add_label(ctx, 25, 1, 1,
            gettext("Incoming guaranteed rate"));
    (void)shape_rule_add_text(ctx, 10, 1, 28, "in_min", ctx->config.in_min);
    (void)shape_rule_add_text(
            ctx, 5, 1, 41, "unit1", ctx->config.in_min_unit);
    (void)shape_rule_add_label(ctx, 25, 3, 1,
            gettext("Incoming maximum rate"));
    (void)shape_rule_add_text(ctx, 10, 3, 28, "in_max", ctx->config.in_max);
    (void)shape_rule_add_text(
            ctx, 5, 3, 41, "unit2", ctx->config.in_max_unit);
    (void)shape_rule_add_label(ctx, 25, 5, 1,
            gettext("Outgoing guaranteed rate"));
    (void)shape_rule_add_text(ctx, 10, 5, 28, "out_min", ctx->config.out_min);
    (void)shape_rule_add_text(
            ctx, 5, 5, 41, "unit3", ctx->config.out_min_unit);
    (void)shape_rule_add_label(ctx, 25, 7, 1,
            gettext("Outgoing maximum rate"));
    (void)shape_rule_add_text(ctx, 10, 7, 28, "out_max", ctx->config.out_max);
    (void)shape_rule_add_text(
            ctx, 5, 7, 41, "unit4", ctx->config.out_max_unit);
    (void)shape_rule_add_label(ctx, 25, 9, 1, gettext("Priority"));
    (void)shape_rule_add_text(ctx, 5, 9, 28, "prio", ctx->config.prio);

    FIELD *ok = new_field_wrap(1, 10, 12, 2, 0, 2);
    vrmr_fatal_if_null(ok);
    set_field_buffer_wrap(ok, 0, gettext("    OK"));
    set_field_buffer_wrap(ok, 1, "save");
    set_field_buffer_wrap(ok, 2, "btn");
    (void)set_field_back(ok, vccnf.color_win_green_rev | A_BOLD);
    field_opts_off(ok, O_EDIT);
    ctx->fields[ctx->n_fields++] = ok;

    FIELD *cancel = new_field_wrap(1, 10, 12, 16, 0, 2);
    vrmr_fatal_if_null(cancel);
    set_field_buffer_wrap(cancel, 0, gettext("  Cancel"));
    set_field_buffer_wrap(cancel, 1, "nosave");
    set_field_buffer_wrap(cancel, 2, "btn");
    (void)set_field_back(cancel, vccnf.color_win_red_rev | A_BOLD);
    field_opts_off(cancel, O_EDIT);
    ctx->fields[ctx->n_fields++] = cancel;
    ctx->fields[ctx->n_fields] = NULL;
    vrmr_fatal_if(ctx->n_fields != SHAPE_FLD_COUNT);

    ctx->win = newwin(height, width, y, x);
    vrmr_fatal_if_null(ctx->win);
    (void)box(ctx->win, 0, 0);
    (void)wbkgd(ctx->win, vccnf.color_win);
    keypad(ctx->win, TRUE);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    (void)strlcpy(window_title, gettext("Shaping"), sizeof(window_title));
    int printstart = (width - (int)StrLen(window_title) - 2) / 2;
    mvwprintw(ctx->win, 0, printstart, " %s ", window_title);

    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    (void)scale_form(ctx->form, &rows, &cols);
    if (rows < 1)
        rows = 1;
    if (cols < 1)
        cols = 1;
    if (rows > height - 1)
        rows = height - 1;
    if (cols > width - 2)
        cols = width - 2;
    (void)set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 1);
    vrmr_fatal_if_null(ctx->sub);
    (void)set_form_sub(ctx->form, ctx->sub);
    (void)post_form(ctx->form);

    if (ctx->cur_index > 0 && ctx->cur_index < (int)ctx->n_fields &&
            ctx->fields[ctx->cur_index] != NULL)
        (void)set_current_field(ctx->form, ctx->fields[ctx->cur_index]);
    ctx->prev = NULL;
    ctx->height = height;
    ctx->width = width;
    ctx->y = y;
    ctx->x = x;
    (void)top_panel(ctx->panel);
}

static void shape_rule_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct shape_rule_ctx *ctx = view->ctx;
    int maxy = 0, maxx = 0;
    int height = 0, width = 0, y = 0, x = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, maxy, maxx);
    height = MIN(16, maxy);
    width = MIN(51, maxx);
    if (height < 1)
        height = 1;
    if (width < 1)
        width = 1;
    y = (maxy - height) / 2;
    x = (maxx - width) / 2;
    if (y < 0)
        y = 0;
    if (x < 0)
        x = 0;
    if (ctx->win != NULL && ctx->height == height && ctx->width == width &&
            ctx->y == y && ctx->x == x) {
        (void)top_panel(ctx->panel);
        return;
    }
    if (ctx->form != NULL)
        shape_rule_capture(ctx);
    shape_rule_cleanup(ctx);
    shape_rule_build(ctx);
    ctx->redraw_under = true;
}

static void shape_rule_draw_frame(struct shape_rule_ctx *ctx)
{
    int pos_x, pos_y, x, y, off_row, wrk_buff;
    int ch = vccnf.color_win_mark | A_BOLD;
    FIELD *cur = current_field(ctx->form);

    if (ctx->prev != NULL) {
        if (field_info(ctx->prev, &y, &x, &pos_y, &pos_x, &off_row,
                    &wrk_buff) >= 0) {
            mvwprintw(ctx->win, pos_y + 1, pos_x - 1, " ");
            mvwprintw(ctx->win, pos_y + 1, pos_x + x + 2, " ");
        }
    }
    if (cur != NULL && field_info(cur, &y, &x, &pos_y, &pos_x, &off_row,
                                    &wrk_buff) >= 0) {
        wattron(ctx->win, ch);
        mvwprintw(ctx->win, pos_y + 1, pos_x - 1, ">");
        mvwprintw(ctx->win, pos_y + 1, pos_x + x + 2, "<");
        wattroff(ctx->win, ch);
    }
    ctx->prev = cur;
    wrefresh(ctx->win);
}

static void shape_rule_draw(struct ui_view *view, struct ui_app *app)
{
    struct shape_rule_ctx *ctx = view->ctx;

    if (ctx->form == NULL || ctx->win == NULL)
        return;
    if (ui_app_top(app) != view && !ctx->redraw_under)
        return;
    ctx->redraw_under = false;
    shape_rule_draw_frame(ctx);
}

static int shape_rule_is_text(const struct shape_rule_ctx *ctx, FIELD *f)
{
    return f == ctx->fields[SHAPE_FLD_IN_MIN] ||
           f == ctx->fields[SHAPE_FLD_UNIT1] ||
           f == ctx->fields[SHAPE_FLD_IN_MAX] ||
           f == ctx->fields[SHAPE_FLD_UNIT2] ||
           f == ctx->fields[SHAPE_FLD_OUT_MIN] ||
           f == ctx->fields[SHAPE_FLD_UNIT3] ||
           f == ctx->fields[SHAPE_FLD_OUT_MAX] ||
           f == ctx->fields[SHAPE_FLD_UNIT4] ||
           f == ctx->fields[SHAPE_FLD_PRIO];
}

static void shape_rule_save_fields(struct shape_rule_ctx *ctx)
{
    static const struct {
        int idx;
        const char *name;
        size_t offset;
        size_t size;
    } map[] = {
            {SHAPE_FLD_IN_MIN, "in_min", offsetof(struct shape_rule_cnf, in_min),
                    sizeof(ctx->config.in_min)},
            {SHAPE_FLD_UNIT1, "unit1",
                    offsetof(struct shape_rule_cnf, in_min_unit),
                    sizeof(ctx->config.in_min_unit)},
            {SHAPE_FLD_IN_MAX, "in_max", offsetof(struct shape_rule_cnf, in_max),
                    sizeof(ctx->config.in_max)},
            {SHAPE_FLD_UNIT2, "unit2",
                    offsetof(struct shape_rule_cnf, in_max_unit),
                    sizeof(ctx->config.in_max_unit)},
            {SHAPE_FLD_OUT_MIN, "out_min",
                    offsetof(struct shape_rule_cnf, out_min),
                    sizeof(ctx->config.out_min)},
            {SHAPE_FLD_UNIT3, "unit3",
                    offsetof(struct shape_rule_cnf, out_min_unit),
                    sizeof(ctx->config.out_min_unit)},
            {SHAPE_FLD_OUT_MAX, "out_max",
                    offsetof(struct shape_rule_cnf, out_max),
                    sizeof(ctx->config.out_max)},
            {SHAPE_FLD_UNIT4, "unit4",
                    offsetof(struct shape_rule_cnf, out_max_unit),
                    sizeof(ctx->config.out_max_unit)},
            {SHAPE_FLD_PRIO, "prio", offsetof(struct shape_rule_cnf, prio),
                    sizeof(ctx->config.prio)},
    };

    (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        FIELD *f = ctx->fields[map[i].idx];
        char value[32] = "";

        (void)set_current_field(ctx->form, f);
        (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
        copy_field2buf(value, field_buffer(f, 0), sizeof(value));
        (void)strlcpy(
                (char *)&ctx->config + map[i].offset, value, map[i].size);
        VrShapeRuleSave(&ctx->config, (char *)map[i].name, value);
    }
}

static int shape_rule_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct shape_rule_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->form == NULL)
        return 0;
    if (ch == KEY_RESIZE)
        return 0;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return 0;

    if (ch == 27 || ch == KEY_F(10)) {
        view->done = true;
        return 0;
    }
    if (ch == 10) {
        if (cur == ctx->fields[SHAPE_FLD_OK]) {
            shape_rule_save_fields(ctx);
            view->done = true;
            return 0;
        }
        if (cur == ctx->fields[SHAPE_FLD_CANCEL]) {
            view->done = true;
            return 0;
        }
    }

    if (ch == 32 && (cur == ctx->fields[SHAPE_FLD_UNIT1] ||
                            cur == ctx->fields[SHAPE_FLD_UNIT2] ||
                            cur == ctx->fields[SHAPE_FLD_UNIT3] ||
                            cur == ctx->fields[SHAPE_FLD_UNIT4])) {
        int h = 0, w = 0, i = 0;

        field_info(cur, &i, &i, &h, &w, &i, &i);
        char *u = VrShapeUnitMenu(field_buffer(cur, 0),
                h + 2 + ctx->y, w - 1 + ctx->x, /* draw bps */ 1);
        vrmr_debug(NONE, "u %s", u);
        if (u) {
            cur = current_field(ctx->form);
            if (cur != NULL)
                set_field_buffer_wrap(cur, 0, u);
            free(u);
        }
        return 0;
    }

    if (shape_rule_is_text(ctx, cur)) {
        switch (ch) {
            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->form, REQ_PREV_CHAR) == E_OK)
                    form_driver_wrap(ctx->form, REQ_DEL_CHAR);
                return 0;
            case KEY_DC:
                form_driver_wrap(ctx->form, REQ_DEL_CHAR);
                return 0;
            case KEY_RIGHT:
                form_driver_wrap(ctx->form, REQ_NEXT_CHAR);
                return 0;
            case KEY_LEFT:
                form_driver_wrap(ctx->form, REQ_PREV_CHAR);
                return 0;
            case KEY_DOWN:
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                return 0;
            case KEY_UP:
                form_driver_wrap(ctx->form, REQ_PREV_FIELD);
                return 0;
            case KEY_NPAGE:
                if (form_driver_wrap(ctx->form, REQ_NEXT_PAGE) != E_OK) {
                    while (form_driver_wrap(ctx->form, REQ_NEXT_FIELD) == E_OK)
                        ;
                }
                return 0;
            case KEY_PPAGE:
                if (form_driver_wrap(ctx->form, REQ_PREV_PAGE) != E_OK) {
                    while (form_driver_wrap(ctx->form, REQ_PREV_FIELD) == E_OK)
                        ;
                }
                return 0;
            case KEY_HOME:
                form_driver_wrap(ctx->form, REQ_BEG_LINE);
                return 0;
            case KEY_END:
                form_driver_wrap(ctx->form, REQ_END_LINE);
                return 0;
            case 9:
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                return 0;
            default:
                if (isprint(ch)) {
                    form_driver_wrap(ctx->form, ch);
                    return 0;
                }
                break;
        }
    } else {
        switch (ch) {
            case KEY_RIGHT:
                form_driver_wrap(ctx->form, REQ_NEXT_CHAR);
                return 0;
            case KEY_LEFT:
                form_driver_wrap(ctx->form, REQ_PREV_CHAR);
                return 0;
            case KEY_DOWN:
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                return 0;
            case KEY_UP:
                form_driver_wrap(ctx->form, REQ_PREV_FIELD);
                return 0;
            case KEY_NPAGE:
                if (form_driver_wrap(ctx->form, REQ_NEXT_PAGE) != E_OK) {
                    while (form_driver_wrap(ctx->form, REQ_NEXT_FIELD) == E_OK)
                        ;
                }
                return 0;
            case KEY_PPAGE:
                if (form_driver_wrap(ctx->form, REQ_PREV_PAGE) != E_OK) {
                    while (form_driver_wrap(ctx->form, REQ_PREV_FIELD) == E_OK)
                        ;
                }
                return 0;
            case KEY_HOME:
                form_driver_wrap(ctx->form, REQ_FIRST_FIELD);
                return 0;
            case KEY_END:
                form_driver_wrap(ctx->form, REQ_LAST_FIELD);
                return 0;
            case 9:
                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                return 0;
            default:
                break;
        }
    }

    switch (ch) {
        case KEY_DOWN:
        case 10:
            form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
            form_driver_wrap(ctx->form, REQ_BEG_LINE);
            break;
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->done = true;
            break;
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:RULES:SHAPE]:");
            break;
    }
    return 0;
}

static void shape_rule_cursor(struct ui_view *view, struct ui_app *app)
{
    struct shape_rule_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        (void)pos_form_cursor(ctx->form);
}

static WINDOW *shape_rule_focus(struct ui_view *view)
{
    struct shape_rule_ctx *ctx = view->ctx;

    return ctx->win;
}

static void shape_rule_destroy(struct ui_view *view)
{
    struct shape_rule_ctx *ctx = view->ctx;

    if (ctx != NULL)
        shape_rule_cleanup(ctx);
}

static const struct ui_view_ops shape_rule_ops = {
    .name = "rule-shape",
    .layout = shape_rule_layout,
    .draw = shape_rule_draw,
    .key = shape_rule_key,
    .cursor = shape_rule_cursor,
    .focus_win = shape_rule_focus,
    .destroy = shape_rule_destroy,
};

void VrShapeRule(struct vrmr_rule_options *opt)
{
    struct ui_app *app = ui_app_current();
    struct shape_rule_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return;
    memset(&ctx, 0, sizeof(ctx));
    VrShapeRuleSetup(&ctx.config, opt);
    ctx.cur_index = SHAPE_FLD_IN_MIN;
    view = ui_view_new(&shape_rule_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
}

#define FIELDS_PER_BAR 8

#define MIN_ACTIVE 4
#define MIN_NUMFIELD 5
#define MIN_ACTION 8
#define MIN_SERVICE 9
#define MIN_FROM 18
#define MIN_TO 18
#define MIN_OPTIONS 14

#define MAX_ACTIVE 4
#define MAX_NUMFIELD 5
#define MAX_ACTION 10
#define VRMR_MAX_SERVICE 32
#define MAX_FROM 96     // TODO
#define MAX_TO 96       // TODO
#define MAX_OPTIONS 256 // TODO

static int parse_field_ulong(const char *buf, unsigned long max,
        unsigned long *out)
{
    const char *p = buf;
    unsigned long val = 0;
    int digits = 0;

    if (buf == NULL || out == NULL)
        return (-1);

    while (*p == ' ')
        p++;
    while (*p >= '0' && *p <= '9') {
        unsigned long digit = (unsigned long)(*p - '0');

        if (val > max / 10 || (val == max / 10 && digit > max % 10))
            return (-1);
        val = val * 10 + digit;
        digits++;
        p++;
    }
    while (*p == ' ')
        p++;

    if (digits == 0 || *p != '\0')
        return (-1);
    *out = val;
    return (0);
}

/*  rulebar

    Container for pointers to fields.
*/
struct rulebar {
    unsigned int bar_num;
    unsigned int rule_num;

    /* pointers the the fields */
    FIELD *active;
    FIELD *num_field;
    FIELD *action;
    FIELD *service;
    FIELD *from;
    FIELD *to;
    FIELD *options;

    FIELD *separator;
};

struct rulebar_form {
    struct vrmr_list RuleBar_list;

    unsigned int bars;

    unsigned int max_bars_on_screen;
    unsigned int filtered_rules;

    unsigned int printable_rules;
    unsigned int scroll_offset;

    /* for regex filtering */
    regex_t filter_reg;
    char use_filter;

    /* some more filtering */
    char show_only_forward, show_only_input, show_only_output;

    /* field sizes */
    size_t active_size;
    size_t num_field_size;
    size_t action_size;
    size_t service_size;
    size_t from_size;
    size_t to_size;
    size_t options_size;
    size_t separator_size;

    /* for the (more) indicator when not all rules fit on screen */
    PANEL *more_pan[1];
    WINDOW *more_win;
};

static void SetupRuleBarForm(
        struct rulebar_form *, unsigned int, struct vrmr_rules *, int);
static void move_rule(struct vrmr_rules *, unsigned int, unsigned int);
static int delete_rule(struct vrmr_rules *, unsigned int, int);
static bool rules_match_filter(const struct vrmr_rule *rule_ptr,
        /*@null@*/ regex_t *reg, bool only_ingress, bool only_egress,
        bool only_forward);
static void Toggle_RuleBar(struct rulebar *bar, struct vrmr_rules *rules);
static void draw_rules(
        struct vrmr_rules *, struct rulebar_form *, bool manage_panels);
static int Enter_RuleBar(struct rulebar *, struct vrmr_config *,
        struct vrmr_rules *, struct vrmr_zones *, struct vrmr_interfaces *,
        struct vrmr_services *, struct vrmr_regex *);
static int edit_rule_separator(struct vrmr_rule *, struct vrmr_regex *);
static void insert_new_rule(
        struct vrmr_rules *rules, unsigned int rule_num, const char *action);

static void RuleBarCalcSizes(struct rulebar_form *rbform,
        unsigned int max_bars_on_screen, int screen_width)
{
    size_t sum = 0, i = 0;

    vrmr_fatal_if_null(rbform);
    vrmr_fatal_if(max_bars_on_screen <= 0);
    vrmr_fatal_if(screen_width <= 0);

    rbform->max_bars_on_screen = max_bars_on_screen;

    /* calculate field sizes */
    rbform->active_size = MIN_ACTIVE;
    rbform->num_field_size = MIN_NUMFIELD;
    rbform->action_size = MIN_ACTION;
    rbform->service_size = MIN_SERVICE;
    rbform->from_size = MIN_FROM;
    rbform->to_size = MIN_TO;
    rbform->options_size = MIN_OPTIONS;

    sum = rbform->active_size + rbform->num_field_size + rbform->action_size +
          rbform->service_size + rbform->from_size + rbform->to_size +
          rbform->options_size;
    vrmr_fatal_if((int)sum > screen_width);

    /* the options field is the only one without a hard cap of its own,
     * so it also bounds the loop: once every field is at its cap nothing
     * grows any more and the loop would spin on wide terminals */
    while ((int)sum <= screen_width && rbform->options_size < MAX_OPTIONS) {
        for (i = 0; (int)sum <= screen_width && i < 6; i++) {
            if (i == 0 && rbform->action_size < MAX_ACTION)
                rbform->action_size++;
            else if (i == 1 && rbform->service_size < VRMR_MAX_SERVICE)
                rbform->service_size++;
            else if (i == 2 && rbform->from_size < MAX_FROM)
                rbform->from_size++;
            else if (i == 3 && rbform->to_size < MAX_TO)
                rbform->to_size++;
            else if (i == 5 && rbform->options_size < MAX_OPTIONS)
                rbform->options_size++;

            sum = rbform->active_size + rbform->num_field_size +
                  rbform->action_size + rbform->service_size +
                  rbform->from_size + rbform->to_size + rbform->options_size;
        }
    }
}

static void SetupRuleBarForm(struct rulebar_form *rbform,
        unsigned int max_bars_on_screen, struct vrmr_rules *rules,
        int screen_width)
{
    /* safety checks */
    vrmr_fatal_if_null(rbform);
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if(max_bars_on_screen <= 0);
    vrmr_fatal_if(screen_width <= 0);

    /* init bars */
    rbform->bars = 0;
    rbform->max_bars_on_screen = max_bars_on_screen;

    rbform->filtered_rules = 0;
    rbform->printable_rules = 0;
    rbform->scroll_offset = 0;

    rbform->use_filter = 0;
    rbform->show_only_input = 0;
    rbform->show_only_output = 0;
    rbform->show_only_forward = 0;

    /* setup list */
    vrmr_list_setup(&rbform->RuleBar_list, free);

    RuleBarCalcSizes(rbform, max_bars_on_screen, screen_width);

    vrmr_debug(HIGH, "success.");
    return;
}

static void move_rule(
        struct vrmr_rules *rules, unsigned int rule_num, unsigned int new_place)
{
    int i = 0;
    struct vrmr_rule *rule_ptr = NULL;

    vrmr_fatal_if_null(rules);

    status_print(status_win, gettext("Moving rule..."));

    /* santiy check for new_place */
    if (new_place > rules->list.len) {
        new_place = rules->list.len;
    } else if (new_place == 0) {
        new_place = 1;
    }

    rule_ptr = vrmr_rules_remove_rule_from_list(rules, rule_num, 1);
    if (rule_ptr == NULL) {
        vrmr_fatal("vrmr_rules_remove_rule_from_list failed");
    }

    vrmr_debug(HIGH, "rule_ptr found: i: %d (rule_ptr: %s %s %s %s)", i,
            vrmr_rules_itoaction(rule_ptr->action), rule_ptr->service,
            rule_ptr->from, rule_ptr->to);

    rule_ptr->number = new_place;

    vrmr_debug(HIGH, "new_place: %u, rule_ptr->number: %u", new_place,
            rule_ptr->number);

    vrmr_rules_insert_list(rules, new_place, rule_ptr);

    if (vrmr_debug_level >= LOW)
        vrmr_rules_print_list(rules);
    return;
}

struct move_rule_ctx {
    struct vrmr_rules *rules;
    unsigned int cur_rule;
    FIELD **fields;
    FORM *form;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    char *value;
    bool invalid;
    int starty, startx;
    bool redraw_under;
};

static void move_rule_cleanup(struct move_rule_ctx *ctx)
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

static void move_rule_capture(struct move_rule_ctx *ctx)
{
    if (ctx->fields == NULL || ctx->fields[0] == NULL)
        return;
    (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    free(ctx->value);
    ctx->value = strdup(field_buffer(ctx->fields[0], 0));
}

static void move_rule_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct move_rule_ctx *ctx = view->ctx;
    int maxy = 0, maxx = 0, starty = 0, startx = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, maxy, maxx);
    starty = (maxy - 6) / 2;
    startx = (maxx - 40) / 2;
    if (ctx->win != NULL && ctx->starty == starty && ctx->startx == startx) {
        (void)top_panel(ctx->panel);
        return;
    }
    move_rule_capture(ctx);
    move_rule_cleanup(ctx);
    ctx->starty = starty;
    ctx->startx = startx;

    ctx->win = create_newwin(6, 40, starty, startx, gettext("Move Rule"),
            vccnf.color_win);
    if (ctx->win == NULL) {
        view->done = true;
        return;
    }
    (void)keypad(ctx->win, TRUE);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    ctx->fields = calloc(1 + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);
    ctx->fields[0] = new_field_wrap(1, 5, 1, 28, 0, 0);
    vrmr_fatal_if_null(ctx->fields[0]);
    set_field_type(ctx->fields[0], TYPE_INTEGER, 5, 1, 99999);
    ctx->fields[1] = NULL;

    set_field_back(ctx->fields[0], vccnf.color_win_rev);
    field_opts_off(ctx->fields[0], O_AUTOSKIP);
    set_field_status(ctx->fields[0], FALSE);

    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    (void)set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, 4, 36, 1, 1);
    vrmr_fatal_if_null(ctx->sub);
    (void)set_form_sub(ctx->form, ctx->sub);
    (void)post_form(ctx->form);

    if (ctx->value != NULL) {
        set_field_buffer_wrap(ctx->fields[0], 0, ctx->value);
        set_field_status(ctx->fields[0], FALSE);
    }

    // labels
    mvwprintw(ctx->win, 2, 2, gettext("Enter the new rule number:"));
    mvwprintw(ctx->win, 4, 2, gettext("Cur: %d, Min: 1, Max: %d"),
            ctx->cur_rule, ctx->rules->list.len);
    if (ctx->invalid)
        mvwprintw(ctx->win, 3, 2, "%s",
                gettext("Invalid rule number."));

    vrmr_debug(HIGH, "cur_rule: %u, rules->list.len: %u.", ctx->cur_rule,
            ctx->rules->list.len);
    (void)top_panel(ctx->panel);
    ctx->redraw_under = true;
}

static void move_rule_draw(struct ui_view *view, struct ui_app *app)
{
    struct move_rule_ctx *ctx = view->ctx;

    if (ctx->win == NULL)
        return;
    if (ui_app_top(app) != view && !ctx->redraw_under)
        return;
    ctx->redraw_under = false;
    if (ctx->invalid)
        mvwprintw(ctx->win, 3, 2, "%s",
                gettext("Invalid rule number."));
}

static int move_rule_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct move_rule_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form == NULL)
        return 0;
    if (ch == KEY_RESIZE)
        return 0;

    switch (ch) {
        case 10: // enter
        {
            unsigned long new_pos = 0;

            (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
            if (parse_field_ulong(field_buffer(ctx->fields[0], 0),
                        ctx->rules->list.len, &new_pos) < 0 ||
                    new_pos < 1) {
                ctx->invalid = true;
                break;
            }

            ctx->invalid = false;
            move_rule(ctx->rules, ctx->cur_rule, (unsigned int)new_pos);
            view->done = true;
            break;
        }
        case KEY_BACKSPACE:
        case 127:
            if (form_driver_wrap(ctx->form, REQ_PREV_CHAR) == E_OK)
                form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;
        case KEY_DC:
            form_driver_wrap(ctx->form, REQ_DEL_CHAR);
            break;
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            view->done = true;
            break;
        default:
            form_driver_wrap(ctx->form, ch);
            break;
    }
    return 0;
}

static WINDOW *move_rule_focus(struct ui_view *view)
{
    struct move_rule_ctx *ctx = view->ctx;

    return ctx->win;
}

static void move_rule_destroy(struct ui_view *view)
{
    struct move_rule_ctx *ctx = view->ctx;

    if (ctx != NULL) {
        move_rule_cleanup(ctx);
        free(ctx->value);
        ctx->value = NULL;
    }
}

static const struct ui_view_ops move_rule_ops = {
    .name = "move-rule",
    .layout = move_rule_layout,
    .draw = move_rule_draw,
    .key = move_rule_key,
    .focus_win = move_rule_focus,
    .destroy = move_rule_destroy,
};

static void MoveRuleBarForm(struct vrmr_rules *rules, unsigned int cur_rule)
{
    struct ui_app *app = ui_app_current();
    struct move_rule_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(rules);
    vrmr_fatal_if(cur_rule == 0);
    if (app == NULL || !app->initialized)
        return;
    memset(&ctx, 0, sizeof(ctx));
    ctx.rules = rules;
    ctx.cur_rule = cur_rule;
    view = ui_view_new(&move_rule_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
}

static struct rulebar *CurrentBar(struct rulebar_form *rbform, FORM *form)
{
    FIELD *cur_field = NULL;
    struct rulebar *cur_bar = NULL;
    struct vrmr_list_node *d_node = NULL;

    vrmr_fatal_if_null(rbform);
    vrmr_fatal_if_null(form);

    /* get the current field */
    cur_field = current_field(form);
    /* look for the current bar */
    for (d_node = rbform->RuleBar_list.top; d_node; d_node = d_node->next) {
        cur_bar = d_node->data;
        vrmr_fatal_if_null(cur_bar);

        if (cur_bar->active == cur_field)
            return (cur_bar);
        //        else if(cur_bar->separator == cur_field)
        //            return(cur_bar);
    }

    vrmr_error(-1, VR_INTERR, "bar not found.");
    return (NULL);
}

static void rulebar_setcolor(FIELD *active, FIELD *num_field, FIELD *action,
        FIELD *service, FIELD *from, FIELD *to, FIELD *options,
        FIELD *separator, int hi)
{
    if (hi) {
        set_field_back(active, (chtype)COLOR_PAIR(CP_RULE_BAR));
        set_field_back(num_field, (chtype)COLOR_PAIR(CP_RULE_BAR));
        set_field_back(action, (chtype)COLOR_PAIR(CP_RULE_BAR));
        set_field_back(service, (chtype)COLOR_PAIR(CP_RULE_BAR));
        set_field_back(from, (chtype)COLOR_PAIR(CP_RULE_BAR));
        set_field_back(to, (chtype)COLOR_PAIR(CP_RULE_BAR));
        set_field_back(options, (chtype)COLOR_PAIR(CP_RULE_BAR));
        set_field_back(separator, (chtype)COLOR_PAIR(CP_RULE_BAR));
        return;
    }

    if (!(strncmp(field_buffer(active, 0), "[x]", 3) == 0)) {
        set_field_back(active, vccnf.color_bgd);
        set_field_back(num_field, vccnf.color_bgd);
        set_field_back(action, vccnf.color_bgd);
        set_field_back(service, vccnf.color_bgd);
        set_field_back(from, vccnf.color_bgd);
        set_field_back(to, vccnf.color_bgd);
        set_field_back(options, vccnf.color_bgd);
        set_field_back(separator, vccnf.color_bgd);
        return;
    }

    /* active */
    set_field_back(active, vccnf.color_bgd);

    /* num_field */
    set_field_back(num_field, vccnf.color_bgd);

    /* action */
    if (strncasecmp(field_buffer(action, 0), "drop", 4) == 0)
        set_field_back(action, vccnf.color_bgd_red | A_BOLD);
    else if (strncasecmp(field_buffer(action, 0), "reject", 6) == 0)
        set_field_back(action, vccnf.color_bgd_red);
    else if (strncasecmp(field_buffer(action, 0), "accept", 6) == 0)
        set_field_back(action, vccnf.color_bgd_green | A_BOLD);
    else if (strncasecmp(field_buffer(action, 0), "log", 3) == 0 ||
             strncasecmp(field_buffer(action, 0), "nflog", 5) == 0)
        set_field_back(action, vccnf.color_bgd | A_BOLD);
    else if (strncasecmp(field_buffer(action, 0), "portfw", 6) == 0 ||
             strncasecmp(field_buffer(action, 0), "dnat", 4) == 0 ||
             strncasecmp(field_buffer(action, 0), "bounce", 6) == 0 ||
             strncasecmp(field_buffer(action, 0), "snat", 4) == 0 ||
             strncasecmp(field_buffer(action, 0), "masq", 4) == 0 ||
             strncasecmp(field_buffer(action, 0), "redirect", 8) == 0)
        set_field_back(action, vccnf.color_bgd_yellow | A_BOLD);
    else if (strncasecmp(field_buffer(action, 0), "nfqueue", 7) == 0)
        set_field_back(action, vccnf.color_bgd | A_BOLD);
    else if (strncasecmp(field_buffer(action, 0), "chain", 5) == 0)
        set_field_back(action, vccnf.color_bgd | A_BOLD);
    else
        set_field_back(action, vccnf.color_bgd);

    /* service */
    set_field_back(service, vccnf.color_bgd_cyan | A_BOLD);

    /* from zone or firewall */
    if (strncasecmp(field_buffer(from, 0), "firewall", 8) == 0)
        set_field_back(from, vccnf.color_bgd_yellow | A_BOLD);
    else
        set_field_back(from, vccnf.color_bgd | A_BOLD);

    if (strncasecmp(field_buffer(to, 0), "firewall", 8) == 0)
        set_field_back(to, vccnf.color_bgd_yellow | A_BOLD);
    else
        set_field_back(to, vccnf.color_bgd | A_BOLD);

    // options field
    set_field_back(options, vccnf.color_bgd);

    /* separator */
    set_field_back(separator, vccnf.color_bgd);
}

/*
    Highlights the cursor, and clears the previous highlight.
 */
static void HighlightRuleBar(struct rulebar *bar)
{
    vrmr_fatal_if_null(bar);

    rulebar_setcolor(bar->active, bar->num_field, bar->action, bar->service,
            bar->from, bar->to, bar->options, bar->separator, /* hilight */ 1);
}

/*

    Returncodes:
         1: changed rule
         0: no changes
        -1: error
*/
static int Enter_RuleBar(struct rulebar *bar, struct vrmr_config *conf,
        struct vrmr_rules *rules, struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services,
        struct vrmr_regex *reg)
{
    unsigned int rule_num = 0;
    int result = 0, retval = 0;
    struct vrmr_rule *rule_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(bar);
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(reg);

    vrmr_debug(HIGH, "rule_num = %u.", bar->rule_num);

    rule_num = bar->rule_num;
    if (rule_num == 0) /* empty rule form */
        return 0;

    result = edit_rule(conf, rules, zones, interfaces, services, rule_num, reg);
    if (result < 0) {
        /* editting failed so remove the rule again */
        rule_ptr = vrmr_rules_remove_rule_from_list(rules, rule_num, 1);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_rules_free_options(rule_ptr->opt);
        rule_ptr->opt = NULL;
        free(rule_ptr);
        rule_ptr = NULL;

        retval = -1;
    } else if (result == 1) {
        retval = 1;
    }

    return (retval);
}

static void rules_duplicate_rule(struct vrmr_rules *rules,
        struct vrmr_rule *org_rule_ptr, struct vrmr_regex *reg)
{
    char *rule_str = NULL;
    struct vrmr_rule *new_rule_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(org_rule_ptr);
    vrmr_fatal_if_null(reg);

    /* get the rulestring */
    rule_str = vrmr_rules_assemble_rule(org_rule_ptr);
    vrmr_fatal_if_null(rule_str);

    /* claim memory for the new rule*/
    new_rule_ptr = vrmr_rule_malloc();
    vrmr_fatal_alloc("vrmr_rule_malloc", new_rule_ptr);

    /* parse the line */
    vrmr_fatal_if(vrmr_rules_parse_line(rule_str, new_rule_ptr, reg) != 0);

    free(rule_str);
    rule_str = NULL;

    /* this rules number is one higher than the original */
    new_rule_ptr->number = org_rule_ptr->number + 1;

    /* insert the new rule into the list */
    vrmr_fatal_if(
            vrmr_rules_insert_list(rules, new_rule_ptr->number, new_rule_ptr));
}

/*
    orig_rule_num is the number of the rule to be copied. Thus,
    the new rule will get number orig_rule_num + 1
*/
static void rulebar_copy_rule(struct vrmr_rules *rules,
        unsigned int orig_rule_num, struct vrmr_regex *reg)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    /* safety */
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(reg);

    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        if (rule_ptr->number == orig_rule_num)
            break;
    }
    vrmr_fatal_if_null(rule_ptr);

    rules_duplicate_rule(rules, rule_ptr, reg);
}

/*
 */
static void Toggle_RuleBar(struct rulebar *bar, struct vrmr_rules *rules)
{
    unsigned int rule_num = 0;
    unsigned int i = 0;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    vrmr_debug(HIGH, "rule_num %u.", bar->rule_num);

    rule_num = bar->rule_num;
    vrmr_fatal_if(rule_num == 0);

    vrmr_fatal_if(rules->list.len == 0);
    vrmr_fatal_if_null(rules->list.top);
    d_node = rules->list.top;

    /* look for the rule_ptr */
    for (i = 1; i <= rule_num; i++) {
        vrmr_fatal_if_null(d_node);
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        d_node = d_node->next;
    }

    vrmr_debug(HIGH, "active: %s (%s %s %s %s)",
            rule_ptr->active ? "Yes" : "No",
            vrmr_rules_itoaction(rule_ptr->action), rule_ptr->service,
            rule_ptr->from, rule_ptr->to);

    /* set the active */
    if (rule_ptr->active == 1)
        rule_ptr->active = 0;
    else
        rule_ptr->active = 1;

    return;
}

/*  Set_RuleBar

    Sets the rulebar to the position 'pos'.
*/
static void Set_RuleBar(
        struct rulebar_form *rbform, FORM *form, unsigned int pos)
{
    struct vrmr_list_node *d_node = NULL;
    struct rulebar *cur_bar = NULL;
    unsigned int i = 0;
    int result = 0;

    for (i = 1, d_node = rbform->RuleBar_list.top; d_node;
            i++, d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        cur_bar = d_node->data;

        if (i == pos) {
            vrmr_debug(HIGH, "field found");

            result = set_current_field(form, cur_bar->active);

            if (vrmr_debug_level >= HIGH) {
                if (result == E_OK)
                    vrmr_debug(NONE, "field found: E_OK");
                else if (result == E_SYSTEM_ERROR)
                    vrmr_debug(NONE, "field found: E_SYSTEM_ERROR: %s",
                            strerror(errno));
                else if (result == E_BAD_ARGUMENT)
                    vrmr_debug(NONE, "field found: E_BAD_ARGUMENT");
                else
                    vrmr_debug(NONE, "field found: unknown result %d", result);
            }
        }
    }
}

static void Insert_RuleBar(struct rulebar_form *rbform, FIELD *active,
        FIELD *num_field, FIELD *action, FIELD *service, FIELD *from, FIELD *to,
        FIELD *options, FIELD *separator)
{
    struct rulebar *bar;

    /* alloc mem */
    bar = malloc(sizeof(*bar));
    vrmr_fatal_alloc("malloc", bar);

    bar->active = active;
    bar->num_field = num_field;
    bar->action = action;
    bar->service = service;
    bar->from = from;
    bar->to = to;
    bar->options = options;
    bar->separator = separator;

    /* insert the bar into the list */
    if (!(vrmr_list_append(&rbform->RuleBar_list, bar))) {
        vrmr_fatal("vrmr_list_append");
    }

    rbform->bars++;
    bar->bar_num = rbform->bars;
    bar->rule_num = 0;

    vrmr_debug(HIGH, "success at %p (bars: %u, bar->num: %u).", bar,
            rbform->bars, bar->bar_num);
    return;
}

/** \internal
 *  \brief match rule against filter
 *  \retval bool return true if rule is within the filter
 */
static bool rules_match_filter(const struct vrmr_rule *rule_ptr,
        /*@null@*/ regex_t *reg, bool only_ingress, bool only_egress,
        bool only_forward)
{
    // char *options_ptr = NULL;
    char rule_str[512] = "";

    if (only_ingress) {
        if (strcmp(rule_ptr->to, "firewall") != 0)
            return false;
    } else if (only_egress) {
        if (strcmp(rule_ptr->from, "firewall") != 0)
            return false;
    } else if (only_forward) {
        if (strcmp(rule_ptr->from, "firewall") == 0 ||
                strcmp(rule_ptr->to, "firewall") == 0)
            return false;
    }

    /* if we're not using a regex, we match here */
    if (!reg)
        return true;

    (void)strlcpy(
            rule_str, vrmr_rules_itoaction(rule_ptr->action), sizeof(rule_str));
    (void)strlcat(rule_str, " ", sizeof(rule_str));
    (void)strlcat(rule_str, rule_ptr->service, sizeof(rule_str));
    (void)strlcat(rule_str, " ", sizeof(rule_str));
    (void)strlcat(rule_str, rule_ptr->from, sizeof(rule_str));
    (void)strlcat(rule_str, " ", sizeof(rule_str));
    (void)strlcat(rule_str, rule_ptr->to, sizeof(rule_str));
    //(void)strlcat(rule_str, " ", sizeof(rule_str));
    // if(options_ptr != NULL)
    //    (void)strlcat(rule_str, options_ptr, sizeof(rule_str));

    /* now filter */
    int result = regexec(reg, rule_str, 0, NULL, 0);
    if (result == 0)
        return true;
    else
        return false;
}

static void draw_rules(struct vrmr_rules *rules, struct rulebar_form *rbform,
        bool manage_panels)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct rulebar *cur_bar = NULL;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_list_node *dl_node = NULL;

    unsigned int draw_count = 0, printable_lines = 0, filtered_rules = 0;

    char number[16] = "", active[MAX_ACTIVE] = "",
         action[MAX_ACTION] = "", service[VRMR_MAX_SERVICE] = "",
         from[MAX_FROM] = "", to[MAX_TO] = "", *option_str = NULL,
         options[MAX_OPTIONS] = "", separator_str[256] = "";

    size_t i = 0, x = 0;

    char sep = FALSE, bot_visible = FALSE;

    size_t before_len = 0;

    for (dl_node = rules->list.top, d_node = rbform->RuleBar_list.top;
            dl_node && draw_count < rbform->max_bars_on_screen && d_node;
            dl_node = dl_node->next) {
        vrmr_fatal_if_null(dl_node->data);
        rule_ptr = dl_node->data;
        /* get the bar */
        vrmr_fatal_if_null(d_node->data);
        cur_bar = d_node->data;

        /*  if the last item in the list is visible, we will hide
            the (more) panel below */
        if (vrmr_list_node_is_bot(dl_node))
            bot_visible = TRUE;

        if (rule_ptr->action == VRMR_AT_SEPARATOR) {
            field_opts_off(cur_bar->action, O_VISIBLE);
            field_opts_off(cur_bar->service, O_VISIBLE);
            field_opts_off(cur_bar->from, O_VISIBLE);
            field_opts_off(cur_bar->to, O_VISIBLE);
            field_opts_off(cur_bar->options, O_VISIBLE);

            field_opts_on(cur_bar->separator, O_VISIBLE);
            sep = TRUE;
        } else {
            field_opts_on(cur_bar->action, O_VISIBLE);
            field_opts_on(cur_bar->service, O_VISIBLE);
            field_opts_on(cur_bar->from, O_VISIBLE);
            field_opts_on(cur_bar->to, O_VISIBLE);
            field_opts_on(cur_bar->options, O_VISIBLE);

            field_opts_off(cur_bar->separator, O_VISIBLE);
            sep = FALSE;
        }

        /* test if the rules fits in the filter */
        if (rule_ptr->filtered == 0) {
            printable_lines++;

            if (printable_lines > rbform->scroll_offset) {
                if (sep == FALSE) {
                    /* note if you change the [x] into something else, also
                     * change it in rulebar_setcolor */
                    snprintf(active, rbform->active_size, "%s",
                            rule_ptr->active ? "[x]" : "[ ]");
                    snprintf(action, rbform->action_size, "%s",
                            vrmr_rules_itoaction(rule_ptr->action));
                    snprintf(service, rbform->service_size, "%s",
                            rule_ptr->service);
                    strlcpy(from, rule_ptr->from, rbform->from_size);
                    strlcpy(to, rule_ptr->to, rbform->to_size);

                    if (!(option_str = vrmr_rules_assemble_options_string(
                                  rule_ptr->opt,
                                  vrmr_rules_itoaction(rule_ptr->action))))
                        strcpy(options, "-");
                    else {
                        /* cut off: 'options:' */
                        char *options_start = option_str + 8;
                        strlcpy(options, options_start, sizeof(options));
                        free(option_str);
                        option_str = NULL;
                    }

                    /* set the bufers */
                    set_field_buffer_wrap(cur_bar->active, 0, active);
                    set_field_buffer_wrap(cur_bar->action, 0, action);
                    set_field_buffer_wrap(cur_bar->service, 0, service);
                    set_field_buffer_wrap(cur_bar->from, 0, from);
                    set_field_buffer_wrap(cur_bar->to, 0, to);
                    set_field_buffer_wrap(cur_bar->options, 0, options);
                }
                /* separator */
                else {
                    /* the field is as wide as the terminal, the buffer is not.
                     * Below 8 there is no room for "[ x ]" at all. */
                    size_t sep_size = rbform->separator_size;

                    if (sep_size < 8 || sep_size >= sizeof(separator_str))
                        sep_size = sizeof(separator_str) - 1;

                    memset(separator_str, '-', sep_size);
                    separator_str[sep_size] = '\0';

#ifdef USE_WIDEC
                    if (rule_ptr->opt != NULL &&
                            rule_ptr->opt->comment[0] != '\0') {
                        size_t wcomment_len = 0;
                        wchar_t wstr[256] = L"";
                        wchar_t wtmp[sizeof(rule_ptr->opt->comment)] = L"";

                        wcomment_len = StrLen(rule_ptr->opt->comment);
                        if (wcomment_len == (size_t)-1 ||
                                wcomment_len >
                                        sizeof(rule_ptr->opt->comment) - 1)
                            wcomment_len = 0;

                        /* the comment sits between "[ " and " ]" */
                        if (sep_size < 8)
                            wcomment_len = 0;
                        else if (wcomment_len + 4 > sep_size)
                            wcomment_len = sep_size - 4;

                        before_len = (sep_size - (wcomment_len + 4)) / 2;

                        wmemset(wstr, L'-', sizeof(wstr) / sizeof(wchar_t));

                        if (wcomment_len > 0) {
                            wstr[before_len] = L'[';
                            wstr[before_len + 1] = L' ';

                            /* convert to wide */
                            size_t conv = mbstowcs(wtmp,
                                    rule_ptr->opt->comment,
                                    sizeof(wtmp) / sizeof(wtmp[0]) - 1);

                            if (conv == (size_t)-1)
                                conv = 0;

                            for (i = before_len + 2, x = 0;
                                    // - 2 so we can add ' ]' below
                                    i < sizeof(wstr) / sizeof(wchar_t) - 2 &&
                                    x < conv;
                                    i++, x++) {
                                wstr[i] = wtmp[x];
                            }
                            wstr[i] = L' ';
                            wstr[i + 1] = L']';
                        }
                        /* convert back to multi byte: what does not fit stays a
                         * dash from the memset above */
                        (void)wcstombs(separator_str, wstr, sep_size);
                        separator_str[sep_size] = '\0';

                        set_field_buffer_wrap(
                                cur_bar->separator, 0, separator_str);
                    } else {
                        set_field_buffer_wrap(
                                cur_bar->separator, 0, separator_str);
                    }
#else  /* USE_WIDEC */
                    if (rule_ptr->opt != NULL &&
                            rule_ptr->opt->comment[0] != '\0') {
                        size_t comment_len = StrLen(rule_ptr->opt->comment);

                        if (comment_len == (size_t)-1)
                            comment_len = 0;

                        /* the comment sits between "[ " and " ]": too long is
                         * truncated, never an index before the start */
                        if (sep_size < 8)
                            comment_len = 0;
                        else if (comment_len + 4 > sep_size)
                            comment_len = sep_size - 4;

                        before_len = (sep_size - (comment_len + 4)) / 2;
                        separator_str[before_len] = '[';
                        separator_str[before_len + 1] = ' ';

                        for (i = before_len + 2, x = 0;
                                i < sep_size && i < sizeof(separator_str) - 2 &&
                                x < comment_len;
                                i++, x++) {
                            separator_str[i] = rule_ptr->opt->comment[x];
                        }
                        separator_str[i] = ' ';
                        separator_str[i + 1] = ']';

                        set_field_buffer_wrap(
                                cur_bar->separator, 0, separator_str);
                    } else {
                        set_field_buffer_wrap(
                                cur_bar->separator, 0, separator_str);
                    }
#endif /* USE_WIDEC */
                    /* clear */
                    memset(active, 0, rbform->active_size);
                    set_field_buffer_wrap(cur_bar->active, 0, active);
                }

                cur_bar->rule_num = printable_lines + filtered_rules;
                snprintf(number, sizeof(number), "%2u", cur_bar->rule_num);
                set_field_buffer_wrap(cur_bar->num_field, 0, number);

                draw_count++;

                /* colorize the bar */
                rulebar_setcolor(cur_bar->active, cur_bar->num_field,
                        cur_bar->action, cur_bar->service, cur_bar->from,
                        cur_bar->to, cur_bar->options, cur_bar->separator,
                        /* clear */ 0);

                /* point to the next bar */
                d_node = d_node->next;
            }
        } else {
            filtered_rules++;
        }
    }

    /* clear the remaining bars (if any) */
    for (; draw_count < rbform->max_bars_on_screen && d_node;
            draw_count++, d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        cur_bar = d_node->data;

        cur_bar->rule_num = 0;
        set_field_buffer_wrap(cur_bar->active, 0, "");
        set_field_buffer_wrap(cur_bar->num_field, 0, "");
        set_field_buffer_wrap(cur_bar->action, 0, "");
        set_field_buffer_wrap(cur_bar->service, 0, "");
        set_field_buffer_wrap(cur_bar->from, 0, "");
        set_field_buffer_wrap(cur_bar->to, 0, "");
        set_field_buffer_wrap(cur_bar->options, 0, "");
        set_field_buffer_wrap(cur_bar->separator, 0, "");

        rulebar_setcolor(cur_bar->num_field, cur_bar->active, cur_bar->action,
                cur_bar->service, cur_bar->from, cur_bar->to, cur_bar->options,
                cur_bar->separator, /* clear */ 0);
    }

    /* don' t show (more) panel if list size is 0 */
    if (manage_panels && rbform->more_pan[0] != NULL) {
        if (bot_visible == TRUE || rules->list.len == 0) {
            if (!panel_hidden(rbform->more_pan[0]))
                (void)hide_panel(rbform->more_pan[0]);
        } else {
            /* Avoid moving an already visible panel to the top of the
             * stack while a nested modal dialog is above this view. */
            if (panel_hidden(rbform->more_pan[0]))
                (void)show_panel(rbform->more_pan[0]);
        }
    }
    return;
}

static void rules_update_filter(
        struct vrmr_rules *rules, struct rulebar_form *rbform)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    char filter = 0;

    /* count the number of lines that are filtered */
    if (rbform->use_filter || rbform->show_only_input ||
            rbform->show_only_output || rbform->show_only_forward) {
        rbform->filtered_rules = 0;

        for (d_node = rules->list.top; d_node; d_node = d_node->next) {
            rule_ptr = d_node->data;
            vrmr_fatal_if_null(rule_ptr);

            rule_ptr->filtered = 0;

            if (rbform->use_filter) {
                filter = rules_match_filter(rule_ptr, &rbform->filter_reg,
                        rbform->show_only_input, rbform->show_only_output,
                        rbform->show_only_forward);
                if (filter == 1)
                    rule_ptr->filtered = 0;
                else
                    rule_ptr->filtered = 1;
            } else {
                filter = rules_match_filter(rule_ptr, NULL,
                        rbform->show_only_input, rbform->show_only_output,
                        rbform->show_only_forward);
                if (filter == 1)
                    rule_ptr->filtered = 0;
                else
                    rule_ptr->filtered = 1;
            }

            if (rule_ptr->filtered == 1) {
                rbform->filtered_rules++;
            }
        }
    } else {
        rbform->filtered_rules = 0;

        for (d_node = rules->list.top; d_node; d_node = d_node->next) {
            rule_ptr = d_node->data;
            vrmr_fatal_if_null(rule_ptr);
            rule_ptr->filtered = 0;
        }
    }
}

/*  rules_form

    Returncodes:
        0: ok
        -1: error
*/
struct rules_view_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_rules *rules;
    struct vrmr_zones *zones;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    struct vrmr_regex *reg;

    struct rulebar_form *rbform;
    FIELD **fields;
    size_t n_fields;
    FORM *form;
    WINDOW *rules_win;
    WINDOW *form_sub;
    PANEL *rules_pan;
    int height, width, startx, starty;
    unsigned int bars;
    bool redraw_under;

    unsigned int rules_changed;
    int update_filter;
    int result;

    const char *key_choices[7];
    const char *cmd_choices[7];
    struct ui_topbar topbar;
};

static void rules_view_destroy_widgets(struct rules_view_ctx *ctx)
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
    }
    if (ctx->form_sub != NULL) {
        (void)ui_delwin(ctx->form_sub);
        ctx->form_sub = NULL;
    }
    if (ctx->rbform != NULL) {
        if (ctx->rbform->more_pan[0] != NULL) {
            (void)del_panel(ctx->rbform->more_pan[0]);
            ctx->rbform->more_pan[0] = NULL;
        }
        if (ctx->rbform->more_win != NULL) {
            (void)ui_delwin(ctx->rbform->more_win);
            ctx->rbform->more_win = NULL;
        }
        (void)vrmr_list_cleanup(&ctx->rbform->RuleBar_list);
    }
    if (ctx->rules_pan != NULL) {
        (void)del_panel(ctx->rules_pan);
        ctx->rules_pan = NULL;
    }
    if (ctx->rules_win != NULL) {
        (void)ui_delwin(ctx->rules_win);
        ctx->rules_win = NULL;
    }
}

static void rules_view_build(struct rules_view_ctx *ctx,
        unsigned int bars, int height, int width, int startx, int starty,
        unsigned int selected_bar)
{
    struct rulebar_form *rbform = ctx->rbform;
    int rows = 0, cols = 0, x = 0, field_x = 0;

    rbform->bars = 0;
    rbform->filtered_rules = 0;
    rbform->printable_rules = 0;
    vrmr_list_setup(&rbform->RuleBar_list, free);
    RuleBarCalcSizes(rbform, bars, width - 4);

    ctx->rules_win = create_newwin(height, width, starty, startx,
            gettext("Rules Section"), vccnf.color_win_rev);
    if (ctx->rules_win == NULL)
        return;
    ctx->rules_pan = new_panel(ctx->rules_win);
    vrmr_fatal_if_null(ctx->rules_pan);
    (void)keypad(ctx->rules_win, TRUE);

    /* create the (more) win+pan */
    rbform->more_win = newwin(1, 6, starty + height - 1, 2);
    vrmr_fatal_if_null(rbform->more_win);
    (void)wbkgd(rbform->more_win, vccnf.color_win_rev);
    rbform->more_pan[0] = new_panel(rbform->more_win);
    vrmr_fatal_if_null(rbform->more_pan[0]);
    /* TRANSLATORS: max 4 chars */
    (void)wprintw(rbform->more_win, "(%s)", gettext("more"));
    (void)hide_panel(rbform->more_pan[0]);

    /* calloc and create the fields */
    ctx->n_fields = (size_t)bars * FIELDS_PER_BAR;
    ctx->fields = (FIELD **)calloc(ctx->n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);

    for (size_t i = 1, field_bar_num = 0, field_y = 2; i <= bars;
            i++, field_y++) {
        for (x = 1, field_x = 0; x <= FIELDS_PER_BAR; x++) {
            /* active field */
            if (x == 1) {
                ctx->fields[field_bar_num] = new_field_wrap(1,
                        (int)rbform->active_size, (int)field_y, field_x, 0, 1);
                field_x = field_x + (int)rbform->active_size;
            }
            /* num field */
            else if (x == 2) {
                ctx->fields[field_bar_num] = new_field_wrap(1,
                        (int)rbform->num_field_size, (int)field_y, field_x, 0,
                        1);
                field_x = field_x + (int)rbform->num_field_size;
            }
            /* action field */
            else if (x == 3) {
                ctx->fields[field_bar_num] = new_field_wrap(1,
                        (int)rbform->action_size, (int)field_y, field_x, 0, 1);
                field_x = field_x + (int)rbform->action_size;
            }
            /* service field */
            else if (x == 4) {
                ctx->fields[field_bar_num] = new_field_wrap(1,
                        (int)rbform->service_size, (int)field_y, field_x, 0,
                        1);
                field_x = field_x + (int)rbform->service_size;
            }
            /* from field */
            else if (x == 5) {
                ctx->fields[field_bar_num] = new_field_wrap(1,
                        (int)rbform->from_size, (int)field_y, field_x, 0, 1);
                field_x = field_x + (int)rbform->from_size;
            }
            /* to field */
            else if (x == 6) {
                ctx->fields[field_bar_num] = new_field_wrap(1,
                        (int)rbform->to_size, (int)field_y, field_x, 0, 1);
                field_x = field_x + (int)rbform->to_size;
            }
            /* options field */
            else if (x == 7) {
                ctx->fields[field_bar_num] = new_field_wrap(1,
                        (int)rbform->options_size, (int)field_y, field_x, 0,
                        1);
                field_x = field_x + (int)rbform->options_size;
            } else {
                ctx->fields[field_bar_num] =
                        new_field_wrap(1, width - 12, (int)field_y, 8, 0, 1);
                rbform->separator_size = (size_t)(width - 12);
            }

            /* only the first field active */
            if (x > 1)
                field_opts_off(ctx->fields[field_bar_num], O_ACTIVE);

            field_bar_num++;
        }

        /* create & insert bar */
        Insert_RuleBar(rbform, ctx->fields[field_bar_num - x + 1],  /* active */
                ctx->fields[field_bar_num - x + 1 + 1],             /* num */
                ctx->fields[field_bar_num - x + 2 + 1],             /* action */
                ctx->fields[field_bar_num - x + 3 + 1],            /* service */
                ctx->fields[field_bar_num - x + 4 + 1],               /* from */
                ctx->fields[field_bar_num - x + 5 + 1],                 /* to */
                ctx->fields[field_bar_num - x + 6 + 1],            /* options */
                ctx->fields[field_bar_num - x + 7 + 1]); /* separator */
    }
    ctx->fields[ctx->n_fields] = NULL;

    /* set field attr */
    for (unsigned int i = 0; i < (unsigned int)ctx->n_fields; i++) {
        // set field options
        set_field_back(ctx->fields[i], vccnf.color_win_rev);
        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        // set status to false
        set_field_status(ctx->fields[i], FALSE);
    }

    // Create the form and post it
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    // Calculate the area required for the form
    (void)scale_form(ctx->form, &rows, &cols);
    // Set main window and sub window
    (void)set_form_win(ctx->form, ctx->rules_win);
    ctx->form_sub = derwin(ctx->rules_win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->form_sub);
    (void)set_form_sub(ctx->form, ctx->form_sub);
    (void)post_form(ctx->form);

    /* print labels, must be after the form is posted

     this is a bit of a mess, but we need to do it like this because the
     field sizes aren't fixed. */
    wattron(ctx->rules_win, vccnf.color_win_rev | A_BOLD);
    /* TRANSLATORS: max 3 chars */
    mvwprintw(ctx->rules_win, 1, (int)(2 + rbform->active_size),
            gettext("Nr."));
    mvwprintw(ctx->rules_win, 1,
            (int)(2 + rbform->num_field_size + rbform->active_size),
            gettext("Action"));
    mvwprintw(ctx->rules_win, 1,
            (int)(2 + rbform->num_field_size + rbform->active_size +
                    rbform->action_size),
            gettext("Service"));
    mvwprintw(ctx->rules_win, 1,
            (int)(2 + rbform->num_field_size + rbform->active_size +
                    rbform->action_size + rbform->service_size),
            gettext("Source"));
    mvwprintw(ctx->rules_win, 1,
            (int)(2 + rbform->num_field_size + rbform->active_size +
                    rbform->action_size + rbform->service_size +
                    rbform->from_size),
            gettext("Destination"));
    mvwprintw(ctx->rules_win, 1,
            (int)(2 + rbform->num_field_size + rbform->active_size +
                    rbform->action_size + rbform->service_size +
                    rbform->from_size + rbform->to_size),
            gettext("Options"));
    wattroff(ctx->rules_win, vccnf.color_win_rev | A_BOLD);

    /* horizontal bar below the labels */
    mvwhline(ctx->rules_win, 2, 1, ACS_HLINE, width - 2);

    if (selected_bar > 0 && selected_bar <= bars) {
        size_t idx = (size_t)(selected_bar - 1) * FIELDS_PER_BAR;
        if (idx < ctx->n_fields && ctx->fields[idx] != NULL)
            (void)set_current_field(ctx->form, ctx->fields[idx]);
    }
    (void)top_panel(ctx->rules_pan);
}

static void rules_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct rules_view_ctx *ctx = view->ctx;
    int max_height = 0, max_width = 0, height = 0, width = 0, startx = 0,
        starty = 0;
    unsigned int bars = 0, selected_bar = 1;

    (void)app;
    (void)area;
    getmaxyx(stdscr, max_height, max_width);

    height = max_height - 6;
    width = max_width;
    startx = 0;
    starty = 3;
    bars = (max_height > 10) ? (unsigned int)(max_height - 10) : 1;
    if (height < 1)
        height = 1;

    if (ctx->rules_win != NULL && ctx->height == height &&
            ctx->width == width && ctx->startx == startx &&
            ctx->starty == starty && ctx->bars == bars) {
        (void)top_panel(ctx->rules_pan);
        if (ctx->rbform->more_pan[0] != NULL &&
                !panel_hidden(ctx->rbform->more_pan[0]))
            (void)top_panel(ctx->rbform->more_pan[0]);
        return;
    }

    if (ctx->form != NULL) {
        FIELD *cur = current_field(ctx->form);
        if (cur != NULL) {
            for (size_t i = 0; i < ctx->n_fields; i++) {
                if (ctx->fields[i] == cur) {
                    selected_bar = (unsigned int)(i / FIELDS_PER_BAR) + 1;
                    break;
                }
            }
        }
    }

    if (ctx->form != NULL && selected_bar > bars) {
        unsigned int ordinal = ctx->rbform->scroll_offset + selected_bar;
        ctx->rbform->scroll_offset = (ordinal > bars) ? ordinal - bars : 0;
        selected_bar = bars;
    }

    rules_view_destroy_widgets(ctx);
    ctx->height = height;
    ctx->width = width;
    ctx->startx = startx;
    ctx->starty = starty;
    ctx->bars = bars;
    rules_view_build(ctx, bars, height, width, startx, starty, selected_bar);
    ctx->redraw_under = true;
}

static void rules_prepare(struct rules_view_ctx *ctx,
        struct rulebar **out_bar, unsigned int *out_bar_num)
{
    struct rulebar_form *rbform = ctx->rbform;
    struct rulebar *cur_bar = NULL;
    unsigned int current_bar_num = 0;

    if (ctx->update_filter == 1) {
        /* count the number of lines that are filtered */
        (void)rules_update_filter(ctx->rules, rbform);
        vrmr_debug(HIGH, "filtered_rules: %u", rbform->filtered_rules);
        ctx->update_filter = 0;
    }

    /* calculate the number of printable rules */
    rbform->printable_rules = ctx->rules->list.len - rbform->filtered_rules;
    vrmr_debug(HIGH, "printable_rules: %u", rbform->printable_rules);

    /* get current bar num */
    cur_bar = CurrentBar(rbform, ctx->form);
    current_bar_num = cur_bar->bar_num;
    vrmr_debug(HIGH, "current_bar_num: %u", current_bar_num);

    /* if we filter, position the bar at the top of the list if needed */
    if (rbform->use_filter || rbform->show_only_forward ||
            rbform->show_only_input || rbform->show_only_output) {
        vrmr_debug(HIGH, "see if the bar fits the number of rules");

        if (current_bar_num > rbform->printable_rules) {
            vrmr_debug(HIGH, "no, adjusting");

            Set_RuleBar(rbform, ctx->form, rbform->printable_rules);
            rbform->scroll_offset = 0;

            /* we changed the position of the bar */
            cur_bar = CurrentBar(rbform, ctx->form);
            current_bar_num = cur_bar->bar_num;
        }
    }

    *out_bar = cur_bar;
    *out_bar_num = current_bar_num;
}

static void rules_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct rules_view_ctx *ctx = view->ctx;
    struct rulebar *cur_bar = NULL;
    unsigned int current_bar_num = 0;

    if (ctx->form == NULL || ctx->rules_win == NULL)
        return;
    if (ui_app_top(app) != view && !ctx->redraw_under)
        return;
    ctx->redraw_under = false;
    rules_prepare(ctx, &cur_bar, &current_bar_num);

    /*  print the rules

        this will also hide or show the (more) panel
    */
    draw_rules(ctx->rules, ctx->rbform, ui_app_top(app) == view);

    /* highlight the current bar */
    if (cur_bar != NULL)
        HighlightRuleBar(cur_bar);

    draw_top_menu_into(top_win, ctx->topbar.title, ctx->topbar.n,
            (const char **)ctx->key_choices, ctx->topbar.n,
            (const char **)ctx->cmd_choices);
}

static const struct ui_topbar *rules_view_topbar(struct ui_view *view)
{
    struct rules_view_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *rules_view_focus(struct ui_view *view)
{
    struct rules_view_ctx *ctx = view->ctx;

    return ctx->rules_win;
}

static void rules_view_destroy(struct ui_view *view)
{
    struct rules_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        rules_view_destroy_widgets(ctx);
}

static bool rules_save_changes(struct rules_view_ctx *ctx)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    char *str = NULL;

    if (!ctx->rules_changed)
        return true;
    if (vrmr_rules_save_list(ctx->vctx, ctx->rules, &ctx->vctx->conf) < 0) {
        vrmr_error(-1, VR_ERR, gettext("saving rules failed."));
        ctx->update_filter = 1;
        status_print(status_win, gettext("Ready."));
        return false;
    }

    /* audit log */
    vrmr_audit("%s: %s: %u (%s).", STR_RULES_ARE_CHANGED,
            STR_NUMBER_OF_RULES, ctx->rules->list.len, STR_LISTED_BELOW);

    int i;
    for (i = 1, d_node = ctx->rules->list.top; d_node;
            d_node = d_node->next, i++) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        if (rule_ptr->action == VRMR_AT_SEPARATOR) {
            if (rule_ptr->opt != NULL && rule_ptr->opt->comment[0] != '\0')
                vrmr_audit("%2d: === %s ===", i, rule_ptr->opt->comment);
            else
                vrmr_audit("%2d: ===", i);
        } else {
            str = vrmr_rules_assemble_rule(rule_ptr);
            if (str[StrMemLen(str) - 1] == '\n')
                str[StrMemLen(str) - 1] = '\0';
            vrmr_audit("%2d: %s", i, str);
            free(str);
        }
    }
    ctx->rules_changed = 0;
    return true;
}

static int rules_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct rules_view_ctx *ctx = view->ctx;
    struct vrmr_ctx *vctx = ctx->vctx;
    struct vrmr_rules *rules = ctx->rules;
    struct vrmr_zones *zones = ctx->zones;
    struct vrmr_interfaces *interfaces = ctx->interfaces;
    struct vrmr_services *services = ctx->services;
    struct vrmr_regex *reg = ctx->reg;
    struct rulebar_form *rbform = ctx->rbform;
    FORM *form = ctx->form;
    struct rulebar *cur_bar = NULL;
    unsigned int current_bar_num = 0, pgdn_offset = 0, insert_rule_num = 0,
                 cur_rule_num = 0;
    int result = 0;
    char *filter_ptr = NULL, *filter_string_regex = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    (void)app;
    if (ch == KEY_RESIZE)
        return 0;
    if (ctx->form == NULL)
        return 0;

    rules_prepare(ctx, &cur_bar, &current_bar_num);
    vrmr_debug(HIGH, "user pressed (ch): %d", ch);

    /* now handle it */
    switch (ch) {
        /* to the bottom */
        case 360: /* end */
            if (rbform->printable_rules > rbform->max_bars_on_screen) {
                vrmr_debug(HIGH,
                        "360 (end): rbform->printable_rules > "
                        "rbform->max_bars_on_screen (%u > %u).",
                        rbform->printable_rules, rbform->max_bars_on_screen);
                rbform->scroll_offset =
                        rbform->printable_rules - rbform->max_bars_on_screen;
                Set_RuleBar(rbform, form, rbform->max_bars_on_screen);
            } else {
                vrmr_debug(HIGH,
                        "360 (end): rbform->printable_rules <= "
                        "rbform->max_bars_on_screen (%u <= %u).",
                        rbform->printable_rules, rbform->max_bars_on_screen);
                rbform->scroll_offset = 0;
                Set_RuleBar(rbform, form, rbform->printable_rules);
            }
            break;

        /* to the top */
        case 262: /* home key */
            rbform->scroll_offset = 0;

            Set_RuleBar(rbform, form, 1);
            break;

        /* half a page up */
        case 339: /* page up */
            for (unsigned int i = 0; i < (rbform->max_bars_on_screen); i++) {
                if (current_bar_num > 1) {
                    form_driver_wrap(form, REQ_PREV_FIELD);

                    current_bar_num--;
                } else {
                    if (rbform->scroll_offset > 0)
                        rbform->scroll_offset--;
                }
            }
            break;

        /* half a page down */
        case 338: /* page down */
            pgdn_offset = 0;

            for (unsigned int i = 0; i < (rbform->max_bars_on_screen); i++) {
                vrmr_debug(HIGH,
                        "338 (pgdn): current_bar_num : %u, "
                        "rbform->max_bars_on_screen: %u, "
                        "rbform->printable_rules: %u, "
                        "rbform->scroll_offset: %u, "
                        "rule_num: %u, pgdn_offset: %u.",
                        current_bar_num, rbform->max_bars_on_screen,
                        rbform->printable_rules, rbform->scroll_offset,
                        cur_bar->rule_num, pgdn_offset);

                /* make sure we dont move to the next field if we:
                    1. scroll
                    2. are at the end of a list that is shorter than the
                   number of bars on screen
                */
                if (current_bar_num < rbform->max_bars_on_screen &&
                        (cur_bar->rule_num + pgdn_offset) <
                                rbform->printable_rules) {
                    vrmr_debug(HIGH,
                            "338 (pgdn): current_bar_num < "
                            "rbform->max_bars_on_screen (%u < %u).",
                            current_bar_num, rbform->max_bars_on_screen);
                    vrmr_debug(HIGH,
                            "338 (pgdn): current_bar_num < printable_rules "
                            "(%u < %u).",
                            current_bar_num, rbform->printable_rules);

                    form_driver_wrap(form, REQ_NEXT_FIELD);
                    current_bar_num++;

                    pgdn_offset++;
                } else if (current_bar_num == rbform->printable_rules ||
                           current_bar_num + rbform->scroll_offset ==
                                   rbform->printable_rules) {
                    // just do'in nothin'
                    vrmr_debug(HIGH,
                            "338 (pgdn): current_bar_num == "
                            "rbform->printable_rules (%u == %u), OR",
                            current_bar_num, rbform->printable_rules);
                    vrmr_debug(HIGH,
                            "338 (pgdn): rule_num + pgdn_offset == "
                            "rbform->printable_rules (%u + %u == %u).",
                            cur_bar->rule_num, pgdn_offset,
                            rbform->printable_rules);
                } else {
                    vrmr_debug(HIGH, "338 (pgdn): rbform->scroll_offset: %u.",
                            rbform->scroll_offset);

                    rbform->scroll_offset++;
                }
            }

            break;

        /* one up */
        case KEY_UP:
            if (current_bar_num > 1)
                form_driver_wrap(form, REQ_PREV_FIELD);
            else {
                if (rbform->scroll_offset > 0)
                    rbform->scroll_offset--;
            }

            form_driver_wrap(form, REQ_BEG_LINE);
            break;

        /* one down */
        case KEY_DOWN:
            /* make sure we dont move to the next field if we:
                1. scroll
                2. are at the end of a list that is shorter than the number
               of bars on screen
            */
            if (current_bar_num < rbform->max_bars_on_screen &&
                    current_bar_num < rbform->printable_rules) {
                vrmr_debug(HIGH,
                        "KEY_DOWN: current_bar_num < "
                        "rbform->max_bars_on_screen (%u < %u).",
                        current_bar_num, rbform->max_bars_on_screen);
                vrmr_debug(HIGH,
                        "KEY_DOWN: current_bar_num < printable_rules (%u < "
                        "%u).",
                        current_bar_num, rbform->printable_rules);

                form_driver_wrap(form, REQ_NEXT_FIELD);
            } else if (current_bar_num == rbform->printable_rules ||
                       cur_bar->rule_num == rbform->printable_rules) {
                /* do nothing, just sit here */
                vrmr_debug(HIGH,
                        "KEY_DOWN: current_bar_num == printable_rules (%u "
                        "== %u), OR",
                        current_bar_num, rbform->printable_rules);
                vrmr_debug(HIGH,
                        "KEY_DOWN: rule_num == printable_rules (%u == %u)",
                        cur_bar->rule_num, rbform->printable_rules);
            } else {
                vrmr_debug(HIGH,
                        "KEY_DOWN: current_bar_num >= "
                        "rbform->max_bars_on_screen (%u >= %u).",
                        current_bar_num, rbform->max_bars_on_screen);
                vrmr_debug(HIGH,
                        "KEY_DOWN: current_bar_num >= printable_rules (%u "
                        ">= %u).",
                        current_bar_num, rbform->printable_rules);

                rbform->scroll_offset++;
            }

            form_driver_wrap(form, REQ_BEG_LINE);
            break;

        case 32: /* spacebar */

            cur_rule_num = cur_bar->rule_num;
            if (cur_rule_num > 0) {
                Toggle_RuleBar(cur_bar, rules);
                ctx->rules_changed = 1;
            }
            break;

        /* edit the rule */
        case 10: /* enter key */
        case KEY_RIGHT:
        case 'e':
        case 'E':

            result = Enter_RuleBar(cur_bar, &vctx->conf, rules, zones,
                    interfaces, services, reg);
            form = ctx->form;
            cur_bar = CurrentBar(rbform, form);
            current_bar_num = cur_bar->bar_num;
            if (result == 1) {
                ctx->rules_changed = 1;
                ctx->update_filter = 1;
            }
            /* we have removed the rule from the list, so now we need to
               make sure that the screen is updated properly */
            else if (result == -1) {
                /* we removed an existing rule, so the rules are changed */
                ctx->rules_changed = 1;
                ctx->update_filter = 1;

                /*  if we remove the last rule in a none scrolling list make
                   sure the bar is set to the last rule, otherwise we can
                   scroll of the screen */
                if (current_bar_num > rbform->printable_rules - 1) {
                    vrmr_debug(HIGH,
                            "edit: current_bar_num > printable_rules - 1 "
                            "(%u > %u).",
                            current_bar_num, rbform->printable_rules - 1);

                    form_driver_wrap(form, REQ_PREV_FIELD);
                } else {
                    vrmr_debug(HIGH,
                            "edit: current_bar_num <= printable_rules - 1 "
                            "(%u <= %u).",
                            current_bar_num, rbform->printable_rules - 1);
                }
            }
            break;

        case KEY_DC: /* delete key */
        case 'd':
        case 'D':

            /* delete the rule */
            cur_rule_num = cur_bar->rule_num;
            if (cur_rule_num > 0) {
                result = delete_rule(rules, cur_rule_num, 1);
                form = ctx->form;
                cur_bar = CurrentBar(rbform, form);
                current_bar_num = cur_bar->bar_num;
                if (result == 0) {
                    status_print(
                            status_win, gettext("Delete rule cancelled."));
                } else {
                    vrmr_info(VR_INFO, gettext("rule %u removed."),
                            cur_rule_num);

                    ctx->rules_changed = 1;
                    ctx->update_filter = 1;

                    /* decrease the scroll_offset so we don't scroll of the
                     * list */
                    if (rbform->scroll_offset > 0) {
                        vrmr_debug(HIGH,
                                "KEY_DC: scroll_offset > 0 (%u) decreasing.",
                                rbform->scroll_offset);
                        rbform->scroll_offset--;
                    } else {
                        vrmr_debug(HIGH,
                                "KEY_DC: scroll_offset <= 0 (%u) doing "
                                "nothing.",
                                rbform->scroll_offset);
                    }

                    /*  if we remove the last rule in a none scrolling list
                       make sure the bar is set to the last rule */
                    if (current_bar_num > rbform->printable_rules - 1) {
                        vrmr_debug(HIGH,
                                "KEY_DC: current_bar_num > printable_rules - 1 "
                                "(%u > %u).",
                                current_bar_num, rbform->printable_rules - 1);
                        form_driver_wrap(form, REQ_PREV_FIELD);
                    } else {
                        vrmr_debug(HIGH,
                                "KEY_DC: current_bar_num <= "
                                "printable_rules - 1 (%u <= %u).",
                                current_bar_num, rbform->printable_rules - 1);
                    }
                }
            }

            break;

        /* insert separator line */
        case 'l':
        case 'L':

            /* insert a new rule into the list */
            insert_rule_num = cur_bar->rule_num;
            if (insert_rule_num == 0)
                insert_rule_num = 1;

            insert_new_rule(rules, insert_rule_num, "Separator");

            ctx->rules_changed = 1;
            ctx->update_filter = 1;

            break;

        /* insert a new rule */
        case KEY_IC: /* insert key */
        case 'i':
        case 'I':

            /* insert a new rule into the list */
            insert_rule_num = cur_bar->rule_num;
            if (insert_rule_num == 0)
                insert_rule_num = 1;

            insert_new_rule(rules, insert_rule_num, "Drop");

            /* now edit the rule */
            if (edit_rule(&vctx->conf, rules, zones, interfaces, services,
                        insert_rule_num, reg) < 0) {
                /* editting failed so remove the rule again */
                rule_ptr = vrmr_rules_remove_rule_from_list(
                        rules, insert_rule_num, 1);
                vrmr_fatal_if_null(rule_ptr);
                vrmr_rules_free_options(rule_ptr->opt);
                rule_ptr->opt = NULL;
                free(rule_ptr);
                rule_ptr = NULL;
            } else {
                /* if editting the rule was successful, we have a changed
                 * ruleset. */
                ctx->rules_changed = 1;
                ctx->update_filter = 1;
            }
            break;

        /* copy (duplicate) rule */
        case 'c':
        case 'C':

            cur_rule_num = cur_bar->rule_num;
            if (cur_rule_num > 0) {
                rulebar_copy_rule(rules, cur_rule_num, reg);
                ctx->rules_changed = 1;
                ctx->update_filter = 1;
            }

            break;

        /* move a rule */
        case 'm':
        case 'M':

            cur_rule_num = cur_bar->rule_num;
            if (cur_rule_num > 0) {
                MoveRuleBarForm(rules, cur_rule_num);

                ctx->rules_changed = 1;
                ctx->update_filter = 1;

                status_print(status_win, gettext("Ready."));
            }
            break;

        /* move a rule one up */
        case '-':

            cur_rule_num = cur_bar->rule_num;
            if (cur_rule_num > 1) {
                move_rule(rules, cur_rule_num, cur_rule_num - 1);

                if (current_bar_num > 1) {
                    form_driver_wrap(form, REQ_PREV_FIELD);
                } else {
                    if (rbform->scroll_offset > 0)
                        rbform->scroll_offset--;
                }

                form_driver_wrap(form, REQ_BEG_LINE);

                ctx->rules_changed = 1;
                ctx->update_filter = 1;

                status_print(status_win, gettext("Ready."));
            }
            break;

        /* move a rule one down */
        case '+':

            cur_rule_num = cur_bar->rule_num;
            if (cur_rule_num < rules->list.len) {
                move_rule(rules, cur_rule_num, cur_rule_num + 1);
                /* make sure we dont move to the next field if we:
                   1. scroll
                   2. are at the end of a list that is shorter than the
                   number of bars on screen
                 */
                if (current_bar_num < rbform->max_bars_on_screen &&
                        current_bar_num < rbform->printable_rules) {
                    form_driver_wrap(form, REQ_NEXT_FIELD);
                } else if (current_bar_num == rbform->printable_rules ||
                           cur_bar->rule_num == rbform->printable_rules) {
                    /* do nothing, just sit here */
                } else {
                    rbform->scroll_offset++;
                }

                form_driver_wrap(form, REQ_BEG_LINE);

                ctx->rules_changed = 1;
                ctx->update_filter = 1;

                status_print(status_win, "Ready.");
            }
            break;

        /* filter */
        case 'f':
        case 'F':

            if ((filter_ptr = input_box(32, gettext("Set the filter"),
                         gettext("Enter filter (leave empty for no filter)")))) {
                /* first construct the regex string */
                size_t filter_len = strlen(filter_ptr) + 5;

                filter_string_regex = malloc(filter_len);
                vrmr_fatal_alloc("malloc", filter_string_regex);

                snprintf(filter_string_regex, filter_len, ".*%s.*",
                        filter_ptr);

                /* compile into a temporary regex so a failure keeps the
                 * previous working filter in place */
                regex_t new_reg;
                if (regcomp(&new_reg, filter_string_regex, REG_EXTENDED) !=
                        0) {
                    vrmr_error(-1, VR_INTERR,
                            "Setting up the regular expression with regcomp "
                            "failed. Keeping previous filter.");
                } else {
                    if (rbform->use_filter == 1)
                        regfree(&rbform->filter_reg);
                    rbform->filter_reg = new_reg;
                    rbform->use_filter = 1;
                    status_print(status_win,
                            gettext("Active filter: '%s' (press 'f' and then "
                                    "just 'enter' to clear)."),
                            filter_ptr);
                }

                free(filter_ptr);
                filter_ptr = NULL;
                free(filter_string_regex);
                filter_string_regex = NULL;
            } else if (!input_box_cancelled) {
                /* accepted empty input: clear filter */
                if (rbform->use_filter == 1) {
                    regfree(&rbform->filter_reg);
                }
                rbform->use_filter = 0;

                status_print(status_win, gettext("Filter removed."));
            } else {
                /* cancelled with ESC/F10: keep current filter */
            }

            ctx->update_filter = 1;

            break;

        /* quit */
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':

            if (rules_save_changes(ctx))
                view->done = true;
            break;

        case 'o':
        case 'O':

            if (rbform->show_only_forward == 0) {
                rbform->show_only_forward = 1;
                rbform->show_only_input = 0;
                rbform->show_only_output = 0;
            } else
                rbform->show_only_forward = 0;

            ctx->update_filter = 1;

            status_print(status_win, "%s",
                    rbform->show_only_forward
                            ? gettext("Showing only forward rules.")
                            : gettext("Showing all rules."));
            break;

        case 'n':
        case 'N':

            if (rbform->show_only_input == 0) {
                rbform->show_only_forward = 0;
                rbform->show_only_input = 1;
                rbform->show_only_output = 0;
            } else
                rbform->show_only_input = 0;

            ctx->update_filter = 1;

            status_print(status_win, "%s",
                    rbform->show_only_input
                            ? gettext("Showing only input rules.")
                            : gettext("Showing all rules."));
            break;

        case 'u':
        case 'U':

            if (rbform->show_only_output == 0) {
                rbform->show_only_forward = 0;
                rbform->show_only_input = 0;
                rbform->show_only_output = 1;
            } else
                rbform->show_only_output = 0;

            ctx->update_filter = 1;

            status_print(status_win, "%s",
                    rbform->show_only_output
                            ? gettext("Showing only output rules.")
                            : gettext("Showing all rules."));
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':

            print_help(":[VUURMUUR:RULES]:");
            break;
    }
    return 0;
}

static int rules_view_enter(struct ui_view *view, struct ui_app *app)
{
    struct rules_view_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "INS";
    ctx->key_choices[2] = "DEL";
    ctx->key_choices[3] = "RET";
    ctx->key_choices[4] = "m";
    ctx->key_choices[5] = "f";
    ctx->key_choices[6] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("new");
    ctx->cmd_choices[2] = gettext("del");
    ctx->cmd_choices[3] = gettext("edit");
    ctx->cmd_choices[4] = gettext("move");
    ctx->cmd_choices[5] = gettext("filter");
    ctx->cmd_choices[6] = gettext("back");
    ctx->topbar.title = gettext("Rules");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 7;
    status_print(status_win, gettext("Ready."));
    return 0;
}

static const struct ui_view_ops rules_view_ops = {
    .name = "rules-list",
    .enter = rules_view_enter,
    .layout = rules_view_layout,
    .draw = rules_view_draw,
    .key = rules_view_key,
    .topbar = rules_view_topbar,
    .focus_win = rules_view_focus,
    .destroy = rules_view_destroy,
};

int rules_form(struct vrmr_ctx *vctx, struct vrmr_rules *rules,
        struct vrmr_zones *zones, struct vrmr_interfaces *interfaces,
        struct vrmr_services *services, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct rules_view_ctx ctx;
    struct rulebar_form *rbform = NULL;
    struct ui_view *view = NULL;
    int max_height = 0, max_width = 0;
    unsigned int bars = 0;

    /* safety */
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(reg);
    if (app == NULL || !app->initialized)
        return -1;

    getmaxyx(stdscr, max_height, max_width);
    bars = (max_height > 10) ? (unsigned int)(max_height - 10) : 1;

    rbform = malloc(sizeof(struct rulebar_form));
    vrmr_fatal_alloc("malloc", rbform);
    memset(rbform, 0, sizeof(*rbform));
    SetupRuleBarForm(rbform, bars, rules, (max_width > 4) ? max_width - 4 : 1);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.rules = rules;
    ctx.zones = zones;
    ctx.interfaces = interfaces;
    ctx.services = services;
    ctx.reg = reg;
    ctx.rbform = rbform;
    ctx.update_filter = 1;

    view = ui_view_new(&rules_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);

    if (rbform->use_filter == 1)
        regfree(&rbform->filter_reg);
    free(rbform);
    return (0);
}

static int delete_rule(
        struct vrmr_rules *rules, unsigned int rule_num, int call_confirm)
{
    int remove_rule = 0;
    int result = 0;
    int retval = 0;
    struct vrmr_rule *rule_ptr = NULL;

    vrmr_fatal_if(rule_num == 0);

    if (call_confirm == 1) {
        /* first ask the user to confirm */
        result = confirm(gettext("Delete rule"), gettext("Are you sure?"),
                vccnf.color_win_note, vccnf.color_win_note_rev | A_BOLD, 0);
        if (result == 1)
            remove_rule = 1;
        else
            remove_rule = 0;
    } else
        remove_rule = 1;

    if (remove_rule == 1) {
        /* editting failed so remove the rule again */
        rule_ptr = vrmr_rules_remove_rule_from_list(rules, rule_num, 1);
        vrmr_fatal_if_null(rule_ptr);

        vrmr_rules_free_options(rule_ptr->opt);
        rule_ptr->opt = NULL;
        free(rule_ptr);
        rule_ptr = NULL;

        retval = 1;
    }

    if (vrmr_debug_level >= LOW)
        vrmr_rules_print_list(rules);

    return (retval);
}

static void insert_new_rule(
        struct vrmr_rules *rules, unsigned int rule_num, const char *action)
{
    struct vrmr_rule *rule_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(rules);

    vrmr_debug(LOW, "rule_num: %u", rule_num);

    /* inserting into an empty rules list */
    if (rule_num == 0)
        rule_num = 1;

    /* claim memory */
    rule_ptr = vrmr_rule_malloc();
    vrmr_fatal_alloc("vrmr_rule_malloc", rule_ptr);

    /* set rule to standard */
    rule_ptr->action = vrmr_rules_actiontoi(action);
    strcpy(rule_ptr->service, "");
    strcpy(rule_ptr->from, "");
    strcpy(rule_ptr->to, "");
    rule_ptr->active = 1;
    rule_ptr->number = rule_num;

    /* only setup the options if we are going to change one or more */
    if (vccnf.newrule_log || vccnf.newrule_loglimit) {
        rule_ptr->opt = vrmr_rule_option_malloc();
        vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);

        /* default log and limit the log */
        rule_ptr->opt->rule_log = vccnf.newrule_log;
        rule_ptr->opt->loglimit = vccnf.newrule_loglimit;
        rule_ptr->opt->logburst = vccnf.newrule_logburst;
    }

    /* handle the rules list is empty */
    if (rules->list.len == 0) {
        /* insert at 1 of course */
        rule_ptr->number = 1;

        vrmr_debug(HIGH, "rule_num: %u, rule_ptr->number: %u", rule_num,
                rule_ptr->number);

        vrmr_fatal_if(
                vrmr_rules_insert_list(rules, rule_ptr->number, rule_ptr) < 0);
    }
    /* handle in a non-empty list */
    else {
        vrmr_fatal_if(vrmr_rules_insert_list(rules, rule_num, rule_ptr) < 0);
    }

    if (vrmr_debug_level >= LOW)
        vrmr_rules_print_list(rules);

    vrmr_info(VR_INFO, gettext("new rule inserted."));
}

// returns 0: no change, or 1: change
int edit_rule(struct vrmr_config *conf, struct vrmr_rules *rules,
        struct vrmr_zones *zones, struct vrmr_interfaces *interfaces,
        struct vrmr_services *services, unsigned int rule_num,
        struct vrmr_regex *reg)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    int retval = 0;

    /* safety */
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(interfaces);

    vrmr_debug(HIGH, "called with rule_num = %u", rule_num);

    if (rule_num == 0)
        rule_num = 1;

    if (rules->list.len == 0) {
        vrmr_error(-1, VR_INTERR, "list is empty");
        return (-1);
    }

    /* go to rulenum in the rules list to get the rule_ptr */
    if (!(d_node = rules->list.top)) {
        vrmr_error(-1, VR_INTERR, "NULL pointer");
        return (-1);
    }

    /* look for the rule_ptr */
    for (; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        if (rule_ptr->number == rule_num)
            break;
    }

    if (rule_ptr != NULL) {
        if (rule_ptr->action == VRMR_AT_PROTECT) {
            vrmr_fatal("edit_rule can no longer be used for editting protect "
                       "rules");
        } else if (rule_ptr->action == VRMR_AT_SEPARATOR) {
            retval = edit_rule_separator(rule_ptr, reg);
        } else {
            retval = edit_rule_normal(
                    conf, zones, interfaces, services, rule_ptr, reg);
        }
    } else {
        vrmr_error(-1, VR_INTERR, "rule not found");
        retval = -1;
    }

    vrmr_debug(HIGH, "returning retval = %d.", retval);
    return (retval);
}

struct {
    FIELD *action_label_fld_ptr, *action_fld_ptr,

            *random_label_fld_ptr, *random_brackets_fld_ptr, *random_fld_ptr,

            *service_label_fld_ptr, *service_fld_ptr, *fromzone_label_fld_ptr,
            *fromzone_fld_ptr, *tozone_label_fld_ptr, *tozone_fld_ptr,

            *log_label_fld_ptr, *log_brackets_fld_ptr, *log_fld_ptr,

            *logprefix_label_fld_ptr, *logprefix_fld_ptr,

            *loglimit_label_fld_ptr, *loglimit_fld_ptr,

            *limit_label_fld_ptr, *limit_fld_ptr,

            *limit_unit_label_fld_ptr, *limit_unit_fld_ptr,

            *burst_label_fld_ptr, *burst_fld_ptr,

            *in_int_label_fld_ptr, *in_int_fld_ptr,

            *out_int_label_fld_ptr, *out_int_fld_ptr,

            *via_int_label_fld_ptr, *via_int_fld_ptr,

            *reject_label_fld_ptr, *reject_fld_ptr,

            *redirect_label_fld_ptr, *redirect_fld_ptr, *listen_label_fld_ptr,
            *listen_fld_ptr, *remote_label_fld_ptr, *remote_fld_ptr,

            *nfqueuenum_label_fld_ptr, *nfqueuenum_fld_ptr,

            *nflognum_label_fld_ptr, *nflognum_fld_ptr,

            *nfmark_label_fld_ptr, *nfmark_fld_ptr,

            *chain_label_fld_ptr, *chain_fld_ptr,

            *comment_label_fld_ptr, *comment_fld_ptr;
} rule_fields;

/*  edit_rule_fields_to_rule

    Returncodes:
         1: changes stored
         0: no changes
        -1: error
*/
static int edit_rule_fields_to_rule(FIELD **fields, size_t n_fields,
        struct vrmr_rule *rule_ptr, struct vrmr_regex *reg)
{
    int z = 0, retval = 0;
    char port_one[16] = "", nfmarkstr[9] = "";
    char limit_str[6] = "";
    char nfqueuenum_str[16] = "";
    char nflognum_str[16] = "";
    int last_char = 0;
    char action_str[32] = "";

    vrmr_fatal_if_null(fields);
    vrmr_fatal_if_null(rule_ptr);
    vrmr_fatal_if_null(reg);

    /* check for changed fields */
    for (size_t i = 0; i < n_fields; i++) {
        if (field_status(fields[i]) == TRUE) {
            if (fields[i] == rule_fields.action_fld_ptr) {
                /* action */
                copy_field2buf(action_str, field_buffer(fields[i], 0),
                        sizeof(action_str));

                rule_ptr->action = vrmr_rules_actiontoi(action_str);
                retval = 1;
            } else if (fields[i] == rule_fields.service_fld_ptr) {
                /* service */
                copy_field2buf(rule_ptr->service, field_buffer(fields[i], 0),
                        sizeof(rule_ptr->service));
                retval = 1;
            } else if (fields[i] == rule_fields.fromzone_fld_ptr) {
                /* from */
                copy_field2buf(rule_ptr->from, field_buffer(fields[i], 0),
                        sizeof(rule_ptr->from));
                retval = 1;
            } else if (fields[i] == rule_fields.tozone_fld_ptr) {
                /* to */
                copy_field2buf(rule_ptr->to, field_buffer(fields[i], 0),
                        sizeof(rule_ptr->to));
                retval = 1;
            } else if (fields[i] == rule_fields.reject_fld_ptr) {
                /* option rejecttype */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(rule_ptr->opt->reject_type,
                        field_buffer(fields[i], 0),
                        sizeof(rule_ptr->opt->reject_type));

                if (strcmp(rule_ptr->opt->reject_type, "") == 0)
                    rule_ptr->opt->reject_option = 0;
                else
                    rule_ptr->opt->reject_option = 1;

                retval = 1;
            } else if (fields[i] == rule_fields.redirect_fld_ptr) {
                /* option redirect port */
                unsigned long port = 0;

                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(
                        port_one, field_buffer(fields[i], 0), sizeof(port_one));

                if (parse_field_ulong(
                            field_buffer(fields[i], 0), 65535, &port) < 0 ||
                        port < 1) {
                    /* TRANSLATORS: don't translate 'redirectport'. */
                    vrmr_warning(
                            VR_WARN, gettext("redirectport must be 1-65535."));
                    rule_ptr->opt->redirectport = 0;
                } else {
                    rule_ptr->opt->redirectport = (int)port;
                }

                retval = 1;
            } else if (fields[i] == rule_fields.nfmark_fld_ptr) {
                /* option redirect port */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(nfmarkstr, field_buffer(fields[i], 0),
                        sizeof(nfmarkstr));

                rule_ptr->opt->nfmark = strtoul(nfmarkstr, (char **)NULL, 10);
                retval = 1;
            } else if (fields[i] == rule_fields.listen_fld_ptr) {
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                /* first clear the list, regardless of the old flag */
                if (rule_ptr->opt->ListenportList.len > 0)
                    vrmr_list_cleanup(&rule_ptr->opt->ListenportList);

                /* if the first char is a whitespace, we asume the field is
                 * empty */
                if (field_buffer(fields[i], 0)[0] == ' ') {
                    rule_ptr->opt->listenport = 0;
                } else {
                    /* add the ports to the list */
                    if (vrmr_portopts_to_list(field_buffer(fields[i], 0),
                                &rule_ptr->opt->ListenportList) < 0) {
                        vrmr_list_cleanup(&rule_ptr->opt->ListenportList);
                        rule_ptr->opt->listenport = 0;
                    } else {
                        if (rule_ptr->opt->ListenportList.len == 0)
                            rule_ptr->opt->listenport = 0;
                        else
                            rule_ptr->opt->listenport = 1;
                    }
                }

                retval = 1;
            } else if (fields[i] == rule_fields.remote_fld_ptr) {
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                /* first clear the list, regardless of the old flag */
                if (rule_ptr->opt->RemoteportList.len > 0)
                    vrmr_list_cleanup(&rule_ptr->opt->RemoteportList);

                /* if the first char is a whitespace, we asume the field is
                 * empty */
                if (field_buffer(fields[i], 0)[0] == ' ') {
                    rule_ptr->opt->remoteport = 0;
                } else {
                    /* add the ports to the list */
                    if (vrmr_portopts_to_list(field_buffer(fields[i], 0),
                                &rule_ptr->opt->RemoteportList) < 0) {
                        vrmr_list_cleanup(&rule_ptr->opt->RemoteportList);
                        rule_ptr->opt->remoteport = 0;
                    } else {
                        if (rule_ptr->opt->RemoteportList.len == 0)
                            rule_ptr->opt->remoteport = 0;
                        else
                            rule_ptr->opt->remoteport = 1;
                    }
                }

                retval = 1;
            } else if (fields[i] == rule_fields.logprefix_fld_ptr) {
                if (StrLen(field_buffer(fields[i], 0)) !=
                        StrMemLen(field_buffer(fields[i], 0))) {
                    vrmr_warning(
                            VR_WARN, "%s", STR_ONLY_ASCII_ALLOWED_IN_PREFIX);
                } else {
                    /* options */
                    if (rule_ptr->opt == NULL) {
                        rule_ptr->opt = vrmr_rule_option_malloc();
                        vrmr_fatal_alloc(
                                "vrmr_rule_option_malloc", rule_ptr->opt);
                    }

                    for (last_char = 0, z = 0; z < 12;
                            z++) /* 12 is max prefix length */
                    {
                        rule_ptr->opt->logprefix[z] =
                                field_buffer(fields[i], 0)[z];

                        /* make sure that we place the NULL after the last char:
                         * no trailing spaces. */
                        if (rule_ptr->opt->logprefix[z] != ' ')
                            last_char = z + 1;
                    }
                    rule_ptr->opt->logprefix[last_char] = '\0';

                    if (strcmp(rule_ptr->opt->logprefix, "") == 0)
                        rule_ptr->opt->rule_logprefix = 0;
                    else
                        rule_ptr->opt->rule_logprefix = 1;

                    retval = 1;
                }
            } else if (fields[i] == rule_fields.comment_fld_ptr) {
                /* first check if the commentfield is valid */
                if (validate_commentfield(
                            field_buffer(fields[i], 0), reg->comment) == 0) {
                    /* options */
                    if (rule_ptr->opt == NULL) {
                        rule_ptr->opt = vrmr_rule_option_malloc();
                        vrmr_fatal_alloc(
                                "vrmr_rule_option_malloc", rule_ptr->opt);
                    }

                    for (last_char = 0, z = 0;
                            z < (int)sizeof(rule_ptr->opt->comment) - 1 &&
                            field_buffer(fields[i], 0)[z] != '\0';
                            z++) /* 12 is max prefix length */
                    {
                        rule_ptr->opt->comment[z] =
                                field_buffer(fields[i], 0)[z];
                        if (rule_ptr->opt->comment[z] == '\n')
                            rule_ptr->opt->comment[z] = ' ';

                        /* make sure that we place the NULL after the last char:
                         * no trailing spaces. */
                        if (rule_ptr->opt->comment[z] != ' ')
                            last_char = z + 1;
                    }
                    rule_ptr->opt->comment[last_char] = '\0';

                    if (strcmp(rule_ptr->opt->comment, "") == 0)
                        rule_ptr->opt->rule_comment = 0;
                    else
                        rule_ptr->opt->rule_comment = 1;

                    retval = 1;
                }
            } else if (fields[i] == rule_fields.loglimit_fld_ptr) {
                /* option redirect port */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(limit_str, field_buffer(fields[i], 0),
                        sizeof(limit_str));

                rule_ptr->opt->loglimit = (unsigned int)atoi(limit_str);
                if (rule_ptr->opt->loglimit > 999) {
                    /* TRANSLATORS: don't translate 'loglimit'. */
                    vrmr_warning(VR_WARN, gettext("loglimit must be 0-999."));
                    rule_ptr->opt->loglimit = 0;
                }

                retval = 1;
            } else if (fields[i] == rule_fields.log_fld_ptr) {
                /* log */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                if (strncmp(field_buffer(fields[i], 0), "X", 1) == 0)
                    rule_ptr->opt->rule_log = 1;
                else
                    rule_ptr->opt->rule_log = 0;

                retval = 1;
            } else if (fields[i] == rule_fields.nfqueuenum_fld_ptr) {
                /* nfqueuenum */

                /* if needed alloc the opt struct */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(nfqueuenum_str, field_buffer(fields[i], 0),
                        sizeof(nfqueuenum_str));

                unsigned long nfqueue_num = 0;
                if (parse_field_ulong(field_buffer(fields[i], 0), 65535,
                            &nfqueue_num) < 0) {
                    vrmr_warning(
                            VR_WARN, gettext("nfqueuenum must be 0-65535."));
                    nfqueue_num = 0;
                }
                rule_ptr->opt->nfqueue_num = (uint16_t)nfqueue_num;

                retval = 1;
            } else if (fields[i] == rule_fields.nflognum_fld_ptr) {
                /* nflognum */

                /* if needed alloc the opt struct */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(nflognum_str, field_buffer(fields[i], 0),
                        sizeof(nflognum_str));

                unsigned long nflog_num = 0;
                if (parse_field_ulong(field_buffer(fields[i], 0), 65535,
                            &nflog_num) < 0) {
                    vrmr_warning(VR_WARN, gettext("nflognum must be 0-65535."));
                    nflog_num = 0;
                }
                rule_ptr->opt->nflog_num = (uint16_t)nflog_num;

                retval = 1;
            } else if (fields[i] == rule_fields.random_fld_ptr) {
                /* random */

                /* if needed alloc the opt struct */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                if (strncmp(field_buffer(fields[i], 0), "X", 1) == 0)
                    rule_ptr->opt->random = 1;
                else
                    rule_ptr->opt->random = 0;

                retval = 1;
            } else if (fields[i] == rule_fields.in_int_fld_ptr) {
                /* option interface */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(rule_ptr->opt->in_int,
                        field_buffer(fields[i], 0),
                        sizeof(rule_ptr->opt->in_int));
                retval = 1;
            } else if (fields[i] == rule_fields.out_int_fld_ptr) {
                /* option interface */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(rule_ptr->opt->out_int,
                        field_buffer(fields[i], 0),
                        sizeof(rule_ptr->opt->out_int));
                retval = 1;
            } else if (fields[i] == rule_fields.via_int_fld_ptr) {
                /* option interface */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(rule_ptr->opt->via_int,
                        field_buffer(fields[i], 0),
                        sizeof(rule_ptr->opt->via_int));
                retval = 1;
            } else if (fields[i] == rule_fields.chain_fld_ptr) {
                /* option interface */
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(rule_ptr->opt->chain, field_buffer(fields[i], 0),
                        sizeof(rule_ptr->opt->chain));
                retval = 1;
            } else if (fields[i] == rule_fields.limit_fld_ptr) {
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(limit_str, field_buffer(fields[i], 0),
                        sizeof(limit_str));

                rule_ptr->opt->limit = (unsigned int)atoi(limit_str);
                if (rule_ptr->opt->limit > 9999) {
                    vrmr_warning(VR_WARN,
                            gettext("new connection limit must be 0-9999."));
                    rule_ptr->opt->limit = 0;
                }

                retval = 1;
            } else if (fields[i] == rule_fields.limit_unit_fld_ptr) {
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(rule_ptr->opt->limit_unit,
                        field_buffer(fields[i], 0),
                        sizeof(rule_ptr->opt->limit_unit));
                retval = 1;
            } else if (fields[i] == rule_fields.burst_fld_ptr) {
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
                }

                copy_field2buf(limit_str, field_buffer(fields[i], 0),
                        sizeof(limit_str));

                rule_ptr->opt->burst = (unsigned int)atoi(limit_str);
                if (rule_ptr->opt->burst > 9999 || rule_ptr->opt->burst == 0) {
                    vrmr_warning(VR_WARN, gettext("new connection limit burst "
                                                  "must be 1-9999."));
                    rule_ptr->opt->burst = 0;
                }

                retval = 1;
            }
        }
    }

    vrmr_debug(HIGH, "returning retval = %d.", retval);
    return (retval);
}

static int edit_rule_simple_check(struct vrmr_rule *rule_ptr)
{
    if (rule_ptr->service[0] == '\0' || rule_ptr->from[0] == '\0' ||
            rule_ptr->to[0] == '\0') {
        return (0);
    }

    return (1);
}

static int edit_rule_check_action_opts(struct vrmr_rule *rule_ptr)
{
    if (rule_ptr->action == VRMR_AT_BOUNCE) {
        if (rule_ptr->opt == NULL || rule_ptr->opt->via_int[0] == '\0') {
            vrmr_warning(VR_WARN, STR_BOUNCE_REQUIRES_VIA_OPT);
            return (0);
        }
    } else if (rule_ptr->action == VRMR_AT_REDIRECT) {
        if (rule_ptr->opt == NULL || rule_ptr->opt->redirectport == 0) {
            vrmr_warning(VR_WARN, STR_REDIRECT_REQUIRES_OPT);
            return (0);
        }
    }

    return (1);
}

/*  edit_rule_normal

    Returncodes:
         0: ok, no changes
         1: ok, changes
        -1: error

    TODO: split this beast up
*/
#define EDIT_RULE_N_FIELDS 48

struct edit_rule_ctx {
    struct vrmr_config *conf;
    struct vrmr_zones *zones;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    struct vrmr_rule *rule_ptr;
    struct vrmr_regex *reg;

    FIELD **fields;
    size_t n_fields;
    char *values[EDIT_RULE_N_FIELDS];
    bool statuses[EDIT_RULE_N_FIELDS];
    bool have_state;
    bool redraw_under;
    int cur_index;
    FIELD *prev;
    FORM *form;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    int height, width, startx, starty;
    int retval;
    char advanced_mode;
    const char *key_choices[4];
    const char *cmd_choices[4];
    struct ui_topbar topbar;
};

static void edit_rule_normal_cleanup(struct edit_rule_ctx *ctx)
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
    ctx->prev = NULL;
}

static void edit_rule_normal_capture(struct edit_rule_ctx *ctx)
{
    size_t i = 0;

    if (ctx->form == NULL || ctx->fields == NULL)
        return;
    (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    for (i = 0; i < ctx->n_fields; i++) {
        free(ctx->values[i]);
        ctx->values[i] = strdup(field_buffer(ctx->fields[i], 0));
        ctx->statuses[i] = field_status(ctx->fields[i]) == TRUE;
    }
    FIELD *cur = current_field(ctx->form);
    if (cur != NULL) {
        for (i = 0; i < ctx->n_fields; i++) {
            if (ctx->fields[i] == cur) {
                ctx->cur_index = (int)i;
                break;
            }
        }
    }
    ctx->have_state = true;
}

static void edit_rule_normal_restore(struct edit_rule_ctx *ctx)
{
    size_t i = 0;

    for (i = 0; i < ctx->n_fields; i++) {
        if (ctx->values[i] != NULL)
            set_field_buffer_wrap(ctx->fields[i], 0, ctx->values[i]);
    }
    for (i = 0; i < ctx->n_fields; i++) {
        set_field_status(ctx->fields[i], ctx->statuses[i] ? TRUE : FALSE);
    }
    if (ctx->cur_index > 0 && (size_t)ctx->cur_index < ctx->n_fields &&
            ctx->fields[ctx->cur_index] != NULL)
        (void)set_current_field(ctx->form, ctx->fields[ctx->cur_index]);
    ctx->prev = NULL;
}

static void edit_rule_normal_build_fields(struct edit_rule_ctx *ctx)
{
    struct vrmr_rule *rule_ptr = ctx->rule_ptr;
    FIELD **fields = NULL;
    size_t field_num = 0, n_fields = 0;
    char redirect_port[6] = "", loglimit_string[16] = "",
         nfmark_string[16] = "", nfqueuenum_string[6] = "0",
         nflognum_string[6] = "0";

    vrmr_fatal_if_null(rule_ptr);
    memset(&rule_fields, 0, sizeof(rule_fields));
    /* set number of fields */
    n_fields = 48;
    fields = (FIELD **)calloc(n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", fields);

    /*
        create the fields
    */

    /* action label */
    rule_fields.action_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 1, 1, 0, 0));
    set_field_buffer_wrap(
            rule_fields.action_label_fld_ptr, 0, gettext("Action"));
    field_opts_off(rule_fields.action_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.action_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.action_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* action */
    rule_fields.action_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 16, 1, 10, 0, 0));
    set_field_buffer_wrap(rule_fields.action_fld_ptr, 0,
            vrmr_rules_itoaction(rule_ptr->action));
    set_field_back(rule_fields.action_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.action_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* random */
    rule_fields.random_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 7, 3, 10, 0, 0));
    /* TRANSLATORS: max 7 chars */
    set_field_buffer_wrap(
            rule_fields.random_label_fld_ptr, 0, gettext("Random"));
    field_opts_off(rule_fields.random_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.random_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.random_label_fld_ptr, vccnf.color_win);
    field_num++;

    rule_fields.random_brackets_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 3, 3, 17, 0, 0));
    set_field_buffer_wrap(rule_fields.random_brackets_fld_ptr, 0, "[ ]");
    field_opts_off(rule_fields.random_brackets_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.random_brackets_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.random_brackets_fld_ptr, vccnf.color_win);
    field_num++;

    /* random toggle */
    rule_fields.random_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 1, 3, 18, 0, 0));
    set_field_back(rule_fields.random_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.random_fld_ptr, vccnf.color_win);
    field_num++;

    /* enable */
    if (rule_ptr->opt != NULL && rule_ptr->opt->random == 1)
        set_field_buffer_wrap(rule_fields.random_fld_ptr, 0, "X");

    /* queue starts disabled */
    field_opts_off(rule_fields.random_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.random_label_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.random_brackets_fld_ptr, O_VISIBLE);

    /* nfqueuenum label */
    rule_fields.nfqueuenum_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 18, 5, 10, 0, 0));
    set_field_buffer_wrap(
            rule_fields.nfqueuenum_label_fld_ptr, 0, gettext("Queue number"));
    field_opts_off(rule_fields.nfqueuenum_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.nfqueuenum_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.nfqueuenum_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* nfqueuenum */
    rule_fields.nfqueuenum_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 6, 5, 30, 0, 0));
    set_field_back(rule_fields.nfqueuenum_fld_ptr, vccnf.color_win_rev);
    set_field_fore(
            rule_fields.nfqueuenum_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* enable nfqueuenum option */
    if (rule_ptr->opt != NULL)
        snprintf(nfqueuenum_string, sizeof(nfqueuenum_string), "%u",
                rule_ptr->opt->nfqueue_num);

    set_field_buffer_wrap(rule_fields.nfqueuenum_fld_ptr, 0, nfqueuenum_string);

    /* start disabled  */
    field_opts_off(rule_fields.nfqueuenum_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.nfqueuenum_label_fld_ptr, O_VISIBLE);

    /* nflognum label */
    rule_fields.nflognum_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 18, 5, 10, 0, 0));
    set_field_buffer_wrap(
            rule_fields.nflognum_label_fld_ptr, 0, gettext("NFLog number"));
    field_opts_off(rule_fields.nflognum_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.nflognum_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.nflognum_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* nflognum */
    rule_fields.nflognum_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 6, 5, 30, 0, 0));
    set_field_back(rule_fields.nflognum_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.nflognum_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* enable nflognum option */
    if (rule_ptr->opt != NULL)
        snprintf(nflognum_string, sizeof(nflognum_string), "%u",
                rule_ptr->opt->nflog_num);

    set_field_buffer_wrap(rule_fields.nflognum_fld_ptr, 0, nflognum_string);

    /* start disabled  */
    field_opts_off(rule_fields.nflognum_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.nflognum_label_fld_ptr, O_VISIBLE);

    /* service label */
    rule_fields.service_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 7, 1, 0, 0));
    set_field_buffer_wrap(
            rule_fields.service_label_fld_ptr, 0, gettext("Service"));
    field_opts_off(rule_fields.service_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.service_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.service_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* service */
    rule_fields.service_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 32, 7, 10, 0, 0));
    set_field_buffer_wrap(rule_fields.service_fld_ptr, 0, rule_ptr->service);
    set_field_back(rule_fields.service_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.service_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* nfmark label */
    rule_fields.nfmark_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 7, 9, 10, 0, 0));
    /* TRANSLATORS: max 7 chars */
    set_field_buffer_wrap(rule_fields.nfmark_label_fld_ptr, 0, gettext("Mark"));
    field_opts_off(rule_fields.nfmark_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.nfmark_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.nfmark_label_fld_ptr, vccnf.color_win);
    field_num++;

    rule_fields.nfmark_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 9, 19, 0, 0));
    set_field_back(rule_fields.nfmark_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.nfmark_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* enable nfmark option */
    if (rule_ptr->opt != NULL && rule_ptr->opt->nfmark > 0) {
        snprintf(nfmark_string, sizeof(nfmark_string), "%" PRIu32,
                rule_ptr->opt->nfmark);
        set_field_buffer_wrap(rule_fields.nfmark_fld_ptr, 0, nfmark_string);
    }

    /* start disabled  */
    field_opts_off(rule_fields.nfmark_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.nfmark_label_fld_ptr, O_VISIBLE);

    /* from zone label */
    rule_fields.fromzone_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 11, 1, 0, 0));
    set_field_buffer_wrap(
            rule_fields.fromzone_label_fld_ptr, 0, gettext("From"));
    field_opts_off(rule_fields.fromzone_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.fromzone_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.fromzone_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* from zone */
    rule_fields.fromzone_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 48, 11, 10, 0, 0));
    set_field_buffer_wrap(rule_fields.fromzone_fld_ptr, 0, rule_ptr->from);
    set_field_back(rule_fields.fromzone_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.fromzone_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* in_int interface label */
    rule_fields.in_int_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 24, 12, 10, 0, 0));
    set_field_buffer_wrap(
            rule_fields.in_int_label_fld_ptr, 0, gettext("Listen Interface"));
    field_opts_off(rule_fields.in_int_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.in_int_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.in_int_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* in_int interface */
    rule_fields.in_int_fld_ptr = (fields[field_num] = new_field_wrap(
                                          1, VRMR_MAX_INTERFACE, 12, 36, 0, 0));
    if (rule_ptr->opt != NULL)
        set_field_buffer_wrap(
                rule_fields.in_int_fld_ptr, 0, rule_ptr->opt->in_int);

    set_field_back(rule_fields.in_int_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.in_int_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* in_int interface starts disabled */
    field_opts_off(rule_fields.in_int_label_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.in_int_fld_ptr, O_VISIBLE);

    /* to zone label */
    rule_fields.tozone_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 14, 1, 0, 0));
    set_field_buffer_wrap(rule_fields.tozone_label_fld_ptr, 0, gettext("To"));
    field_opts_off(rule_fields.tozone_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.tozone_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.tozone_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* to zone */
    rule_fields.tozone_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 48, 14, 10, 0, 0));
    set_field_buffer_wrap(rule_fields.tozone_fld_ptr, 0, rule_ptr->to);
    set_field_back(rule_fields.tozone_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.tozone_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* out_int interface label */
    rule_fields.out_int_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 24, 15, 10, 0, 0));
    set_field_buffer_wrap(rule_fields.out_int_label_fld_ptr, 0,
            gettext("Outgoing Interface"));
    field_opts_off(rule_fields.out_int_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.out_int_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.out_int_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* out_int interface */
    rule_fields.out_int_fld_ptr = (fields[field_num] = new_field_wrap(1,
                                           VRMR_MAX_INTERFACE, 15, 36, 0, 0));
    if (rule_ptr->opt != NULL)
        set_field_buffer_wrap(
                rule_fields.out_int_fld_ptr, 0, rule_ptr->opt->out_int);

    set_field_back(rule_fields.out_int_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.out_int_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* out_int interface starts disabled */
    field_opts_off(rule_fields.out_int_label_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.out_int_fld_ptr, O_VISIBLE);

    /* comment label */
    /* TRANSLATORS: max 7 chars */
    rule_fields.comment_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 17, 1, 0, 0));
    set_field_buffer_wrap(
            rule_fields.comment_label_fld_ptr, 0, gettext("Comment"));
    field_opts_off(rule_fields.comment_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.comment_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.comment_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* comment */
    rule_fields.comment_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 63, 17, 10, 0, 0));
    if (rule_ptr->opt != NULL && rule_ptr->opt->rule_comment == 1)
        set_field_buffer_wrap(
                rule_fields.comment_fld_ptr, 0, rule_ptr->opt->comment);
    set_field_back(rule_fields.comment_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.comment_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* log label */
    /* TRANSLATORS: max 4 chars */
    rule_fields.log_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 4, 1, 29, 0, 0));
    set_field_buffer_wrap(rule_fields.log_label_fld_ptr, 0, gettext("Log"));
    field_opts_off(rule_fields.log_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.log_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.log_label_fld_ptr, vccnf.color_win);
    field_num++;

    rule_fields.log_brackets_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 3, 1, 34, 0, 0));
    set_field_buffer_wrap(rule_fields.log_brackets_fld_ptr, 0, "[ ]");
    field_opts_off(rule_fields.log_brackets_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.log_brackets_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.log_brackets_fld_ptr, vccnf.color_win);
    field_num++;

    /* log */
    rule_fields.log_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 1, 1, 35, 0, 0));

    /* enable */
    if (rule_ptr->opt != NULL && rule_ptr->opt->rule_log == 1)
        set_field_buffer_wrap(rule_fields.log_fld_ptr, 0, "X");

    set_field_back(rule_fields.log_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.log_fld_ptr, vccnf.color_win);
    field_num++;

    /* log prefix label */
    /* TRANSLATORS: max 7 chars */
    rule_fields.logprefix_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 1, 39, 0, 0));
    set_field_buffer_wrap(
            rule_fields.logprefix_label_fld_ptr, 0, gettext("Prefix"));
    field_opts_off(rule_fields.logprefix_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.logprefix_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.logprefix_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* log prefix */
    rule_fields.logprefix_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 12, 1, 48, 0, 0));
    if (rule_ptr->opt != NULL)
        set_field_buffer_wrap(
                rule_fields.logprefix_fld_ptr, 0, rule_ptr->opt->logprefix);
    set_field_back(rule_fields.logprefix_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.logprefix_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* limit label */
    /* TRANSLATORS: max 6 chars */
    rule_fields.loglimit_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 1, 62, 0, 0));
    set_field_buffer_wrap(
            rule_fields.loglimit_label_fld_ptr, 0, gettext("Limit"));
    field_opts_off(rule_fields.loglimit_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.loglimit_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.loglimit_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* limit */
    rule_fields.loglimit_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 3, 1, 70, 0, 0));
    if (rule_ptr->opt != NULL) {
        if (rule_ptr->opt->loglimit > 0) {
            snprintf(loglimit_string, sizeof(loglimit_string), "%u",
                    rule_ptr->opt->loglimit);
            set_field_buffer_wrap(
                    rule_fields.loglimit_fld_ptr, 0, loglimit_string);
        }
    }
    set_field_back(rule_fields.loglimit_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.loglimit_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* log prefix label */
    /* TRANSLATORS: max 7 chars */
    rule_fields.limit_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 12, 3, 29, 0, 0));
    set_field_buffer_wrap(
            rule_fields.limit_label_fld_ptr, 0, gettext("Rule Limit"));
    field_opts_off(rule_fields.limit_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.limit_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.limit_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* log prefix */
    rule_fields.limit_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 4, 3, 42, 0, 0));
    if (rule_ptr->opt != NULL) {
        if (rule_ptr->opt->limit > 0) {
            snprintf(loglimit_string, sizeof(loglimit_string), "%u",
                    rule_ptr->opt->limit);
            set_field_buffer_wrap(
                    rule_fields.limit_fld_ptr, 0, loglimit_string);
        }
    }
    set_field_back(rule_fields.limit_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.limit_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* start disabled and set the field to dynamic */
    field_opts_off(rule_fields.limit_fld_ptr, O_VISIBLE | O_STATIC);
    field_opts_off(rule_fields.limit_label_fld_ptr, O_VISIBLE);

    /* Limit Unit Label */
    rule_fields.limit_unit_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 1, 3, 48, 0, 0));
    set_field_buffer_wrap(rule_fields.limit_unit_label_fld_ptr, 0, "/");
    field_opts_off(rule_fields.limit_unit_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.limit_unit_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.limit_unit_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* Limit Unit  */
    rule_fields.limit_unit_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 4, 3, 51, 0, 0));
    if (rule_ptr->opt != NULL) {
        set_field_buffer_wrap(
                rule_fields.limit_unit_fld_ptr, 0, rule_ptr->opt->limit_unit);
    }
    set_field_back(rule_fields.limit_unit_fld_ptr, vccnf.color_win_rev);
    set_field_fore(
            rule_fields.limit_unit_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* start disabled and set the field to dynamic */
    field_opts_off(rule_fields.limit_fld_ptr, O_VISIBLE | O_STATIC);
    field_opts_off(rule_fields.limit_label_fld_ptr, O_VISIBLE);

    /* burst label */
    /* TRANSLATORS: max 6 chars */
    rule_fields.burst_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 8, 3, 60, 0, 0));
    set_field_buffer_wrap(rule_fields.burst_label_fld_ptr, 0, gettext("Burst"));
    field_opts_off(rule_fields.burst_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.burst_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.burst_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* limit */
    rule_fields.burst_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 4, 3, 69, 0, 0));
    if (rule_ptr->opt != NULL) {
        if (rule_ptr->opt->burst > 0) {
            snprintf(loglimit_string, sizeof(loglimit_string), "%u",
                    rule_ptr->opt->burst);
            set_field_buffer_wrap(
                    rule_fields.burst_fld_ptr, 0, loglimit_string);
        }
    }
    set_field_back(rule_fields.burst_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.burst_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* start disabled and set the field to dynamic */
    field_opts_off(rule_fields.burst_fld_ptr, O_VISIBLE | O_STATIC);
    field_opts_off(rule_fields.burst_label_fld_ptr, O_VISIBLE);

    /* chain label */
    rule_fields.chain_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 9, 5, 29, 0, 0));
    set_field_buffer_wrap(rule_fields.chain_label_fld_ptr, 0, gettext("Chain"));
    field_opts_off(rule_fields.chain_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.chain_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.chain_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* chain */
    rule_fields.chain_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 32, 5, 40, 0, 0));
    if (rule_ptr->opt != NULL)
        set_field_buffer_wrap(
                rule_fields.chain_fld_ptr, 0, rule_ptr->opt->chain);

    set_field_back(rule_fields.chain_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.chain_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* interface starts disabled */
    field_opts_off(rule_fields.chain_label_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.chain_fld_ptr, O_VISIBLE);

    /* via label */
    rule_fields.via_int_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 9, 5, 29, 0, 0));
    set_field_buffer_wrap(rule_fields.via_int_label_fld_ptr, 0, gettext("Via"));
    field_opts_off(rule_fields.via_int_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.via_int_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.via_int_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* chain */
    rule_fields.via_int_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 32, 5, 40, 0, 0));
    if (rule_ptr->opt != NULL)
        set_field_buffer_wrap(
                rule_fields.via_int_fld_ptr, 0, rule_ptr->opt->via_int);

    set_field_back(rule_fields.via_int_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.via_int_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* interface starts disabled */
    field_opts_off(rule_fields.via_int_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.via_int_fld_ptr, O_VISIBLE);

    /* Reject type label */
    rule_fields.reject_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 12, 5, 29, 0, 0));
    set_field_buffer_wrap(
            rule_fields.reject_label_fld_ptr, 0, gettext("Reject type"));
    field_opts_off(rule_fields.reject_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.reject_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.reject_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* Reject type */
    rule_fields.reject_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 23, 5, 48, 0, 0));

    if (rule_ptr->opt != NULL && rule_ptr->opt->reject_option == 1)
        set_field_buffer_wrap(
                rule_fields.reject_fld_ptr, 0, rule_ptr->opt->reject_type);

    set_field_back(rule_fields.reject_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.reject_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* reject starts disabled */
    field_opts_off(rule_fields.reject_label_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.reject_fld_ptr, O_VISIBLE);

    /* Redirectport label */
    rule_fields.redirect_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 14, 7, 45, 0, 0));
    set_field_buffer_wrap(
            rule_fields.redirect_label_fld_ptr, 0, gettext("Redirect port"));
    field_opts_off(rule_fields.redirect_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.redirect_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.redirect_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* Redirectport */
    rule_fields.redirect_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 11, 7, 61, 0, 0));
    if (rule_ptr->opt != NULL &&
            (rule_ptr->opt->redirectport > 0 &&
                    rule_ptr->opt->redirectport <= 65535)) {
        snprintf(redirect_port, sizeof(redirect_port), "%d",
                rule_ptr->opt->redirectport);
        set_field_buffer_wrap(rule_fields.redirect_fld_ptr, 0, redirect_port);
    }
    set_field_back(rule_fields.redirect_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.redirect_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* start disabled */
    field_opts_off(rule_fields.redirect_fld_ptr, O_VISIBLE);
    field_opts_off(rule_fields.redirect_label_fld_ptr, O_VISIBLE);

    /* listenport (portfw) label */
    /* TRANSLATORS: max 11 chars */
    rule_fields.listen_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 12, 7, 45, 0, 0));
    set_field_buffer_wrap(
            rule_fields.listen_label_fld_ptr, 0, gettext("Listen port"));
    field_opts_off(rule_fields.listen_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.listen_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.listen_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* listenport */
    rule_fields.listen_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 14, 7, 58, 0, 0));
    set_field_back(rule_fields.listen_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.listen_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* start disabled and set the field to dynamic */
    field_opts_off(rule_fields.listen_fld_ptr, O_VISIBLE | O_STATIC);
    field_opts_off(rule_fields.listen_label_fld_ptr, O_VISIBLE);

    /* this is needed after declaring the field dynamic */
    if (rule_ptr->opt != NULL && rule_ptr->opt->listenport == 1) {
        char *str = vrmr_list_to_portopts(&rule_ptr->opt->ListenportList, NULL);
        set_field_buffer_wrap(rule_fields.listen_fld_ptr, 0, str);
        free(str);
    }

    /* remoteport (portfw) label */
    /* TRANSLATORS: max 11 chars */
    rule_fields.remote_label_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 12, 9, 45, 0, 0));
    set_field_buffer_wrap(
            rule_fields.remote_label_fld_ptr, 0, gettext("Remote port"));
    field_opts_off(rule_fields.remote_label_fld_ptr, O_ACTIVE);
    set_field_back(rule_fields.remote_label_fld_ptr, vccnf.color_win);
    set_field_fore(rule_fields.remote_label_fld_ptr, vccnf.color_win);
    field_num++;

    /* remoteport - total field size: 64 -> 50 offscreen */
    rule_fields.remote_fld_ptr =
            (fields[field_num] = new_field_wrap(1, 14, 9, 58, 0, 0));
    set_field_back(rule_fields.remote_fld_ptr, vccnf.color_win_rev);
    set_field_fore(rule_fields.remote_fld_ptr, vccnf.color_win_rev | A_BOLD);
    field_num++;

    /* start disabled and set the field to dynamic */
    field_opts_off(rule_fields.remote_fld_ptr, O_VISIBLE | O_STATIC);
    field_opts_off(rule_fields.remote_label_fld_ptr, O_VISIBLE);

    /* this is needed after declaring the field dynamic */
    if (rule_ptr->opt != NULL && rule_ptr->opt->remoteport == 1) {
        char *str = vrmr_list_to_portopts(&rule_ptr->opt->RemoteportList, NULL);
        set_field_buffer_wrap(rule_fields.remote_fld_ptr, 0, str);
        free(str);
    }

    /* terminate the fields-array */
    fields[n_fields] = NULL;

    vrmr_fatal_if(n_fields != field_num);
    ctx->fields = fields;
    ctx->n_fields = n_fields;
}

static void edit_rule_normal_apply_field_state(struct edit_rule_ctx *ctx)
{
    struct vrmr_rule *rule_ptr = ctx->rule_ptr;
    char advanced_mode = ctx->advanced_mode;

    vrmr_fatal_if_null(rule_ptr);
        /* hide/disable fields we don't need */
        if (rule_ptr->action != VRMR_AT_REJECT) {
            field_opts_off(rule_fields.reject_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.reject_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action != VRMR_AT_CHAIN) {
            field_opts_off(rule_fields.chain_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.chain_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action != VRMR_AT_REDIRECT) {
            field_opts_off(rule_fields.redirect_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.redirect_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action != VRMR_AT_BOUNCE) {
            field_opts_off(rule_fields.via_int_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.via_int_label_fld_ptr, O_VISIBLE);
        }
        if ((rule_ptr->action != VRMR_AT_SNAT &&
                    rule_ptr->action != VRMR_AT_MASQ &&
                    rule_ptr->action != VRMR_AT_PORTFW &&
                    rule_ptr->action != VRMR_AT_BOUNCE &&
                    rule_ptr->action != VRMR_AT_DNAT) ||
                !advanced_mode) {
            field_opts_off(rule_fields.random_brackets_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.random_label_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.random_fld_ptr, O_VISIBLE);
        }
        if (!advanced_mode) {
            field_opts_off(rule_fields.burst_fld_ptr, O_VISIBLE | O_STATIC);
            field_opts_off(rule_fields.burst_label_fld_ptr, O_VISIBLE);

            field_opts_off(
                    rule_fields.limit_unit_fld_ptr, O_VISIBLE | O_STATIC);
            field_opts_off(rule_fields.limit_unit_label_fld_ptr, O_VISIBLE);

            field_opts_off(rule_fields.limit_fld_ptr, O_VISIBLE | O_STATIC);
            field_opts_off(rule_fields.limit_label_fld_ptr, O_VISIBLE);
        }
        if ((rule_ptr->action != VRMR_AT_PORTFW &&
                    rule_ptr->action != VRMR_AT_DNAT) ||
                !advanced_mode) {
            field_opts_off(rule_fields.listen_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.listen_label_fld_ptr, O_VISIBLE);

            field_opts_off(rule_fields.remote_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.remote_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action == VRMR_AT_LOG) {
            field_opts_off(rule_fields.log_fld_ptr, O_ACTIVE);
        }
        if (((rule_ptr->action != VRMR_AT_NFQUEUE)) || !advanced_mode) {
            field_opts_off(rule_fields.nfqueuenum_label_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.nfqueuenum_fld_ptr, O_VISIBLE);
        }
        if (((rule_ptr->action != VRMR_AT_NFLOG)) || !advanced_mode) {
            field_opts_off(rule_fields.nflognum_label_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.nflognum_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action != VRMR_AT_LOG || !advanced_mode) {
            field_opts_off(rule_fields.loglimit_label_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.loglimit_fld_ptr, O_VISIBLE);
        }
        if (!advanced_mode || rule_ptr->action == VRMR_AT_SNAT ||
                rule_ptr->action == VRMR_AT_DNAT ||
                rule_ptr->action == VRMR_AT_MASQ) {
            field_opts_off(rule_fields.nfmark_label_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.nfmark_fld_ptr, O_VISIBLE);
        }
        if (!advanced_mode ||
                strncmp(field_buffer(rule_fields.fromzone_fld_ptr, 0),
                        "firewall", 8) == 0) {
            field_opts_off(rule_fields.in_int_label_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.in_int_fld_ptr, O_VISIBLE);
        }
        if (!advanced_mode ||
                strncmp(field_buffer(rule_fields.tozone_fld_ptr, 0), "firewall",
                        8) == 0) {
            field_opts_off(rule_fields.out_int_label_fld_ptr, O_VISIBLE);
            field_opts_off(rule_fields.out_int_fld_ptr, O_VISIBLE);
        }

        /* show/enable fields we need */
        if (rule_ptr->action == VRMR_AT_REJECT) {
            field_opts_on(rule_fields.reject_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.reject_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action == VRMR_AT_CHAIN) {
            field_opts_on(rule_fields.chain_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.chain_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action == VRMR_AT_BOUNCE) {
            field_opts_on(rule_fields.via_int_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.via_int_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action == VRMR_AT_REDIRECT) {
            field_opts_on(rule_fields.redirect_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.redirect_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action == VRMR_AT_SNAT ||
                rule_ptr->action == VRMR_AT_MASQ ||
                rule_ptr->action == VRMR_AT_DNAT ||
                rule_ptr->action == VRMR_AT_PORTFW ||
                rule_ptr->action == VRMR_AT_BOUNCE) {
            if (advanced_mode) {
                field_opts_on(rule_fields.random_brackets_fld_ptr, O_VISIBLE);
                field_opts_on(rule_fields.random_label_fld_ptr, O_VISIBLE);
                field_opts_on(rule_fields.random_fld_ptr, O_VISIBLE);
            }
        }
        if ((rule_ptr->action == VRMR_AT_PORTFW ||
                    rule_ptr->action == VRMR_AT_DNAT) &&
                advanced_mode) {
            field_opts_on(rule_fields.listen_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.listen_label_fld_ptr, O_VISIBLE);

            field_opts_on(rule_fields.remote_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.remote_label_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action == VRMR_AT_NFQUEUE && advanced_mode) {
            field_opts_on(rule_fields.nfqueuenum_label_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.nfqueuenum_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action == VRMR_AT_NFLOG && advanced_mode) {
            field_opts_on(rule_fields.nflognum_label_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.nflognum_fld_ptr, O_VISIBLE);
        }

        if (advanced_mode) {
            field_opts_on(rule_fields.burst_fld_ptr, O_VISIBLE | O_STATIC);
            field_opts_on(rule_fields.burst_label_fld_ptr, O_VISIBLE);

            field_opts_on(rule_fields.limit_unit_fld_ptr, O_VISIBLE | O_STATIC);
            field_opts_on(rule_fields.limit_unit_label_fld_ptr, O_VISIBLE);

            field_opts_on(rule_fields.limit_fld_ptr, O_VISIBLE | O_STATIC);
            field_opts_on(rule_fields.limit_label_fld_ptr, O_VISIBLE);
        }

        if (rule_ptr->action != VRMR_AT_LOG) {
            field_opts_on(rule_fields.log_fld_ptr, O_ACTIVE);
        }
        if (rule_ptr->action != VRMR_AT_LOG && advanced_mode) {
            field_opts_on(rule_fields.loglimit_label_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.loglimit_fld_ptr, O_VISIBLE);
        }
        if (rule_ptr->action != VRMR_AT_SNAT &&
                rule_ptr->action != VRMR_AT_DNAT &&
                rule_ptr->action != VRMR_AT_MASQ && advanced_mode) {
            field_opts_on(rule_fields.nfmark_label_fld_ptr, O_VISIBLE);
            field_opts_on(rule_fields.nfmark_fld_ptr, O_VISIBLE);
        }
        if (advanced_mode) {
            if (strncmp(field_buffer(rule_fields.fromzone_fld_ptr, 0),
                        "firewall", 8) != 0) {
                field_opts_on(rule_fields.in_int_label_fld_ptr, O_VISIBLE);
                field_opts_on(rule_fields.in_int_fld_ptr, O_VISIBLE);
            }

            if (strncmp(field_buffer(rule_fields.tozone_fld_ptr, 0), "firewall",
                        8) != 0) {
                field_opts_on(rule_fields.out_int_label_fld_ptr, O_VISIBLE);
                field_opts_on(rule_fields.out_int_fld_ptr, O_VISIBLE);
            }
        }

        /* do some nice coloring of the action field */
        if (rule_ptr->action == VRMR_AT_ACCEPT) {
            set_field_back(
                    rule_fields.action_fld_ptr, vccnf.color_win_green_rev);
            set_field_fore(rule_fields.action_fld_ptr,
                    vccnf.color_win_green_rev | A_BOLD);
        } else if (rule_ptr->action == VRMR_AT_DROP ||
                   rule_ptr->action == VRMR_AT_REJECT) {
            set_field_back(rule_fields.action_fld_ptr, vccnf.color_win_red_rev);
            set_field_fore(rule_fields.action_fld_ptr,
                    vccnf.color_win_red_rev | A_BOLD);
        } else if (rule_ptr->action == VRMR_AT_LOG) {
            set_field_back(
                    rule_fields.action_fld_ptr, vccnf.color_win_rev | A_BOLD);
            set_field_fore(
                    rule_fields.action_fld_ptr, vccnf.color_win_rev | A_BOLD);
        } else {
            set_field_back(rule_fields.action_fld_ptr, vccnf.color_win_rev);
            set_field_fore(
                    rule_fields.action_fld_ptr, vccnf.color_win_rev | A_BOLD);
        }

        /* color firewall zones */
        if (strncasecmp(field_buffer(rule_fields.fromzone_fld_ptr, 0),
                    "firewall", 8) == 0)
            set_field_fore(rule_fields.fromzone_fld_ptr,
                    vccnf.color_win_rev_yellow | A_BOLD);
        else
            set_field_fore(
                    rule_fields.fromzone_fld_ptr, vccnf.color_win_rev | A_BOLD);

        if (strncasecmp(field_buffer(rule_fields.tozone_fld_ptr, 0), "firewall",
                    8) == 0)
            set_field_fore(rule_fields.tozone_fld_ptr,
                    vccnf.color_win_rev_yellow | A_BOLD);
        else
            set_field_fore(
                    rule_fields.tozone_fld_ptr, vccnf.color_win_rev | A_BOLD);
}

static void edit_rule_normal_draw(struct ui_view *view, struct ui_app *app)
{
    struct edit_rule_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    if (ctx->form == NULL || ctx->win == NULL)
        return;
    if (ui_app_top(app) != view && !ctx->redraw_under)
        return;
    ctx->redraw_under = false;
    edit_rule_normal_apply_field_state(ctx);
    draw_top_menu_into(top_win, ctx->topbar.title, ctx->topbar.n,
            (const char **)ctx->key_choices, ctx->topbar.n,
            (const char **)ctx->cmd_choices);

    cur = current_field(ctx->form);
    draw_field_active_mark(
            cur, ctx->prev, ctx->win, ctx->form, vccnf.color_win_mark | A_BOLD);
    ctx->prev = cur;

        /*
            now give some help message in the status win
        */
        if (cur == rule_fields.action_fld_ptr)
            status_print(
                    status_win, gettext("Press SPACE to select an action."));
        else if (cur == rule_fields.service_fld_ptr)
            status_print(
                    status_win, gettext("Press SPACE to select a service."));
        else if (cur == rule_fields.fromzone_fld_ptr ||
                 cur == rule_fields.tozone_fld_ptr)
            status_print(
                    status_win, gettext("Press SPACE to select a host, group "
                                        "or network, or the firewall."));
        else if (cur == rule_fields.logprefix_fld_ptr)
            status_print(status_win,
                    gettext("Enter a text to be included in the log message."));
        else if (cur == rule_fields.reject_fld_ptr)
            status_print(status_win,
                    gettext("Press SPACE to select a reject type."));
        else if (cur == rule_fields.redirect_fld_ptr)
            status_print(
                    status_win, gettext("Enter a portnumber to redirect to."));
        else if (cur == rule_fields.listen_fld_ptr)
            status_print(status_win,
                    gettext("Enter a comma-sepparated list of ports for the "
                            "firewall to listen on."));
        else if (cur == rule_fields.remote_fld_ptr)
            status_print(status_win,
                    gettext("Enter a comma-sepparated list of ports for the "
                            "firewall to forward to."));
        else if (cur == rule_fields.comment_fld_ptr)
            status_print(status_win, gettext("Enter a optional comment."));
        else if (cur == rule_fields.loglimit_fld_ptr)
            status_print(
                    status_win, gettext("Maximum number of loglines per second "
                                        "(to prevent DoS), 0 for no limit."));
        else if (cur == rule_fields.log_fld_ptr)
            status_print(status_win,
                    gettext("Press SPACE to toggle logging of this rule."));
        else if (cur == rule_fields.nfqueuenum_fld_ptr)
            status_print(status_win,
                    gettext("Queue number to use. Possible values: 0-65535."));
        else if (cur == rule_fields.nflognum_fld_ptr)
            status_print(status_win,
                    gettext("NFLog number to use. Possible values: 0-65535."));
        else if (cur == rule_fields.in_int_fld_ptr)
            status_print(
                    status_win, gettext("Press SPACE to select an interface to "
                                        "limit this rule to."));
        else if (cur == rule_fields.out_int_fld_ptr)
            status_print(
                    status_win, gettext("Press SPACE to select an interface to "
                                        "limit this rule to."));
        else if (cur == rule_fields.via_int_fld_ptr)
            status_print(
                    status_win, gettext("Press SPACE to select an interface. "
                                        "Read help for more info."));
        else if (cur == rule_fields.nfmark_fld_ptr)
            status_print(status_win, gettext("Enter a nfmark. Use > 20.000.000 "
                                             "when using the QUEUE action."));
        else if (cur == rule_fields.limit_fld_ptr)
            status_print(status_win,
                    gettext("Average new connections per amount of time (to "
                            "prevent DoS), 0 for no limit."));
        else if (cur == rule_fields.limit_unit_fld_ptr)
            status_print(status_win,
                    gettext("Unit for the limit: sec, min, hour, day."));
        else if (cur == rule_fields.burst_fld_ptr)
            status_print(
                    status_win, gettext("Maximum new connections per second "
                                        "(to prevent DoS), 0 for no limit."));
        else if (cur == rule_fields.random_fld_ptr)
            status_print(status_win, gettext("Randomize the source ports of "
                                             "NAT'd connections."));
}

static int edit_rule_normal_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct edit_rule_ctx *ctx = view->ctx;
    struct vrmr_rule *rule_ptr = ctx->rule_ptr;
    struct vrmr_config *conf = ctx->conf;
    struct vrmr_zones *zones = ctx->zones;
    struct vrmr_interfaces *interfaces = ctx->interfaces;
    struct vrmr_services *services = ctx->services;
    struct vrmr_regex *reg = ctx->reg;
    const char *action_choices[] = {
            "Accept",
            "Drop",
            "Reject",
            "Log",
            "Portfw",
            "Redirect",
            "Snat",
            "Masq",
            "Dnat",
            "NFQueue",
            "NFLog",
            "Chain",
            "Bounce",
    };
    const char *reject_types[] = {"icmp-net-unreachable",
            "icmp-host-unreachable", "icmp-proto-unreachable",
            "icmp-port-unreachable", "icmp-net-prohibited",
            "icmp-host-prohibited", "tcp-reset"};
    char select_choice[VRMR_MAX_HOST_NET_ZONE] = "";
    size_t action_choices_n = 13, reject_types_n = 7;
    char *choice_ptr = NULL;
    size_t zone_choices_n = 0, service_choices_n = 0, n_choices = 0;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_zone *zone_ptr = NULL, *network_ptr = NULL;
    struct vrmr_service *service_ptr = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    int result = 0, not_defined = 0;
    size_t i = 0;
    char zonename[VRMR_MAX_HOST_NET_ZONE] = "";
    struct vrmr_list *interfaces_list = NULL;
    FIELD *cur = NULL;

    (void)app;
    if (ch == KEY_RESIZE)
        return 0;
    if (ctx->form == NULL)
        return 0;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return 0;

    if (cur == rule_fields.logprefix_fld_ptr ||
            cur == rule_fields.redirect_fld_ptr ||
            cur == rule_fields.listen_fld_ptr ||
            cur == rule_fields.loglimit_fld_ptr ||
            cur == rule_fields.remote_fld_ptr ||
            cur == rule_fields.comment_fld_ptr ||
            cur == rule_fields.nfmark_fld_ptr ||
            cur == rule_fields.chain_fld_ptr ||
            cur == rule_fields.limit_fld_ptr ||
            cur == rule_fields.nfqueuenum_fld_ptr ||
            cur == rule_fields.nflognum_fld_ptr ||
            cur == rule_fields.burst_fld_ptr) {
        not_defined = !(nav_field_simpletext(ctx->form, ch));
    } else if (cur == rule_fields.random_fld_ptr ||
               cur == rule_fields.log_fld_ptr) {
        not_defined = !(nav_field_toggleX(ctx->form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined == 1) {
        switch (ch) {
            case KEY_F(6):
            case 'S':
            case 's':
                if (rule_ptr->opt == NULL) {
                    rule_ptr->opt = vrmr_rule_option_malloc();
                    vrmr_fatal_alloc(
                            "vrmr_rule_option_malloc", rule_ptr->opt);
                }
                VrShapeRule(rule_ptr->opt);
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

            case 32: /* space */

                if (cur == rule_fields.action_fld_ptr) {
                    copy_field2buf(select_choice, field_buffer(cur, 0),
                            sizeof(select_choice));

                    char *action_ptr;
                    /* ask the user about the new action */
                    if ((action_ptr = selectbox(gettext("Action"),
                                 gettext("Select action"), action_choices_n,
                                 action_choices, 1, select_choice))) {
                        cur = current_field(ctx->form);
                        if (cur != NULL)
                            set_field_buffer_wrap(cur, 0, action_ptr);
                        rule_ptr->action = vrmr_rules_actiontoi(action_ptr);
                        free(action_ptr);

                        /* if action is LOG, disable the log option. */
                        if (rule_ptr->action == VRMR_AT_LOG) {
                            set_field_buffer_wrap(
                                    rule_fields.log_fld_ptr, 0, " ");
                        }
                    }
                } else if (cur == rule_fields.fromzone_fld_ptr ||
                           cur == rule_fields.tozone_fld_ptr) {
                    for (zone_choices_n = 0, d_node = zones->list.top;
                            d_node; d_node = d_node->next) {
                        vrmr_fatal_if_null(d_node->data);
                        zone_ptr = d_node->data;

                        if (zone_ptr->type != VRMR_TYPE_FIREWALL) {
                            zone_choices_n++;
                        }
                        /* extra one for network(broadcast) */
                        if (zone_ptr->type == VRMR_TYPE_NETWORK) {
                            zone_choices_n++;
                        }
                    }
                    zone_choices_n +=
                            3; /* for firewall, firewall(any) and any */

                    const char **zone_choices = calloc(
                            zone_choices_n + 1, VRMR_MAX_HOST_NET_ZONE);
                    vrmr_fatal_alloc("calloc", zone_choices);

                    for (i = zone_choices_n - 1, d_node = zones->list.bot;
                            d_node; d_node = d_node->prev) {
                        vrmr_fatal_if_null(d_node->data);
                        zone_ptr = d_node->data;

                        if (zone_ptr->type == VRMR_TYPE_FIREWALL)
                            continue;

                        /* extra one for network(broadcast) */
                        if (zone_ptr->type == VRMR_TYPE_NETWORK) {
                            snprintf(zone_ptr->broadcast_name,
                                    sizeof(zone_ptr->broadcast_name),
                                    "%s.%s(broadcast)",
                                    zone_ptr->network_name,
                                    zone_ptr->zone_name);
                            zone_choices[i] = zone_ptr->broadcast_name;
                            i--;
                        }
                        zone_choices[i] = zone_ptr->name;
                        i--;
                    }
                    zone_choices[0] = "firewall";
                    zone_choices[1] = "firewall(any)";
                    zone_choices[2] = "any";
                    zone_choices[zone_choices_n] = NULL;

                    copy_field2buf(select_choice, field_buffer(cur, 0),
                            sizeof(select_choice));

                    /* get the zone */
                    if ((choice_ptr = selectbox(gettext("Select"),
                                 gettext("Select a host, group or network"),
                                 zone_choices_n, zone_choices, 2,
                                 select_choice))) {
                        cur = current_field(ctx->form);
                        if (cur != NULL)
                            set_field_buffer_wrap(cur, 0, choice_ptr);
                        free(choice_ptr);
                        choice_ptr = NULL;
                    }

                    free(zone_choices);
                    zone_choices = NULL;
                } else if (cur == rule_fields.service_fld_ptr) {
                    service_choices_n = services->list.len + 1;

                    const char **service_choices =
                            calloc(service_choices_n + 1, sizeof(char *));
                    vrmr_fatal_alloc("calloc", service_choices);

                    for (i = 1, d_node = services->list.top;
                            d_node && i < service_choices_n;
                            d_node = d_node->next, i++) {
                        vrmr_fatal_if_null(d_node->data);
                        service_ptr = d_node->data;
                        service_choices[i] = service_ptr->name;
                    }
                    service_choices[0] = "any";
                    service_choices[i] = NULL;

                    copy_field2buf(select_choice, field_buffer(cur, 0),
                            sizeof(select_choice));

                    /* get the service */
                    if ((choice_ptr = selectbox(gettext("Select"),
                                 gettext("Select a service"),
                                 service_choices_n, service_choices, 3,
                                 select_choice))) {
                        cur = current_field(ctx->form);
                        if (cur != NULL)
                            set_field_buffer_wrap(cur, 0, choice_ptr);
                        free(choice_ptr);
                        choice_ptr = NULL;
                    }

                    free(service_choices);
                    service_choices = NULL;
                } else if (cur == rule_fields.reject_fld_ptr) {
                    copy_field2buf(select_choice, field_buffer(cur, 0),
                            sizeof(select_choice));

                    char *reject_ptr;
                    if ((reject_ptr = selectbox(gettext("Reject type"),
                                 gettext("Select reject type"),
                                 reject_types_n, reject_types, 1,
                                 select_choice))) {
                        cur = current_field(ctx->form);
                        if (cur != NULL)
                            set_field_buffer_wrap(cur, 0, reject_ptr);
                        free(reject_ptr);
                    }
                } else if (cur == rule_fields.in_int_fld_ptr) {
                    if (field_buffer(rule_fields.fromzone_fld_ptr, 0)[0] ==
                                    '\0' ||
                            field_buffer(rule_fields.fromzone_fld_ptr,
                                    0)[0] == ' ') {
                        vrmr_warning(
                                VR_WARN, gettext("no from zone, please "
                                                 "select one first."));
                    } else {
                        /* set to NULL so we can be sure that it is set
                         * properly later */
                        interfaces_list = NULL;

                        /* any just use all interfaces */
                        if (strncasecmp(
                                    field_buffer(
                                            rule_fields.fromzone_fld_ptr,
                                            0),
                                    "any", 3) == 0) {
                            interfaces_list = &interfaces->list;
                        } else {
                            /* copy the from field to the zonename buffer */
                            copy_field2buf(zonename,
                                    field_buffer(
                                            rule_fields.fromzone_fld_ptr,
                                            0),
                                    sizeof(zonename));

                            /* get the zone */
                            if (!(zone_ptr = vrmr_search_zonedata(
                                          zones, zonename))) {
                                vrmr_error(-1, VR_INTERR,
                                        "zone '%s' not found", zonename);
                            } else {
                                if (zone_ptr->type == VRMR_TYPE_ZONE) {
                                    vrmr_warning(VR_WARN,
                                            gettext("\"zone\" not yet "
                                                    "supported."));
                                } else {
                                    /* the interfaces are attached to the
                                     * network, so get the network */
                                    if (zone_ptr->type ==
                                            VRMR_TYPE_NETWORK) {
                                        network_ptr = zone_ptr;
                                    } else if (zone_ptr->type ==
                                                       VRMR_TYPE_HOST ||
                                               zone_ptr->type ==
                                                       VRMR_TYPE_GROUP) {
                                        network_ptr =
                                                zone_ptr->network_parent;
                                    } else {
                                        vrmr_fatal("wrong zone type '%d'",
                                                zone_ptr->type);
                                    }

                                    interfaces_list =
                                            &network_ptr->InterfaceList;
                                }
                            }
                        }

                        if (interfaces_list != NULL) {
                            /* check if there are interfaces defined to
                             * choose from */
                            n_choices = interfaces_list->len + 1;

                            /* get some mem */
                            const char **choices = calloc(
                                    n_choices + 1, VRMR_MAX_INTERFACE);
                            vrmr_fatal_alloc("calloc", choices);

                            /* load the interfaces */
                            for (i = n_choices - 1,
                                d_node = interfaces_list->bot;
                                    d_node; d_node = d_node->prev) {
                                vrmr_fatal_if_null(d_node->data);
                                iface_ptr = d_node->data;
                                choices[i] = iface_ptr->name;
                                i--;
                            }
                            choices[i] = gettext("Any");

                            copy_field2buf(select_choice,
                                    field_buffer(cur, 0),
                                    sizeof(select_choice));

                            /* ask the user to select an interface */
                            if (!(choice_ptr = selectbox(
                                          gettext("Set interface filter"),
                                          gettext("Select an interface "
                                                  "('Any' to disable "
                                                  "filter)"),
                                          n_choices, choices, 1,
                                          select_choice))) {
                                /* no choice */
                            } else {
                                /* any means empty the field */
                                if (strcmp(choice_ptr, gettext("Any")) == 0)
                                    set_field_buffer_wrap(
                                            rule_fields.in_int_fld_ptr, 0,
                                            "");
                                else
                                    set_field_buffer_wrap(
                                            rule_fields.in_int_fld_ptr, 0,
                                            choice_ptr);

                                free(choice_ptr);
                            }

                            /* cleanup */
                            free(choices);
                        }
                    }
                } else if (cur == rule_fields.out_int_fld_ptr) {
                    if (field_buffer(rule_fields.tozone_fld_ptr, 0)[0] ==
                                    '\0' ||
                            field_buffer(rule_fields.tozone_fld_ptr,
                                    0)[0] == ' ') {
                        vrmr_warning(
                                VR_WARN, gettext("no 'to' zone, please "
                                                 "select one first."));
                    } else {
                        /* set to NULL so we can be sure that it is set
                         * properly later */
                        interfaces_list = NULL;

                        /* any just use all interfaces */
                        if (strncasecmp(
                                    field_buffer(
                                            rule_fields.tozone_fld_ptr, 0),
                                    "any", 3) == 0) {
                            interfaces_list = &interfaces->list;
                        } else {
                            /* copy the from field to the zonename buffer */
                            copy_field2buf(zonename,
                                    field_buffer(
                                            rule_fields.tozone_fld_ptr, 0),
                                    sizeof(zonename));
                            /* get the zone */
                            if (!(zone_ptr = vrmr_search_zonedata(
                                          zones, zonename))) {
                                vrmr_error(-1, VR_INTERR,
                                        "zone '%s' not found", zonename);
                            } else {
                                if (zone_ptr->type == VRMR_TYPE_ZONE) {
                                    vrmr_warning(VR_WARN,
                                            gettext("\"zone\" not yet "
                                                    "supported."));
                                } else {
                                    /* the interfaces are attached to the
                                     * network, so get the network */
                                    if (zone_ptr->type ==
                                            VRMR_TYPE_NETWORK) {
                                        network_ptr = zone_ptr;
                                    } else if (zone_ptr->type ==
                                                       VRMR_TYPE_HOST ||
                                               zone_ptr->type ==
                                                       VRMR_TYPE_GROUP) {
                                        network_ptr =
                                                zone_ptr->network_parent;
                                    } else {
                                        vrmr_fatal("wrong zone type '%d'",
                                                zone_ptr->type);
                                    }

                                    interfaces_list =
                                            &network_ptr->InterfaceList;
                                }
                            }
                        }

                        if (interfaces_list != NULL) {
                            /* check if there are interfaces defined to
                             * choose from */
                            n_choices = interfaces_list->len + 1;

                            /* get some mem */
                            const char **choices = calloc(
                                    n_choices + 1, VRMR_MAX_INTERFACE);
                            vrmr_fatal_alloc("calloc", choices);

                            /* load the interfaces */
                            for (i = n_choices - 1,
                                d_node = interfaces_list->bot;
                                    d_node; d_node = d_node->prev) {
                                vrmr_fatal_if_null(d_node->data);
                                iface_ptr = d_node->data;
                                choices[i] = iface_ptr->name;
                                i--;
                            }
                            choices[i] = gettext("Any");

                            copy_field2buf(select_choice,
                                    field_buffer(cur, 0),
                                    sizeof(select_choice));

                            /* ask the user to select an interface */
                            if (!(choice_ptr = selectbox(
                                          gettext("Set interface filter"),
                                          gettext("Select an interface "
                                                  "('Any' to disable "
                                                  "filter)"),
                                          n_choices, choices, 1,
                                          select_choice))) {
                                /* no choice */
                            } else {
                                /* any means empty the field */
                                if (strcmp(choice_ptr, gettext("Any")) == 0)
                                    set_field_buffer_wrap(
                                            rule_fields.out_int_fld_ptr, 0,
                                            "");
                                else
                                    set_field_buffer_wrap(
                                            rule_fields.out_int_fld_ptr, 0,
                                            choice_ptr);

                                free(choice_ptr);
                            }

                            /* cleanup */
                            free(choices);
                        }
                    }
                } else if (cur == rule_fields.via_int_fld_ptr) {
                    interfaces_list = &interfaces->list;

                    if (interfaces_list != NULL) {
                        /* always offer "Any" so an empty interface list
                         * cannot reach selectbox() with zero choices */
                        n_choices = interfaces_list->len + 1;

                        /* get some mem */
                        const char **choices =
                                calloc(n_choices + 1, VRMR_MAX_INTERFACE);
                        vrmr_fatal_alloc("calloc", choices);

                        /* load the interfaces */
                        choices[0] = gettext("Any");
                        for (i = 1, d_node = interfaces_list->top; d_node;
                                d_node = d_node->next, i++) {
                            vrmr_fatal_if_null(d_node->data);
                            iface_ptr = d_node->data;
                            choices[i] = iface_ptr->name;
                        }
                        choices[i] = NULL;

                        copy_field2buf(select_choice, field_buffer(cur, 0),
                                sizeof(select_choice));

                        /* ask the user to select an interface */
                        if (!(choice_ptr = selectbox(
                                      gettext("Set Via interface"),
                                      gettext("Select an interface "
                                              "('Any' to disable)"),
                                      n_choices, choices, 1,
                                      select_choice))) {
                            /* no choice */
                        } else {
                            if (strcmp(choice_ptr, gettext("Any")) == 0)
                                set_field_buffer_wrap(
                                        rule_fields.via_int_fld_ptr, 0, "");
                            else
                                set_field_buffer_wrap(
                                        rule_fields.via_int_fld_ptr, 0,
                                        choice_ptr);
                            free(choice_ptr);
                        }

                        /* cleanup */
                        free(choices);
                    }
                } else if (cur == rule_fields.limit_unit_fld_ptr) {
                    const char *limit_unit_choices[] = {
                            "Sec",
                            "Min",
                            "Hour",
                            "Day",
                    };
                    char *limit_unit_ptr = NULL;
                    size_t limit_unit_choices_n = 4;

                    copy_field2buf(select_choice, field_buffer(cur, 0),
                            sizeof(select_choice));

                    /* ask the user about the new action */
                    if ((limit_unit_ptr = selectbox(gettext("Unit"),
                                 gettext("Select time unit"),
                                 limit_unit_choices_n, limit_unit_choices,
                                 1, /* 1 column */
                                 select_choice))) {
                        cur = current_field(ctx->form);
                        if (cur != NULL)
                            set_field_buffer_wrap(cur, 0, limit_unit_ptr);
                        free(limit_unit_ptr);
                    }
                } else {
                    form_driver_wrap(ctx->form, ch);
                }
                break;

            case 27:
            case 'q':
            case 'Q':
            case KEY_F(10):

                result = edit_rule_fields_to_rule(
                        ctx->fields, ctx->n_fields, rule_ptr, reg);
                if (result == 1) {
                    if (edit_rule_simple_check(rule_ptr) == 0 ||
                            edit_rule_check_action_opts(rule_ptr) == 0) {
                        if (!(confirm(gettext("Not all required fields are "
                                              "filled in"),
                                    gettext("Do you want to look at the "
                                            "rule again? (no will delete "
                                            "the rule)"),
                                    vccnf.color_win_note,
                                    vccnf.color_win_note_rev | A_BOLD,
                                    1))) {
                            ctx->retval = -1;
                            view->done = true;
                        }
                    } else {
                        struct vrmr_rule_cache tmp_ruledata;
                        memset(&tmp_ruledata, 0, sizeof(tmp_ruledata));

                        /* check */
                        if (vrmr_rules_analyze_rule(rule_ptr, &tmp_ruledata,
                                    services, zones, interfaces,
                                    conf) < 0) {
                            /* ask the user if he/she want to look at the
                             * rule again */
                            if (!(confirm(gettext("An error was detected "
                                                  "in the rule"),
                                        gettext("Do you want to look at it "
                                                "again? (no will delete "
                                                "the rule)"),
                                        vccnf.color_win_note,
                                        vccnf.color_win_note_rev | A_BOLD,
                                        1))) {
                                ctx->retval = -1;
                                view->done = true;
                            } else {
                                /* we're not quiting yet! */
                                view->done = false;
                                ctx->retval = 0;
                            }
                        } else {
                            view->done = true;
                            ctx->retval = 1;
                        }
                        if (tmp_ruledata.description) {
                            free(tmp_ruledata.description);
                        }
                    }
                } else if (result == 0) {
                    /* no change */
                    view->done = true;
                } else {
                    /* error */
                    ctx->retval = -1;
                }

                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':

                print_help(":[VUURMUUR:RULES:EDIT]:");
                break;

            /* enable advanced mode */
            case KEY_F(5):
            case 'a':
            case 'A':

                if (!ctx->advanced_mode)
                    ctx->advanced_mode = 1;
                else
                    ctx->advanced_mode = 0;
                break;
        }
    }
    return 0;
}

static void edit_rule_normal_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct edit_rule_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, max_height = 0;
    int height = 20, width = 78, startx = 1, starty = 2;
    char window_title[32] = "";

    (void)app;
    (void)area;
    max_height = getmaxy(stdscr);
    if (max_height > 24)
        starty = 4;

    if (ctx->win != NULL && ctx->height == height && ctx->width == width &&
            ctx->startx == startx && ctx->starty == starty) {
        (void)top_panel(ctx->panel);
        return;
    }

    if (ctx->form != NULL)
        edit_rule_normal_capture(ctx);
    edit_rule_normal_cleanup(ctx);
    ctx->height = height;
    ctx->width = width;
    ctx->startx = startx;
    ctx->starty = starty;

    edit_rule_normal_build_fields(ctx);

    snprintf(window_title, sizeof(window_title), gettext("Edit Rule: %d"),
            ctx->rule_ptr->number);
    ctx->win = create_newwin(
            height, width, starty, startx, window_title, vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    (void)keypad(ctx->win, TRUE);
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    (void)scale_form(ctx->form, &rows, &cols);
    (void)set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->sub);
    (void)set_form_sub(ctx->form, ctx->sub);
    (void)post_form(ctx->form);

    if (ctx->have_state)
        edit_rule_normal_restore(ctx);
    (void)top_panel(ctx->panel);
    ctx->redraw_under = true;
}

static void edit_rule_normal_cursor(struct ui_view *view, struct ui_app *app)
{
    struct edit_rule_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        (void)pos_form_cursor(ctx->form);
}

static WINDOW *edit_rule_normal_focus(struct ui_view *view)
{
    struct edit_rule_ctx *ctx = view->ctx;

    return ctx->win;
}

static void edit_rule_normal_destroy(struct ui_view *view)
{
    struct edit_rule_ctx *ctx = view->ctx;

    if (ctx == NULL)
        return;
    edit_rule_normal_cleanup(ctx);
    for (size_t i = 0; i < EDIT_RULE_N_FIELDS; i++) {
        free(ctx->values[i]);
        ctx->values[i] = NULL;
    }
}

static const struct ui_topbar *edit_rule_normal_topbar(struct ui_view *view)
{
    struct edit_rule_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops edit_rule_normal_ops = {
    .name = "edit-rule",
    .layout = edit_rule_normal_layout,
    .draw = edit_rule_normal_draw,
    .key = edit_rule_normal_key,
    .topbar = edit_rule_normal_topbar,
    .cursor = edit_rule_normal_cursor,
    .focus_win = edit_rule_normal_focus,
    .destroy = edit_rule_normal_destroy,
};

int edit_rule_normal(struct vrmr_config *conf, struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services,
        struct vrmr_rule *rule_ptr, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct edit_rule_ctx ctx;
    struct ui_view *view = NULL;

    /* safety */
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(rule_ptr);
    if (app == NULL || !app->initialized)
        return -1;

    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.zones = zones;
    ctx.interfaces = interfaces;
    ctx.services = services;
    ctx.rule_ptr = rule_ptr;
    ctx.reg = reg;
    ctx.advanced_mode = vccnf.advanced_mode;
    ctx.retval = 0;

    /* set to keep first */
    rule_ptr->status = VRMR_ST_CHANGED;

    ctx.key_choices[0] = "F12";
    ctx.key_choices[1] = "F5";
    ctx.key_choices[2] = "F6";
    ctx.key_choices[3] = "F10";
    ctx.cmd_choices[0] = gettext("help");
    ctx.cmd_choices[1] = gettext("advanced");
    ctx.cmd_choices[2] = gettext("shaping");
    ctx.cmd_choices[3] = gettext("back");
    ctx.topbar.title = gettext("Edit Rule");
    ctx.topbar.keys = (const char **)ctx.key_choices;
    ctx.topbar.cmds = (const char **)ctx.cmd_choices;
    ctx.topbar.n = 4;

    view = ui_view_new(&edit_rule_normal_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);

    status_print(status_win, gettext("Ready."));
    vrmr_debug(HIGH, "returning retval = %d.", ctx.retval);
    return (ctx.retval);
}
struct {
    FIELD *comment_label_fld_ptr, *comment_fld_ptr;
} sep_rule_fields;

/*  edit_rule_fields_to_rule

    Returncodes:
         1: changes stored
         0: no changes
*/
static int edit_seprule_fields_to_rule(FIELD **fields, size_t n_fields,
        struct vrmr_rule *rule_ptr, struct vrmr_regex *reg)
{
    int z = 0, retval = 0;
    size_t i = 0;

    vrmr_fatal_if_null(fields);
    vrmr_fatal_if_null(rule_ptr);
    vrmr_fatal_if_null(reg);

    /* check for changed fields */
    for (i = 0; i < n_fields; i++) {
        if (field_status(fields[i]) == FALSE)
            continue;

        if (fields[i] != sep_rule_fields.comment_fld_ptr)
            continue;

        int last_char = 0;

        /* first check if the commentfield is valid */
        if (validate_commentfield(field_buffer(fields[i], 0), reg->comment) ==
                0) {
            /* options */
            if (rule_ptr->opt == NULL) {
                rule_ptr->opt = vrmr_rule_option_malloc();
                vrmr_fatal_alloc("vrmr_rule_option_malloc", rule_ptr->opt);
            }

            const char *buf = field_buffer(fields[i], 0);
            vrmr_fatal_if_null(buf);

            for (z = 0; z < (int)sizeof(rule_ptr->opt->comment) - 1 &&
                        buf[z] != '\n' && buf[z] != '\0';
                    z++) /* 12 is max prefix length */
            {
                rule_ptr->opt->comment[z] = buf[z];

                /* make sure that we place the NULL after the last char: no
                 * trailing spaces. */
                if (rule_ptr->opt->comment[z] != ' ')
                    last_char = z + 1;
            }
            rule_ptr->opt->comment[last_char] = '\0';

            if (strcmp(rule_ptr->opt->comment, "") == 0)
                rule_ptr->opt->rule_comment = 0;
            else
                rule_ptr->opt->rule_comment = 1;

            retval = 1;
        }
    }
    return (retval);
}

struct sep_rule_ctx {
    struct vrmr_rule *rule_ptr;
    struct vrmr_regex *reg;
    FIELD **fields;
    FIELD *field;
    FORM *form;
    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    size_t n_fields;
    char *value;
    bool value_status;
    bool have_state;
    bool redraw_under;
    int cur_index;
    int starty, startx;
    int retval;
};

static void sep_rule_cleanup(struct sep_rule_ctx *ctx)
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
        ctx->field = NULL;
        ctx->n_fields = 0;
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

static void sep_rule_capture(struct sep_rule_ctx *ctx)
{
    if (ctx->form == NULL || ctx->field == NULL)
        return;
    (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    free(ctx->value);
    ctx->value = strdup(field_buffer(ctx->field, 0));
    ctx->value_status = field_status(ctx->field) == TRUE;
    FIELD *cur = current_field(ctx->form);
    if (cur != NULL) {
        for (size_t i = 0; i < ctx->n_fields; i++) {
            if (ctx->fields[i] == cur) {
                ctx->cur_index = (int)i;
                break;
            }
        }
    }
    ctx->have_state = true;
}

static void sep_rule_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct sep_rule_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, max_height = 0, max_width = 0;
    int height = 5, width = 71, startx = 0, starty = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;

    if (ctx->win != NULL && ctx->startx == startx && ctx->starty == starty) {
        (void)top_panel(ctx->panel);
        return;
    }
    if (ctx->form != NULL)
        sep_rule_capture(ctx);
    sep_rule_cleanup(ctx);
    ctx->startx = startx;
    ctx->starty = starty;

    memset(&sep_rule_fields, 0, sizeof(sep_rule_fields));
    ctx->n_fields = 1;
    ctx->fields = (FIELD **)calloc(ctx->n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);
    sep_rule_fields.comment_fld_ptr =
            (ctx->fields[0] = new_field_wrap(1, 63, 1, 2, 0, 0));
    vrmr_fatal_if_null(sep_rule_fields.comment_fld_ptr);
    ctx->field = sep_rule_fields.comment_fld_ptr;
    if (ctx->rule_ptr->opt != NULL && ctx->rule_ptr->opt->rule_comment == 1)
        set_field_buffer_wrap(sep_rule_fields.comment_fld_ptr, 0,
                ctx->rule_ptr->opt->comment);
    set_field_back(sep_rule_fields.comment_fld_ptr, vccnf.color_win_rev);
    set_field_fore(sep_rule_fields.comment_fld_ptr,
            vccnf.color_win_rev | A_BOLD);
    field_opts_off(sep_rule_fields.comment_fld_ptr, O_AUTOSKIP);
    set_field_status(sep_rule_fields.comment_fld_ptr, FALSE);
    ctx->fields[1] = NULL;

    ctx->win = create_newwin(height, width, starty, startx,
            gettext("Enter comment (optional)"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    (void)keypad(ctx->win, TRUE);
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    (void)scale_form(ctx->form, &rows, &cols);
    (void)set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->sub);
    (void)set_form_sub(ctx->form, ctx->sub);
    (void)post_form(ctx->form);

    if (ctx->have_state) {
        if (ctx->value != NULL)
            set_field_buffer_wrap(ctx->field, 0, ctx->value);
        set_field_status(ctx->field, ctx->value_status ? TRUE : FALSE);
        if (ctx->cur_index >= 0 && (size_t)ctx->cur_index < ctx->n_fields &&
                ctx->fields[ctx->cur_index] != NULL)
            (void)set_current_field(ctx->form, ctx->fields[ctx->cur_index]);
    }
    (void)top_panel(ctx->panel);
    ctx->redraw_under = true;
}

static void sep_rule_draw(struct ui_view *view, struct ui_app *app)
{
    struct sep_rule_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    if (ctx->form == NULL || ctx->win == NULL)
        return;
    if (ui_app_top(app) != view && !ctx->redraw_under)
        return;
    ctx->redraw_under = false;
    cur = current_field(ctx->form);
    if (cur == sep_rule_fields.comment_fld_ptr)
        status_print(status_win, gettext("Enter an optional comment."));
}

static int sep_rule_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct sep_rule_ctx *ctx = view->ctx;
    int result = 0;

    (void)app;
    if (ch == KEY_RESIZE)
        return 0;
    if (ctx->form == NULL)
        return 0;

    if (ch == 27 || ch == KEY_F(10) || ch == 'q' || ch == 'Q') {
        /* cancel without applying the typed comment */
        ctx->retval = 0;
        view->done = true;
        return 0;
    }
    if (ch == 10 || ch == KEY_ENTER) {
        (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
        result = edit_seprule_fields_to_rule(
                ctx->fields, ctx->n_fields, ctx->rule_ptr, ctx->reg);
        if (result == 1)
            ctx->retval = 1;
        view->done = true;
        return 0;
    }

    int not_defined = !(nav_field_simpletext(ctx->form, ch));
    if (not_defined == 1) {
        switch (ch) {
            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:RULES:EDIT]:");
                break;
        }
    }
    return 0;
}

static void sep_rule_cursor(struct ui_view *view, struct ui_app *app)
{
    struct sep_rule_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        (void)pos_form_cursor(ctx->form);
}

static WINDOW *sep_rule_focus(struct ui_view *view)
{
    struct sep_rule_ctx *ctx = view->ctx;

    return ctx->win;
}

static void sep_rule_destroy(struct ui_view *view)
{
    struct sep_rule_ctx *ctx = view->ctx;

    if (ctx == NULL)
        return;
    sep_rule_cleanup(ctx);
    free(ctx->value);
    ctx->value = NULL;
}

static const struct ui_view_ops sep_rule_ops = {
    .name = "rule-separator",
    .layout = sep_rule_layout,
    .draw = sep_rule_draw,
    .key = sep_rule_key,
    .cursor = sep_rule_cursor,
    .focus_win = sep_rule_focus,
    .destroy = sep_rule_destroy,
};

/*  Returncodes:
         0: ok, no changes
         1: ok, changes
        -1: error
*/
static int edit_rule_separator(
        struct vrmr_rule *rule_ptr, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct sep_rule_ctx ctx;
    struct ui_view *view = NULL;

    /* safety */
    vrmr_fatal_if_null(rule_ptr);
    vrmr_fatal_if_null(reg);
    if (app == NULL || !app->initialized)
        return 0;

    memset(&ctx, 0, sizeof(ctx));
    ctx.rule_ptr = rule_ptr;
    ctx.reg = reg;
    ctx.retval = 0;

    /* set to keep first */
    rule_ptr->status = VRMR_ST_CHANGED;

    /* init the action_type */
    vrmr_fatal_if(rule_ptr->action != VRMR_AT_SEPARATOR);

    view = ui_view_new(&sep_rule_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);

    status_print(status_win, gettext("Ready."));
    return (ctx.retval);
}
