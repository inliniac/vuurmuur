/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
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

#include <sys/ioctl.h>

static struct ui_app *current_app = NULL;

void ui_set_current_app(struct ui_app *app)
{
    current_app = app;
}

struct ui_app *ui_app_current(void)
{
    return current_app;
}

static void ui_present(void)
{
    update_panels();
    doupdate();
}

void ui_busy_create(struct ui_app *app)
{
    if (app == NULL || app->busy != NULL)
        return;
    app->busy = vrmr_gui_win_new(5, 20, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(app->busy);
    mvwprintw(app->busy->w, 2, 4, gettext("Please Wait"));
}

void ui_busy_show(struct ui_app *app)
{
    if (app == NULL || app->busy == NULL || app->busy->p == NULL)
        return;
    (void)show_panel(app->busy->p);
    update_panels();
    doupdate();
}

void ui_busy_hide(struct ui_app *app)
{
    if (app == NULL || app->busy == NULL || app->busy->p == NULL)
        return;
    (void)hide_panel(app->busy->p);
    update_panels();
    doupdate();
}

void ui_busy_destroy(struct ui_app *app)
{
    if (app == NULL || app->busy == NULL)
        return;
    vrmr_gui_win_delete(app->busy);
    app->busy = NULL;
}

int ui_status_print(const char *fmt, ...)
{
    struct ui_app *app = ui_app_current();
    char long_str[256] = "";
    va_list ap;

    vrmr_fatal_if_null(fmt);
    if (app == NULL || !app->initialized || app->shell.status.w == NULL)
        return -1;
    va_start(ap, fmt);
    (void)vsnprintf(long_str, sizeof(long_str), fmt, ap);
    va_end(ap);
    (void)strlcpy(app->shell.status_text, long_str,
            sizeof(app->shell.status_text));
    werase(app->shell.status.w);
    wattron(app->shell.status.w, vccnf.color_bgd | A_BOLD);
    mvwprintw(app->shell.status.w, 0, 0, "%s", long_str);
    wattroff(app->shell.status.w, vccnf.color_bgd | A_BOLD);
    wrefresh(app->shell.status.w);
    return 0;
}

int ui_delwin(WINDOW *win)
{
    int r;

    if (win == NULL)
        return 0;
    r = delwin(win);
    if (r != 0)
        vrmr_debug(NONE, "delwin(%p) failed: %d", (void *)win, r);
    return r;
}

static int shell_create_win(struct vrmr_gui_win *w, int h, int width, int y,
        int x, const char *title, chtype ch, bool boxed)
{
    WINDOW *win = NULL;

    memset(w, 0, sizeof(*w));
    if (boxed) {
        win = create_newwin(h, width, y, x, title, ch);
    } else {
        win = newwin(h, width, y, x);
        if (win != NULL)
            (void)wbkgd(win, ch);
    }
    if (win == NULL)
        return -1;
    w->w = win;
    w->height = h;
    w->width = width;
    w->y = y;
    w->x = x;
    return 0;
}

static void shell_draw_frame(struct ui_shell *sh)
{
    if (sh->status_frame.w == NULL)
        return;
    wattron(sh->status_frame.w, vccnf.color_bgd);
    mvwprintw(sh->status_frame.w, 0, 2, " %s ", gettext("Status"));
    mvwprintw(sh->status_frame.w, 2,
            (int)(sh->status_frame.width - 4 - StrLen(sh->username) - 6),
            " user: %s ", sh->username);
    wattroff(sh->status_frame.w, vccnf.color_bgd);
}

void ui_shell_destroy(struct ui_shell *shell)
{
    if (shell == NULL)
        return;

    /* Delete panels before their windows, matching the shell z-order. */
    struct vrmr_gui_win *wins[] = {&shell->top, &shell->main, &shell->status,
            &shell->mainlog, &shell->status_frame};
    for (size_t i = 0; i < sizeof(wins) / sizeof(wins[0]); i++) {
        if (wins[i]->p != NULL) {
            (void)del_panel(wins[i]->p);
            wins[i]->p = NULL;
        }
    }
    for (size_t i = 0; i < sizeof(wins) / sizeof(wins[0]); i++) {
        if (wins[i]->w != NULL) {
            (void)ui_delwin(wins[i]->w);
            wins[i]->w = NULL;
        }
        wins[i]->height = 0;
        wins[i]->width = 0;
        wins[i]->y = 0;
        wins[i]->x = 0;
    }
    memset(shell, 0, sizeof(*shell));
}

static int shell_rebuild(struct ui_shell *shell)
{
    int maxy = 0, maxx = 0;
    int top_h = 0, main_h = 0, mainlog_h = 0, mainlog_w = 0;
    int status_frame_y = 0, status_y = 0, status_w = 0;

    getmaxyx(stdscr, maxy, maxx);
    if (maxy < 1 || maxx < 1)
        return -1;

    char username[sizeof(shell->username)] = "";
    char status_text[sizeof(shell->status_text)] = "";
    (void)strlcpy(username, shell->username, sizeof(username));
    (void)strlcpy(status_text, shell->status_text, sizeof(status_text));
    ui_shell_destroy(shell);
    (void)strlcpy(shell->username, username, sizeof(shell->username));
    (void)strlcpy(shell->status_text, status_text, sizeof(shell->status_text));
    shell->rows = maxy;
    shell->cols = maxx;

    /* Clamp geometry for tiny/unsupported terminals so startup cannot fail;
     * supported sizes (>=80x24) use the exact historical geometry. */
    top_h = MIN(3, maxy);
    main_h = (maxy >= 6) ? maxy - 6 : 1;
    mainlog_h = (maxy >= 8) ? maxy - 8 : 1;
    mainlog_w = (maxx >= 2) ? maxx - 2 : 1;
    status_frame_y = (maxy >= 3) ? maxy - 3 : 0;
    status_y = (maxy >= 2) ? maxy - 2 : 0;
    status_w = (maxx >= 4) ? maxx - 4 : 1;
    int main_y = (maxy >= 6) ? 3 : 0;
    int mainlog_y = (maxy >= 8) ? 4 : 0;
    int mainlog_x = (maxx >= 2) ? 1 : 0;

    shell->top_r = ui_rect_make(0, 0, top_h, maxx);
    shell->main_r = ui_rect_make(main_y, 0, main_h, maxx);
    shell->mainlog_r = ui_rect_make(mainlog_y, mainlog_x, mainlog_h, mainlog_w);
    shell->status_frame_r = ui_rect_make(status_frame_y, 0,
            MIN(3, maxy - status_frame_y), maxx);
    shell->status_r = ui_rect_make(status_y, (maxx >= 4) ? 2 : 0,
            MIN(1, maxy - status_y), status_w);

    if (shell_create_win(&shell->top, shell->top_r.h, shell->top_r.w,
                shell->top_r.y, shell->top_r.x, NULL, vccnf.color_bgd,
                true) != 0 ||
            shell_create_win(&shell->main, shell->main_r.h, shell->main_r.w,
                    shell->main_r.y, shell->main_r.x, NULL, vccnf.color_bgd,
                    true) != 0 ||
            shell_create_win(&shell->status_frame,
                    shell->status_frame_r.h, shell->status_frame_r.w,
                    shell->status_frame_r.y, shell->status_frame_r.x, NULL,
                    vccnf.color_bgd, true) != 0 ||
            shell_create_win(&shell->status, shell->status_r.h,
                    shell->status_r.w, shell->status_r.y, shell->status_r.x,
                    NULL, vccnf.color_bgd, true) != 0 ||
            shell_create_win(&shell->mainlog, shell->mainlog_r.h,
                    shell->mainlog_r.w, shell->mainlog_r.y,
                    shell->mainlog_r.x, NULL, vccnf.color_bgd, false) != 0) {
        ui_shell_destroy(shell);
        return -1;
    }

    /* Logical panel order: top, main, inner mainlog, status frame, status
     * line on top of the frame's blank interior. */
    shell->top.p = new_panel(shell->top.w);
    shell->main.p = new_panel(shell->main.w);
    shell->mainlog.p = new_panel(shell->mainlog.w);
    shell->status_frame.p = new_panel(shell->status_frame.w);
    shell->status.p = new_panel(shell->status.w);
    /* Shell panels always stay at the bottom of the panel stack so existing
     * and newly created screen/dialog panels remain above them after a
     * resize rebuild. */
    (void)bottom_panel(shell->status.p);
    (void)bottom_panel(shell->status_frame.p);
    (void)bottom_panel(shell->mainlog.p);
    (void)bottom_panel(shell->main.p);
    (void)bottom_panel(shell->top.p);
    if (shell->top.p == NULL || shell->main.p == NULL ||
            shell->status.p == NULL || shell->mainlog.p == NULL ||
            shell->status_frame.p == NULL) {
        ui_shell_destroy(shell);
        return -1;
    }

    shell_draw_frame(shell);
    return 0;
}

int ui_app_init(struct ui_app *app, struct vrmr_ctx *vctx)
{
    if (app == NULL || vctx == NULL)
        return -1;
    memset(app, 0, sizeof(*app));
    app->vctx = vctx;
    (void)strlcpy(app->shell.username, vctx->user_data.realusername,
            sizeof(app->shell.username));
    if (shell_rebuild(&app->shell) != 0)
        return -1;
    app->running = true;
    app->dirty = true;
    app->need_layout = true;
    app->initialized = true;
    app->last_rows = app->shell.rows;
    app->last_cols = app->shell.cols;
    ui_present();
    return 0;
}

void ui_app_destroy(struct ui_app *app)
{
    if (app == NULL)
        return;
    while (app->depth > 0)
        (void)ui_app_pop(app);
    ui_busy_destroy(app);
    if (app->initialized)
        ui_shell_destroy(&app->shell);
    app->initialized = false;
    app->running = false;
}

struct ui_view *ui_view_new(
        const struct ui_view_ops *ops, void *ctx, enum ui_layer layer)
{
    struct ui_view *view = calloc(1, sizeof(*view));

    vrmr_fatal_alloc("calloc", view);
    view->ops = ops;
    view->ctx = ctx;
    view->layer = layer;
    return view;
}

void ui_view_free(struct ui_view *view)
{
    if (view == NULL)
        return;
    if (view->ops != NULL && view->ops->destroy != NULL)
        view->ops->destroy(view);
    free(view);
}

int ui_app_push(struct ui_app *app, struct ui_view *view)
{
    if (app == NULL || view == NULL || app->depth >= UI_MAX_DEPTH)
        return -1;
    app->stack[app->depth++] = view;
    if (view->ops != NULL && view->ops->enter != NULL) {
        if (view->ops->enter(view, app) != 0) {
            app->depth--;
            return -1;
        }
    }
    app->need_layout = true;
    app->dirty = true;
    return 0;
}

int ui_app_pop(struct ui_app *app)
{
    struct ui_view *view = NULL;

    if (app == NULL || app->depth <= 0)
        return -1;
    view = app->stack[--app->depth];
    app->stack[app->depth] = NULL;
    if (view->ops != NULL && view->ops->leave != NULL)
        view->ops->leave(view, app);
    ui_view_free(view);
    app->need_layout = true;
    app->dirty = true;
    return 0;
}

int ui_app_replace(struct ui_app *app, struct ui_view *view)
{
    if (app == NULL || view == NULL || app->depth <= 0)
        return -1;
    (void)ui_app_pop(app);
    return ui_app_push(app, view);
}

void ui_app_quit(struct ui_app *app, int code)
{
    if (app == NULL)
        return;
    app->quit_code = code;
    app->running = false;
}

void ui_app_mark_dirty(struct ui_app *app)
{
    if (app != NULL)
        app->dirty = true;
}

void ui_app_request_layout(struct ui_app *app)
{
    if (app == NULL)
        return;
    app->need_layout = true;
    app->dirty = true;
}

struct ui_view *ui_app_top(struct ui_app *app)
{
    if (app == NULL || app->depth <= 0)
        return NULL;
    return app->stack[app->depth - 1];
}

void ui_shell_set_status(struct ui_app *app, const char *fmt, ...)
{
    va_list ap;

    if (app == NULL || fmt == NULL)
        return;
    va_start(ap, fmt);
    (void)vsnprintf(app->shell.status_text,
            sizeof(app->shell.status_text), fmt, ap);
    va_end(ap);
    app->dirty = true;
}

void ui_shell_clear_status(struct ui_app *app)
{
    if (app == NULL)
        return;
    app->shell.status_text[0] = '\0';
    app->dirty = true;
}

static void shell_draw_status(struct ui_shell *sh)
{
    WINDOW *w = sh->status.w;

    if (w == NULL)
        return;
    werase(w);
    if (sh->status_text[0] != '\0') {
        wattron(w, vccnf.color_bgd | A_BOLD);
        mvwprintw(w, 0, 0, "%s", sh->status_text);
        wattroff(w, vccnf.color_bgd | A_BOLD);
    }
}

static void draw_text_clipped(WINDOW *win, int y, int x, const char *text,
        int max_width, chtype attr)
{
    int rows = 0, cols = 0;
    int maxlen = 0;

    if (win == NULL || text == NULL || max_width <= 0)
        return;
    getmaxyx(win, rows, cols);
    if (y < 0 || y >= rows || x < 0 || x >= cols)
        return;
    maxlen = MIN(max_width, cols - x);
    if (maxlen <= 0)
        return;
    wattron(win, attr);
    (void)mvwaddnstr(win, y, x, text, maxlen);
    wattroff(win, attr);
}

static void draw_too_small_overlay(struct ui_app *app)
{
    int rows = 0, cols = 0;
    const char *line1 = gettext("Terminal too small");
    const char *line2 = gettext("Need at least 80x24");
    int avail_w = 0;
    int y1 = 0, y2 = 0;

    (void)app;
    getmaxyx(stdscr, rows, cols);
    if (rows <= 0 || cols <= 0)
        return;

    (void)werase(stdscr);
    (void)wbkgd(stdscr, vccnf.color_bgd);
    if (rows >= 3 && cols >= 3)
        (void)box(stdscr, 0, 0);

    avail_w = (cols >= 4) ? cols - 2 : cols;
    if (rows >= 5) {
        int start = (rows - 3) / 2;
        y1 = start;
        y2 = start + 2;
    } else {
        y1 = 0;
        y2 = (rows > 1) ? 1 : 0;
    }

    int x1 = (cols >= 4) ? 1 + (avail_w - (int)StrLen(line1)) / 2 : 0;
    if (x1 < 1 && cols >= 4)
        x1 = 1;
    if (x1 < 0)
        x1 = 0;
    int x2 = (cols >= 4) ? 1 + (avail_w - (int)StrLen(line2)) / 2 : 0;
    if (x2 < 1 && cols >= 4)
        x2 = 1;
    if (x2 < 0)
        x2 = 0;

    draw_text_clipped(stdscr, y1, x1, line1, avail_w,
            vccnf.color_bgd_hi | A_BOLD);
    draw_text_clipped(stdscr, y2, x2, line2, avail_w,
            vccnf.color_bgd | A_BOLD);

    clearok(stdscr, TRUE);
    wnoutrefresh(stdscr);
    doupdate();
}

static bool ui_resize_pending(struct ui_app *app)
{
    int rows = 0, cols = 0;
    bool small = false;
    struct winsize ws;

    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 &&
            ws.ws_col > 0) {
        if ((int)ws.ws_row != LINES || (int)ws.ws_col != COLS)
            (void)resizeterm(ws.ws_row, ws.ws_col);
    }
    getmaxyx(stdscr, rows, cols);
    small = rows < UI_MIN_ROWS || cols < UI_MIN_COLS;
    if (small != app->too_small)
        return true;
    if (rows != app->last_rows || cols != app->last_cols)
        return true;
    return false;
}

static void ui_relayout(struct ui_app *app)
{
    int rows = 0, cols = 0;
    struct ui_rect full;
    bool was_too_small = app->too_small;

    getmaxyx(stdscr, rows, cols);
    app->last_rows = rows;
    app->last_cols = cols;
    app->too_small = rows < UI_MIN_ROWS || cols < UI_MIN_COLS;
    if (app->too_small)
        return;

    if (was_too_small || app->shell.rows != rows ||
            app->shell.cols != cols) {
        if (shell_rebuild(&app->shell) != 0)
            return;
        app->shell.rows = rows;
        app->shell.cols = cols;
        clearok(stdscr, TRUE);
    }

    full = ui_rect_make(0, 0, rows, cols);
    for (int i = 0; i < app->depth; i++) {
        struct ui_view *view = app->stack[i];
        view->rect = full;
        if (view->ops != NULL && view->ops->layout != NULL)
            view->ops->layout(view, app, full);
    }
}

static void ui_draw(struct ui_app *app)
{
    struct ui_view *top = NULL;

    if (app->too_small) {
        draw_too_small_overlay(app);
        return;
    }

    for (int i = 0; i < app->depth; i++) {
        struct ui_view *view = app->stack[i];
        if (view->ops != NULL && view->ops->draw != NULL)
            view->ops->draw(view, app);
    }

    top = ui_app_top(app);
    if (top != NULL && top->ops != NULL && top->ops->topbar != NULL) {
        const struct ui_topbar *tb = top->ops->topbar(top);
        if (tb != NULL)
            draw_top_menu_into(app->shell.top.w, tb->title, tb->n, tb->keys,
                    tb->n, tb->cmds);
    }
    shell_draw_status(&app->shell);
    ui_present();

    if (top != NULL && top->ops != NULL && top->ops->cursor != NULL)
        top->ops->cursor(top, app);
}

static int ui_getch(struct ui_app *app)
{
    WINDOW *w = NULL;
    struct ui_view *top = ui_app_top(app);

    if (!app->too_small && top != NULL && top->ops != NULL &&
            top->ops->focus_win != NULL)
        w = top->ops->focus_win(top);
    if (w == NULL)
        w = stdscr;
    wtimeout(w, 100);
    return wgetch(w);
}

/* A resize can arrive just as a key is returned (or be consumed inside a
 * legacy loop).  Reconcile before dispatching the key; push the key back so
 * it is handled after the relayout/overlay has been drawn. */
static bool ui_post_getch_resize(struct ui_app *app, int ch)
{
    if (!ui_resize_pending(app))
        return false;
    ui_app_request_layout(app);
    if (ch >= 0)
        (void)ungetch(ch);
    return true;
}

int ui_app_run(struct ui_app *app)
{
    if (app == NULL)
        return -1;
    app->running = true;
    while (app->running) {
        if (ui_resize_pending(app))
            ui_app_request_layout(app);
        if (app->need_layout) {
            ui_relayout(app);
            app->need_layout = false;
            app->dirty = true;
        }
        if (app->dirty) {
            ui_draw(app);
            app->dirty = false;
        }

        int ch = ui_getch(app);
        if (ch == KEY_RESIZE || ui_post_getch_resize(app, ch)) {
            app->need_layout = true;
            app->dirty = true;
            continue;
        }
        if (app->too_small) {
            /* Keep the view/modal stack and all state alive until the
             * terminal grows back to at least the supported minimum. */
            continue;
        }
        if (ch == ERR) {
            struct ui_view *top = ui_app_top(app);
            if (top != NULL && top->ops != NULL && top->ops->tick != NULL)
                (void)top->ops->tick(top, app);
            continue;
        }
        struct ui_view *top = ui_app_top(app);
        if (top != NULL && top->ops != NULL && top->ops->key != NULL)
            (void)top->ops->key(top, app, ch);
        app->dirty = true;
    }
    return app->quit_code;
}

static void ui_modal_layout_views(struct ui_app *app)
{
    int rows = 0, cols = 0;

    getmaxyx(stdscr, rows, cols);
    struct ui_rect full = ui_rect_make(0, 0, rows, cols);
    for (int i = 0; i < app->depth; i++) {
        struct ui_view *view = app->stack[i];
        if (view->layer < UI_LAYER_MODAL)
            continue;
        view->rect = full;
        if (view->ops != NULL && view->ops->layout != NULL)
            view->ops->layout(view, app, full);
    }
}

static void ui_modal_relayout(struct ui_app *app)
{
    int rows = 0, cols = 0;
    bool was_too_small = app->too_small;

    getmaxyx(stdscr, rows, cols);
    app->last_rows = rows;
    app->last_cols = cols;
    app->too_small = rows < UI_MIN_ROWS || cols < UI_MIN_COLS;
    if (app->too_small)
        return;

    if (was_too_small || app->shell.rows != rows ||
            app->shell.cols != cols) {
        if (shell_rebuild(&app->shell) != 0)
            return;
        app->shell.rows = rows;
        app->shell.cols = cols;
        clearok(stdscr, TRUE);
    }
    ui_modal_layout_views(app);
}

static const struct ui_topbar *ui_modal_effective_topbar(
        struct ui_app *app, struct ui_view *top)
{
    if (top == NULL)
        return NULL;
    if (top->ops != NULL && top->ops->topbar != NULL) {
        const struct ui_topbar *tb = top->ops->topbar(top);
        if (tb != NULL)
            return tb;
    }
    for (int i = app->depth - 2; i >= 0; i--) {
        struct ui_view *view = app->stack[i];
        if (view->ops != NULL && view->ops->topbar != NULL) {
            const struct ui_topbar *tb = view->ops->topbar(view);
            if (tb != NULL)
                return tb;
        }
    }
    return NULL;
}

static void ui_modal_draw(struct ui_app *app)
{
    struct ui_view *top = ui_app_top(app);

    if (app->too_small) {
        draw_too_small_overlay(app);
        return;
    }

    /* Draw modal views only; the parent screen is not redrawn while a modal
     * is open.  The shell topbar/status stay visible. */
    for (int i = 0; i < app->depth; i++) {
        struct ui_view *view = app->stack[i];
        if (view->layer < UI_LAYER_MODAL)
            continue;
        if (view->ops != NULL && view->ops->draw != NULL)
            view->ops->draw(view, app);
    }

    const struct ui_topbar *tb = ui_modal_effective_topbar(app, top);
    if (tb != NULL)
        draw_top_menu_into(app->shell.top.w, tb->title, tb->n, tb->keys,
                tb->n, tb->cmds);
    shell_draw_status(&app->shell);
    ui_present();
    if (top != NULL && top->ops != NULL && top->ops->cursor != NULL)
        top->ops->cursor(top, app);
}

int ui_app_modal_run(struct ui_app *app, struct ui_view *dialog)
{
    if (app == NULL || dialog == NULL)
        return -1;
    if (ui_app_push(app, dialog) != 0)
        return -1;
    dialog->done = false;
    app->need_layout = true;
    app->dirty = true;
    while (app->running && !dialog->done) {
        if (ui_resize_pending(app))
            ui_app_request_layout(app);
        if (app->need_layout) {
            ui_modal_relayout(app);
            app->need_layout = false;
            app->dirty = true;
        }
        if (app->dirty) {
            ui_modal_draw(app);
            app->dirty = false;
        }
        int ch = ui_getch(app);
        if (ch == KEY_RESIZE || ui_post_getch_resize(app, ch)) {
            app->need_layout = true;
            app->dirty = true;
            continue;
        }
        if (app->too_small) {
            /* Ignore input while the overlay is shown; a modal must not
             * quit the whole application from behind the overlay. */
            continue;
        }
        if (ch == ERR) {
            struct ui_view *top = ui_app_top(app);
            if (top != NULL && top->ops != NULL && top->ops->tick != NULL)
                (void)top->ops->tick(top, app);
            continue;
        }
        struct ui_view *top = ui_app_top(app);
        if (top != NULL && top->ops != NULL && top->ops->key != NULL)
            (void)top->ops->key(top, app, ch);
        app->dirty = true;
    }
    int result = dialog->done ? dialog->result : -1;
    if (ui_app_top(app) == dialog)
        (void)ui_app_pop(app);
    if (app->running) {
        ui_present();
    }
    return result;
}
