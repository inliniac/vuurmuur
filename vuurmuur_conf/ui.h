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

#ifndef __VRMR_UI_H__
#define __VRMR_UI_H__

#include "ui_rect.h"

#define UI_MIN_ROWS 24
#define UI_MIN_COLS 80
#define UI_MAX_DEPTH 16

enum ui_layer {
    UI_LAYER_BASE = 0,
    UI_LAYER_CONTENT,
    UI_LAYER_MODAL,
    UI_LAYER_OVERLAY
};

struct ui_app;
struct ui_view;

struct ui_topbar {
    const char *title;
    const char **keys;
    const char **cmds;
    int n;
};

struct ui_view_ops {
    const char *name;
    int (*enter)(struct ui_view *v, struct ui_app *app);
    void (*leave)(struct ui_view *v, struct ui_app *app);
    void (*layout)(struct ui_view *v, struct ui_app *app, struct ui_rect area);
    void (*draw)(struct ui_view *v, struct ui_app *app);
    int (*key)(struct ui_view *v, struct ui_app *app, int ch);
    int (*tick)(struct ui_view *v, struct ui_app *app);
    const struct ui_topbar *(*topbar)(struct ui_view *v);
    WINDOW *(*focus_win)(struct ui_view *v);
    void (*cursor)(struct ui_view *v, struct ui_app *app);
    void (*destroy)(struct ui_view *v);
};

struct ui_view {
    const struct ui_view_ops *ops;
    void *ctx;
    struct ui_rect rect;
    enum ui_layer layer;
    int result;
    bool done;
};

struct ui_shell {
    struct ui_rect top_r;
    struct ui_rect main_r;
    struct ui_rect mainlog_r;
    struct ui_rect status_frame_r;
    struct ui_rect status_r;
    struct vrmr_gui_win top;
    struct vrmr_gui_win main;
    struct vrmr_gui_win mainlog;
    struct vrmr_gui_win status_frame;
    struct vrmr_gui_win status;
    char username[64];
    int rows;
    int cols;
    char status_text[256];
};

struct ui_app {
    struct vrmr_ctx *vctx;
    struct ui_shell shell;
    struct ui_view *stack[UI_MAX_DEPTH];
    struct vrmr_gui_win *busy;
    int depth;
    bool running;
    bool dirty;
    bool need_layout;
    bool too_small;
    bool initialized;
    int quit_code;
    int last_rows;
    int last_cols;
};

int ui_app_init(struct ui_app *app, struct vrmr_ctx *vctx);
void ui_app_destroy(struct ui_app *app);
int ui_app_run(struct ui_app *app);
int ui_app_push(struct ui_app *app, struct ui_view *view);
int ui_app_pop(struct ui_app *app);
int ui_app_replace(struct ui_app *app, struct ui_view *view);
void ui_app_quit(struct ui_app *app, int code);
void ui_app_mark_dirty(struct ui_app *app);
void ui_app_request_layout(struct ui_app *app);
struct ui_view *ui_app_top(struct ui_app *app);
int ui_app_modal_run(struct ui_app *app, struct ui_view *dialog);

struct ui_view *ui_view_new(
        const struct ui_view_ops *ops, void *ctx, enum ui_layer layer);
void ui_view_free(struct ui_view *view);

void ui_shell_set_status(struct ui_app *app, const char *fmt, ...)
        ATTR_FMT_PRINTF(2, 3);
void ui_shell_clear_status(struct ui_app *app);
int ui_status_print(const char *fmt, ...) ATTR_FMT_PRINTF(1, 2);

void ui_shell_destroy(struct ui_shell *shell);
int ui_delwin(WINDOW *win);

void ui_busy_create(struct ui_app *app);
void ui_busy_show(struct ui_app *app);
void ui_busy_hide(struct ui_app *app);
void ui_busy_destroy(struct ui_app *app);

void ui_set_current_app(struct ui_app *app);
struct ui_app *ui_app_current(void);

#endif /* __VRMR_UI_H__ */
