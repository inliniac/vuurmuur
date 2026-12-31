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

#define IFACE_LIST_WIDTH (VRMR_MAX_INTERFACE + 44)
#define IFACE_LIST_COMPACT_WIDTH 45

struct iface_list_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_interfaces *interfaces;
    struct vrmr_zones *zones;
    struct vrmr_rules *rules;
    struct vrmr_regex *reg;

    WINDOW *win;
    PANEL *panel;
    MENU *menu;
    ITEM **items;
    WINDOW *sub;

    unsigned int list_items;

    /* for the (more) indicators */
    ITEM *top, *bot;
    PANEL *panel_top;
    PANEL *panel_bot;
    WINDOW *win_top;
    WINDOW *win_bot;

    int i_yle;
    int i_xre;

    struct vrmr_list desc_list;
    bool desc_ready;
    int selected;
    int top_row;
    bool need_reload;
    bool failed;
    struct topology_sidebar topology;

    struct ui_topbar topbar;
    const char *key_choices[7];
    const char *cmd_choices[7];
};

struct edit_iface_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_interface *iface_ptr;
    int xre;
    char comment[512];
    bool comment_loaded;

    WINDOW *win;
    WINDOW *sub;
    PANEL *panel;
    FORM *form;
    FIELD **fields;
    size_t n_fields;

    FIELD *activefld, *activelabelfld,
            *ipaddressfld, *ipaddresslabelfld,
            *ip6addressfld, *ip6addresslabelfld,
            *dynamicfld, *dynamiclabelfld, *dynamicbracketsfld,
            *devicefld, *devicelabelfld,
            *devicevirtualfld, *devicevirtuallabelfld,
            *devicevirtualbracketsfld,
            *interfaceupfld, *interfaceuplabelfld,
            *commentfld, *commentlabelfld;

    FIELD *labelfld,
            *srcrtpktsfld, *srcrtpktslabelfld, *srcrtpktsbracketsfld,
            *icmpredirectfld, *icmpredirectlabelfld,
            *icmpredirectbracketsfld,
            *sendredirectfld, *sendredirectlabelfld,
            *sendredirectbracketsfld,
            *rpfilterfld, *rpfilterlabelfld, *rpfilterbracketsfld,
            *logmartiansfld, *logmartianslabelfld,
            *logmartiansbracketsfld;

    bool advanced_mode;
    int prev_index;
    int retval;

    struct ui_topbar topbar;
    const char *key_choices[5];
    const char *cmd_choices[5];
};

struct edit_field_state {
    bool valid;
    int n;
    char **buffers;
    int *opts;
    bool *status;
    int cur_idx;
};

static void gui_win_destroy_ui(struct vrmr_gui_win *win)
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

static void gui_form_destroy_ui(struct vrmr_gui_form *form)
{
    if (form == NULL)
        return;
    if (form->f != NULL) {
        (void)unpost_form(form->f);
        (void)free_form(form->f);
        form->f = NULL;
    }
    if (form->dw != NULL) {
        (void)ui_delwin(form->dw);
        form->dw = NULL;
    }
    if (form->fields != NULL) {
        for (unsigned int i = 0; i < form->nfields; i++) {
            if (form->fields[i] != NULL)
                (void)free_field(form->fields[i]);
        }
        free(form->fields);
        form->fields = NULL;
    }
    vrmr_list_cleanup(&form->list);
    free(form);
}

static void gui_menu_destroy_ui(struct vrmr_gui_menu *menu)
{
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
        for (unsigned int i = 0; i < menu->nitems; i++) {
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

static int vr_form_field_index(struct vrmr_gui_form *form, FIELD *fld)
{
    if (form == NULL || fld == NULL || form->fields == NULL)
        return (-1);
    for (unsigned int i = 0; i < form->nfields; i++) {
        if (form->fields[i] == fld)
            return ((int)i);
    }
    return (-1);
}

static char **vr_form_capture_buffers(struct vrmr_gui_form *form, int *out_n,
        int *out_cur)
{
    char **saved = NULL;

    *out_n = (int)form->nfields;
    *out_cur = vr_form_field_index(form, current_field(form->f));
    saved = calloc(form->nfields, sizeof(char *));
    vrmr_fatal_alloc("calloc", saved);
    for (unsigned int i = 0; i < form->nfields; i++) {
        const char *buf = field_buffer(form->fields[i], 0);
        if (buf != NULL) {
            saved[i] = strdup(buf);
            vrmr_fatal_alloc("strdup", saved[i]);
        }
    }
    return saved;
}

static void vr_form_free_buffers(char **saved, int n)
{
    if (saved == NULL)
        return;
    for (int i = 0; i < n; i++)
        free(saved[i]);
    free(saved);
}

static void vr_form_restore_buffers(struct vrmr_gui_form *form, char **saved,
        int n, int cur)
{
    if (saved != NULL) {
        for (int i = 0; i < n && (unsigned int)i < form->nfields; i++) {
            const char *cur_buf = field_buffer(form->fields[i], 0);
            if (saved[i] == NULL || cur_buf == NULL)
                continue;
            if (strcmp(cur_buf, saved[i]) != 0)
                set_field_buffer_wrap(form->fields[i], 0, saved[i]);
        }
    }
    if (cur >= 0 && (unsigned int)cur < form->nfields)
        (void)set_current_field(form->f, form->fields[cur]);
    form->cur = NULL;
    form->prev = NULL;
}


struct tcpmss_iface_cnf {
    struct vrmr_interface *iface_ptr;
    char enabled;
    struct vrmr_ctx *vctx;
};

static void tcpmss_iface_setup(
        struct tcpmss_iface_cnf *c, struct vrmr_interface *iface_ptr)
{
    vrmr_fatal_if_null(c);
    vrmr_fatal_if_null(iface_ptr);

    c->iface_ptr = iface_ptr;
    c->enabled = iface_ptr->tcpmss_clamp;
}

static int tcpmss_iface_save(void *ctx, char *name, char *value)
{
    struct tcpmss_iface_cnf *c = (struct tcpmss_iface_cnf *)ctx;
    int result = 0;

    if (strcmp(name, "S") == 0) {
        char enabled = 0;
        if (strcmp(value, "X") == 0) {
            enabled = 1;
        }

        if (c->enabled != enabled) {
            result = c->vctx->af->tell(c->vctx->ifac_backend,
                    c->iface_ptr->name, "TCPMSS", enabled ? "Yes" : "No", 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                return (-1);
            }

            /* example: "interface 'lan' has been changed: active is now set to
             * 'Yes' (was: 'No')." */
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    c->iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_TCPMSS,
                    STR_IS_NOW_SET_TO, enabled ? "Yes" : "No", STR_WAS,
                    c->enabled ? "Yes" : "No");
        }
        c->iface_ptr->tcpmss_clamp = enabled;
    }
    return (0);
}

struct tcpmss_view_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_interface *iface_ptr;
    struct tcpmss_iface_cnf cfg;
    char form_enabled;
    struct vrmr_gui_win *win;
    struct vrmr_gui_form *form;
    int result;
};

static void tcpmss_view_destroy_widgets(struct tcpmss_view_ctx *ctx)
{
    gui_form_destroy_ui(ctx->form);
    ctx->form = NULL;
    gui_win_destroy_ui(ctx->win);
    ctx->win = NULL;
}

static void tcpmss_view_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct tcpmss_view_ctx *ctx = view->ctx;
    char **saved = NULL;
    int saved_n = 0, saved_cur = -1;

    (void)app;
    (void)area;

    if (ctx->form != NULL)
        saved = vr_form_capture_buffers(ctx->form, &saved_n, &saved_cur);
    tcpmss_view_destroy_widgets(ctx);

    /* create the window and put it in the middle of the screen */
    ctx->win = vrmr_gui_win_new(11, 51, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    vrmr_gui_win_set_title(ctx->win, gettext("Tcpmss"));

    ctx->form = vrmr_gui_form_new(
            9, 58, 1, 1, vccnf.color_win, vccnf.color_win_rev | A_BOLD);
    vrmr_gui_form_set_save_func(ctx->form, tcpmss_iface_save, &ctx->cfg);
    vrmr_gui_form_add_label_field(ctx->form, 1, 25, 1, 1, vccnf.color_win,
            gettext("Enable TCP MSS clamping"));
    vrmr_gui_form_add_checkbox_field(ctx->form, 1, 28, vccnf.color_win, "S",
            ctx->form_enabled);
    vrmr_gui_form_connect_to_win(ctx->form, ctx->win);
    vrmr_gui_form_post(ctx->form);
    if (saved != NULL) {
        vr_form_restore_buffers(ctx->form, saved, saved_n, saved_cur);
        vr_form_free_buffers(saved, saved_n);
    }
}

static void tcpmss_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct tcpmss_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        vrmr_gui_form_draw_marker(ctx->win, ctx->form);
}

static int tcpmss_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct tcpmss_view_ctx *ctx = view->ctx;
    int result = 0;

    (void)app;
    if (ctx->form == NULL)
        return 0;
    ctx->form->cur = current_field(ctx->form->f);

    /* check OK/Cancel buttons */
    result = vrmr_gui_form_check_ok_cancel(ctx->form, ch);
    if (result != 0) {
        ctx->result = result;
        view->done = true;
        return 0;
    }

    if (!vrmr_gui_form_default_navigation(ctx->form, ch)) {
        switch (ch) {
            case KEY_DOWN:
            case 10: // enter
                form_driver_wrap(ctx->form->f, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->form->f, REQ_BEG_LINE);
                break;
            case 27:
            case 'q':
            case 'Q':
            case KEY_F(10):
                ctx->result = 2;
                view->done = true;
                break;
            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:INTERFACES:TCPMSS]:");
                break;
        }
    }
    return 0;
}

static WINDOW *tcpmss_view_focus(struct ui_view *view)
{
    struct tcpmss_view_ctx *ctx = view->ctx;

    return ctx->win != NULL ? ctx->win->w : NULL;
}

static void tcpmss_view_destroy(struct ui_view *view)
{
    struct tcpmss_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        tcpmss_view_destroy_widgets(ctx);
}

static const struct ui_view_ops tcpmss_view_ops = {
    .name = "tcpmss",
    .layout = tcpmss_view_layout,
    .draw = tcpmss_view_draw,
    .key = tcpmss_view_key,
    .focus_win = tcpmss_view_focus,
    .destroy = tcpmss_view_destroy,
};

static void tcpmss_iface_dialog(
        struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr)
{
    struct ui_app *app = ui_app_current();
    struct tcpmss_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return;
    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.iface_ptr = iface_ptr;
    tcpmss_iface_setup(&ctx.cfg, iface_ptr);
    ctx.form_enabled = ctx.cfg.enabled;

    view = ui_view_new(&tcpmss_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
}

struct shape_iface_cnf {
    struct vrmr_interface *iface_ptr;
    char in[10], out[10];
    char in_unit[5], out_unit[5];
    char enabled;
    struct vrmr_ctx *vctx;
};

static void shape_iface_setup(
        struct shape_iface_cnf *c, struct vrmr_interface *iface_ptr)
{
    vrmr_fatal_if_null(c);
    vrmr_fatal_if_null(iface_ptr);

    c->iface_ptr = iface_ptr;
    c->enabled = iface_ptr->shape;

    snprintf(c->in, sizeof(c->in), "%u", c->iface_ptr->bw_in);
    snprintf(c->out, sizeof(c->out), "%u", c->iface_ptr->bw_out);

    if (strcmp(c->iface_ptr->bw_in_unit, "") == 0)
        strlcpy(c->in_unit, "kbit", sizeof(c->in_unit));
    else
        snprintf(
                c->in_unit, sizeof(c->in_unit), "%s", c->iface_ptr->bw_in_unit);

    if (strcmp(c->iface_ptr->bw_out_unit, "") == 0)
        strlcpy(c->out_unit, "kbit", sizeof(c->out_unit));
    else
        snprintf(c->out_unit, sizeof(c->out_unit), "%s",
                c->iface_ptr->bw_out_unit);
}

static int shape_parse_rate(const char *value, uint32_t *out)
{
    char *end = NULL;
    unsigned long v = 0;

    if (value == NULL || value[0] == '\0')
        return (-1);
    errno = 0;
    v = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || v == 0 ||
            v > UINT32_MAX)
        return (-1);
    *out = (uint32_t)v;
    return (0);
}

static int shape_iface_save(void *ctx, char *name, char *value)
{
    struct shape_iface_cnf *c = (struct shape_iface_cnf *)ctx;
    int result = 0;

    if (strcmp(name, "in") == 0) {
        uint32_t newrate = 0;
        char rate_str[16] = "";

        if (shape_parse_rate(value, &newrate) < 0) {
            vrmr_warning(VR_WARN,
                    gettext("bandwidth must be a number between 1 and "
                            "%u."),
                    (unsigned int)UINT32_MAX);
            return (-1);
        }
        if (c->iface_ptr->bw_in != newrate) {
            (void)snprintf(rate_str, sizeof(rate_str), "%u", newrate);
            result = c->vctx->af->tell(c->vctx->ifac_backend,
                    c->iface_ptr->name, "BW_IN", rate_str, 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                return (-1);
            }
            vrmr_audit("%s '%s' %s: %s %s '%u' (%s: '%u').", STR_INTERFACE,
                    c->iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_IN,
                    STR_IS_NOW_SET_TO, newrate, STR_WAS, c->iface_ptr->bw_in);
            c->iface_ptr->bw_in = newrate;
            c->iface_ptr->status = VRMR_ST_CHANGED;
        }
    } else if (strcmp(name, "out") == 0) {
        uint32_t newrate = 0;
        char rate_str[16] = "";

        if (shape_parse_rate(value, &newrate) < 0) {
            vrmr_warning(VR_WARN,
                    gettext("bandwidth must be a number between 1 and "
                            "%u."),
                    (unsigned int)UINT32_MAX);
            return (-1);
        }
        if (c->iface_ptr->bw_out != newrate) {
            (void)snprintf(rate_str, sizeof(rate_str), "%u", newrate);
            result = c->vctx->af->tell(c->vctx->ifac_backend,
                    c->iface_ptr->name, "BW_OUT", rate_str, 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                return (-1);
            }
            vrmr_audit("%s '%s' %s: %s %s '%u' (%s: '%u').", STR_INTERFACE,
                    c->iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_OUT,
                    STR_IS_NOW_SET_TO, newrate, STR_WAS,
                    c->iface_ptr->bw_out);
            c->iface_ptr->bw_out = newrate;
            c->iface_ptr->status = VRMR_ST_CHANGED;
        }
    } else if (strcmp(name, "unit1") == 0) {
        if (strcmp(value, "kbit") != 0 && strcmp(value, "mbit") != 0) {
            vrmr_warning(VR_WARN,
                    "%s", gettext("bandwidth unit must be 'kbit' or 'mbit'."));
            return (-1);
        }
        if (strcmp(value, c->iface_ptr->bw_in_unit) != 0) {
            result = c->vctx->af->tell(c->vctx->ifac_backend,
                    c->iface_ptr->name, "BW_IN_UNIT", value, 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                return (-1);
            }
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    c->iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_IN_UNIT,
                    STR_IS_NOW_SET_TO, value, STR_WAS,
                    c->iface_ptr->bw_in_unit);
            strlcpy(c->iface_ptr->bw_in_unit, value,
                    sizeof(c->iface_ptr->bw_in_unit));
            c->iface_ptr->status = VRMR_ST_CHANGED;
        }
    } else if (strcmp(name, "unit2") == 0) {
        if (strcmp(value, "kbit") != 0 && strcmp(value, "mbit") != 0) {
            vrmr_warning(VR_WARN,
                    "%s", gettext("bandwidth unit must be 'kbit' or 'mbit'."));
            return (-1);
        }
        if (strcmp(value, c->iface_ptr->bw_out_unit) != 0) {
            result = c->vctx->af->tell(c->vctx->ifac_backend,
                    c->iface_ptr->name, "BW_OUT_UNIT", value, 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                return (-1);
            }
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    c->iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_OUT_UNIT,
                    STR_IS_NOW_SET_TO, value, STR_WAS,
                    c->iface_ptr->bw_out_unit);
            strlcpy(c->iface_ptr->bw_out_unit, value,
                    sizeof(c->iface_ptr->bw_out_unit));
            c->iface_ptr->status = VRMR_ST_CHANGED;
        }
    } else if (strcmp(name, "S") == 0) {
        char enabled = (strcmp(value, "X") == 0);

        if (c->enabled != enabled) {
            result = c->vctx->af->tell(c->vctx->ifac_backend,
                    c->iface_ptr->name, "SHAPE", enabled ? "Yes" : "No", 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                return (-1);
            }
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    c->iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_SHAPE,
                    STR_IS_NOW_SET_TO, enabled ? "Yes" : "No", STR_WAS,
                    c->enabled ? "Yes" : "No");
            c->enabled = enabled;
            c->iface_ptr->shape = enabled;
            c->iface_ptr->status = VRMR_ST_CHANGED;
        }
    }

    return (0);
}

struct shape_view_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_interface *iface_ptr;
    struct shape_iface_cnf cfg;
    char form_enabled;
    struct vrmr_gui_win *win;
    struct vrmr_gui_form *form;
    int result;
};

static void shape_view_destroy_widgets(struct shape_view_ctx *ctx)
{
    gui_form_destroy_ui(ctx->form);
    ctx->form = NULL;
    gui_win_destroy_ui(ctx->win);
    ctx->win = NULL;
}

static void shape_view_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct shape_view_ctx *ctx = view->ctx;
    char **saved = NULL;
    int saved_n = 0, saved_cur = -1;

    (void)app;
    (void)area;

    if (ctx->form != NULL)
        saved = vr_form_capture_buffers(ctx->form, &saved_n, &saved_cur);
    shape_view_destroy_widgets(ctx);

    /* create the window and put it in the middle of the screen */
    ctx->win = vrmr_gui_win_new(11, 51, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    vrmr_gui_win_set_title(ctx->win, gettext("Shaping"));
    ctx->form = vrmr_gui_form_new(
            9, 58, 1, 1, vccnf.color_win, vccnf.color_win_rev | A_BOLD);
    vrmr_gui_form_set_save_func(ctx->form, shape_iface_save, &ctx->cfg);

    vrmr_gui_form_add_label_field(ctx->form, 1, 25, 1, 1, vccnf.color_win,
            gettext("Enable shaping"));
    vrmr_gui_form_add_checkbox_field(ctx->form, 1, 28, vccnf.color_win, "S",
            ctx->form_enabled);
    vrmr_gui_form_add_label_field(ctx->form, 1, 25, 3, 1, vccnf.color_win,
            gettext("Incoming bandwidth"));
    vrmr_gui_form_add_text_field(ctx->form, 1, 10, 3, 28,
            vccnf.color_win_rev | A_BOLD, "in", ctx->cfg.in);
    vrmr_gui_form_add_text_field(ctx->form, 1, 5, 3, 41,
            vccnf.color_win_rev | A_BOLD, "unit1", ctx->cfg.in_unit);
    vrmr_gui_form_add_label_field(ctx->form, 1, 25, 5, 1, vccnf.color_win,
            gettext("Outgoing bandwidth"));
    vrmr_gui_form_add_text_field(ctx->form, 1, 10, 5, 28,
            vccnf.color_win_rev | A_BOLD, "out", ctx->cfg.out);
    vrmr_gui_form_add_text_field(ctx->form, 1, 5, 5, 41,
            vccnf.color_win_rev | A_BOLD, "unit2", ctx->cfg.out_unit);

    vrmr_gui_form_connect_to_win(ctx->form, ctx->win);
    vrmr_gui_form_post(ctx->form);
    if (saved != NULL) {
        vr_form_restore_buffers(ctx->form, saved, saved_n, saved_cur);
        vr_form_free_buffers(saved, saved_n);
    }
}

static void shape_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct shape_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        vrmr_gui_form_draw_marker(ctx->win, ctx->form);
}

struct shape_unit_ctx {
    struct shape_view_ctx *parent;
    int field_idx;
    char *initial;
    char *result;
    int menu_items;
    int y;
    int x;
    int selected;
    struct vrmr_gui_win *win;
    struct vrmr_gui_menu *menu;
};

static void shape_unit_destroy_widgets(struct shape_unit_ctx *ctx)
{
    gui_menu_destroy_ui(ctx->menu);
    ctx->menu = NULL;
    gui_win_destroy_ui(ctx->win);
    ctx->win = NULL;
}

static void shape_unit_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct shape_unit_ctx *ctx = view->ctx;
    int y = ctx->y, x = ctx->x;

    (void)app;
    (void)area;
    if (ctx->menu != NULL && ctx->menu->m != NULL) {
        ITEM *cur = current_item(ctx->menu->m);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0 && idx < ctx->menu_items)
                ctx->selected = idx;
        }
    }
    if (ctx->parent != NULL && ctx->parent->form != NULL &&
            ctx->parent->win != NULL && ctx->field_idx >= 0 &&
            (unsigned int)ctx->field_idx < ctx->parent->form->nfields) {
        int h = 0, w = 0, i = 0;
        if (field_info(ctx->parent->form->fields[ctx->field_idx], &i, &i, &h,
                    &w, &i, &i) == E_OK) {
            y = h + 2 + ctx->parent->win->y;
            x = w - 1 + ctx->parent->win->x;
        }
    }
    ctx->y = y;
    ctx->x = x;
    shape_unit_destroy_widgets(ctx);

    ctx->win = vrmr_gui_win_new(ctx->menu_items + 2, 8, y, x, vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->menu = vrmr_gui_menu_new(ctx->menu_items, 6, 1, 1, ctx->menu_items,
            vccnf.color_win, vccnf.color_win_rev);
    vrmr_fatal_if_null(ctx->menu);
    vrmr_gui_menu_set_desc_free_func(ctx->menu, NULL);
    vrmr_gui_menu_setup_name_list(ctx->menu);
    vrmr_gui_menu_add_item(ctx->menu, "kbit", NULL);
    vrmr_gui_menu_add_item(ctx->menu, "mbit", NULL);
    if (ctx->menu_items > 2) {
        vrmr_gui_menu_add_item(ctx->menu, "kbps", NULL);
        vrmr_gui_menu_add_item(ctx->menu, "mbps", NULL);
    }
    vrmr_gui_menu_connect_to_win(ctx->menu, ctx->win);
    vrmr_gui_menu_post(ctx->menu);
    if (ctx->selected < 0 || ctx->selected >= ctx->menu_items)
        ctx->selected = 0;
    (void)set_current_item(ctx->menu->m, ctx->menu->i[ctx->selected]);
}

static int shape_unit_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct shape_unit_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->menu == NULL || ctx->menu->m == NULL)
        return 0;
    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            free(ctx->result);
            ctx->result = strdup(ctx->initial != NULL ? ctx->initial : "");
            vrmr_fatal_alloc("strdup", ctx->result);
            view->done = true;
            break;
        case 10: {
            ITEM *cur = current_item(ctx->menu->m);
            if (cur != NULL) {
                free(ctx->result);
                ctx->result = strdup((char *)item_name(cur));
                vrmr_fatal_alloc("strdup", ctx->result);
            }
            view->done = true;
            break;
        }
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            break;
        default:
            (void)vrmr_gui_menu_default_navigation(ctx->menu, ch);
            break;
    }
    return 0;
}

static WINDOW *shape_unit_focus(struct ui_view *view)
{
    struct shape_unit_ctx *ctx = view->ctx;

    return ctx->win != NULL ? ctx->win->w : NULL;
}

static void shape_unit_destroy(struct ui_view *view)
{
    struct shape_unit_ctx *ctx = view->ctx;

    if (ctx != NULL)
        shape_unit_destroy_widgets(ctx);
}

static const struct ui_view_ops shape_unit_ops = {
    .name = "shape-unit",
    .layout = shape_unit_layout,
    .key = shape_unit_key,
    .focus_win = shape_unit_focus,
    .destroy = shape_unit_destroy,
};

static char *shape_unit_select(struct shape_view_ctx *parent, FIELD *fld,
        const char *unit, char bps)
{
    struct ui_app *app = ui_app_current();
    struct shape_unit_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return NULL;
    memset(&ctx, 0, sizeof(ctx));
    ctx.parent = parent;
    ctx.field_idx = vr_form_field_index(parent->form, fld);
    ctx.initial = strdup(unit != NULL ? unit : "");
    vrmr_fatal_alloc("strdup", ctx.initial);
    ctx.menu_items = bps ? 4 : 2;
    if (parent->win != NULL && fld != NULL) {
        int h = 0, w = 0, i = 0;
        if (field_info(fld, &i, &i, &h, &w, &i, &i) == E_OK) {
            ctx.y = h + 2 + parent->win->y;
            ctx.x = w - 1 + parent->win->x;
        }
    }
    ctx.selected = 0;

    view = ui_view_new(&shape_unit_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    free(ctx.initial);
    return ctx.result;
}

static int shape_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct shape_view_ctx *ctx = view->ctx;
    int result = 0;

    (void)app;
    if (ctx->form == NULL)
        return 0;
    ctx->form->cur = current_field(ctx->form->f);

    /* check OK/Cancel buttons */
    result = vrmr_gui_form_check_ok_cancel(ctx->form, ch);
    if (result != 0) {
        ctx->result = result;
        view->done = true;
        return 0;
    }

    char *b = field_buffer(ctx->form->cur, 1);
    if (ch == 32 && b != NULL &&
            (strcmp(b, "unit1") == 0 || strcmp(b, "unit2") == 0)) {
        char *u = shape_unit_select(
                ctx, ctx->form->cur, field_buffer(ctx->form->cur, 0), 0);
        vrmr_debug(NONE, "u %s", u != NULL ? u : "");
        if (u != NULL) {
            if (ctx->form != NULL) {
                FIELD *cur = current_field(ctx->form->f);
                if (cur != NULL)
                    set_field_buffer_wrap(cur, 0, u);
            }
            free(u);
        }
    } else if (!vrmr_gui_form_default_navigation(ctx->form, ch)) {
        switch (ch) {
            case KEY_DOWN:
            case 10: // enter
                form_driver_wrap(ctx->form->f, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->form->f, REQ_BEG_LINE);
                break;
            case 27:
            case 'q':
            case 'Q':
            case KEY_F(10):
                ctx->result = 2;
                view->done = true;
                break;
            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:INTERFACES:SHAPE]:");
                break;
        }
    }
    return 0;
}

static WINDOW *shape_view_focus(struct ui_view *view)
{
    struct shape_view_ctx *ctx = view->ctx;

    return ctx->win != NULL ? ctx->win->w : NULL;
}

static void shape_view_destroy(struct ui_view *view)
{
    struct shape_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        shape_view_destroy_widgets(ctx);
}

static const struct ui_view_ops shape_view_ops = {
    .name = "shape-interface",
    .layout = shape_view_layout,
    .draw = shape_view_draw,
    .key = shape_view_key,
    .focus_win = shape_view_focus,
    .destroy = shape_view_destroy,
};

static void shape_iface_dialog(
        struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr)
{
    struct ui_app *app = ui_app_current();
    struct shape_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return;
    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.iface_ptr = iface_ptr;
    shape_iface_setup(&ctx.cfg, iface_ptr);
    ctx.form_enabled = ctx.cfg.enabled;

    view = ui_view_new(&shape_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
}


int protectrule_loaded(
        struct vrmr_list *rules_list, char *action, char *danger, char *source)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    int act = 0;

    vrmr_fatal_if_null(rules_list);
    vrmr_fatal_if_null(danger);
    vrmr_fatal_if_null(action);

    if (rules_list->len == 0)
        return (0);

    act = vrmr_rules_actiontoi(action);

    for (d_node = rules_list->top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        if (act == rule_ptr->action) {
            /* accept rule */
            if (act == VRMR_AT_ACCEPT) {
                if (strcasecmp(danger, rule_ptr->service) == 0)
                    return (1);
            }
            /* protect rule */
            else if (strcasecmp(danger, rule_ptr->danger) == 0) {
                if (!source) {
                    return (1);
                } else {
                    if (strcmp(source, rule_ptr->source) == 0) {
                        return (1);
                    }
                }
            }
        }
    }
    return (0);
}

static void edit_iface_apply_visibility(struct edit_iface_ctx *ctx)
{
    if (ctx->advanced_mode) {
        field_opts_on(ctx->devicevirtuallabelfld, O_VISIBLE);
        field_opts_on(ctx->devicevirtualbracketsfld, O_VISIBLE);
        field_opts_on(ctx->devicevirtualfld, O_VISIBLE);

        if (field_buffer(ctx->devicevirtualfld, 0)[0] != 'X') {
            field_opts_on(ctx->labelfld, O_VISIBLE);

            field_opts_on(ctx->srcrtpktslabelfld, O_VISIBLE);
            field_opts_on(ctx->srcrtpktsbracketsfld, O_VISIBLE);
            field_opts_on(ctx->srcrtpktsfld, O_VISIBLE);

            field_opts_on(ctx->icmpredirectlabelfld, O_VISIBLE);
            field_opts_on(ctx->icmpredirectbracketsfld, O_VISIBLE);
            field_opts_on(ctx->icmpredirectfld, O_VISIBLE);

            field_opts_on(ctx->sendredirectlabelfld, O_VISIBLE);
            field_opts_on(ctx->sendredirectbracketsfld, O_VISIBLE);
            field_opts_on(ctx->sendredirectfld, O_VISIBLE);

            field_opts_on(ctx->rpfilterlabelfld, O_VISIBLE);
            field_opts_on(ctx->rpfilterbracketsfld, O_VISIBLE);
            field_opts_on(ctx->rpfilterfld, O_VISIBLE);

            field_opts_on(ctx->logmartianslabelfld, O_VISIBLE);
            field_opts_on(ctx->logmartiansbracketsfld, O_VISIBLE);
            field_opts_on(ctx->logmartiansfld, O_VISIBLE);
        }
    }

    if (!ctx->advanced_mode) {
        field_opts_off(ctx->devicevirtualfld, O_VISIBLE);
        field_opts_off(ctx->devicevirtuallabelfld, O_VISIBLE);
        field_opts_off(ctx->devicevirtualbracketsfld, O_VISIBLE);
    }

    if (!ctx->advanced_mode ||
            field_buffer(ctx->devicevirtualfld, 0)[0] == 'X') {
        field_opts_off(ctx->labelfld, O_VISIBLE);

        field_opts_off(ctx->srcrtpktslabelfld, O_VISIBLE);
        field_opts_off(ctx->srcrtpktsbracketsfld, O_VISIBLE);
        field_opts_off(ctx->srcrtpktsfld, O_VISIBLE);

        field_opts_off(ctx->icmpredirectlabelfld, O_VISIBLE);
        field_opts_off(ctx->icmpredirectbracketsfld, O_VISIBLE);
        field_opts_off(ctx->icmpredirectfld, O_VISIBLE);

        field_opts_off(ctx->sendredirectlabelfld, O_VISIBLE);
        field_opts_off(ctx->sendredirectbracketsfld, O_VISIBLE);
        field_opts_off(ctx->sendredirectfld, O_VISIBLE);

        field_opts_off(ctx->rpfilterlabelfld, O_VISIBLE);
        field_opts_off(ctx->rpfilterbracketsfld, O_VISIBLE);
        field_opts_off(ctx->rpfilterfld, O_VISIBLE);

        field_opts_off(ctx->logmartianslabelfld, O_VISIBLE);
        field_opts_off(ctx->logmartiansbracketsfld, O_VISIBLE);
        field_opts_off(ctx->logmartiansfld, O_VISIBLE);
    }
}

static void edit_iface_widgets_free(struct edit_iface_ctx *ctx)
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
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
    ctx->n_fields = 0;
}

static void edit_iface_widgets_build(struct edit_iface_ctx *ctx,
        struct vrmr_interface *iface_ptr, struct edit_field_state *state,
        int height, int width, int starty, int startx)
{
    struct vrmr_ctx *vctx = ctx->vctx;
    int rows, cols,
            comment_y = 0, // number of lines of the commentfield
            comment_x = 0; // number of colums of the commentfield
    size_t field_num = 0;
    size_t i = 0;

    ctx->n_fields = 34;
    ctx->fields = (FIELD **)calloc(ctx->n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->fields);

    /*
        create the fields
    */

    /* active */
    ctx->activelabelfld = (ctx->fields[field_num] =
                                    new_field_wrap(1, 16, 2, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->activelabelfld, 0, STR_CACTIVE);
    field_opts_off(ctx->activelabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->activefld = (ctx->fields[field_num] =
                               new_field_wrap(1, 3, 3, 1, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            ctx->activefld, 0, iface_ptr->active ? STR_YES : STR_NO);

    /* device */
    ctx->devicelabelfld = (ctx->fields[field_num] =
                                    new_field_wrap(1, 16, 5, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->devicelabelfld, 0, STR_CDEVICE);
    field_opts_off(ctx->devicelabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->devicefld = (ctx->fields[field_num] =
                               new_field_wrap(1, 12, 6, 1, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->devicefld, 0, iface_ptr->device);

    /* ipaddress */
    ctx->ipaddresslabelfld = (ctx->fields[field_num] =
                                       new_field_wrap(1, 16, 7, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->ipaddresslabelfld, 0, STR_IPADDRESS);
    field_opts_off(ctx->ipaddresslabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->ipaddressfld = (ctx->fields[field_num] =
                                  new_field_wrap(1, 16, 8, 1, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->ipaddressfld, 0, iface_ptr->ipv4.ipaddress);

    /* if ipaddress is dynamic, we don't want to edit the ipaddress */
    if (iface_ptr->dynamic)
        field_opts_off(ctx->ipaddressfld, O_AUTOSKIP | O_ACTIVE);

    /* ip6address */
    ctx->ip6addresslabelfld = (ctx->fields[field_num++] =
                                        new_field_wrap(1, 16, 9, 0, 0, 0));
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(ctx->ip6addresslabelfld, 0, STR_IP6ADDRESS);
#endif
    field_opts_off(ctx->ip6addresslabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->ip6addressfld = (ctx->fields[field_num++] = new_field_wrap(
                                   1, VRMR_MAX_IPV6_ADDR_LEN, 10, 1, 0, 0));
    // set_field_type(ctx->ip6addressfld, TYPE_IPV6);
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(ctx->ip6addressfld, 0, iface_ptr->ipv6.ip6);
#endif

    /* dynamic ip toggle */
    ctx->dynamicbracketsfld = (ctx->fields[field_num] =
                                        new_field_wrap(1, 3, 6, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->dynamicbracketsfld, 0, "[ ]");
    field_opts_off(ctx->dynamicbracketsfld, O_AUTOSKIP | O_ACTIVE);

    ctx->dynamiclabelfld = (ctx->fields[field_num] =
                                     new_field_wrap(1, 18, 5, 19, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->dynamiclabelfld, 0, STR_CDYNAMICIP);
    field_opts_off(ctx->dynamiclabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->dynamicfld = (ctx->fields[field_num] =
                                new_field_wrap(1, 1, 6, 21, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->dynamicfld, 0, iface_ptr->dynamic ? "X" : " ");

    /* is the device virtual */
    ctx->devicevirtualbracketsfld =
            (ctx->fields[field_num] =
                            new_field_wrap(1, 3, 8, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->devicevirtualbracketsfld, 0, "[ ]");
    field_opts_off(ctx->devicevirtualbracketsfld, O_AUTOSKIP | O_ACTIVE);

    ctx->devicevirtuallabelfld = (ctx->fields[field_num] =
                                           new_field_wrap(1, 18, 7, 19, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->devicevirtuallabelfld, 0, STR_CVIRTUAL);
    field_opts_off(ctx->devicevirtuallabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->devicevirtualfld = (ctx->fields[field_num] =
                                      new_field_wrap(1, 1, 8, 21, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            ctx->devicevirtualfld, 0, iface_ptr->device_virtual ? "X" : " ");

    /* protect label */
    ctx->labelfld = (ctx->fields[field_num] =
                              new_field_wrap(1, 16, 2, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->labelfld, 0, gettext("Protection"));
    field_opts_off(ctx->labelfld, O_AUTOSKIP | O_ACTIVE);

    /* source routed packets */
    ctx->srcrtpktsbracketsfld = (ctx->fields[field_num] =
                                          new_field_wrap(1, 3, 4, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->srcrtpktsbracketsfld, 0, "[ ]");
    field_opts_off(ctx->srcrtpktsbracketsfld, O_AUTOSKIP | O_ACTIVE);

    ctx->srcrtpktslabelfld = (ctx->fields[field_num] =
                                       new_field_wrap(1, 14, 4, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->srcrtpktslabelfld, 0, "Src-rt-pkts");
    field_opts_off(ctx->srcrtpktslabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->srcrtpktsfld = (ctx->fields[field_num] =
                                  new_field_wrap(1, 1, 4, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->srcrtpktsfld, 0,
            protectrule_loaded(&iface_ptr->ProtectList, "protect",
                    "source-routed-packets", NULL)
                    ? "X"
                    : " ");

    /* icmp redirects */
    ctx->icmpredirectbracketsfld = (ctx->fields[field_num] =
                                             new_field_wrap(1, 3, 5, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->icmpredirectbracketsfld, 0, "[ ]");
    field_opts_off(ctx->icmpredirectbracketsfld, O_AUTOSKIP | O_ACTIVE);

    ctx->icmpredirectlabelfld = (ctx->fields[field_num] =
                                          new_field_wrap(1, 14, 5, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->icmpredirectlabelfld, 0, "Icmp-redirect");
    field_opts_off(ctx->icmpredirectlabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->icmpredirectfld = (ctx->fields[field_num] =
                                     new_field_wrap(1, 1, 5, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->icmpredirectfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "icmp-redirect", NULL)
                    ? "X"
                    : " ");

    /* send redirect */
    ctx->sendredirectbracketsfld = (ctx->fields[field_num] =
                                             new_field_wrap(1, 3, 6, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->sendredirectbracketsfld, 0, "[ ]");
    field_opts_off(ctx->sendredirectbracketsfld, O_AUTOSKIP | O_ACTIVE);

    ctx->sendredirectlabelfld = (ctx->fields[field_num] =
                                          new_field_wrap(1, 14, 6, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->sendredirectlabelfld, 0, "Send-redirect");
    field_opts_off(ctx->sendredirectlabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->sendredirectfld = (ctx->fields[field_num] =
                                     new_field_wrap(1, 1, 6, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->sendredirectfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "send-redirect", NULL)
                    ? "X"
                    : " ");

    /* rp filter */
    ctx->rpfilterbracketsfld = (ctx->fields[field_num] =
                                         new_field_wrap(1, 3, 7, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->rpfilterbracketsfld, 0, "[ ]");
    field_opts_off(ctx->rpfilterbracketsfld, O_AUTOSKIP | O_ACTIVE);

    ctx->rpfilterlabelfld = (ctx->fields[field_num] =
                                      new_field_wrap(1, 14, 7, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->rpfilterlabelfld, 0, "Rp-filter");
    field_opts_off(ctx->rpfilterlabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->rpfilterfld = (ctx->fields[field_num] =
                                 new_field_wrap(1, 1, 7, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->rpfilterfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "rp-filter", NULL)
                    ? "X"
                    : " ");

    /* log martians */
    ctx->logmartiansbracketsfld = (ctx->fields[field_num] =
                                            new_field_wrap(1, 3, 8, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->logmartiansbracketsfld, 0, "[ ]");
    field_opts_off(ctx->logmartiansbracketsfld, O_AUTOSKIP | O_ACTIVE);

    ctx->logmartianslabelfld = (ctx->fields[field_num] =
                                         new_field_wrap(1, 14, 8, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->logmartianslabelfld, 0, "Log martians");
    field_opts_off(ctx->logmartianslabelfld, O_AUTOSKIP | O_ACTIVE);

    ctx->logmartiansfld = (ctx->fields[field_num] =
                                    new_field_wrap(1, 1, 8, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->logmartiansfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "log-martians", NULL)
                    ? "X"
                    : " ");

    /* comment */
    ctx->commentlabelfld = (ctx->fields[field_num] =
                                     new_field_wrap(1, 16, 12, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(ctx->commentlabelfld, 0, gettext("Comment"));
    field_opts_off(ctx->commentlabelfld, O_AUTOSKIP | O_ACTIVE);

    comment_y = 5;
    comment_x = 48;

    ctx->commentfld = (ctx->fields[field_num] = new_field_wrap(
                                comment_y, comment_x, 13, 1, 0, 0));
    field_num++;
    if (!ctx->comment_loaded) {
        if (vctx->af->ask(vctx->ifac_backend, iface_ptr->name, "COMMENT",
                    ctx->comment, sizeof(ctx->comment),
                    VRMR_TYPE_INTERFACE, 0) < 0)
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("error while loading the comment."));
        ctx->comment_loaded = true;
    }

    set_field_buffer_wrap(ctx->commentfld, 0, ctx->comment);

    /* now check if the interface is currently up */
    if (vrmr_interfaces_iface_up(iface_ptr) == 1)
        iface_ptr->up = TRUE;
    else
        iface_ptr->up = FALSE;

    /* up? */
    ctx->interfaceuplabelfld = (ctx->fields[field_num] =
                                         new_field_wrap(1, 18, 2, 19, 0, 0));
    field_num++;
    /* TRANSLATORS: max 18 chars */
    set_field_buffer_wrap(
            ctx->interfaceuplabelfld, 0, gettext("Is interface up?"));
    field_opts_off(ctx->interfaceuplabelfld, O_ACTIVE);

    ctx->interfaceupfld = (ctx->fields[field_num] =
                                    new_field_wrap(1, 6, 3, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            ctx->interfaceupfld, 0, iface_ptr->up ? STR_YES : STR_NO);
    field_opts_off(ctx->interfaceupfld, O_ACTIVE);

    /* terminate the fields */
    ctx->fields[ctx->n_fields] = NULL;

    vrmr_fatal_if(ctx->n_fields != field_num);

    /* create the window & panel */
    vrmr_gui_win_get_offset(
            -1, -1, height, width, starty, startx, &starty, &startx);

    ctx->win = create_newwin(height, width, starty, startx,
            gettext("Edit Interface"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    keypad(ctx->win, TRUE);

    for (i = 0; i < ctx->n_fields; i++) {
        set_field_back(ctx->fields[i], vccnf.color_win_rev);
        field_opts_off(ctx->fields[i], O_AUTOSKIP);
        set_field_status(ctx->fields[i], FALSE);
    }

    /* disable ipv6 if not supported */
#ifndef IPV6_ENABLED
    set_field_back(ctx->ip6addresslabelfld, vccnf.color_win | A_BOLD);
    field_opts_on(ctx->ip6addresslabelfld, O_AUTOSKIP);
    field_opts_off(ctx->ip6addresslabelfld, O_ACTIVE);

    set_field_back(ctx->ip6addressfld, vccnf.color_win | A_BOLD);
    field_opts_on(ctx->ip6addressfld, O_AUTOSKIP);
    field_opts_off(ctx->ip6addressfld, O_ACTIVE);
#endif

    /* labels are blue-white */
    set_field_back(ctx->activelabelfld, vccnf.color_win);
    set_field_back(ctx->ipaddresslabelfld, vccnf.color_win);
    set_field_back(ctx->ip6addresslabelfld, vccnf.color_win);
    set_field_back(ctx->devicelabelfld, vccnf.color_win);
    set_field_back(ctx->commentlabelfld, vccnf.color_win);
    set_field_back(ctx->interfaceuplabelfld, vccnf.color_win);
    set_field_back(ctx->dynamicfld, vccnf.color_win);
    set_field_back(ctx->dynamiclabelfld, vccnf.color_win);
    set_field_back(ctx->dynamicbracketsfld, vccnf.color_win);
    set_field_back(ctx->devicevirtualfld, vccnf.color_win);
    set_field_back(ctx->devicevirtuallabelfld, vccnf.color_win);
    set_field_back(ctx->devicevirtualbracketsfld, vccnf.color_win);

    /* the toggles */
    set_field_back(ctx->labelfld, vccnf.color_win);
    set_field_back(ctx->srcrtpktsfld, vccnf.color_win);
    set_field_back(ctx->srcrtpktslabelfld, vccnf.color_win);
    set_field_back(ctx->srcrtpktsbracketsfld, vccnf.color_win);
    set_field_back(ctx->icmpredirectfld, vccnf.color_win);
    set_field_back(ctx->icmpredirectlabelfld, vccnf.color_win);
    set_field_back(ctx->icmpredirectbracketsfld, vccnf.color_win);
    set_field_back(ctx->sendredirectfld, vccnf.color_win);
    set_field_back(ctx->sendredirectlabelfld, vccnf.color_win);
    set_field_back(ctx->sendredirectbracketsfld, vccnf.color_win);
    set_field_back(ctx->rpfilterfld, vccnf.color_win);
    set_field_back(ctx->rpfilterlabelfld, vccnf.color_win);
    set_field_back(ctx->rpfilterbracketsfld, vccnf.color_win);
    set_field_back(ctx->logmartiansfld, vccnf.color_win);
    set_field_back(ctx->logmartianslabelfld, vccnf.color_win);
    set_field_back(ctx->logmartiansbracketsfld, vccnf.color_win);
    set_field_back(ctx->interfaceupfld, vccnf.color_win);

    if (state != NULL && state->valid) {
        for (i = 0; i < ctx->n_fields && (int)i < state->n; i++) {
            FIELD *fld = ctx->fields[i];
            if (state->buffers[i] != NULL)
                set_field_buffer_wrap(fld, 0, state->buffers[i]);
            (void)set_field_opts(fld, state->opts[i]);
            set_field_status(fld, state->status[i]);
        }
    }

    // Create the form and post it
    ctx->form = new_form(ctx->fields);
    vrmr_fatal_if_null(ctx->form);
    scale_form(ctx->form, &rows, &cols);
    set_form_win(ctx->form, ctx->win);
    ctx->sub = derwin(ctx->win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->sub);
    set_form_sub(ctx->form, ctx->sub);
    post_form(ctx->form);

    mvwprintw(ctx->win, 1, 2, "%s: %s", gettext("Name"),
            iface_ptr->name);

    if (state != NULL && state->valid && state->cur_idx >= 0 &&
            (size_t)state->cur_idx < ctx->n_fields)
        (void)set_current_field(ctx->form, ctx->fields[state->cur_idx]);

    edit_iface_apply_visibility(ctx);
}

static void edit_iface_state_capture(
        struct edit_iface_ctx *ctx, struct edit_field_state *state)
{
    memset(state, 0, sizeof(*state));
    state->cur_idx = -1;
    if (ctx->form == NULL || ctx->fields == NULL)
        return;

    (void)form_driver_wrap(ctx->form, REQ_VALIDATION);
    state->valid = true;
    state->n = (int)ctx->n_fields;
    state->buffers = calloc(ctx->n_fields, sizeof(char *));
    vrmr_fatal_alloc("calloc", state->buffers);
    state->opts = calloc(ctx->n_fields, sizeof(int));
    vrmr_fatal_alloc("calloc", state->opts);
    state->status = calloc(ctx->n_fields, sizeof(bool));
    vrmr_fatal_alloc("calloc", state->status);

    FIELD *cur = current_field(ctx->form);
    for (size_t i = 0; i < ctx->n_fields; i++) {
        FIELD *fld = ctx->fields[i];
        const char *buf = field_buffer(fld, 0);

        if (buf != NULL) {
            state->buffers[i] = strdup(buf);
            vrmr_fatal_alloc("strdup", state->buffers[i]);
        }
        state->opts[i] = field_opts(fld);
        state->status[i] = field_status(fld);
        if (fld == cur)
            state->cur_idx = (int)i;
    }
}

static void edit_iface_state_free(struct edit_field_state *state)
{
    if (state->buffers != NULL) {
        for (int i = 0; i < state->n; i++)
            free(state->buffers[i]);
        free(state->buffers);
    }
    free(state->opts);
    free(state->status);
    memset(state, 0, sizeof(*state));
}

static void edit_iface_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct edit_iface_ctx *ctx = view->ctx;
    struct edit_field_state state;
    int height = 20, width = 62, starty = 0, startx = 0;

    (void)app;
    (void)area;

    edit_iface_state_capture(ctx, &state);
    edit_iface_widgets_free(ctx);

    (void)vrmr_gui_win_get_offset(-1, -1, height, width, 4, ctx->xre + 1,
            &starty, &startx);
    edit_iface_widgets_build(
            ctx, ctx->iface_ptr, &state, height, width, starty, startx);
    edit_iface_state_free(&state);
    ctx->prev_index = -1;
}

static void edit_iface_draw(struct ui_view *view, struct ui_app *app)
{
    struct edit_iface_ctx *ctx = view->ctx;
    FIELD *cur = NULL, *prev = NULL;

    (void)app;
    if (ctx->form == NULL || ctx->fields == NULL)
        return;
    cur = current_field(ctx->form);
    if (cur == NULL)
        return;
    if (ctx->prev_index >= 0 && (size_t)ctx->prev_index < ctx->n_fields)
        prev = ctx->fields[ctx->prev_index];
    draw_field_active_mark(cur, prev, ctx->win, ctx->form,
            vccnf.color_win_mark | A_BOLD);
    for (size_t i = 0; i < ctx->n_fields; i++) {
        if (ctx->fields[i] == cur) {
            ctx->prev_index = (int)i;
            break;
        }
    }
}

static void edit_iface_cursor(struct ui_view *view, struct ui_app *app)
{
    struct edit_iface_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL)
        pos_form_cursor(ctx->form);
}

static WINDOW *edit_iface_focus(struct ui_view *view)
{
    struct edit_iface_ctx *ctx = view->ctx;

    return ctx->win;
}

static void edit_iface_destroy(struct ui_view *view)
{
    struct edit_iface_ctx *ctx = view->ctx;

    if (ctx != NULL)
        edit_iface_widgets_free(ctx);
}

static void edit_interface_temp_free(struct vrmr_interface *iface_ptr)
{
    if (iface_ptr == NULL)
        return;
    vrmr_list_cleanup(&iface_ptr->ProtectList);
    free(iface_ptr);
}

static int edit_interface_save_rules(struct vrmr_ctx *vctx,
        struct vrmr_interface *iface_ptr, struct edit_iface_ctx *ctx)
{
    struct vrmr_rule *rule_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(iface_ptr);

    vrmr_list_cleanup(&iface_ptr->ProtectList);

    if (field_buffer(ctx->srcrtpktsfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "source-routed-packets", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(ctx->icmpredirectfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "icmp-redirect", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(ctx->sendredirectfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "send-redirect", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(ctx->rpfilterfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "rp-filter", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(ctx->logmartiansfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "log-martians", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    /* now let try to write this to the backend */
    if (vrmr_interfaces_save_rules(vctx, iface_ptr) < 0) {
        vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
        return (-1);
    }

    return (0);
}

/*
     1: ok, changes
     0: ok, no changes
    -1: error
*/
static int edit_interface_save(
        struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr,
        struct edit_iface_ctx *ctx)
{
    int retval = 0, result = 0, status = 0;
    struct vrmr_interface *tempiface_ptr = NULL;
    char rules_changed = FALSE;
    char comment[512] = "";
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    /* safety */
    vrmr_fatal_if_null(iface_ptr);

    /* get a temp interface */
    tempiface_ptr = vrmr_interface_malloc();
    vrmr_fatal_alloc("vrmr_interface_malloc", tempiface_ptr);

    /* copy the interface to the temp one, but own a fresh protect list */
    *tempiface_ptr = *iface_ptr;
    vrmr_list_setup(&tempiface_ptr->ProtectList, free);

    /* validate all edited fields before writing anything to the backend */
    for (size_t i = 0; i < ctx->n_fields; i++) {
        if (field_status(ctx->fields[i]) == FALSE)
            continue;

        if (ctx->fields[i] == ctx->ipaddressfld) {
            char ip[sizeof(tempiface_ptr->ipv4.ipaddress)] = "";

            copy_field2buf(ip, field_buffer(ctx->fields[i], 0),
                    sizeof(ip));
            if (ip[0] != '\0' &&
                    vrmr_check_ipv4address(NULL, NULL, ip, 1) != 1) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid ipv4 address."), ip);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }
        } else if (ctx->fields[i] == ctx->ip6addressfld) {
#ifdef IPV6_ENABLED
            char ip6[sizeof(tempiface_ptr->ipv6.ip6)] = "";

            copy_field2buf(ip6, field_buffer(ctx->fields[i], 0),
                    sizeof(ip6));
            if (ip6[0] != '\0' &&
                    vrmr_check_ipv6address(NULL, NULL, ip6, 1) != 1) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid ipv6 address."), ip6);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }
#endif
        } else if (ctx->fields[i] == ctx->devicefld) {
            char device[sizeof(tempiface_ptr->device)] = "";

            copy_field2buf(device,
                    field_buffer(ctx->fields[i], 0),
                    sizeof(device));
            if (vrmr_validate_devicename(device) < 0) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid device name."), device);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }
        }
    }

    /* check for changed fields */
    for (size_t i = 0; i < ctx->n_fields; i++) {
        if (field_status(ctx->fields[i]) == FALSE)
            continue;

        /* changes! */
        retval = 1;

        /* active */
        if (ctx->fields[i] == ctx->activefld) {
            status = VRMR_ST_CHANGED;

            if (strncasecmp(field_buffer(ctx->fields[i], 0), STR_YES,
                        StrLen(STR_YES)) == 0) {
                tempiface_ptr->active = 1;
            } else if (strncasecmp(field_buffer(ctx->fields[i], 0),
                               STR_NO, StrLen(STR_NO)) == 0) {
                tempiface_ptr->active = 0;
            } else {
                tempiface_ptr->active = -1;
            }

            result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                    "ACTIVE", tempiface_ptr->active ? "Yes" : "No", 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                edit_interface_temp_free(tempiface_ptr);
                return (-1);
            }

            /* example: "interface 'lan' has been changed: active is now set to
             * 'Yes' (was: 'No')." */
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_ACTIVE,
                    STR_IS_NOW_SET_TO, tempiface_ptr->active ? "Yes" : "No",
                    STR_WAS, iface_ptr->active ? "Yes" : "No");
        } else if (ctx->fields[i] == ctx->ipaddressfld) {
            // ipaddress
            status = VRMR_ST_CHANGED;

            copy_field2buf(tempiface_ptr->ipv4.ipaddress,
                    field_buffer(ctx->fields[i], 0),
                    sizeof(tempiface_ptr->ipv4.ipaddress));

            if (tempiface_ptr->ipv4.ipaddress[0] != '\0' &&
                    vrmr_check_ipv4address(NULL, NULL,
                            tempiface_ptr->ipv4.ipaddress, 1) != 1) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid ipv4 address."),
                        tempiface_ptr->ipv4.ipaddress);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }

            result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                    "IPADDRESS", tempiface_ptr->ipv4.ipaddress, 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                edit_interface_temp_free(tempiface_ptr);
                return (-1);
            }

            /* example: "interface 'lan' has been changed: IP address is now set
             * to '1.2.3.4' (was: '4.3.2.1')." */
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_IPADDRESS,
                    STR_IS_NOW_SET_TO, tempiface_ptr->ipv4.ipaddress, STR_WAS,
                    iface_ptr->ipv4.ipaddress);
        } else if (ctx->fields[i] == ctx->ip6addressfld) {
#ifdef IPV6_ENABLED
            // ipaddress
            status = VRMR_ST_CHANGED;

            copy_field2buf(tempiface_ptr->ipv6.ip6,
                    field_buffer(ctx->fields[i], 0),
                    sizeof(tempiface_ptr->ipv6.ip6));

            /* ncurses has no TYPE_IPV6, so nothing else has looked at this
             * field: it ends up in ip6tables command lines */
            if (tempiface_ptr->ipv6.ip6[0] != '\0' &&
                    vrmr_check_ipv6address(
                            NULL, NULL, tempiface_ptr->ipv6.ip6, 0) != 1) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid ipv6 "
                                "address."),
                        tempiface_ptr->ipv6.ip6);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }

            result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                    "IPV6ADDRESS", tempiface_ptr->ipv6.ip6, 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                edit_interface_temp_free(tempiface_ptr);
                return (-1);
            }

            /* example: "interface 'lan' has been changed: IP address is now set
             * to '1.2.3.4' (was: '4.3.2.1')." */
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_IP6ADDRESS,
                    STR_IS_NOW_SET_TO, tempiface_ptr->ipv6.ip6, STR_WAS,
                    iface_ptr->ipv6.ip6);
#endif
        } else if (ctx->fields[i] == ctx->dynamicfld) {
            // active
            status = VRMR_ST_CHANGED;

            if (strncasecmp(field_buffer(ctx->fields[i], 0), "X",
                        1) == 0) {
                tempiface_ptr->dynamic = 1;

                result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                        "IPADDRESS", "dynamic", 1, VRMR_TYPE_INTERFACE);
                if (result < 0) {
                    vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                    edit_interface_temp_free(tempiface_ptr);
                    return (-1);
                }
            } else if (strncasecmp(field_buffer(ctx->fields[i], 0),
                               " ", 1) == 0) {
                tempiface_ptr->dynamic = 0;

                result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                        "IPADDRESS", tempiface_ptr->ipv4.ipaddress, 1,
                        VRMR_TYPE_INTERFACE);
                if (result < 0) {
                    vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                    edit_interface_temp_free(tempiface_ptr);
                    return (-1);
                }
            } else {
                tempiface_ptr->dynamic = -1;
            }

            /* example: "interface 'lan' has been changed: dynamic IP address is
             * now set to 'Yes' (was: 'No')." */
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_DYNAMICIP,
                    STR_IS_NOW_SET_TO, tempiface_ptr->dynamic ? "Yes" : "No",
                    STR_WAS, iface_ptr->dynamic ? "Yes" : "No");
        } else if (ctx->fields[i] == ctx->devicefld) {
            status = VRMR_ST_CHANGED;

            copy_field2buf(tempiface_ptr->device,
                    field_buffer(ctx->fields[i], 0),
                    sizeof(tempiface_ptr->device));

            /* free text in the form, and a bare word in a shell command */
            if (vrmr_validate_devicename(tempiface_ptr->device) < 0) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid device "
                                "name."),
                        tempiface_ptr->device);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }

            result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                    "DEVICE", tempiface_ptr->device, 1, VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                edit_interface_temp_free(tempiface_ptr);
                return (-1);
            }

            /* example: "interface 'lan' has been changed: device is now set to
             * 'eth0' (was: 'eth1')." */
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_DEVICE,
                    STR_IS_NOW_SET_TO, tempiface_ptr->device, STR_WAS,
                    iface_ptr->device);

            /*  if the devicename indicates a virtual
                interface, set virtual to TRUE. */
            if (vrmr_interface_check_devicename(tempiface_ptr->device) == 0 &&
                    strncasecmp(field_buffer(ctx->fields[i], 0), "X",
                            1) != 0) {
                tempiface_ptr->device_virtual = 1;

                result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                        "VIRTUAL", tempiface_ptr->device_virtual ? "Yes" : "No",
                        1, VRMR_TYPE_INTERFACE);
                if (result < 0) {
                    vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                    edit_interface_temp_free(tempiface_ptr);
                    return (-1);
                }

                /* example: "interface 'lan' has been changed: virtual is now
                 * set to 'Yes' (was: 'No')." */
                vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                        iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_VIRTUAL,
                        STR_IS_NOW_SET_TO,
                        tempiface_ptr->device_virtual ? "Yes" : "No", STR_WAS,
                        iface_ptr->device_virtual ? "Yes" : "No");
            }
        } else if (ctx->fields[i] == ctx->commentfld) {
            (void)field_buffer_trimmed(
                    ctx->fields[i], comment, sizeof(comment));
            result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                    "COMMENT", comment, 1, VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                edit_interface_temp_free(tempiface_ptr);
                return (-1);
            }

            /* example: "interface 'lan' has been changed: the comment was
             * changed." */
            vrmr_audit("%s '%s' %s: %s.", STR_INTERFACE, iface_ptr->name,
                    STR_HAS_BEEN_CHANGED, STR_COMMENT_CHANGED);
        } else if (ctx->fields[i] == ctx->devicevirtualfld) {
            status = VRMR_ST_CHANGED;

            if (strncasecmp(field_buffer(ctx->fields[i], 0), "X",
                        1) == 0) {
                tempiface_ptr->device_virtual = 1;
            } else {
                tempiface_ptr->device_virtual = 0;
            }

            result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                    "VIRTUAL", tempiface_ptr->device_virtual ? "Yes" : "No", 1,
                    VRMR_TYPE_INTERFACE);
            if (result < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                edit_interface_temp_free(tempiface_ptr);
                return (-1);
            }

            /* example: "interface 'lan' has been changed: virtual is now set to
             * 'Yes' (was: 'No')." */
            vrmr_audit("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_INTERFACE,
                    iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_VIRTUAL,
                    STR_IS_NOW_SET_TO,
                    tempiface_ptr->device_virtual ? "Yes" : "No", STR_WAS,
                    iface_ptr->device_virtual ? "Yes" : "No");
        }
        /*

         */
        else if (ctx->fields[i] == ctx->srcrtpktsfld ||
                 ctx->fields[i] == ctx->icmpredirectfld ||
                 ctx->fields[i] == ctx->sendredirectfld ||
                 ctx->fields[i] == ctx->rpfilterfld ||
                 ctx->fields[i] == ctx->logmartiansfld) {
            status = VRMR_ST_CHANGED;

            if (edit_interface_save_rules(vctx, tempiface_ptr, ctx) < 0) {
                vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                edit_interface_temp_free(tempiface_ptr);
                return (-1);
            }

            rules_changed = TRUE;
        }
    }

    if (status == VRMR_ST_CHANGED) {
        struct vrmr_list live_prot = iface_ptr->ProtectList;

        if (rules_changed == TRUE) {
            vrmr_list_cleanup(&live_prot);
            live_prot = tempiface_ptr->ProtectList;
            vrmr_list_setup(&tempiface_ptr->ProtectList, free);
        }
        *iface_ptr = *tempiface_ptr;
        iface_ptr->ProtectList = live_prot;
    }
    edit_interface_temp_free(tempiface_ptr);

    /* audit print list */
    if (rules_changed == TRUE) {
        /* example: "interface 'lan' has been changed: rules are changed: number
         * of rules: 5 (listed below)." */
        vrmr_audit("%s '%s' %s: %s: %s: %u (%s).", STR_INTERFACE,
                iface_ptr->name, STR_HAS_BEEN_CHANGED, STR_RULES_ARE_CHANGED,
                STR_NUMBER_OF_RULES, iface_ptr->ProtectList.len,
                STR_LISTED_BELOW);

        int i;
        for (i = 1, d_node = iface_ptr->ProtectList.top; d_node;
                d_node = d_node->next, i++) {
            vrmr_fatal_if_null(d_node->data);
            rule_ptr = d_node->data;

            if (rule_ptr->action == VRMR_AT_PROTECT) {
                vrmr_audit("%2d: %s against %s", i,
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->danger);
            }
        }
    }

    return (retval);
}

/*
     1: ok, changes
     0: ok, no changes
    -1: error.
*/
static int edit_iface_enter(struct ui_view *view, struct ui_app *app)
{
    struct edit_iface_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F5";
    ctx->key_choices[2] = "F6";
    ctx->key_choices[3] = "F7";
    ctx->key_choices[4] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("advanced");
    ctx->cmd_choices[2] = gettext("shaping");
    ctx->cmd_choices[3] = gettext("tcpmss");
    ctx->cmd_choices[4] = gettext("back");
    ctx->topbar.title = gettext("Edit Interface");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 5;
    return 0;
}

static const struct ui_topbar *edit_iface_topbar(struct ui_view *view)
{
    struct edit_iface_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static int edit_iface_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct edit_iface_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->form == NULL || ctx->fields == NULL)
        return 0;
    cur = current_field(ctx->form);
    vrmr_fatal_if_null(cur);

    /* comment */
    if (cur == ctx->commentfld) {
        not_defined = !(nav_field_comment(ctx->form, ch));
    }
    /* active */
    else if (cur == ctx->activefld) {
        not_defined = !(nav_field_yesno(ctx->form, ch));
    }
    /* dynamic */
    else if (cur == ctx->dynamicfld) {
        not_defined = !(nav_field_toggleX(ctx->form, ch));

        /* set the ipaddress field to active/inactive */
        if (strncmp(field_buffer(cur, 0), "X", 1) == 0)
            field_opts_off(ctx->ipaddressfld, O_AUTOSKIP | O_ACTIVE);
        else
            field_opts_on(ctx->ipaddressfld, O_ACTIVE);
    }
    /* device virtual */
    else if (cur == ctx->devicevirtualfld || cur == ctx->srcrtpktsfld ||
             cur == ctx->icmpredirectfld || cur == ctx->sendredirectfld ||
             cur == ctx->rpfilterfld || cur == ctx->logmartiansfld) {
        not_defined = !(nav_field_toggleX(ctx->form, ch));
    } else if (cur == ctx->ipaddressfld || cur == ctx->ip6addressfld) {
        not_defined = !(nav_field_simpletext(ctx->form, ch));
    } else if (cur == ctx->devicefld && ch == 0x20) {
        struct vrmr_list iflist;
        vrmr_list_setup(&iflist, free);
        if (vrmr_get_devices(&iflist) == 0) {
            const char **devs = calloc(iflist.len + 1, sizeof(char *));
            vrmr_fatal_alloc("calloc", devs);

            int x = 0;
            for (struct vrmr_list_node *n = iflist.top; n; n = n->next) {
                vrmr_debug(NONE, "device %s", (char *)n->data);
                devs[x++] = (char *)n->data;
            }
            char cur_dev[64] = "";
            (void)strlcpy(cur_dev, (char *)field_buffer(ctx->devicefld, 0),
                    sizeof(cur_dev));
            char *ptr = selectbox(gettext("Device"),
                    gettext("Select device"), x, devs, 1, cur_dev);
            if (ptr != NULL) {
                if (ctx->devicefld != NULL && ctx->form != NULL)
                    set_field_buffer_wrap(ctx->devicefld, 0, ptr);
                free(ptr);
            }
            free(devs);
        }
        vrmr_list_cleanup(&iflist);
    } else if (cur == ctx->devicefld) {
        not_defined = !(nav_field_simpletext(ctx->form, ch));
    } else {
        not_defined = 1;
    }

    // Keys special for this window
    if (not_defined == 1) {
        switch (ch) {
            case 9: // tab
            case KEY_DOWN:
            case 10: // enter

                form_driver_wrap(ctx->form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;

            case KEY_UP:

                form_driver_wrap(ctx->form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->form, REQ_END_LINE);
                break;

            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q': {
                int retval =
                        edit_interface_save(ctx->vctx, ctx->iface_ptr, ctx);
                if (retval == -2) {
                    ctx->prev_index = -1;
                } else {
                    ctx->retval = retval;
                    view->done = true;
                }
                break;
            }

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':

                print_help(":[VUURMUUR:INTERFACES:EDIT]:");
                break;

            /* enable advanced mode */
            case KEY_F(5):
            case 'a':
            case 'A':

                ctx->advanced_mode = !ctx->advanced_mode;
                break;
            case KEY_F(6):
            case 's':
            case 'S':
                if (ctx->devicevirtualfld != NULL &&
                        field_buffer(ctx->devicevirtualfld, 0)[0] != 'X')
                    shape_iface_dialog(ctx->vctx, ctx->iface_ptr);
                else
                    vrmr_warning(VR_WARN,
                            "%s", gettext("shaping is not supported on a virtual "
                                    "interface."));
                break;
            case KEY_F(7):
            case 't':
            case 'T':
                if (ctx->devicevirtualfld != NULL &&
                        field_buffer(ctx->devicevirtualfld, 0)[0] != 'X')
                    tcpmss_iface_dialog(ctx->vctx, ctx->iface_ptr);
                else
                    vrmr_warning(VR_WARN,
                            "%s", gettext("tcpmss is not supported on a virtual "
                                    "interface."));
                break;
        }
    }

    if (ctx->form != NULL)
        edit_iface_apply_visibility(ctx);
    return 0;
}

static const struct ui_view_ops edit_iface_ops = {
    .name = "edit-interface",
    .enter = edit_iface_enter,
    .layout = edit_iface_layout,
    .draw = edit_iface_draw,
    .key = edit_iface_key,
    .topbar = edit_iface_topbar,
    .focus_win = edit_iface_focus,
    .cursor = edit_iface_cursor,
    .destroy = edit_iface_destroy,
};

static int edit_interface(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, char *name, int xre)
{
    struct ui_app *app = ui_app_current();
    struct edit_iface_ctx ctx;
    struct ui_view *view = NULL;
    struct vrmr_interface *iface_ptr = NULL;

    if (app == NULL || !app->initialized)
        return 0;

    /* search the interface in memory */
    iface_ptr = vrmr_search_interface(interfaces, name);
    vrmr_fatal_if_null(iface_ptr);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.iface_ptr = iface_ptr;
    ctx.xre = xre;
    ctx.advanced_mode = vccnf.advanced_mode != 0;
    ctx.prev_index = -1;
    ctx.retval = 0;

    view = ui_view_new(&edit_iface_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.retval);
}

static int rename_interface(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zones *zones,
        struct vrmr_rules *rules, char *cur_name_ptr, char *new_name_ptr);
static int interfaces_section_vrmr_delete_interface(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zones *zones,
        char *cur_name_ptr);

static int list_model_build(struct iface_list_ctx *ctx)
{
    int i = 0;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char temp[32 + 4 + 4] = "", *desc_ptr = NULL;
    size_t size = 0;

    ctx->desc_ready = false;
    vrmr_list_setup(&ctx->desc_list, free);
    ctx->desc_ready = true;
    ctx->list_items = ctx->interfaces->list.len;

    if (!(ctx->items = (ITEM **)calloc(ctx->list_items + 1, sizeof(ITEM *)))) {
        vrmr_error(-1, VR_ERR, gettext("calloc failed: %s"), strerror(errno));
        return (-1);
    }

    for (d_node = ctx->interfaces->list.top; d_node;
            d_node = d_node->next, i++) {
        if (!(iface_ptr = d_node->data)) {
            vrmr_error(-1, VR_INTERR, "NULL pointer");
            return (-1);
        }

        if (iface_ptr->dynamic == FALSE)
            snprintf(temp, sizeof(temp), "   %-12s  %s", iface_ptr->device,
                    iface_ptr->ipv4.ipaddress[0] == '\0'
                            ? "-"
                            : iface_ptr->ipv4.ipaddress);
        else
            snprintf(temp, sizeof(temp), "   %-12s  %s (*)", iface_ptr->device,
                    iface_ptr->ipv4.ipaddress[0] == '\0'
                            ? "-"
                            : iface_ptr->ipv4.ipaddress);

        size = StrMemLen(temp) + 1;

        if (!(desc_ptr = malloc(size))) {
            vrmr_error(
                    -1, VR_ERR, gettext("malloc failed: %s"), strerror(errno));
            return (-1);
        }

        (void)strlcpy(desc_ptr, temp, size);

        if (vrmr_list_append(&ctx->desc_list, desc_ptr) == NULL) {
            vrmr_error(-1, VR_INTERR, "vrmr_list_append() failed");
            return (-1);
        }

        /* load all interfaces into memory */
        if (!(ctx->items[i] = new_item(iface_ptr->name, desc_ptr))) {
            vrmr_error(-1, VR_INTERR, "new_item() failed");
            return (-1);
        }
    }
    ctx->items[ctx->list_items] = (ITEM *)NULL;

    if (ctx->list_items > 0) {
        ctx->top = ctx->items[0];
        ctx->bot = ctx->items[ctx->list_items - 1];
    } else {
        ctx->top = NULL;
        ctx->bot = NULL;
    }
    return 0;
}

static void list_model_free(struct iface_list_ctx *ctx)
{
    size_t i = 0;

    if (ctx->items != NULL) {
        for (i = 0; i < ctx->list_items; ++i) {
            if (ctx->items[i] != NULL)
                (void)free_item(ctx->items[i]);
        }
        free(ctx->items);
        ctx->items = NULL;
    }
    if (ctx->desc_ready) {
        vrmr_list_cleanup(&ctx->desc_list);
        ctx->desc_ready = false;
    }
    ctx->list_items = 0;
    ctx->top = NULL;
    ctx->bot = NULL;
}

static void list_widgets_free(struct iface_list_ctx *ctx)
{
    if (ctx->menu != NULL) {
        (void)unpost_menu(ctx->menu);
        (void)free_menu(ctx->menu);
        ctx->menu = NULL;
    }
    if (ctx->panel_top != NULL) {
        (void)del_panel(ctx->panel_top);
        ctx->panel_top = NULL;
    }
    if (ctx->win_top != NULL) {
        (void)ui_delwin(ctx->win_top);
        ctx->win_top = NULL;
    }
    if (ctx->panel_bot != NULL) {
        (void)del_panel(ctx->panel_bot);
        ctx->panel_bot = NULL;
    }
    if (ctx->win_bot != NULL) {
        (void)ui_delwin(ctx->win_bot);
        ctx->win_bot = NULL;
    }
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
}

static void list_widgets_build(struct iface_list_ctx *ctx, int rows, bool compact)
{
    int height = 0, width = 0, startx = 0, starty = 0;
    int menu_rows = 0;

    width = compact ? IFACE_LIST_COMPACT_WIDTH : IFACE_LIST_WIDTH;
    startx = 1;
    starty = 4;

    /* set height */
    height = (int)ctx->list_items + 8;
    if (height > rows - 8)
        height = rows - 8;

    ctx->i_yle = starty + height;
    ctx->i_xre = startx + width;

    ctx->win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(ctx->win);
    wbkgd(ctx->win, vccnf.color_win);
    keypad(ctx->win, TRUE);

    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);

    ctx->menu = new_menu((ITEM **)ctx->items);
    vrmr_fatal_if_null(ctx->menu);
    if (compact)
        menu_opts_off(ctx->menu, O_SHOWDESC);
    set_menu_win(ctx->menu, ctx->win);
    ctx->sub = derwin(ctx->win, height - 7, width - 2, 3, 1);
    vrmr_fatal_if_null(ctx->sub);
    set_menu_sub(ctx->menu, ctx->sub);

    set_menu_format(ctx->menu, height - 8, 1);

    box(ctx->win, 0, 0);
    print_in_middle(
            ctx->win, 1, 0, width, gettext("Interfaces"), vccnf.color_win);
    mvwaddch(ctx->win, 2, 0, ACS_LTEE);
    mvwhline(ctx->win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(ctx->win, 2, width - 1, ACS_RTEE);

    set_menu_back(ctx->menu, vccnf.color_win);
    set_menu_fore(ctx->menu, vccnf.color_win_rev);

    post_menu(ctx->menu);

    if (ctx->list_items > 0) {
        if (ctx->selected < 0 || (unsigned int)ctx->selected >= ctx->list_items)
            ctx->selected = 0;
        menu_rows = height - 8;
        if (menu_rows < 1)
            menu_rows = 1;
        int max_top = (ctx->list_items > (unsigned int)menu_rows)
                ? (int)ctx->list_items - menu_rows
                : 0;
        if (ctx->top_row < 0)
            ctx->top_row = 0;
        if (ctx->top_row > max_top)
            ctx->top_row = max_top;
        (void)set_top_row(ctx->menu, ctx->top_row);
        (void)set_current_item(ctx->menu, ctx->items[ctx->selected]);
    }

    mvwaddch(ctx->win, height - 5, 0, ACS_LTEE);
    mvwhline(ctx->win, height - 5, 1, ACS_HLINE, width - 2);
    mvwaddch(ctx->win, height - 5, width - 1, ACS_RTEE);

    mvwprintw(ctx->win, height - 4, 2, "<RET> %s", STR_EDIT);
    mvwprintw(ctx->win, height - 3, 2, "<INS> %s", STR_NEW);
    mvwprintw(ctx->win, height - 2, 2, "<DEL> %s", STR_REMOVE);
    if (!compact)
        mvwprintw(ctx->win, height - 4, 28, "(*) %s",
                gettext("interface IP is dynamic"));

    /* create the top and bottom fields */
    if (!(ctx->win_top = newwin(1, 6, starty + 2, width - 8))) {
        vrmr_error(-1, VR_ERR, "%s", gettext("creating window failed."));
        return;
    }
    wbkgd(ctx->win_top, vccnf.color_win);
    ctx->panel_top = new_panel(ctx->win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(ctx->win_top, "(%s)", gettext("more"));
    hide_panel(ctx->panel_top);

    if (!(ctx->win_bot = newwin(1, 6, starty + height - 5, width - 8))) {
        vrmr_error(-1, VR_ERR, "%s", gettext("creating window failed."));
        return;
    }
    wbkgd(ctx->win_bot, vccnf.color_win);
    ctx->panel_bot = new_panel(ctx->win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(ctx->win_bot, "(%s)", gettext("more"));
    hide_panel(ctx->panel_bot);
}

static int list_enter(struct ui_view *view, struct ui_app *app)
{
    struct iface_list_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "INS";
    ctx->key_choices[2] = "DEL";
    ctx->key_choices[3] = "r";
    ctx->key_choices[4] = "RET";
    ctx->key_choices[5] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("new");
    ctx->cmd_choices[2] = gettext("del");
    ctx->cmd_choices[3] = gettext("rename");
    ctx->cmd_choices[4] = gettext("edit");
    ctx->cmd_choices[5] = gettext("back");
    ctx->key_choices[6] = "t";
    ctx->cmd_choices[6] = gettext("topology");
    ctx->topbar.title = gettext("Interfaces");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 6;

    if (list_model_build(ctx) < 0) {
        ctx->failed = true;
        return 0;
    }
    ctx->selected = 0;
    ctx->top_row = 0;
    return 0;
}

static void list_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct iface_list_ctx *ctx = view->ctx;

    if (ctx->failed) {
        view->result = -1;
        view->done = true;
        return;
    }
    if (!ctx->need_reload && ctx->menu != NULL) {
        ITEM *cur = current_item(ctx->menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0)
                ctx->selected = idx;
        }
        int tr = top_row(ctx->menu);
        if (tr >= 0)
            ctx->top_row = tr;
    } else if (ctx->need_reload) {
        ctx->selected = 0;
        ctx->top_row = 0;
    }

    list_widgets_free(ctx);
    if (ctx->need_reload) {
        list_model_free(ctx);
        if (list_model_build(ctx) < 0) {
            ctx->failed = true;
            view->result = -1;
            view->done = true;
            return;
        }
        ctx->need_reload = false;
    }
    bool fits = topology_sidebar_fits(app, 1 + IFACE_LIST_COMPACT_WIDTH);
    bool compact = !ctx->topology.hidden && fits &&
                   !topology_sidebar_fits(app, 1 + IFACE_LIST_WIDTH);
    list_widgets_build(ctx, area.h, compact);
    ctx->topbar.n = fits ? 7 : 6;
    if (ui_app_top(app) == view)
        topology_sidebar_layout(&ctx->topology, app, ctx->i_xre, ctx->zones,
                ctx->interfaces);
}

static void list_draw(struct ui_view *view, struct ui_app *app)
{
    struct iface_list_ctx *ctx = view->ctx;

    ITEM *item = ctx->menu != NULL ? current_item(ctx->menu) : NULL;
    const struct vrmr_interface *iface = item != NULL
            ? vrmr_search_interface(ctx->interfaces, item_name(item)) : NULL;
    topology_sidebar_draw(&ctx->topology, ui_app_top(app) == view, iface);
    if (ctx->menu == NULL)
        return;
    if (ctx->top != NULL && !item_visible(ctx->top))
        (void)show_panel(ctx->panel_top);
    else
        (void)hide_panel(ctx->panel_top);

    if (ctx->bot != NULL && !item_visible(ctx->bot))
        (void)show_panel(ctx->panel_bot);
    else
        (void)hide_panel(ctx->panel_bot);
}

static void list_cursor(struct ui_view *view, struct ui_app *app)
{
    struct iface_list_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->menu != NULL && !ctx->topology.focused)
        pos_menu_cursor(ctx->menu);
}

static WINDOW *list_focus(struct ui_view *view)
{
    struct iface_list_ctx *ctx = view->ctx;

    return topology_sidebar_focus(&ctx->topology, ctx->win);
}

static const struct ui_topbar *list_topbar(struct ui_view *view)
{
    struct iface_list_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static int list_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct iface_list_ctx *ctx = view->ctx;
    ITEM *cur = NULL;
    char name_buf[VRMR_MAX_INTERFACE] = "";

    if (ctx->menu == NULL || topology_sidebar_key(&ctx->topology, app,
                                     1 + IFACE_LIST_COMPACT_WIDTH, ch))
        return 0;

    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10): // quit
            view->done = true;
            view->result = 0;
            break;

        case 'r':
        case 'R':

            cur = current_item(ctx->menu);
            if (cur != NULL) {
                char *cur_name_ptr = (char *)item_name(cur);
                if (cur_name_ptr != NULL) {
                    (void)strlcpy(name_buf, cur_name_ptr, sizeof(name_buf));
                    char *new_name_ptr = input_box(32,
                            gettext("Rename Interface"),
                            STR_PLEASE_ENTER_THE_NAME);
                    if (new_name_ptr != NULL) {
                        if (vrmr_validate_interfacename(
                                    new_name_ptr, ctx->reg->interfacename) ==
                                0) {
                            int result = rename_interface(ctx->vctx,
                                    ctx->interfaces, ctx->zones, ctx->rules,
                                    name_buf, new_name_ptr);
                            if (result == 0) {
                                ctx->need_reload = true;
                                ui_app_request_layout(app);
                            } else {
                                vrmr_error(
                                        -1, VR_ERR, "%s", STR_RENAME_FAILED);
                            }
                        } else {
                            vrmr_error(-1, VR_ERR, "%s.", STR_INVALID_NAME);
                        }
                        free(new_name_ptr);
                    }
                }
            }
            break;

        case KEY_IC: // insert
        case 'i':
        case 'I': {

            char *new_name_ptr = input_box(
                    32, gettext("New Interface"), STR_PLEASE_ENTER_THE_NAME);
            if (new_name_ptr != NULL) {
                if (vrmr_validate_interfacename(
                            new_name_ptr, ctx->reg->interfacename) == 0) {
                    int result =
                            vrmr_new_interface(ctx->vctx, ctx->interfaces,
                                    new_name_ptr);
                    if (result == 0) {
                        /* example: "interface '%s' has been created."
                         */
                        vrmr_audit("%s '%s' %s.", STR_INTERFACE, new_name_ptr,
                                STR_HAS_BEEN_CREATED);

                        (void)edit_interface(ctx->vctx, ctx->interfaces,
                                new_name_ptr, ctx->i_xre);
                        ctx->need_reload = true;
                        ui_app_request_layout(app);
                    } else {
                        vrmr_error(-1, VR_ERR,
                                "%s", gettext("creating new interface "
                                        "failed."));
                    }
                } else {
                    vrmr_error(-1, VR_ERR, "%s.", STR_INVALID_NAME);
                }
                free(new_name_ptr);
            }
            break;
        }

        case KEY_DC: // delete
        case 'd':
        case 'D':

            cur = current_item(ctx->menu);
            if (cur != NULL) {
                (void)strlcpy(name_buf, (char *)item_name(cur),
                        sizeof(name_buf));
                if (confirm(gettext("Delete"), gettext("Are you sure?"),
                            vccnf.color_win_note,
                            vccnf.color_win_note_rev | A_BOLD, 0) == 1) {
                    int result = interfaces_section_vrmr_delete_interface(
                            ctx->vctx, ctx->interfaces, ctx->zones, name_buf);
                    if (result < 0) {
                        vrmr_error(-1, VR_ERR,
                                gettext("deleting interface %s "
                                        "failed."),
                                name_buf);
                    }

                    ctx->need_reload = true;
                    ui_app_request_layout(app);
                }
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
            menu_driver(ctx->menu, REQ_FIRST_ITEM); // home
            break;
        case KEY_END:
            menu_driver(ctx->menu, REQ_LAST_ITEM); // end
            break;

        case 32: // space
        case KEY_RIGHT:
        case 10: // enter
        case 'e':
        case 'E':

            cur = current_item(ctx->menu);
            if (cur != NULL) {
                (void)strlcpy(name_buf, (char *)item_name(cur),
                        sizeof(name_buf));
                int result = edit_interface(ctx->vctx, ctx->interfaces,
                        name_buf, ctx->i_xre);
                if (result == 1) {
                    ctx->need_reload = true;
                    ui_app_request_layout(app);
                }
            }
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':

            print_help(":[VUURMUUR:INTERFACES]:");
            break;
    }
    return 0;
}

static void list_destroy(struct ui_view *view)
{
    struct iface_list_ctx *ctx = view->ctx;

    if (ctx == NULL)
        return;
    topology_sidebar_destroy(&ctx->topology);
    list_widgets_free(ctx);
    list_model_free(ctx);
}

static const struct ui_view_ops list_ops = {
    .name = "interfaces-list",
    .enter = list_enter,
    .layout = list_layout,
    .draw = list_draw,
    .key = list_key,
    .topbar = list_topbar,
    .focus_win = list_focus,
    .cursor = list_cursor,
    .destroy = list_destroy,
};

static int rename_interface(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zones *zones,
        struct vrmr_rules *rules, char *cur_name_ptr, char *new_name_ptr)
{
    int result = 0;
    struct vrmr_interface *iface_ptr = NULL;
    struct vrmr_zone *zone_ptr = NULL;
    struct vrmr_list_node *zone_d_node = NULL, *iface_d_node = NULL;
    char save_name[VRMR_MAX_INTERFACE] = "";
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    int rules_changed = 0, networks_changed = 0;

    vrmr_fatal_if_null(cur_name_ptr);
    vrmr_fatal_if_null(new_name_ptr);
    vrmr_fatal_if_null(interfaces);
    vrmr_fatal_if_null(zones);

    /* for audit log */
    (void)strlcpy(save_name, cur_name_ptr, sizeof(save_name));

    /* get the int from the list */
    if (!(iface_ptr = vrmr_search_interface(interfaces, cur_name_ptr))) {
        vrmr_error(-1, VR_INTERR, "interface not found");
        return (-1);
    }

    if (strcmp(cur_name_ptr, new_name_ptr) == 0 ||
            vrmr_search_interface(interfaces, new_name_ptr) != NULL) {
        vrmr_error(-1, VR_ERR, gettext("interface '%s' already exists."),
                new_name_ptr);
        return (-1);
    }
    if (strlcpy(iface_ptr->name, new_name_ptr, sizeof(iface_ptr->name)) >=
            sizeof(iface_ptr->name)) {
        vrmr_error(-1, VR_INTERR, "buffer overflow");
        return (-1);
    }
    (void)strlcpy(iface_ptr->name, cur_name_ptr, sizeof(iface_ptr->name));

    /*  rename in the backend.The backend will report errors if there
        are any. */
    result = vctx->af->rename(vctx->ifac_backend, cur_name_ptr, new_name_ptr,
            VRMR_TYPE_INTERFACE);
    if (result != 0) {
        return (-1);
    }

    (void)strlcpy(iface_ptr->name, new_name_ptr, sizeof(iface_ptr->name));

    /* update references in the networks */
    for (zone_d_node = zones->list.top; zone_d_node;
            zone_d_node = zone_d_node->next) {
        if (!(zone_ptr = zone_d_node->data)) {
            vrmr_error(-1, VR_INTERR, "NULL pointer");
            goto rollback;
        }

        if (zone_ptr->type == VRMR_TYPE_NETWORK) {
            for (iface_d_node = zone_ptr->InterfaceList.top; iface_d_node;
                    iface_d_node = iface_d_node->next) {
                if (!(iface_ptr = iface_d_node->data)) {
                    vrmr_error(-1, VR_INTERR, "NULL pointer");
                    goto rollback;
                }

                if (iface_ptr == vrmr_search_interface(
                                        interfaces, new_name_ptr)) {
                    if (vrmr_zones_network_save_interfaces(vctx, zone_ptr) <
                            0) {
                        vrmr_error(-1, VR_ERR,
                                "%s", gettext("saving to backend failed"));
                        goto rollback;
                    }
                    networks_changed = 1;
                    break;
                }
            }
        }
    }

    /* update references in the rules */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        rule_ptr = d_node->data;
        if (rule_ptr == NULL) {
            vrmr_error(-1, VR_INTERR, "NULL pointer");
            goto rollback;
        }
        if (rule_ptr->opt != NULL) {
            if (strcmp(rule_ptr->opt->in_int, save_name) == 0) {
                (void)strlcpy(rule_ptr->opt->in_int, new_name_ptr,
                        sizeof(rule_ptr->opt->in_int));
                rules_changed = 1;
            }
            if (strcmp(rule_ptr->opt->out_int, save_name) == 0) {
                (void)strlcpy(rule_ptr->opt->out_int, new_name_ptr,
                        sizeof(rule_ptr->opt->out_int));
                rules_changed = 1;
            }
            if (strcmp(rule_ptr->opt->via_int, save_name) == 0) {
                (void)strlcpy(rule_ptr->opt->via_int, new_name_ptr,
                        sizeof(rule_ptr->opt->via_int));
                rules_changed = 1;
            }
        }
    }
    if (rules_changed == 1) {
        if (vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR, "%s", gettext("saving rules failed."));
            goto rollback;
        }
    }

    /* example: "interface 'lan' has been renamed to 'wan'." */
    vrmr_audit("%s '%s' %s '%s'.", STR_INTERFACE, save_name,
            STR_HAS_BEEN_RENAMED_TO, new_name_ptr);
    return (0);

rollback:
    if (rules_changed == 1) {
        int reverted = 0;

        for (d_node = rules->list.top; d_node; d_node = d_node->next) {
            rule_ptr = d_node->data;
            if (rule_ptr == NULL || rule_ptr->opt == NULL)
                continue;
            if (strcmp(rule_ptr->opt->in_int, new_name_ptr) == 0) {
                (void)strlcpy(rule_ptr->opt->in_int, save_name,
                        sizeof(rule_ptr->opt->in_int));
                reverted = 1;
            }
            if (strcmp(rule_ptr->opt->out_int, new_name_ptr) == 0) {
                (void)strlcpy(rule_ptr->opt->out_int, save_name,
                        sizeof(rule_ptr->opt->out_int));
                reverted = 1;
            }
            if (strcmp(rule_ptr->opt->via_int, new_name_ptr) == 0) {
                (void)strlcpy(rule_ptr->opt->via_int, save_name,
                        sizeof(rule_ptr->opt->via_int));
                reverted = 1;
            }
        }
        if (reverted == 1 &&
                vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR,
                    "%s", gettext("rolling back interface rename in rules "
                            "failed."));
        }
    }

    iface_ptr = vrmr_search_interface(interfaces, new_name_ptr);
    if (iface_ptr != NULL)
        (void)strlcpy(iface_ptr->name, save_name, sizeof(iface_ptr->name));

    if (networks_changed == 1) {
        for (zone_d_node = zones->list.top; zone_d_node;
                zone_d_node = zone_d_node->next) {
            zone_ptr = zone_d_node->data;
            if (zone_ptr == NULL || zone_ptr->type != VRMR_TYPE_NETWORK)
                continue;
            for (iface_d_node = zone_ptr->InterfaceList.top; iface_d_node;
                    iface_d_node = iface_d_node->next) {
                iface_ptr = iface_d_node->data;
                if (iface_ptr != NULL &&
                        strcmp(iface_ptr->name, save_name) == 0) {
                    if (vrmr_zones_network_save_interfaces(vctx, zone_ptr) <
                            0) {
                        vrmr_error(-1, VR_ERR,
                                "%s", gettext("rolling back interface rename in "
                                        "network failed."));
                    }
                    break;
                }
            }
        }
    }

    if (vctx->af->rename(vctx->ifac_backend, new_name_ptr, save_name,
                VRMR_TYPE_INTERFACE) != 0) {
        vrmr_error(-1, VR_ERR,
                "%s", gettext("rolling back interface rename failed."));
    }
    return (-1);
}

static int interfaces_section_vrmr_delete_interface(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zones *zones,
        char *cur_name_ptr)
{
    int result = 0;
    struct vrmr_interface *iface_ptr = NULL;
    char save_name[VRMR_MAX_INTERFACE] = "";

    vrmr_fatal_if_null(cur_name_ptr);
    vrmr_fatal_if_null(interfaces);

    /* for audit log */
    (void)strlcpy(save_name, cur_name_ptr, sizeof(save_name));

    if (!(iface_ptr = vrmr_search_interface(interfaces, cur_name_ptr))) {
        vrmr_error(-1, VR_INTERR, "search_interface() failed");
        return (-1);
    }

    if (iface_ptr->refcnt_network > 0) {
        vrmr_error(-1, VR_ERR,
                "interface '%s' is still attached to %u network(s).",
                iface_ptr->name, iface_ptr->refcnt_network);
        return (-1);
    }

    result = vrmr_delete_interface(vctx, interfaces, iface_ptr->name);
    if (result < 0) {
        return (-1);
    }

    /* drop effective interface entries pointing at the freed interface */
    (void)vrmr_zones_resolve_via(zones);

    /* example: "interface 'lan' has been deleted." */
    vrmr_audit("%s '%s' %s.", STR_INTERFACE, save_name, STR_HAS_BEEN_DELETED);
    return (0);
}

void interfaces_section(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zones *zones,
        struct vrmr_rules *rules, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct iface_list_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return;

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.interfaces = interfaces;
    ctx.zones = zones;
    ctx.rules = rules;
    ctx.reg = reg;

    view = ui_view_new(&list_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
}
