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
#include "gui.h"
#include "config.h"
#include <ctype.h>
#include <stdarg.h>

#define CONFIG_AUDIT_MAX 64
static char config_audit_lines[CONFIG_AUDIT_MAX][512];
static size_t config_audit_lines_n = 0;

void config_audit_queue(const char *fmt, ...)
{
    va_list ap;

    if (config_audit_lines_n >= CONFIG_AUDIT_MAX)
        return;
    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(config_audit_lines[config_audit_lines_n],
            sizeof(config_audit_lines[0]), fmt, ap);
    va_end(ap);
    config_audit_lines_n++;
}

void config_audit_commit(void)
{
    for (size_t i = 0; i < config_audit_lines_n; i++)
        vrprint.audit("%s", config_audit_lines[i]);
    config_audit_lines_n = 0;
}

void config_audit_clear(void)
{
    config_audit_lines_n = 0;
}

#define VROPT_GENERAL gettext("General")
#define VROPT_CONNECTIONS gettext("Connections")
#define VROPT_INTERFACES gettext("Interfaces")
#define VROPT_SYSPROT gettext("System Protection")
#define VROPT_CONNTRACK gettext("Conntrack")
#define VROPT_LOGGING gettext("Logging")
#define VROPT_MODULES gettext("Modules")
#define VROPT_PLUGINS gettext("Plugins")
#define VROPT_CAPS gettext("Capabilities")

struct config_form_state {
    PANEL *panel;
    WINDOW *win;
    WINDOW *sub;
    FIELD **fields;
    FORM *form;
    size_t n_fields;
};

#define CONFIG_FORM_MAX_FIELDS 12
#define CONFIG_FORM_BUF_SIZE 256

struct config_form_snapshot {
    bool valid;
    int cur_field;
    size_t n_fields;
    char buf[CONFIG_FORM_MAX_FIELDS][CONFIG_FORM_BUF_SIZE];
    bool changed[CONFIG_FORM_MAX_FIELDS];
};

static void config_form_capture(struct config_form_state *state,
        struct config_form_snapshot *snap)
{
    FIELD *cur = NULL;
    size_t i = 0;

    memset(snap, 0, sizeof(*snap));
    if (state->form == NULL)
        return;
    snap->valid = true;
    snap->n_fields = state->n_fields;
    cur = current_field(state->form);
    if (cur != NULL) {
        int idx = field_index(cur);
        if (idx >= 0 && (size_t)idx < state->n_fields)
            snap->cur_field = idx;
    }
    for (i = 0; i < state->n_fields &&
                i < CONFIG_FORM_MAX_FIELDS;
            i++) {
        if (state->fields[i] == NULL)
            continue;
        (void)field_buffer_trimmed(state->fields[i], snap->buf[i],
                sizeof(snap->buf[i]));
        snap->changed[i] =
                (field_status(state->fields[i]) == TRUE);
    }
}

static void config_form_restore(struct config_form_state *state,
        const struct config_form_snapshot *snap)
{
    size_t i = 0;

    if (snap == NULL || !snap->valid || state->form == NULL)
        return;
    for (i = 0; i < state->n_fields &&
                i < CONFIG_FORM_MAX_FIELDS && i < snap->n_fields;
            i++) {
        if (state->fields[i] == NULL)
            continue;
        set_field_buffer_wrap(
                state->fields[i], 0, snap->buf[i]);
        set_field_status(state->fields[i],
                snap->changed[i] ? TRUE : FALSE);
    }
    if (snap->cur_field >= 0 &&
            (size_t)snap->cur_field < state->n_fields &&
            state->fields[snap->cur_field] != NULL) {
        (void)set_current_field(state->form,
                state->fields[snap->cur_field]);
    }
}

/* clean up for all config windows */
static void edit_config_destroy(struct config_form_state *state)
{
    size_t i = 0;

    if (state->form != NULL) {
        (void)unpost_form(state->form);
        (void)free_form(state->form);
        state->form = NULL;
    }
    if (state->fields != NULL) {
        for (i = 0; i < state->n_fields; i++) {
            if (state->fields[i] != NULL)
                (void)free_field(state->fields[i]);
        }
        free(state->fields);
        state->fields = NULL;
    }
    state->n_fields = 0;
    if (state->sub != NULL) {
        (void)ui_delwin(state->sub);
        state->sub = NULL;
    }
    if (state->panel != NULL) {
        (void)del_panel(state->panel);
        state->panel = NULL;
    }
    if (state->win != NULL) {
        (void)ui_delwin(state->win);
        state->win = NULL;
    }
}

static int config_write_draft(
        struct vrmr_config *conf, struct vrmr_config *draft)
{
    int retval = 0;

    if (memcmp(draft, conf, sizeof(*draft)) != 0) {
        if (vrmr_write_configfile(draft->configfile, draft) < 0) {
            vrmr_error(-1, VR_ERR, gettext("writing configfile failed."));
            config_audit_clear();
            retval = -1;
        } else {
            *conf = *draft;
            config_audit_commit();
        }
    } else {
        config_audit_clear();
    }
    return (retval);
}

struct genconfig_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    struct config_form_snapshot snap;
    struct config_form_state ui;
    FIELD *iptableslocfld, *iptablesrestorelocfld, *ip6tableslocfld,
            *ip6tablesrestorelocfld, *tclocfld, *max_permission, *sysctllocfld;
    FIELD *prev_draw;
    int result;
    bool done;
};

static void edit_genconfig_init(struct genconfig_view_ctx *ctx,
        int height, int width, int starty, int startx)
{
    struct vrmr_config *conf = ctx->conf;
    int rows = 0, cols = 0;
    size_t i = 0;
    char number[5];

    ctx->ui.n_fields = 7;
    ctx->ui.fields =
            (FIELD **)calloc(ctx->ui.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->ui.fields);

    /* external programs */
    ctx->iptableslocfld = (ctx->ui.fields[0] = new_field_wrap(
                                        1, 64, 1, 1, 0, 0)); /* iptables */
    ctx->iptablesrestorelocfld =
            (ctx->ui.fields[1] =
                            new_field_wrap(1, 64, 3, 1, 0, 0)); /*  */
    ctx->ip6tableslocfld = (ctx->ui.fields[2] = new_field_wrap(
                                         1, 64, 5, 1, 0, 0)); /* ip6tables */
    ctx->ip6tablesrestorelocfld =
            (ctx->ui.fields[3] = new_field_wrap(1, 64, 7, 1, 0, 0));
    ctx->tclocfld = (ctx->ui.fields[4] =
                                  new_field_wrap(1, 64, 9, 1, 0, 0)); /*  */
    /* Config file permissions */
    ctx->max_permission = (ctx->ui.fields[5] = new_field_wrap(1, 4,
                                        11, 1, 0, 0)); /* max_permissions */
    ctx->sysctllocfld = (ctx->ui.fields[6] = new_field_wrap(
                                      1, 64, 13, 1, 0, 0)); /*  */

    /* terminate */
    ctx->ui.fields[ctx->ui.n_fields] = NULL;

    ctx->ui.win = create_newwin(height, width, starty, startx,
            gettext("Edit Config: General"), vccnf.color_win);
    ctx->ui.panel = new_panel(ctx->ui.win);

    /* set buffers - first the visible, then the label */
    set_field_buffer_wrap(ctx->iptableslocfld, 0, conf->iptables_location);
    set_field_buffer_wrap(
            ctx->iptablesrestorelocfld, 0, conf->iptablesrestore_location);
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(
            ctx->ip6tableslocfld, 0, conf->ip6tables_location);
    set_field_buffer_wrap(ctx->ip6tablesrestorelocfld, 0,
            conf->ip6tablesrestore_location);
#endif
    set_field_buffer_wrap(ctx->tclocfld, 0, conf->tc_location);
    (void)snprintf(number, sizeof(number), "%o", conf->max_permission);
    set_field_buffer_wrap(ctx->max_permission, 0, number);
    set_field_buffer_wrap(ctx->sysctllocfld, 0, conf->sysctl_location);

    for (i = 0; i < ctx->ui.n_fields; i++) {
        set_field_back(ctx->ui.fields[i], vccnf.color_win_rev | A_BOLD);
        field_opts_off(ctx->ui.fields[i], O_AUTOSKIP);
        set_field_status(ctx->ui.fields[i], FALSE);
    }

#ifndef IPV6_ENABLED
    set_field_back(ctx->ip6tableslocfld, vccnf.color_win | A_BOLD);
    field_opts_on(ctx->ip6tableslocfld, O_AUTOSKIP);
    field_opts_off(ctx->ip6tableslocfld, O_ACTIVE);
    set_field_back(ctx->ip6tablesrestorelocfld, vccnf.color_win | A_BOLD);
    field_opts_on(ctx->ip6tablesrestorelocfld, O_AUTOSKIP);
    field_opts_off(ctx->ip6tablesrestorelocfld, O_ACTIVE);
#endif

    // Create the form and post it
    ctx->ui.form = new_form(ctx->ui.fields);
    // Calculate the area required for the form
    scale_form(ctx->ui.form, &rows, &cols);
    keypad(ctx->ui.win, TRUE);
    // Set main window and sub window
    set_form_win(ctx->ui.form, ctx->ui.win);
    ctx->ui.sub = derwin(ctx->ui.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->ui.sub);
    set_form_sub(ctx->ui.form, ctx->ui.sub);
    post_form(ctx->ui.form);

    /* print labels */
    mvwprintw(ctx->ui.win, 1, 2,
            gettext("Iptables location (full path):"));
    mvwprintw(ctx->ui.win, 3, 2,
            gettext("Iptables-restore location (full path):"));
#ifdef IPV6_ENABLED
    mvwprintw(ctx->ui.win, 5, 2,
            gettext("Ip6tables location (full path):"));
    mvwprintw(ctx->ui.win, 7, 2,
            gettext("Ip6tables-restore location (full path):"));
#endif
    mvwprintw(ctx->ui.win, 9, 2, gettext("Tc location (full path):"));
    mvwprintw(ctx->ui.win, 11, 2,
            gettext("Maximum config and log file and dir permissions "
                    "(octal):"));
    mvwprintw(
            ctx->ui.win, 13, 2, gettext("Sysctl location (full path):"));
}

static void edit_genconfig_save(struct genconfig_view_ctx *ctx)
{
    struct vrmr_config *conf = &ctx->draft;
    /* check for changed fields */
    for (size_t i = 0; i < ctx->ui.n_fields; i++) {
        /* we only act if a field is changed */
        if (field_status(ctx->ui.fields[i]) == FALSE)
            continue;

        if (ctx->ui.fields[i] == ctx->iptableslocfld) {
            /* iptables location */
            copy_field2buf(conf->iptables_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->iptables_location));

            vrmr_sanitize_path(conf->iptables_location,
                    sizeof(conf->iptables_location));

            config_audit_queue("'iptables location' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->iptables_location);
        } else if (ctx->ui.fields[i] ==
                   ctx->iptablesrestorelocfld) {
            /* iptables-restore location */
            copy_field2buf(conf->iptablesrestore_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->iptablesrestore_location));

            vrmr_sanitize_path(conf->iptablesrestore_location,
                    sizeof(conf->iptablesrestore_location));

            config_audit_queue("'iptables-restore location' %s '%s'.",
                    STR_IS_NOW_SET_TO, conf->iptablesrestore_location);
        }
#ifdef IPV6_ENABLED
        else if (ctx->ui.fields[i] == ctx->ip6tableslocfld) {
            /* ip6tables location */
            copy_field2buf(conf->ip6tables_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->ip6tables_location));

            vrmr_sanitize_path(conf->ip6tables_location,
                    sizeof(conf->ip6tables_location));

            config_audit_queue("'ip6tables location' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->ip6tables_location);
        } else if (ctx->ui.fields[i] ==
                   ctx->ip6tablesrestorelocfld) {
            /* ip6tables-restore location */
            copy_field2buf(conf->ip6tablesrestore_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->ip6tablesrestore_location));

            vrmr_sanitize_path(conf->ip6tablesrestore_location,
                    sizeof(conf->ip6tablesrestore_location));

            config_audit_queue("'ip6tables-restore location' %s '%s'.",
                    STR_IS_NOW_SET_TO, conf->ip6tablesrestore_location);
        }
#endif
        else if (ctx->ui.fields[i] == ctx->tclocfld) {
            /* tc location */
            copy_field2buf(conf->tc_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->tc_location));

            vrmr_sanitize_path(
                    conf->tc_location, sizeof(conf->tc_location));

            config_audit_queue("'tc location' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->tc_location);
        } else if (ctx->ui.fields[i] == ctx->max_permission) {
            char buf[5];
            char *endptr;
            long int newval;

            /* maximum file permissions */
            copy_field2buf(buf, field_buffer(ctx->ui.fields[i], 0),
                    sizeof(buf));

            /* Parse it as an octal mode into a signed value wide enough to
             * catch strtol overflow before converting to mode_t */
            errno = 0;
            newval = strtol(buf, &endptr, 8);

            /* If strtol fails, it will set endptr to buf. Also check that
             * there was no trailing garbage, that the input starts with an
             * octal digit (no leading whitespace or sign), that strtol did not
             * overflow, and that the value is a valid permission mode
             * (0..0777, never the VRMR_ANY_PERMISSION sentinel). */
            if (buf[0] >= '0' && buf[0] <= '7' && endptr != buf &&
                    *endptr == '\0' && errno != ERANGE && newval >= 0 &&
                    newval <= 0777 &&
                    (mode_t)newval != VRMR_ANY_PERMISSION) {
                conf->max_permission = (mode_t)newval;
            } else {
                vrmr_warning("Warning",
                        "Invalid MAX_PERMISSION setting: %s. It should be an "
                        "octal permission number. Using default (%o).",
                        buf, VRMR_DEFAULT_MAX_PERMISSION);
                conf->max_permission = VRMR_DEFAULT_MAX_PERMISSION;
            }

            config_audit_queue("'maximum permissions' %s '%o'.", STR_IS_NOW_SET_TO,
                    conf->max_permission);
        } else if (ctx->ui.fields[i] == ctx->sysctllocfld) {
            /* tc location */
            copy_field2buf(conf->sysctl_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->sysctl_location));

            vrmr_sanitize_path(
                    conf->sysctl_location, sizeof(conf->sysctl_location));

            config_audit_queue("'sysctl location' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->sysctl_location);
        } else {
            vrmr_fatal("unknown field");
        }
    }
}

static void genconfig_finish(struct genconfig_view_ctx *ctx)
{
    if (ctx->done)
        return;
    edit_genconfig_save(ctx);
    ctx->result = 0;
    /* write configfile only when something changed and the write succeeds */
    if (memcmp(&ctx->draft, ctx->conf, sizeof(ctx->draft)) != 0) {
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

static void genconfig_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct genconfig_view_ctx *ctx = view->ctx;
    int height = 18, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (ctx->ui.form != NULL)
        config_form_capture(&ctx->ui, &ctx->snap);
    edit_config_destroy(&ctx->ui);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    edit_genconfig_init(ctx, height, width, starty, startx);
    config_form_restore(&ctx->ui, &ctx->snap);
    ctx->prev_draw = NULL;
}

static void genconfig_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct genconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->ui.form == NULL)
        return;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return;
    draw_field_active_mark(cur, ctx->prev_draw, ctx->ui.win,
            ctx->ui.form, vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;
}

static int genconfig_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct genconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->ui.form == NULL)
        return 0;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return 0;
    if (cur == ctx->iptableslocfld ||
            cur == ctx->iptablesrestorelocfld ||
            cur == ctx->sysctllocfld ||
#ifdef IPV6_ENABLED
            cur == ctx->ip6tableslocfld ||
            cur == ctx->ip6tablesrestorelocfld ||
#endif
            cur == ctx->tclocfld || cur == ctx->max_permission) {
        not_defined = !(nav_field_simpletext(ctx->ui.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                genconfig_finish(ctx);
                view->result = ctx->result;
                view->done = true;
                return 0;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                // Go to next field
                form_driver_wrap(ctx->ui.form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->ui.form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->ui.form, REQ_PREV_CHAR) ==
                        E_OK)
                    form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_DC:
                form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:CONFIG:GENERAL]:");
                break;

            default:
                /* If this is a normal character, it gets printed into the
                 * field */
                form_driver_wrap(ctx->ui.form, ch);
                break;
        }
    }
    return 0;
}

static void genconfig_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct genconfig_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->ui.form != NULL)
        pos_form_cursor(ctx->ui.form);
}

static WINDOW *genconfig_view_focus(struct ui_view *view)
{
    struct genconfig_view_ctx *ctx = view->ctx;

    return ctx->ui.win;
}

static void genconfig_view_destroy(struct ui_view *view)
{
    struct genconfig_view_ctx *ctx = view->ctx;

    edit_config_destroy(&ctx->ui);
}

static const struct ui_view_ops genconfig_view_ops = {
    .name = "config-general",
    .layout = genconfig_view_layout,
    .draw = genconfig_view_draw,
    .key = genconfig_view_key,
    .cursor = genconfig_view_cursor,
    .focus_win = genconfig_view_focus,
    .destroy = genconfig_view_destroy,
};

int edit_genconfig(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct genconfig_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = *conf;
    view = ui_view_new(&genconfig_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.result);
}

struct intconfig_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    struct config_form_snapshot snap;
    struct config_form_state ui;
    FIELD *dynchkfld, *dynchkintfld;
    char number[5];
    FIELD *prev_draw;
    int result;
    bool done;
};

static void edit_intconfig_init(struct intconfig_view_ctx *ctx,
        int height, int width, int starty, int startx)
{
    struct vrmr_config *conf = ctx->conf;
    int rows = 0, cols = 0;
    size_t i = 0;

    ctx->ui.n_fields = 2;
    ctx->ui.fields =
            (FIELD **)calloc(ctx->ui.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ctx->ui.fields);

    ctx->dynchkfld =
            (ctx->ui.fields[0] = new_field_wrap(1, 1, 1, 1, 0, 0));
    ctx->dynchkintfld =
            (ctx->ui.fields[1] = new_field_wrap(1, 4, 3, 20, 0, 0));
    /* terminate */
    ctx->ui.fields[ctx->ui.n_fields] = NULL;

    ctx->ui.win = create_newwin(height, width, starty, startx,
            gettext("Edit Config: Interfaces"), vccnf.color_win);
    ctx->ui.panel = new_panel(ctx->ui.win);

    /* set buffers - first the visible, then the label */
    set_field_buffer_wrap(
            ctx->dynchkfld, 0, conf->dynamic_changes_check ? "X" : " ");
    (void)snprintf(ctx->number, sizeof(ctx->number), "%u",
            conf->dynamic_changes_interval);
    set_field_buffer_wrap(ctx->dynchkintfld, 0, ctx->number);

    for (i = 0; i < ctx->ui.n_fields; i++) {
        set_field_back(ctx->ui.fields[i], vccnf.color_win_rev | A_BOLD);
        field_opts_off(ctx->ui.fields[i], O_AUTOSKIP);
        set_field_status(ctx->ui.fields[i], FALSE);
    }
    /* toggle */
    set_field_back(ctx->dynchkfld, vccnf.color_win);

    // Create the form and post it
    ctx->ui.form = new_form(ctx->ui.fields);
    // Calculate the area required for the form
    scale_form(ctx->ui.form, &rows, &cols);
    keypad(ctx->ui.win, TRUE);
    // Set main window and sub window
    set_form_win(ctx->ui.form, ctx->ui.win);
    ctx->ui.sub = derwin(ctx->ui.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->ui.sub);
    set_form_sub(ctx->ui.form, ctx->ui.sub);

    post_form(ctx->ui.form);

    /* print labels */
    mvwprintw(ctx->ui.win, 2, 2, "[");
    mvwprintw(ctx->ui.win, 2, 4, "]");
    mvwprintw(ctx->ui.win, 2, 7,
            gettext("check dynamic interfaces for changes."));
    mvwprintw(ctx->ui.win, 4, 2, gettext("Check interval:"));
    mvwprintw(ctx->ui.win, 4, 28, gettext("sec."));
}

static void edit_intconfig_save(struct intconfig_view_ctx *ctx)
{
    struct vrmr_config *conf = &ctx->draft;
    int interval = 0;
    size_t i = 0;

    /* check for changed fields */
    for (i = 0; i < ctx->ui.n_fields; i++) {
        /* we only act if a field is changed */
        if (field_status(ctx->ui.fields[i]) == FALSE)
            continue;

        if (ctx->ui.fields[i] == ctx->dynchkintfld) {
            /* synlimit */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            interval = atoi(ctx->number);
            if (interval > 0) {
                conf->dynamic_changes_interval = (unsigned int)interval;

                config_audit_queue("'dynamic changes interval' %s '%u'.",
                        STR_IS_NOW_SET_TO, conf->dynamic_changes_interval);
            }
        } else if (ctx->ui.fields[i] == ctx->dynchkfld) {
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                conf->dynamic_changes_check = 1;
            else
                conf->dynamic_changes_check = 0;

            config_audit_queue("'check dynamic interfaces for changes' %s '%s'.",
                    STR_IS_NOW_SET_TO,
                    conf->dynamic_changes_check ? STR_YES : STR_NO);
        } else {
            vrmr_fatal("unknown field");
        }
    }
}

static void intconfig_finish(struct intconfig_view_ctx *ctx)
{
    if (ctx->done)
        return;
    edit_intconfig_save(ctx);
    ctx->result = config_write_draft(ctx->conf, &ctx->draft);
    ctx->done = true;
}

static void intconfig_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct intconfig_view_ctx *ctx = view->ctx;
    int height = 18, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (ctx->ui.form != NULL)
        config_form_capture(&ctx->ui, &ctx->snap);
    edit_config_destroy(&ctx->ui);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    edit_intconfig_init(ctx, height, width, starty, startx);
    config_form_restore(&ctx->ui, &ctx->snap);
    ctx->prev_draw = NULL;
}

static void intconfig_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct intconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->ui.form == NULL)
        return;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return;
    draw_field_active_mark(cur, ctx->prev_draw, ctx->ui.win,
            ctx->ui.form, vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;
}

static int intconfig_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct intconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->ui.form == NULL)
        return 0;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return 0;
    if (cur == ctx->dynchkintfld) {
        not_defined = !(nav_field_simpletext(ctx->ui.form, ch));
    } else if (cur == ctx->dynchkfld) {
        not_defined = !(nav_field_toggleX(ctx->ui.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                intconfig_finish(ctx);
                view->result = ctx->result;
                view->done = true;
                return 0;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                // Go to next field
                form_driver_wrap(ctx->ui.form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->ui.form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->ui.form, REQ_PREV_CHAR) ==
                        E_OK)
                    form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_DC:
                form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:CONFIG:INTERFACES]:");
                break;

            default:
                /* If this is a normal character, it gets printed into the
                 * field */
                form_driver_wrap(ctx->ui.form, ch);
                break;
        }
    }
    return 0;
}

static void intconfig_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct intconfig_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->ui.form != NULL)
        pos_form_cursor(ctx->ui.form);
}

static WINDOW *intconfig_view_focus(struct ui_view *view)
{
    struct intconfig_view_ctx *ctx = view->ctx;

    return ctx->ui.win;
}

static void intconfig_view_destroy(struct ui_view *view)
{
    struct intconfig_view_ctx *ctx = view->ctx;

    edit_config_destroy(&ctx->ui);
}

static const struct ui_view_ops intconfig_view_ops = {
    .name = "config-interfaces",
    .layout = intconfig_view_layout,
    .draw = intconfig_view_draw,
    .key = intconfig_view_key,
    .cursor = intconfig_view_cursor,
    .focus_win = intconfig_view_focus,
    .destroy = intconfig_view_destroy,
};

static int edit_intconfig(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct intconfig_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = *conf;
    view = ui_view_new(&intconfig_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.result);
}

struct modconfig_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    struct config_form_snapshot snap;
    struct config_form_state ui;
    FIELD *modprobefld, *loadmodulesfld, *waittimefld;
    char number[6];
    FIELD *prev_draw;
    int result;
    bool done;
};

static void edit_modconfig_init(struct modconfig_view_ctx *ctx,
        int height, int width, int starty, int startx)
{
    struct vrmr_config *conf = ctx->conf;
    int rows = 0, cols = 0;
    size_t i = 0;

    ctx->ui.n_fields = 3;
    ctx->ui.fields =
            (FIELD **)calloc(ctx->ui.n_fields + 1, sizeof(FIELD *));

    /* */
    ctx->modprobefld =
            (ctx->ui.fields[0] = new_field_wrap(1, 64, 2, 1, 0, 0));
    ctx->loadmodulesfld =
            (ctx->ui.fields[1] = new_field_wrap(1, 1, 4, 2, 0, 0));
    ctx->waittimefld =
            (ctx->ui.fields[2] = new_field_wrap(1, 5, 6, 1, 0, 0));

    /* terminate */
    ctx->ui.fields[ctx->ui.n_fields] = NULL;

    ctx->ui.win = create_newwin(height, width, starty, startx,
            gettext("Edit Config: Modules"), vccnf.color_win);
    ctx->ui.panel = new_panel(ctx->ui.win);

    /* set buffers - first the visible, then the label */
    set_field_buffer_wrap(ctx->modprobefld, 0, conf->modprobe_location);
    set_field_buffer_wrap(
            ctx->loadmodulesfld, 0, conf->load_modules ? "X" : " ");

    (void)snprintf(ctx->number, sizeof(ctx->number), "%u",
            conf->modules_wait_time);
    set_field_buffer_wrap(ctx->waittimefld, 0, ctx->number);

    for (i = 0; i < ctx->ui.n_fields; i++) {
        set_field_back(ctx->ui.fields[i], vccnf.color_win_rev | A_BOLD);
        field_opts_off(ctx->ui.fields[i], O_AUTOSKIP);
        set_field_status(ctx->ui.fields[i], FALSE);
    }
    /* toggle */
    set_field_back(ctx->loadmodulesfld, vccnf.color_win);

    // Create the form and post it
    ctx->ui.form = new_form(ctx->ui.fields);
    // Calculate the area required for the form
    scale_form(ctx->ui.form, &rows, &cols);
    keypad(ctx->ui.win, TRUE);
    // Set main window and sub window
    set_form_win(ctx->ui.form, ctx->ui.win);
    ctx->ui.sub = derwin(ctx->ui.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->ui.sub);
    set_form_sub(ctx->ui.form, ctx->ui.sub);
    post_form(ctx->ui.form);

    /* print labels */
    mvwprintw(
            ctx->ui.win, 2, 2, gettext("Modprobe location (full path)"));
    mvwprintw(ctx->ui.win, 5, 3, "[");
    mvwprintw(ctx->ui.win, 5, 5, "]");
    mvwprintw(ctx->ui.win, 5, 8, gettext("load modules"));
    mvwprintw(ctx->ui.win, 7, 11,
            gettext("waittime after loading a module (in 1/10 th of a "
                    "second)"));
}

static void edit_modconfig_save(struct modconfig_view_ctx *ctx)
{
    struct vrmr_config *conf = &ctx->draft;
    int interval = 0;
    size_t i = 0;

    /* check for changed fields */
    for (i = 0; i < ctx->ui.n_fields; i++) {
        /* we only act if a field is changed */
        if (field_status(ctx->ui.fields[i]) == FALSE)
            continue;

        if (ctx->ui.fields[i] == ctx->modprobefld) {
            copy_field2buf(conf->modprobe_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->modprobe_location));

            vrmr_sanitize_path(
                    conf->modprobe_location, sizeof(conf->modprobe_location));

            config_audit_queue("'modprobe location' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->modprobe_location);
        } else if (ctx->ui.fields[i] == ctx->loadmodulesfld) {
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                conf->load_modules = 1;
            else
                conf->load_modules = 0;

            config_audit_queue("'load modules' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->load_modules ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->waittimefld) {
            /* synlimit */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            interval = atoi(ctx->number);
            if (interval >= 0) {
                conf->modules_wait_time = (unsigned int)interval;

                config_audit_queue("'modules wait time' %s '%u'.", STR_IS_NOW_SET_TO,
                        conf->modules_wait_time);
            }
        } else {
            vrmr_fatal("unknown field");
        }
    }
}

static void modconfig_finish(struct modconfig_view_ctx *ctx)
{
    if (ctx->done)
        return;
    edit_modconfig_save(ctx);
    ctx->result = config_write_draft(ctx->conf, &ctx->draft);
    ctx->done = true;
}

static void modconfig_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct modconfig_view_ctx *ctx = view->ctx;
    int height = 18, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (ctx->ui.form != NULL)
        config_form_capture(&ctx->ui, &ctx->snap);
    edit_config_destroy(&ctx->ui);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    edit_modconfig_init(ctx, height, width, starty, startx);
    config_form_restore(&ctx->ui, &ctx->snap);
    ctx->prev_draw = NULL;
}

static void modconfig_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct modconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->ui.form == NULL)
        return;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return;
    draw_field_active_mark(cur, ctx->prev_draw, ctx->ui.win,
            ctx->ui.form, vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;
}

static int modconfig_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct modconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->ui.form == NULL)
        return 0;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return 0;
    if (cur == ctx->modprobefld || cur == ctx->waittimefld) {
        not_defined = !(nav_field_simpletext(ctx->ui.form, ch));
    } else if (cur == ctx->loadmodulesfld) {
        not_defined = !(nav_field_toggleX(ctx->ui.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                modconfig_finish(ctx);
                view->result = ctx->result;
                view->done = true;
                return 0;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                // Go to next field
                form_driver_wrap(ctx->ui.form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->ui.form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->ui.form, REQ_PREV_CHAR) ==
                        E_OK)
                    form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_DC:
                form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:CONFIG:MODULES]:");
                break;

            default:
                /* If this is a normal character, it gets printed into the
                 * field */
                form_driver_wrap(ctx->ui.form, ch);
                break;
        }
    }
    return 0;
}

static void modconfig_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct modconfig_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->ui.form != NULL)
        pos_form_cursor(ctx->ui.form);
}

static WINDOW *modconfig_view_focus(struct ui_view *view)
{
    struct modconfig_view_ctx *ctx = view->ctx;

    return ctx->ui.win;
}

static void modconfig_view_destroy(struct ui_view *view)
{
    struct modconfig_view_ctx *ctx = view->ctx;

    edit_config_destroy(&ctx->ui);
}

static const struct ui_view_ops modconfig_view_ops = {
    .name = "config-modules",
    .layout = modconfig_view_layout,
    .draw = modconfig_view_draw,
    .key = modconfig_view_key,
    .cursor = modconfig_view_cursor,
    .focus_win = modconfig_view_focus,
    .destroy = modconfig_view_destroy,
};

static int edit_modconfig(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct modconfig_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = *conf;
    view = ui_view_new(&modconfig_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.result);
}

struct plugconfig_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    struct config_form_snapshot snap;
    struct config_form_state ui;
    FIELD *servbackfld, *zonebackfld, *ifacbackfld, *rulebackfld;
    FIELD *prev_draw;
    int result;
    bool done;
};

static void edit_plugconfig_init(struct plugconfig_view_ctx *ctx,
        int height, int width, int starty, int startx)
{
    struct vrmr_config *conf = ctx->conf;
    int rows = 0, cols = 0;
    size_t i = 0;

    ctx->ui.n_fields = 4;
    ctx->ui.fields =
            (FIELD **)calloc(ctx->ui.n_fields + 1, sizeof(FIELD *));

    /* backends */
    ctx->servbackfld = (ctx->ui.fields[0] = new_field_wrap(
                                      1, 16, 1, 1, 0, 0)); /* servbackend */
    ctx->zonebackfld = (ctx->ui.fields[1] = new_field_wrap(
                                      1, 16, 3, 1, 0, 0)); /* zonebackend */
    ctx->ifacbackfld = (ctx->ui.fields[2] = new_field_wrap(
                                      1, 16, 5, 1, 0, 0)); /* ifacbackend */
    ctx->rulebackfld = (ctx->ui.fields[3] = new_field_wrap(
                                      1, 16, 7, 1, 0, 0)); /* rulebackend */
    /* terminate */
    ctx->ui.fields[ctx->ui.n_fields] = NULL;

    ctx->ui.win = create_newwin(height, width, starty, startx,
            gettext("Edit Config: Plugins"), vccnf.color_win);
    ctx->ui.panel = new_panel(ctx->ui.win);
    /* set buffers - first the visible, then the label */
    set_field_buffer_wrap(ctx->servbackfld, 0, conf->serv_backend_name);
    set_field_buffer_wrap(ctx->zonebackfld, 0, conf->zone_backend_name);
    set_field_buffer_wrap(ctx->ifacbackfld, 0, conf->ifac_backend_name);
    set_field_buffer_wrap(ctx->rulebackfld, 0, conf->rule_backend_name);

    for (i = 0; i < ctx->ui.n_fields; i++) {
        set_field_back(ctx->ui.fields[i], vccnf.color_win_rev | A_BOLD);
        field_opts_off(ctx->ui.fields[i], O_AUTOSKIP);
        set_field_status(ctx->ui.fields[i], FALSE);
    }

    // Create the form and post it
    ctx->ui.form = new_form(ctx->ui.fields);
    // Calculate the area required for the form
    scale_form(ctx->ui.form, &rows, &cols);
    keypad(ctx->ui.win, TRUE);
    // Set main window and sub window
    set_form_win(ctx->ui.form, ctx->ui.win);
    ctx->ui.sub = derwin(ctx->ui.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->ui.sub);
    set_form_sub(ctx->ui.form, ctx->ui.sub);

    post_form(ctx->ui.form);

    /* print labels */
    mvwprintw(ctx->ui.win, 1, 2, gettext("Services Backend:"));
    mvwprintw(ctx->ui.win, 3, 2, gettext("Zones Backend:"));
    mvwprintw(ctx->ui.win, 5, 2, gettext("Interfaces Backend:"));
    mvwprintw(ctx->ui.win, 7, 2, gettext("Rules Backend:"));
}

static void edit_plugconfig_save(struct plugconfig_view_ctx *ctx)
{
    struct vrmr_config *conf = &ctx->draft;
    size_t i = 0;

    /* check for changed fields */
    for (i = 0; i < ctx->ui.n_fields; i++) {
        /* we only act if a field is changed */
        if (field_status(ctx->ui.fields[i]) == FALSE)
            continue;

        if (ctx->ui.fields[i] == ctx->servbackfld) {
            /* services backend */
            copy_field2buf(conf->serv_backend_name,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->serv_backend_name));

            config_audit_queue("'service backend name' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->serv_backend_name);
        } else if (ctx->ui.fields[i] == ctx->zonebackfld) {
            /* zones backend */
            copy_field2buf(conf->zone_backend_name,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->zone_backend_name));

            config_audit_queue("'zone backend name' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->zone_backend_name);
        } else if (ctx->ui.fields[i] == ctx->ifacbackfld) {
            /* interfaces backend */
            copy_field2buf(conf->ifac_backend_name,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->ifac_backend_name));

            config_audit_queue("'interface backend name' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->ifac_backend_name);
        } else if (ctx->ui.fields[i] == ctx->rulebackfld) {
            /* interfaces backend */
            copy_field2buf(conf->rule_backend_name,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->rule_backend_name));

            config_audit_queue("'rule backend name' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->rule_backend_name);
        } else {
            vrmr_fatal("unknown field");
        }
    }
}

static void plugconfig_finish(struct plugconfig_view_ctx *ctx)
{
    if (ctx->done)
        return;
    edit_plugconfig_save(ctx);
    ctx->result = config_write_draft(ctx->conf, &ctx->draft);
    ctx->done = true;
}

static void plugconfig_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct plugconfig_view_ctx *ctx = view->ctx;
    int height = 18, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (ctx->ui.form != NULL)
        config_form_capture(&ctx->ui, &ctx->snap);
    edit_config_destroy(&ctx->ui);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    edit_plugconfig_init(ctx, height, width, starty, startx);
    config_form_restore(&ctx->ui, &ctx->snap);
    ctx->prev_draw = NULL;
}

static void plugconfig_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct plugconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->ui.form == NULL)
        return;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return;
    draw_field_active_mark(cur, ctx->prev_draw, ctx->ui.win,
            ctx->ui.form, vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;
}

static int plugconfig_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct plugconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->ui.form == NULL)
        return 0;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return 0;
    if (cur == ctx->servbackfld || cur == ctx->zonebackfld ||
            cur == ctx->ifacbackfld ||
            cur == ctx->rulebackfld) {
        not_defined = !(nav_field_simpletext(ctx->ui.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                plugconfig_finish(ctx);
                view->result = ctx->result;
                view->done = true;
                return 0;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                // Go to next field
                form_driver_wrap(ctx->ui.form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->ui.form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->ui.form, REQ_PREV_CHAR) ==
                        E_OK)
                    form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_DC:
                form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:CONFIG:PLUGINS]:");
                break;

            default:
                /* If this is a normal character, it gets printed into the
                 * field */
                form_driver_wrap(ctx->ui.form, ch);
                break;
        }
    }
    return 0;
}

static void plugconfig_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct plugconfig_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->ui.form != NULL)
        pos_form_cursor(ctx->ui.form);
}

static WINDOW *plugconfig_view_focus(struct ui_view *view)
{
    struct plugconfig_view_ctx *ctx = view->ctx;

    return ctx->ui.win;
}

static void plugconfig_view_destroy(struct ui_view *view)
{
    struct plugconfig_view_ctx *ctx = view->ctx;

    edit_config_destroy(&ctx->ui);
}

static const struct ui_view_ops plugconfig_view_ops = {
    .name = "config-plugins",
    .layout = plugconfig_view_layout,
    .draw = plugconfig_view_draw,
    .key = plugconfig_view_key,
    .cursor = plugconfig_view_cursor,
    .focus_win = plugconfig_view_focus,
    .destroy = plugconfig_view_destroy,
};

static int edit_plugconfig(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct plugconfig_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = *conf;
    view = ui_view_new(&plugconfig_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.result);
}

struct conconfig_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    struct config_form_snapshot snap;
    struct config_form_state ui;
    FIELD *usesynlimitfld, *synlimitfld, *synburstfld;
    FIELD *useudplimitfld, *udplimitfld, *udpburstfld;
    char number[8];
    FIELD *prev_draw;
    int result;
    bool done;
};

static void edit_conconfig_init(struct conconfig_view_ctx *ctx,
        int height, int width, int starty, int startx)
{
    struct vrmr_config *conf = ctx->conf;
    int rows = 0, cols = 0;
    size_t i = 0;

    ctx->ui.n_fields = 6;
    ctx->ui.fields =
            (FIELD **)calloc(ctx->ui.n_fields + 1, sizeof(FIELD *));

    /* fields */
    ctx->usesynlimitfld = (ctx->ui.fields[0] = new_field_wrap(1, 1,
                                        3, 2, 0, 0)); /* log logblocklist */
    ctx->synlimitfld = (ctx->ui.fields[1] = new_field_wrap(
                                     1, 8, 5, 1, 0, 0)); /* SYN-limit */
    ctx->synburstfld = (ctx->ui.fields[2] = new_field_wrap(
                                     1, 8, 7, 1, 0, 0)); /* SYN-limit-burst */

    ctx->useudplimitfld = (ctx->ui.fields[3] = new_field_wrap(1, 1,
                                        10, 2, 0, 0)); /* log logblocklist */
    ctx->udplimitfld = (ctx->ui.fields[4] = new_field_wrap(
                                     1, 8, 12, 1, 0, 0)); /* UDP-limit */
    ctx->udpburstfld = (ctx->ui.fields[5] = new_field_wrap(
                                     1, 8, 14, 1, 0, 0)); /* UDP-limit-burst */

    ctx->ui.fields[ctx->ui.n_fields] = NULL;

    /* create win & pan */
    ctx->ui.win = create_newwin(height, width, starty, startx,
            gettext("Edit Config: Connections"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->ui.win);
    ctx->ui.panel = new_panel(ctx->ui.win);
    vrmr_fatal_if_null(ctx->ui.panel);

    /* set fields */
    (void)snprintf(
            ctx->number, sizeof(ctx->number), "%u", conf->syn_limit);
    set_field_buffer_wrap(ctx->synlimitfld, 0, ctx->number);

    (void)snprintf(ctx->number, sizeof(ctx->number), "%u",
            conf->syn_limit_burst);
    set_field_buffer_wrap(ctx->synburstfld, 0, ctx->number);

    (void)snprintf(
            ctx->number, sizeof(ctx->number), "%u", conf->udp_limit);
    set_field_buffer_wrap(ctx->udplimitfld, 0, ctx->number);

    (void)snprintf(ctx->number, sizeof(ctx->number), "%u",
            conf->udp_limit_burst);
    set_field_buffer_wrap(ctx->udpburstfld, 0, ctx->number);

    set_field_buffer_wrap(
            ctx->usesynlimitfld, 0, conf->use_syn_limit ? "X" : " ");
    set_field_buffer_wrap(
            ctx->useudplimitfld, 0, conf->use_udp_limit ? "X" : " ");

    for (i = 0; i < ctx->ui.n_fields; i++) {
        set_field_back(ctx->ui.fields[i], vccnf.color_win_rev | A_BOLD);
        field_opts_off(ctx->ui.fields[i], O_AUTOSKIP);
        set_field_status(ctx->ui.fields[i], FALSE);
    }
    set_field_back(ctx->usesynlimitfld, vccnf.color_win);
    set_field_back(ctx->useudplimitfld, vccnf.color_win);

    ctx->ui.form = new_form(ctx->ui.fields);
    vrmr_fatal_if_null(ctx->ui.form);
    /* Calculate the area required for the form */
    scale_form(ctx->ui.form, &rows, &cols);
    keypad(ctx->ui.win, TRUE);
    /* Set main window and sub window */
    set_form_win(ctx->ui.form, ctx->ui.win);
    ctx->ui.sub = derwin(ctx->ui.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->ui.sub);
    set_form_sub(ctx->ui.form, ctx->ui.sub);
    post_form(ctx->ui.form);

    /* print labels */
    mvwprintw(ctx->ui.win, 2, 2,
            gettext("You can limit the number of new connections per second:"));

    mvwprintw(ctx->ui.win, 4, 3, "[");
    mvwprintw(ctx->ui.win, 4, 5, "]");
    mvwprintw(ctx->ui.win, 4, 8, gettext("Limit new TCP connections."));
    mvwprintw(ctx->ui.win, 6, 13,
            gettext("Number of SYN-packets per second"));
    mvwprintw(ctx->ui.win, 8, 13, gettext("Burst-rate"));

    mvwprintw(ctx->ui.win, 11, 3, "[");
    mvwprintw(ctx->ui.win, 11, 5, "]");
    mvwprintw(
            ctx->ui.win, 11, 8, gettext("Limit new udp 'connections'."));

    mvwprintw(ctx->ui.win, 13, 13,
            gettext("Number of new UDP 'connections' per second"));
    mvwprintw(ctx->ui.win, 15, 13, gettext("Burst-rate"));
}

static void edit_conconfig_save(struct conconfig_view_ctx *ctx)
{
    struct vrmr_config *conf = &ctx->draft;
    size_t i = 0;
    int syn = 0, udplimit = 0;

    /* check for changed fields */
    for (i = 0; i < ctx->ui.n_fields; i++) {
        /* we only act if a field is changed */
        if (field_status(ctx->ui.fields[i]) == FALSE)
            continue;

        if (ctx->ui.fields[i] == ctx->usesynlimitfld) {
            /* log policy */
            conf->use_syn_limit = (field_buffer(ctx->ui.fields[i], 0)[0] == 'X');
            config_audit_queue("'use syn limit' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->use_syn_limit ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->synlimitfld) {
            /* synlimit */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            syn = atoi(ctx->number);
            if (syn > 0) {
                conf->syn_limit = (unsigned int)syn;

                config_audit_queue("'syn limit' %s '%u'.", STR_IS_NOW_SET_TO,
                        conf->syn_limit);
            }
        } else if (ctx->ui.fields[i] == ctx->synburstfld) {
            /* synlimit */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            syn = atoi(ctx->number);
            if (syn > 0) {
                conf->syn_limit_burst = (unsigned int)syn;

                config_audit_queue("'syn limit burst' %s '%u'.", STR_IS_NOW_SET_TO,
                        conf->syn_limit_burst);
            }
        } else if (ctx->ui.fields[i] == ctx->useudplimitfld) {
            /* log policy */
            conf->use_udp_limit =
                    (field_buffer(ctx->ui.fields[i], 0)[0] == 'X');
            config_audit_queue("'use udp limit' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->use_udp_limit ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->udplimitfld) {
            /* udplimit */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            udplimit = atoi(ctx->number);
            if (udplimit > 0) {
                conf->udp_limit = (unsigned int)udplimit;

                config_audit_queue("'udp limit' %s '%u'.", STR_IS_NOW_SET_TO,
                        conf->udp_limit);
            }
        } else if (ctx->ui.fields[i] == ctx->udpburstfld) {
            /* udpburst */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            udplimit = atoi(ctx->number);
            if (udplimit > 0) {
                conf->udp_limit_burst = (unsigned int)udplimit;

                config_audit_queue("'udp limit burst' %s '%u'.", STR_IS_NOW_SET_TO,
                        conf->udp_limit_burst);
            }
        } else {
            vrmr_fatal("unknown field");
        }
    }
}

static void conconfig_finish(struct conconfig_view_ctx *ctx)
{
    if (ctx->done)
        return;
    edit_conconfig_save(ctx);
    ctx->result = config_write_draft(ctx->conf, &ctx->draft);
    ctx->done = true;
}

static void conconfig_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct conconfig_view_ctx *ctx = view->ctx;
    int height = 18, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (ctx->ui.form != NULL)
        config_form_capture(&ctx->ui, &ctx->snap);
    edit_config_destroy(&ctx->ui);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    edit_conconfig_init(ctx, height, width, starty, startx);
    config_form_restore(&ctx->ui, &ctx->snap);
    ctx->prev_draw = NULL;
}

static void conconfig_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct conconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->ui.form == NULL)
        return;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return;
    /* visual support */
    draw_field_active_mark(cur, ctx->prev_draw, ctx->ui.win,
            ctx->ui.form, vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;

    /* when not using synlimit, deactivated the fields */
    if (field_buffer(ctx->usesynlimitfld, 0)[0] == 'X') {
        field_opts_on(ctx->synlimitfld, O_ACTIVE);
        field_opts_on(ctx->synburstfld, O_ACTIVE);
    } else {
        field_opts_off(ctx->synlimitfld, O_ACTIVE);
        field_opts_off(ctx->synburstfld, O_ACTIVE);
    }

    /* when not using udplimit, deactivated the fields */
    if (field_buffer(ctx->useudplimitfld, 0)[0] == 'X') {
        field_opts_on(ctx->udplimitfld, O_ACTIVE);
        field_opts_on(ctx->udpburstfld, O_ACTIVE);
    } else {
        field_opts_off(ctx->udplimitfld, O_ACTIVE);
        field_opts_off(ctx->udpburstfld, O_ACTIVE);
    }
}

static int conconfig_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct conconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->ui.form == NULL)
        return 0;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return 0;
    if (cur == ctx->synlimitfld || cur == ctx->synburstfld ||
            cur == ctx->udplimitfld || cur == ctx->udpburstfld) {
        not_defined = !(nav_field_simpletext(ctx->ui.form, ch));
    } else if (cur == ctx->usesynlimitfld ||
               cur == ctx->useudplimitfld) {
        not_defined = !(nav_field_toggleX(ctx->ui.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                conconfig_finish(ctx);
                view->result = ctx->result;
                view->done = true;
                return 0;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                // Go to next field
                form_driver_wrap(ctx->ui.form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->ui.form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->ui.form, REQ_PREV_CHAR) ==
                        E_OK)
                    form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_DC:
                form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:CONFIG:CONNECTIONS]:");
                break;

            default:
                /* If this is a normal character, it gets printed into the
                 * field */
                form_driver_wrap(ctx->ui.form, ch);
                break;
        }
    }
    return 0;
}

static void conconfig_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct conconfig_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->ui.form != NULL)
        pos_form_cursor(ctx->ui.form);
}

static WINDOW *conconfig_view_focus(struct ui_view *view)
{
    struct conconfig_view_ctx *ctx = view->ctx;

    return ctx->ui.win;
}

static void conconfig_view_destroy(struct ui_view *view)
{
    struct conconfig_view_ctx *ctx = view->ctx;

    edit_config_destroy(&ctx->ui);
}

static const struct ui_view_ops conconfig_view_ops = {
    .name = "config-connections",
    .layout = conconfig_view_layout,
    .draw = conconfig_view_draw,
    .key = conconfig_view_key,
    .cursor = conconfig_view_cursor,
    .focus_win = conconfig_view_focus,
    .destroy = conconfig_view_destroy,
};

static int edit_conconfig(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct conconfig_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = *conf;
    view = ui_view_new(&conconfig_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.result);
}

struct vcconfig_view_ctx {
    struct vrmr_gui_conf draft;
    struct config_form_snapshot snap;
    struct config_form_state ui;
    FIELD *newrule_loglimitfld, *newrule_logfld, *logview_bufsizefld,
            *advancedmodefld, *mainmenu_statusfld, *backgroundfld,
            *iptrafvollocfld;
    char number[8];
    FIELD *prev_draw;
    struct ui_topbar topbar;
    const char *keys[2];
    const char *cmds[2];
    int result;
    bool done;
};

static void edit_vcconfig_init(struct vcconfig_view_ctx *ctx,
        int height, int width, int starty, int startx)
{
    size_t i = 0;
    int rows = 0, cols = 0;

    ctx->ui.n_fields = 7;
    ctx->ui.fields =
            (FIELD **)calloc(ctx->ui.n_fields + 1, sizeof(FIELD *));

    /* fields */
    ctx->newrule_logfld =
            (ctx->ui.fields[0] = new_field_wrap(1, 1, 2, 23, 0, 0));
    ctx->newrule_loglimitfld =
            (ctx->ui.fields[1] = new_field_wrap(1, 3, 2, 66, 0, 0));
    ctx->logview_bufsizefld =
            (ctx->ui.fields[2] = new_field_wrap(1, 6, 5, 52, 0, 0));
    ctx->advancedmodefld =
            (ctx->ui.fields[3] = new_field_wrap(1, 1, 6, 53, 0, 0));
    ctx->mainmenu_statusfld =
            (ctx->ui.fields[4] = new_field_wrap(1, 1, 7, 53, 0, 0));
    ctx->backgroundfld =
            (ctx->ui.fields[5] = new_field_wrap(1, 1, 8, 53, 0, 0));
    ctx->iptrafvollocfld =
            (ctx->ui.fields[6] = new_field_wrap(1, 64, 11, 1, 0, 0));
    ctx->ui.fields[ctx->ui.n_fields] = NULL;

    /* create win & pan */
    ctx->ui.win = create_newwin(height, width, starty, startx,
            gettext("Vuurmuur_conf Settings"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->ui.win);
    ctx->ui.panel = new_panel(ctx->ui.win);
    vrmr_fatal_if_null(ctx->ui.panel);

    /* set fields */
    set_field_buffer_wrap(
            ctx->newrule_logfld, 0, vccnf.newrule_log ? "X" : " ");

    (void)snprintf(ctx->number, sizeof(ctx->number), "%u",
            vccnf.newrule_loglimit);
    set_field_buffer_wrap(ctx->newrule_loglimitfld, 0, ctx->number);

    (void)snprintf(ctx->number, sizeof(ctx->number), "%u",
            vccnf.logview_bufsize);
    set_field_buffer_wrap(ctx->logview_bufsizefld, 0, ctx->number);

    set_field_buffer_wrap(
            ctx->advancedmodefld, 0, vccnf.advanced_mode ? "X" : " ");
    set_field_buffer_wrap(
            ctx->mainmenu_statusfld, 0, vccnf.draw_status ? "X" : " ");
    set_field_buffer_wrap(
            ctx->backgroundfld, 0, vccnf.background ? "X" : " ");
    set_field_buffer_wrap(
            ctx->iptrafvollocfld, 0, vccnf.iptrafvol_location);

    for (i = 0; i < ctx->ui.n_fields; i++) {
        set_field_back(ctx->ui.fields[i], vccnf.color_win_rev | A_BOLD);
        field_opts_off(ctx->ui.fields[i], O_AUTOSKIP);
        set_field_status(ctx->ui.fields[i], FALSE);
    }
    set_field_back(ctx->newrule_logfld, vccnf.color_win);
    set_field_back(ctx->advancedmodefld, vccnf.color_win);
    set_field_back(ctx->mainmenu_statusfld, vccnf.color_win);
    set_field_back(ctx->backgroundfld, vccnf.color_win);

    /* Create the form and post it */
    ctx->ui.form = new_form(ctx->ui.fields);
    vrmr_fatal_if_null(ctx->ui.form);
    /* Calculate the area required for the form */
    scale_form(ctx->ui.form, &rows, &cols);
    keypad(ctx->ui.win, TRUE);
    /* Set main window and sub window */
    set_form_win(ctx->ui.form, ctx->ui.win);
    ctx->ui.sub = derwin(ctx->ui.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->ui.sub);
    set_form_sub(ctx->ui.form, ctx->ui.sub);
    post_form(ctx->ui.form);

    /* print labels */
    mvwprintw(ctx->ui.win, 2, 2,
            gettext("Defaults for creating new rules:"));

    mvwprintw(ctx->ui.win, 3, 2, gettext("Log the rule"));
    mvwprintw(ctx->ui.win, 3, 24, "[");
    mvwprintw(ctx->ui.win, 3, 26, "]");

    mvwprintw(ctx->ui.win, 3, 35, gettext("Loglimit per second"));

    mvwprintw(ctx->ui.win, 6, 2,
            gettext("Buffersize logviewer (number of lines):"));
    mvwprintw(ctx->ui.win, 7, 2, gettext("Advanced mode by default:"));
    mvwprintw(ctx->ui.win, 7, 54, "[");
    mvwprintw(ctx->ui.win, 7, 56, "]");

    mvwprintw(ctx->ui.win, 8, 2, gettext("Draw status in Main Menu:"));
    mvwprintw(ctx->ui.win, 8, 54, "[");
    mvwprintw(ctx->ui.win, 8, 56, "]");

    mvwprintw(ctx->ui.win, 9, 2, gettext("Use black background?:"));
    mvwprintw(ctx->ui.win, 9, 54, "[");
    mvwprintw(ctx->ui.win, 9, 56, "]");

    mvwprintw(ctx->ui.win, 11, 2,
            gettext("iptrafvol.pl location (full path)"));
}

static void edit_vcconfig_save(struct vcconfig_view_ctx *ctx)
{
    struct vrmr_gui_conf *cnf = &ctx->draft;
    size_t i = 0;
    int syn = 0;
    int bufsize = 0;

    /* check for changed fields */
    for (i = 0; i < ctx->ui.n_fields; i++) {
        /* we only act if a field is changed */
        if (field_status(ctx->ui.fields[i]) == FALSE)
            continue;

        if (ctx->ui.fields[i] == ctx->newrule_loglimitfld) {
            /* synlimit */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            syn = atoi(ctx->number);
            if (syn > 0) {
                cnf->newrule_loglimit = (unsigned int)syn;
            }
        } else if (ctx->ui.fields[i] == ctx->newrule_logfld) {
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                cnf->newrule_log = 1;
            else
                cnf->newrule_log = 0;
        } else if (ctx->ui.fields[i] == ctx->advancedmodefld) {
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                cnf->advanced_mode = 1;
            else
                cnf->advanced_mode = 0;
        } else if (ctx->ui.fields[i] == ctx->mainmenu_statusfld) {
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                cnf->draw_status = 1;
            else
                cnf->draw_status = 0;
        } else if (ctx->ui.fields[i] == ctx->backgroundfld) {
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                cnf->background = 1;
            else
                cnf->background = 0;
        } else if (ctx->ui.fields[i] == ctx->logview_bufsizefld) {
            /* bufsize */
            copy_field2buf(ctx->number,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(ctx->number));

            bufsize = atoi(ctx->number);
            if (bufsize > 0) {
                cnf->logview_bufsize = (unsigned int)bufsize;
            }
        } else if (ctx->ui.fields[i] == ctx->iptrafvollocfld) {
            /* synlimit */
            copy_field2buf(cnf->iptrafvol_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(cnf->iptrafvol_location));

            vrmr_sanitize_path(cnf->iptrafvol_location,
                    sizeof(cnf->iptrafvol_location));
        } else {
            vrmr_fatal("unknown field");
        }
    }
}

static void vcconfig_finish(struct vcconfig_view_ctx *ctx)
{
    if (ctx->done)
        return;
    edit_vcconfig_save(ctx);
    ctx->result = 0;
    if (memcmp(&ctx->draft, &vccnf, sizeof(ctx->draft)) != 0) {
        if (write_vcconfigfile(
                    ctx->draft.configfile_location, &ctx->draft) < 0) {
            vrmr_error(-1, VR_ERR, gettext("writing configfile failed."));
            ctx->result = -1;
        } else {
            vccnf = ctx->draft;
        }
    }
    ctx->done = true;
}

static void vcconfig_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct vcconfig_view_ctx *ctx = view->ctx;
    int height = 18, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (ctx->ui.form != NULL)
        config_form_capture(&ctx->ui, &ctx->snap);
    edit_config_destroy(&ctx->ui);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    edit_vcconfig_init(ctx, height, width, starty, startx);
    config_form_restore(&ctx->ui, &ctx->snap);
    ctx->prev_draw = NULL;
}

static void vcconfig_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct vcconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->ui.form == NULL)
        return;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return;
    draw_field_active_mark(cur, ctx->prev_draw, ctx->ui.win,
            ctx->ui.form, vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;
}

static int vcconfig_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct vcconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->ui.form == NULL)
        return 0;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return 0;
    if (cur == ctx->newrule_loglimitfld ||
            cur == ctx->logview_bufsizefld ||
            cur == ctx->iptrafvollocfld) {
        not_defined = !(nav_field_simpletext(ctx->ui.form, ch));
    } else if (cur == ctx->newrule_logfld ||
               cur == ctx->advancedmodefld ||
               cur == ctx->mainmenu_statusfld ||
               cur == ctx->backgroundfld) {
        not_defined = !(nav_field_toggleX(ctx->ui.form, ch));
        /* background color preview is applied after a successful save */
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                vcconfig_finish(ctx);
                view->result = ctx->result;
                view->done = true;
                return 0;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                // Go to next field
                form_driver_wrap(ctx->ui.form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->ui.form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->ui.form, REQ_PREV_CHAR) ==
                        E_OK)
                    form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_DC:
                form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUURCONF:SETTINGS]:");
                break;

            default:
                /* If this is a normal character, it gets printed into the
                 * field */
                form_driver_wrap(ctx->ui.form, ch);
                break;
        }
    }
    return 0;
}

static void vcconfig_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct vcconfig_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->ui.form != NULL)
        pos_form_cursor(ctx->ui.form);
}

static WINDOW *vcconfig_view_focus(struct ui_view *view)
{
    struct vcconfig_view_ctx *ctx = view->ctx;

    return ctx->ui.win;
}

static void vcconfig_view_destroy(struct ui_view *view)
{
    struct vcconfig_view_ctx *ctx = view->ctx;

    edit_config_destroy(&ctx->ui);
}

static const struct ui_topbar *vcconfig_view_topbar(struct ui_view *view)
{
    struct vcconfig_view_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops vcconfig_view_ops = {
    .name = "vcconfig-settings",
    .layout = vcconfig_view_layout,
    .draw = vcconfig_view_draw,
    .key = vcconfig_view_key,
    .cursor = vcconfig_view_cursor,
    .topbar = vcconfig_view_topbar,
    .focus_win = vcconfig_view_focus,
    .destroy = vcconfig_view_destroy,
};

int edit_vcconfig(void)
{
    struct ui_app *app = ui_app_current();
    struct vcconfig_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.draft = vccnf;
    ctx.keys[0] = "F12";
    ctx.keys[1] = "F10";
    ctx.cmds[0] = gettext("help");
    ctx.cmds[1] = gettext("back");
    ctx.topbar.title = gettext("Vuurmuur_conf Settings");
    ctx.topbar.keys = (const char **)ctx.keys;
    ctx.topbar.cmds = (const char **)ctx.cmds;
    ctx.topbar.n = 2;
    view = ui_view_new(&vcconfig_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    setup_colors();
    return (ctx.result);
}

struct logconfig_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    struct config_form_snapshot snap;
    struct config_form_state ui;
    FIELD *nfgrpfld, *logdirfld,

            *logpolicyfld, *logpolicylimitfld, *logblocklistfld,

            *loginvalidfld, *lognosynfld, *logprobesfld, *logfragfld;
    FIELD *prev_draw;
    int result;
    bool done;
};

static void edit_logconfig_init(struct logconfig_view_ctx *ctx,
        int height, int width, int starty, int startx)
{
    struct vrmr_config *conf = ctx->conf;
    size_t i = 0;
    int rows = 0, cols = 0;
    char limit_string[16] = "";

    ctx->ui.n_fields = 9;
    ctx->ui.fields =
            (FIELD **)calloc(ctx->ui.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_if_null(ctx->ui.fields);

    /* fields */
    ctx->nfgrpfld = (ctx->ui.fields[0] = new_field_wrap(
                                  1, 3, 1, 60, 0, 0)); /* nfgrp */

    ctx->logdirfld = (ctx->ui.fields[1] = new_field_wrap(
                                   1, 64, 4, 1, 0, 0)); /* vuurmuur_logdir */

    ctx->logpolicyfld = (ctx->ui.fields[2] = new_field_wrap(
                                      1, 1, 6, 61, 0, 0)); /* log policy */
    ctx->logpolicylimitfld =
            (ctx->ui.fields[3] = new_field_wrap(
                     1, 3, 7, 60, 0, 0)); /* log policy limit */
    ctx->logblocklistfld = (ctx->ui.fields[4] = new_field_wrap(1, 1,
                                         8, 61, 0, 0)); /* log logblocklist */

    ctx->loginvalidfld = (ctx->ui.fields[5] = new_field_wrap(1, 1,
                                       9, 61, 0, 0)); /* log logblocklist */
    ctx->lognosynfld = (ctx->ui.fields[6] = new_field_wrap(1, 1, 10,
                                     61, 0, 0)); /* log logblocklist */
    ctx->logprobesfld = (ctx->ui.fields[7] = new_field_wrap(
                                      1, 1, 11, 61, 0, 0)); /* log logprobes */
    ctx->logfragfld = (ctx->ui.fields[8] = new_field_wrap(
                                    1, 1, 12, 61, 0, 0)); /* log logblocklist */

    ctx->ui.fields[ctx->ui.n_fields] = NULL;

    set_field_type(ctx->nfgrpfld, TYPE_INTEGER, 0, 1, 999);
    // blanks the field when using a 0 setting, so disable
    // set_field_type(ctx->logpolicylimitfld, TYPE_INTEGER, 0, 0, 999);

    ctx->ui.win = create_newwin(height, width, starty, startx,
            gettext("Edit Config: Logging"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->ui.win);
    ctx->ui.panel = new_panel(ctx->ui.win);
    vrmr_fatal_if_null(ctx->ui.panel);

    /* fill the fields */
    if (conf->nfgrp > 0) {
        (void)snprintf(limit_string, sizeof(limit_string), "%u", conf->nfgrp);
        set_field_buffer_wrap(ctx->nfgrpfld, 0, limit_string);
    }
    set_field_buffer_wrap(
            ctx->logdirfld, 0, conf->vuurmuur_logdir_location);
    set_field_buffer_wrap(
            ctx->logpolicyfld, 0, conf->log_policy ? "X" : " ");
    if (conf->log_policy_limit > 0) {
        (void)snprintf(limit_string, sizeof(limit_string), "%u",
                conf->log_policy_limit);
        set_field_buffer_wrap(ctx->logpolicylimitfld, 0, limit_string);
    }
    set_field_buffer_wrap(
            ctx->logblocklistfld, 0, conf->log_blocklist ? "X" : " ");
    set_field_buffer_wrap(
            ctx->loginvalidfld, 0, conf->log_invalid ? "X" : " ");
    set_field_buffer_wrap(
            ctx->lognosynfld, 0, conf->log_no_syn ? "X" : " ");
    set_field_buffer_wrap(
            ctx->logprobesfld, 0, conf->log_probes ? "X" : " ");
    set_field_buffer_wrap(ctx->logfragfld, 0, conf->log_frag ? "X" : " ");

    for (i = 0; i < ctx->ui.n_fields; i++) {
        set_field_back(ctx->ui.fields[i], vccnf.color_win_rev | A_BOLD);
        field_opts_off(ctx->ui.fields[i], O_AUTOSKIP);
        set_field_status(ctx->ui.fields[i], FALSE);
    }
    set_field_back(ctx->logpolicyfld, vccnf.color_win);
    set_field_back(ctx->logblocklistfld, vccnf.color_win);
    set_field_back(ctx->loginvalidfld, vccnf.color_win);
    set_field_back(ctx->lognosynfld, vccnf.color_win);
    set_field_back(ctx->logprobesfld, vccnf.color_win);
    set_field_back(ctx->logfragfld, vccnf.color_win);

    /* Create the form and post it */
    ctx->ui.form = new_form(ctx->ui.fields);
    /* Calculate the area required for the form */
    scale_form(ctx->ui.form, &rows, &cols);
    keypad(ctx->ui.win, TRUE);
    /* Set main window and sub window */
    set_form_win(ctx->ui.form, ctx->ui.win);
    ctx->ui.sub = derwin(ctx->ui.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(ctx->ui.sub);
    set_form_sub(ctx->ui.form, ctx->ui.sub);
    post_form(ctx->ui.form);

    /* print labels */
    mvwprintw(ctx->ui.win, 2, 2, gettext("Netfilter Group"));

    mvwprintw(ctx->ui.win, 4, 2,
            gettext("Vuurmuur logfiles location (full path):"));

    mvwprintw(ctx->ui.win, 7, 2,
            gettext("Log the default policy? (DROP):"));
    mvwprintw(ctx->ui.win, 7, 62, "[");
    mvwprintw(ctx->ui.win, 7, 64, "]");

    mvwprintw(ctx->ui.win, 8, 2,
            gettext("Limit of the number of logs per second (0 for no "
                    "limit):"));

    /* TRANSLATORS: max 55 chars */
    mvwprintw(ctx->ui.win, 9, 2, gettext("Log blocklist violations:"));
    mvwprintw(ctx->ui.win, 9, 62, "[");
    mvwprintw(ctx->ui.win, 9, 64, "]");

    /* TRANSLATORS: max 55 chars, don't translate 'INVALID' */
    mvwprintw(ctx->ui.win, 10, 2,
            gettext("Log packets with state INVALID:"));
    mvwprintw(ctx->ui.win, 10, 62, "[");
    mvwprintw(ctx->ui.win, 10, 64, "]");

    /* TRANSLATORS: max 55 chars */
    mvwprintw(ctx->ui.win, 11, 2,
            gettext("Log new TCP packets with no SYN flag set:"));
    mvwprintw(ctx->ui.win, 11, 62, "[");
    mvwprintw(ctx->ui.win, 11, 64, "]");

    /* TRANSLATORS: max 55 chars */
    mvwprintw(ctx->ui.win, 12, 2, gettext("Log scan probe packets:"));
    mvwprintw(ctx->ui.win, 12, 62, "[");
    mvwprintw(ctx->ui.win, 12, 64, "]");

    /* TRANSLATORS: max 55 chars */
    mvwprintw(ctx->ui.win, 13, 2, gettext("Log Fragments:"));
    mvwprintw(ctx->ui.win, 13, 62, "[");
    mvwprintw(ctx->ui.win, 13, 64, "]");
}

static int edit_logconfig_save(struct logconfig_view_ctx *ctx)
{
    struct vrmr_config *conf = &ctx->draft;
    int retval = 0;
    size_t i = 0;
    char limit_string[16] = "";
    int result = 0;

    /* check for changed fields */
    for (i = 0; i < ctx->ui.n_fields; i++) {
        /* we only act if a field is changed */
        if (field_status(ctx->ui.fields[i]) == FALSE)
            continue;

        if (ctx->ui.fields[i] == ctx->logdirfld) {
            /* vuurmuurlog location */
            copy_field2buf(conf->vuurmuur_logdir_location,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(conf->vuurmuur_logdir_location));

            if (StrMemLen(conf->vuurmuur_logdir_location) > 0) {
                /* cut of the trailing slash if we have any */
                size_t logdir_len =
                        StrMemLen(conf->vuurmuur_logdir_location);
                if (conf->vuurmuur_logdir_location[logdir_len - 1] == '/')
                    conf->vuurmuur_logdir_location[logdir_len - 1] = '\0';
            }

            vrmr_sanitize_path(conf->vuurmuur_logdir_location,
                    sizeof(conf->vuurmuur_logdir_location));

            if (vrmr_config_check_logdir(conf->vuurmuur_logdir_location) < 0) {
                retval = -1;
            } else {
                /* print a warning about apply changes won't work for logdir
                 */
                vrmr_warning(VR_WARN,
                        gettext("changing the logdir requires applying changes "
                                "to get into effect in the logviewer."));

                config_audit_queue("'logdir location' %s '%s'.", STR_IS_NOW_SET_TO,
                        conf->vuurmuur_logdir_location);
            }
        } else if (ctx->ui.fields[i] == ctx->nfgrpfld) {
            /* NF group*/
            copy_field2buf(limit_string,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(limit_string));

            result = atoi(limit_string);
            if (result < 1 || result > 999) {
                vrmr_error(
                        -1, VR_ERR, gettext("NF group must be between 1-999."));

                /* restore the field */
                if (conf->nfgrp > 0) {
                    (void)snprintf(limit_string, sizeof(limit_string), "%u",
                            conf->nfgrp);
                    set_field_buffer_wrap(ctx->nfgrpfld, 0, limit_string);
                }
            } else {
                conf->nfgrp = (uint16_t)result;

                config_audit_queue("'nfgrp' %s '%u'.", STR_IS_NOW_SET_TO, conf->nfgrp);
            }
        } else if (ctx->ui.fields[i] == ctx->logpolicyfld) {
            /* log policy */
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                conf->log_policy = 1;
            else
                conf->log_policy = 0;

            config_audit_queue("'log policy' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->log_policy ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->logpolicylimitfld) {
            /* log policy limit */
            copy_field2buf(limit_string,
                    field_buffer(ctx->ui.fields[i], 0),
                    sizeof(limit_string));

            result = atoi(limit_string);
            if (result < 0 || result > 999) {
                vrmr_error(-1, VR_ERR, gettext("limit must be between 0-999."));

                /* restore the field */
                if (conf->log_policy_limit > 0) {
                    (void)snprintf(limit_string, sizeof(limit_string), "%u",
                            conf->log_policy_limit);
                    set_field_buffer_wrap(
                            ctx->logpolicylimitfld, 0, limit_string);
                }
            } else {
                conf->log_policy_limit = (unsigned int)result;

                config_audit_queue("'log policy limit' %s '%u'.", STR_IS_NOW_SET_TO,
                        conf->log_policy_limit);
            }
        } else if (ctx->ui.fields[i] == ctx->logblocklistfld) {
            /* log policy */
            conf->log_blocklist =
                    (field_buffer(ctx->ui.fields[i], 0)[0] == 'X');
            config_audit_queue("'log blocklist' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->log_blocklist ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->loginvalidfld) {
            /* log policy */
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                conf->log_invalid = 1;
            else
                conf->log_invalid = 0;

            config_audit_queue("'log invalid' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->log_invalid ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->lognosynfld) {
            /* log policy */
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                conf->log_no_syn = 1;
            else
                conf->log_no_syn = 0;

            config_audit_queue("'log New TCP no SYN flag' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->log_no_syn ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->logprobesfld) {
            /* log policy */
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                conf->log_probes = 1;
            else
                conf->log_probes = 0;

            config_audit_queue("'log SCAN Probes' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->log_probes ? STR_YES : STR_NO);
        } else if (ctx->ui.fields[i] == ctx->logfragfld) {
            /* log policy */
            if (field_buffer(ctx->ui.fields[i], 0)[0] == 'X')
                conf->log_frag = 1;
            else
                conf->log_frag = 0;

            config_audit_queue("'log fragments' %s '%s'.", STR_IS_NOW_SET_TO,
                    conf->log_frag ? STR_YES : STR_NO);
        } else {
            vrmr_fatal("unknown field");
        }
    }

    return (retval);
}

static void logconfig_finish(struct logconfig_view_ctx *ctx)
{
    if (ctx->done)
        return;
    ctx->result = edit_logconfig_save(ctx);
    if (ctx->result == 0) {
        ctx->result = config_write_draft(ctx->conf, &ctx->draft);
    } else {
        config_audit_clear();
    }
    ctx->done = true;
}

static void logconfig_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct logconfig_view_ctx *ctx = view->ctx;
    int height = 20, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    if (ctx->ui.form != NULL)
        config_form_capture(&ctx->ui, &ctx->snap);
    edit_config_destroy(&ctx->ui);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    edit_logconfig_init(ctx, height, width, starty, startx);
    config_form_restore(&ctx->ui, &ctx->snap);
    ctx->prev_draw = NULL;
}

static void logconfig_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct logconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;

    (void)app;
    if (ctx->ui.form == NULL)
        return;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return;
    draw_field_active_mark(cur, ctx->prev_draw, ctx->ui.win,
            ctx->ui.form, vccnf.color_win_mark | A_BOLD);
    ctx->prev_draw = cur;
}

static int logconfig_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct logconfig_view_ctx *ctx = view->ctx;
    FIELD *cur = NULL;
    int not_defined = 0;

    (void)app;
    if (ctx->ui.form == NULL)
        return 0;
    cur = current_field(ctx->ui.form);
    if (cur == NULL)
        return 0;
    if (cur == ctx->logdirfld || cur == ctx->logpolicylimitfld ||
            cur == ctx->nfgrpfld) {
        not_defined = !(nav_field_simpletext(ctx->ui.form, ch));
    } else if (cur == ctx->logpolicyfld ||
               cur == ctx->logblocklistfld ||
               cur == ctx->loginvalidfld ||
               cur == ctx->lognosynfld ||
               cur == ctx->logprobesfld ||
               cur == ctx->logfragfld) {
        not_defined = !(nav_field_toggleX(ctx->ui.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                logconfig_finish(ctx);
                view->result = ctx->result;
                view->done = true;
                return 0;

            case KEY_DOWN:
            case 10: // enter
            case 9:  // tab
                // Go to next field
                form_driver_wrap(ctx->ui.form, REQ_NEXT_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case KEY_UP:
                // Go to previous field
                form_driver_wrap(ctx->ui.form, REQ_PREV_FIELD);
                form_driver_wrap(ctx->ui.form, REQ_END_LINE);
                break;

            case 127:
            case KEY_BACKSPACE:
                if (form_driver_wrap(ctx->ui.form, REQ_PREV_CHAR) ==
                        E_OK)
                    form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_DC:
                form_driver_wrap(ctx->ui.form, REQ_DEL_CHAR);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:CONFIG:LOGGING]:");
                break;

            default:
                // If this is a normal character, it gets printed into the
                // field
                form_driver_wrap(ctx->ui.form, ch);
                break;
        }
    }
    return 0;
}

static void logconfig_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct logconfig_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->ui.form != NULL)
        pos_form_cursor(ctx->ui.form);
}

static WINDOW *logconfig_view_focus(struct ui_view *view)
{
    struct logconfig_view_ctx *ctx = view->ctx;

    return ctx->ui.win;
}

static void logconfig_view_destroy(struct ui_view *view)
{
    struct logconfig_view_ctx *ctx = view->ctx;

    edit_config_destroy(&ctx->ui);
}

static const struct ui_view_ops logconfig_view_ops = {
    .name = "config-logging",
    .layout = logconfig_view_layout,
    .draw = logconfig_view_draw,
    .key = logconfig_view_key,
    .cursor = logconfig_view_cursor,
    .focus_win = logconfig_view_focus,
    .destroy = logconfig_view_destroy,
};

int edit_logconfig(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct logconfig_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = *conf;
    view = ui_view_new(&logconfig_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.result);
}

/* conntrack settings */

struct edit_conntrack_cnf {
    bool invalid_drop;
    bool accounting;
    struct vrmr_config *conf;
};

static int edit_conntrack_setup(
        struct edit_conntrack_cnf *c, struct vrmr_config *conf)
{
    vrmr_fatal_if_null(c);

    c->invalid_drop = conf->conntrack_invalid_drop;
    c->accounting = conf->conntrack_accounting;
    c->conf = conf;
    return (0);
}

static int edit_conntrack_save(void *ctx, char *name, char *value)
{
    struct edit_conntrack_cnf *c = (struct edit_conntrack_cnf *)ctx;

    if (strcmp(name, "S") == 0) {
        bool enabled = (strcmp(value, "X") == 0);
        if (c->invalid_drop != enabled) {
            c->invalid_drop = enabled;
            c->conf->conntrack_invalid_drop = enabled;
            config_audit_queue("'drop INVALID packet flag' %s '%s'.",
                    STR_IS_NOW_SET_TO,
                    c->conf->conntrack_invalid_drop ? STR_YES : STR_NO);
        }
    } else if (strcmp(name, "A") == 0) {
        bool enabled = (strcmp(value, "X") == 0);
        if (c->accounting != enabled) {
            c->accounting = enabled;
            c->conf->conntrack_accounting = enabled;
            config_audit_queue("'accounting' %s '%s'.", STR_IS_NOW_SET_TO,
                    c->conf->conntrack_accounting ? STR_YES : STR_NO);
        }
    }

    return (0);
}

struct conntrack_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_config draft;
    struct edit_conntrack_cnf config;
    struct vrmr_gui_win *win;
    struct vrmr_gui_form *form;
    bool ui_invalid_drop;
    bool ui_accounting;
    int cur_field;
    int retval;
    bool done;
};

static void conntrack_cleanup(struct conntrack_view_ctx *ctx)
{
    size_t i = 0;

    if (ctx->form != NULL) {
        if (ctx->form->f != NULL) {
            (void)unpost_form(ctx->form->f);
            (void)free_form(ctx->form->f);
            ctx->form->f = NULL;
        }
        if (ctx->form->dw != NULL) {
            (void)ui_delwin(ctx->form->dw);
            ctx->form->dw = NULL;
        }
        if (ctx->form->fields != NULL) {
            for (i = 0; i < ctx->form->nfields; i++) {
                if (ctx->form->fields[i] != NULL)
                    (void)free_field(ctx->form->fields[i]);
            }
            free(ctx->form->fields);
            ctx->form->fields = NULL;
        }
        vrmr_list_cleanup(&ctx->form->list);
        free(ctx->form);
        ctx->form = NULL;
    }
    if (ctx->win != NULL) {
        if (ctx->win->p != NULL) {
            (void)del_panel(ctx->win->p);
            ctx->win->p = NULL;
        }
        if (ctx->win->w != NULL) {
            (void)ui_delwin(ctx->win->w);
            ctx->win->w = NULL;
        }
        free(ctx->win);
        ctx->win = NULL;
    }
}

static void conntrack_capture(struct conntrack_view_ctx *ctx)
{
    size_t i = 0;

    if (ctx->form == NULL || ctx->form->f == NULL)
        return;
    FIELD *cur = current_field(ctx->form->f);
    if (cur != NULL) {
        int idx = field_index(cur);
        if (idx >= 0)
            ctx->cur_field = idx;
    }
    for (i = 0; i < ctx->form->nfields; i++) {
        FIELD *f = ctx->form->fields[i];
        char *name = NULL;
        char *val = NULL;

        if (f == NULL)
            continue;
        name = field_buffer(f, 1);
        val = field_buffer(f, 0);
        if (name == NULL || val == NULL)
            continue;
        if (strncmp(name, "S", 1) == 0)
            ctx->ui_invalid_drop = (val[0] == 'X');
        else if (strncmp(name, "A", 1) == 0)
            ctx->ui_accounting = (val[0] == 'X');
    }
}

static void conntrack_finish(struct conntrack_view_ctx *ctx, int result)
{
    if (ctx->done)
        return;
    ctx->retval = 0;
    if (result == 1 &&
            memcmp(&ctx->draft, ctx->conf, sizeof(ctx->draft)) != 0) {
        if (vrmr_write_configfile(ctx->draft.configfile, &ctx->draft) < 0) {
            vrmr_error(-1, VR_ERR, gettext("writing configfile failed."));
            config_audit_clear();
            ctx->retval = -1;
        } else {
            *ctx->conf = ctx->draft;
            config_audit_commit();
        }
    } else {
        config_audit_clear();
    }
    ctx->done = true;
}

static void conntrack_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct conntrack_view_ctx *ctx = view->ctx;
    bool had_form = (ctx->form != NULL);
    int cur_field = ctx->cur_field;

    (void)app;
    (void)area;
    if (had_form) {
        conntrack_capture(ctx);
        cur_field = ctx->cur_field;
    }
    conntrack_cleanup(ctx);

    /* create the window and put it in the middle of the screen */
    ctx->win = vrmr_gui_win_new(11, 51, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    vrmr_gui_win_set_title(ctx->win, gettext("Conntrack"));
    ctx->form = vrmr_gui_form_new(
            9, 58, 1, 1, vccnf.color_win, vccnf.color_win_rev | A_BOLD);
    vrmr_gui_form_set_save_func(ctx->form, edit_conntrack_save, &ctx->config);

    vrmr_gui_form_add_label_field(ctx->form, 1, 35, 1, 1, vccnf.color_win,
            gettext("Enable dropping INVALID packets"));
    vrmr_gui_form_add_checkbox_field(ctx->form, 1, 38, vccnf.color_win, "S",
            ctx->ui_invalid_drop);
    vrmr_gui_form_add_label_field(ctx->form, 1, 35, 3, 1, vccnf.color_win,
            gettext("Enable conntrack accounting"));
    vrmr_gui_form_add_checkbox_field(ctx->form, 3, 38, vccnf.color_win, "A",
            ctx->ui_accounting);

    vrmr_gui_form_connect_to_win(ctx->form, ctx->win);
    vrmr_gui_form_post(ctx->form);
    if (had_form && ctx->form->fields != NULL && cur_field >= 0 &&
            (unsigned int)cur_field < ctx->form->nfields &&
            ctx->form->fields[cur_field] != NULL) {
        (void)set_current_field(ctx->form->f, ctx->form->fields[cur_field]);
    }
}

static void conntrack_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct conntrack_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->win == NULL || ctx->form == NULL)
        return;
    vrmr_gui_form_draw_marker(ctx->win, ctx->form);
}

static int conntrack_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct conntrack_view_ctx *ctx = view->ctx;
    int result = 0;

    (void)app;
    if (ctx->form == NULL || ctx->form->f == NULL)
        return 0;

    /* check OK/Cancel buttons */
    result = vrmr_gui_form_check_ok_cancel(ctx->form, ch);
    if (result != 0) {
        conntrack_finish(ctx, result);
        view->result = ctx->retval;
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
                conntrack_finish(ctx, 0);
                view->result = ctx->retval;
                view->done = true;
                return 0;
            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:CONFIG:CONNTRACK]:");
                break;
        }
    }
    return 0;
}

static void conntrack_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct conntrack_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->form != NULL && ctx->form->f != NULL)
        pos_form_cursor(ctx->form->f);
}

static WINDOW *conntrack_view_focus(struct ui_view *view)
{
    struct conntrack_view_ctx *ctx = view->ctx;

    return (ctx->win != NULL) ? ctx->win->w : NULL;
}

static void conntrack_view_destroy(struct ui_view *view)
{
    struct conntrack_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        conntrack_cleanup(ctx);
}

static const struct ui_view_ops conntrack_view_ops = {
    .name = "config-conntrack",
    .layout = conntrack_view_layout,
    .draw = conntrack_view_draw,
    .key = conntrack_view_key,
    .cursor = conntrack_view_cursor,
    .focus_win = conntrack_view_focus,
    .destroy = conntrack_view_destroy,
};

static int edit_conntrack_dialog(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct conntrack_view_ctx ctx;
    struct ui_view *view = NULL;
    struct vrmr_config draft = *conf;

    if (app == NULL || !app->initialized)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.draft = draft;
    vrmr_fatal_if(edit_conntrack_setup(&ctx.config, &ctx.draft) < 0);
    ctx.ui_invalid_drop = ctx.config.invalid_drop;
    ctx.ui_accounting = ctx.config.accounting;
    view = ui_view_new(&conntrack_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.retval);
}

static void view_caps_draw_content(WINDOW *win, struct vrmr_iptcaps *iptcap)
{
    /* safety */
    vrmr_fatal_if_null(iptcap);
    vrmr_fatal_if_null(win);

#ifdef IPV6_ENABLED
#define HEADER6 "IPv6"
#define P6(line, b)                                                            \
    mvwprintw(win, (line), 22, "%s", (b) ? STR_YES : STR_NO)
#define P6_NA(line) mvwprintw(win, (line), 22, "%s", "N/A");
#else
#define HEADER6 ""
#define P6(line, b)
#define P6_NA(line)
#endif

    /* print labels */
    mvwprintw(win, 2, 3, "Tables      IPv4  %s", HEADER6);
    if (iptcap->proc_net_names) {
        mvwprintw(win, 4, 3, "filter\t%s",
                iptcap->table_filter ? STR_YES : STR_NO);
        P6(4, iptcap->table_ip6_filter);
        mvwprintw(win, 5, 3, "mangle\t%s",
                iptcap->table_mangle ? STR_YES : STR_NO);
        P6(5, iptcap->table_ip6_mangle);
        mvwprintw(win, 6, 3, "nat\t\t%s",
                iptcap->table_nat ? STR_YES : STR_NO);
        P6_NA(6);
        mvwprintw(win, 7, 3, "raw\t\t%s",
                iptcap->table_raw ? STR_YES : STR_NO);
        P6(7, iptcap->table_ip6_raw);
    } else {
        mvwprintw(win, 4, 3, gettext("Could not check."));
    }

    mvwprintw(win, 9, 3, "Connection-");
    mvwprintw(win, 10, 3, " tracking");
    mvwprintw(win, 12, 3, "conntrack\t%s",
            iptcap->conntrack ? STR_YES : STR_NO);
    P6(12, iptcap->conntrack_ip6);

    mvwprintw(win, 14, 3, "NAT random\t%s",
            iptcap->target_nat_random ? STR_YES : STR_NO);
    P6_NA(14);
#undef P6
#undef P6_NA

    mvwprintw(win, 2, 28, "Targets    IPv4  %s", HEADER6);
    if (iptcap->proc_net_targets) {
#ifdef IPV6_ENABLED
#define P6(line, b)                                                            \
    mvwprintw(win, (line), 46, "%s", (b) ? STR_YES : STR_NO)
#define P6_NA(line) mvwprintw(win, (line), 46, "%s", "N/A");
#else
#define P6(line, b)
#define P6_NA(line)
#endif
        mvwprintw(win, 4, 28, "REJECT\t%s",
                iptcap->target_reject ? STR_YES : STR_NO);
        P6(4, iptcap->target_ip6_reject);
        mvwprintw(win, 5, 28, "SNAT\t%s",
                iptcap->target_snat ? STR_YES : STR_NO);
        P6_NA(5);
        mvwprintw(win, 6, 28, "MASQUERADE\t%s",
                iptcap->target_masquerade ? STR_YES : STR_NO);
        P6_NA(6);
        mvwprintw(win, 7, 28, "DNAT\t%s",
                iptcap->target_dnat ? STR_YES : STR_NO);
        P6_NA(7);
        mvwprintw(win, 8, 28, "REDIRECT\t%s",
                iptcap->target_redirect ? STR_YES : STR_NO);
        P6_NA(8);
        mvwprintw(win, 9, 28, "MARK\t%s",
                iptcap->target_mark ? STR_YES : STR_NO);
        P6(9, iptcap->target_ip6_mark);
        mvwprintw(win, 10, 28, "CONNMARK\t%s",
                iptcap->target_connmark ? STR_YES : STR_NO);
        P6(10, iptcap->target_ip6_connmark);
        mvwprintw(win, 11, 28, "NFQUEUE\t%s",
                iptcap->target_nfqueue ? STR_YES : STR_NO);
        P6(11, iptcap->target_ip6_nfqueue);
        mvwprintw(win, 12, 28, "CLASSIFY\t%s",
                iptcap->target_classify ? STR_YES : STR_NO);
        P6(12, iptcap->target_ip6_classify);
        mvwprintw(win, 13, 28, "TCPMSS\t%s",
                iptcap->target_tcpmss ? STR_YES : STR_NO);
        P6(13, iptcap->target_ip6_tcpmss);
        mvwprintw(win, 14, 28, "NFLOG\t%s",
                iptcap->target_nflog ? STR_YES : STR_NO);
        P6(14, iptcap->target_ip6_nflog);
        mvwprintw(win, 15, 28, "CT\t\t%s",
                iptcap->target_ct ? STR_YES : STR_NO);
        P6(15, iptcap->target_ip6_ct);
#undef P6
#undef P6_NA
    } else {
        mvwprintw(win, 4, 28, gettext("Could not check."));
    }

    mvwprintw(win, 2, 52, "Matches    IPv4  %s", HEADER6);
    if (iptcap->proc_net_matches) {
#ifdef IPV6_ENABLED
#define P6(line, b)                                                            \
    mvwprintw(win, (line), 70, "%s", (b) ? STR_YES : STR_NO)
#define P6_NA(line) mvwprintw(win, (line), 70, "%s", "N/A");
#else
#define P6(line, b)
#define P6_NA(line)
#endif
        mvwprintw(win, 4, 52, "state\t%s",
                iptcap->match_state ? STR_YES : STR_NO);
        P6(4, iptcap->match_ip6_state);
        mvwprintw(win, 5, 52, "mac\t\t%s",
                iptcap->match_mac ? STR_YES : STR_NO);
        P6(5, iptcap->match_ip6_mac);
        mvwprintw(win, 6, 52, "mark\t%s",
                iptcap->match_mark ? STR_YES : STR_NO);
        P6(6, iptcap->match_ip6_mark);
        mvwprintw(win, 7, 52, "limit\t%s",
                iptcap->match_limit ? STR_YES : STR_NO);
        P6(7, iptcap->match_ip6_limit);
        mvwprintw(win, 8, 52, "helper\t%s",
                iptcap->match_helper ? STR_YES : STR_NO);
        P6(8, iptcap->match_ip6_helper);
        mvwprintw(win, 9, 52, "length\t%s",
                iptcap->match_length ? STR_YES : STR_NO);
        P6(9, iptcap->match_ip6_length);
        mvwprintw(win, 10, 52, "connmark\t%s",
                iptcap->match_connmark ? STR_YES : STR_NO);
        P6(10, iptcap->match_ip6_connmark);
        mvwprintw(win, 11, 52, "rpfilter\t%s",
                iptcap->match_rpfilter ? STR_YES : STR_NO);
        P6(11, iptcap->match_ip6_rpfilter);
        mvwprintw(win, 12, 52, "conntrack\t%s",
                iptcap->match_conntrack ? STR_YES : STR_NO);
        P6(12, iptcap->match_ip6_conntrack);
#undef P6
#undef P6_NA
    } else {
        mvwprintw(win, 4, 52, gettext("Could not check."));
    }
}

struct caps_view_ctx {
    struct vrmr_config *conf;
    struct vrmr_iptcaps iptcap;
    WINDOW *win;
    PANEL *panel;
    struct ui_topbar topbar;
    const char *keys[3];
    const char *cmds[3];
    int retval;
};

static int caps_load_caps(
        struct vrmr_config *conf, struct vrmr_iptcaps *iptcap, int probe)
{
    int result = vrmr_load_iptcaps(conf, iptcap, probe);
#ifdef IPV6_ENABLED
    result |= vrmr_load_ip6tcaps(conf, iptcap, probe);
#endif
    return (result);
}

static void caps_cleanup(struct caps_view_ctx *ctx)
{
    if (ctx->panel != NULL) {
        (void)del_panel(ctx->panel);
        ctx->panel = NULL;
    }
    if (ctx->win != NULL) {
        (void)ui_delwin(ctx->win);
        ctx->win = NULL;
    }
}

static void caps_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct caps_view_ctx *ctx = view->ctx;
    int height = 19, width = 76, startx = 0, starty = 0;
    int max_height = 0, max_width = 0;

    (void)app;
    (void)area;
    caps_cleanup(ctx);
    getmaxyx(stdscr, max_height, max_width);
    startx = (max_width - width) / 2;
    starty = (max_height - height) / 2;
    ctx->win = create_newwin(height, width, starty, startx,
            gettext("View Capabilities"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->win);
    ctx->panel = new_panel(ctx->win);
    vrmr_fatal_if_null(ctx->panel);
    keypad(ctx->win, TRUE);
    view_caps_draw_content(ctx->win, &ctx->iptcap);
}

static void caps_view_draw(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
}

static int caps_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct caps_view_ctx *ctx = view->ctx;
    int result = 0;

    switch (ch) {
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            ctx->retval = 0;
            view->result = 0;
            view->done = true;
            break;
        case KEY_F(5):
        case 'p':
        case 'P':
            if (confirm(gettext("Probe Capabilities"),
                        gettext("Try to determine capabities? Warning: "
                                "this may load iptables modules!"),
                        vccnf.color_win_note,
                        vccnf.color_win_note_rev | A_BOLD, 0)) {
                result = caps_load_caps(ctx->conf, &ctx->iptcap, 1);
                if (result == -1) {
                    vrmr_error(-1, VR_ERR,
                            gettext("checking capabilities failed."));
                    ctx->retval = -1;
                    view->result = -1;
                    view->done = true;
                } else {
                    result = caps_load_caps(ctx->conf, &ctx->iptcap, 0);
                    if (result == -1) {
                        vrmr_error(-1, VR_ERR,
                                gettext("checking capabilities failed."));
                        ctx->retval = -1;
                        view->result = -1;
                        view->done = true;
                    } else {
                        ui_app_request_layout(app);
                    }
                }
            }
            break;
        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:CONFIG:CAPABILITIES]:");
            break;
    }
    return 0;
}

static void caps_view_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
}

static WINDOW *caps_view_focus(struct ui_view *view)
{
    struct caps_view_ctx *ctx = view->ctx;

    return ctx->win;
}

static const struct ui_topbar *caps_view_topbar(struct ui_view *view)
{
    struct caps_view_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static void caps_view_destroy(struct ui_view *view)
{
    struct caps_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        caps_cleanup(ctx);
}

static const struct ui_view_ops caps_view_ops = {
    .name = "config-caps",
    .layout = caps_view_layout,
    .draw = caps_view_draw,
    .key = caps_view_key,
    .cursor = caps_view_cursor,
    .topbar = caps_view_topbar,
    .focus_win = caps_view_focus,
    .destroy = caps_view_destroy,
};

static int view_caps(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct caps_view_ctx ctx;
    struct ui_view *view = NULL;
    int result = 0;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.keys[0] = "F12";
    ctx.keys[1] = "F5";
    ctx.keys[2] = "F10";
    ctx.cmds[0] = gettext("help");
    ctx.cmds[1] = gettext("probe");
    ctx.cmds[2] = gettext("back");
    ctx.topbar.title = gettext("Capabilities");
    ctx.topbar.keys = (const char **)ctx.keys;
    ctx.topbar.cmds = (const char **)ctx.cmds;
    ctx.topbar.n = 3;

    /* load iptcaps */
    result = caps_load_caps(conf, &ctx.iptcap, 0);
    if (result == -1) {
        vrmr_error(-1, VR_ERR, gettext("checking capabilities failed."));
        return (-1);
    }

    vrmr_debug(LOW,
            "iptcap.proc_net_names %d "
            "iptcap.proc_net_matches %d iptcap.proc_net_targets %d "
            "iptcap.table_filter %d iptcap.conntrack %d "
            "iptcap.match_tcp %d iptcap.match_udp %d iptcap.match_icmp %d "
            "iptcap.match_state %d",
            ctx.iptcap.proc_net_names, ctx.iptcap.proc_net_matches,
            ctx.iptcap.proc_net_targets, ctx.iptcap.table_filter,
            ctx.iptcap.conntrack, ctx.iptcap.match_tcp, ctx.iptcap.match_udp,
            ctx.iptcap.match_icmp, ctx.iptcap.match_state);

    view = ui_view_new(&caps_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.retval);
}

struct config_menu_view_ctx {
    struct vrmr_config *conf;
    ITEM **menu_items;
    size_t n_choices;
    MENU *main_menu;
    WINDOW *mainmenu_win;
    WINDOW *menu_sub;
    PANEL *panel;
    int cur_item;
    int menu_ret;
    bool child_open;
    struct ui_topbar topbar;
    const char *keys[2];
    const char *cmds[2];
};

static void config_menu_cleanup(struct config_menu_view_ctx *ctx)
{
    size_t i = 0;

    if (ctx->main_menu != NULL) {
        (void)unpost_menu(ctx->main_menu);
        (void)free_menu(ctx->main_menu);
        ctx->main_menu = NULL;
    }
    if (ctx->menu_sub != NULL) {
        (void)ui_delwin(ctx->menu_sub);
        ctx->menu_sub = NULL;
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
    if (ctx->mainmenu_win != NULL) {
        (void)ui_delwin(ctx->mainmenu_win);
        ctx->mainmenu_win = NULL;
    }
}

static void config_menu_view_layout(
        struct ui_view *view, struct ui_app *app, struct ui_rect area)
{
    struct config_menu_view_ctx *ctx = view->ctx;
    size_t n_choices = 10, i = 0;
    const char *choices[] = {VROPT_GENERAL, VROPT_CONNECTIONS,
            VROPT_INTERFACES, VROPT_SYSPROT, VROPT_CONNTRACK, VROPT_LOGGING,
            VROPT_MODULES, VROPT_PLUGINS, VROPT_CAPS, gettext("Back"), NULL};
    const char *descriptions[] = {
            " ", " ", " ", " ", " ", " ", " ", " ", " ", " ", NULL};
    int x = 50, y = 9 + (int)n_choices, startx = 0, starty = 0;
    int maxx = 0, maxy = 0;

    (void)app;
    (void)area;
    if (ctx->main_menu != NULL) {
        ITEM *cur = current_item(ctx->main_menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0)
                ctx->cur_item = idx;
        }
    }
    config_menu_cleanup(ctx);

    getmaxyx(stdscr, maxy, maxx);
    startx = (maxx - x) / 2;
    starty = (maxy - y) / 2;

    ctx->n_choices = n_choices;
    ctx->menu_items = (ITEM **)calloc(n_choices + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->menu_items);
    for (i = 0; i < n_choices; ++i)
        ctx->menu_items[i] = new_item(choices[i], descriptions[i]);
    ctx->menu_items[n_choices] = (ITEM *)NULL;

    ctx->main_menu = new_menu((ITEM **)ctx->menu_items);
    ctx->mainmenu_win = create_newwin(y, x, starty, startx,
            gettext("Configuration Menu"), vccnf.color_win);
    vrmr_fatal_if_null(ctx->mainmenu_win);
    keypad(ctx->mainmenu_win, TRUE);
    ctx->panel = new_panel(ctx->mainmenu_win);
    vrmr_fatal_if_null(ctx->panel);
    if (ctx->child_open)
        (void)hide_panel(ctx->panel);

    // menu settings
    set_menu_win(ctx->main_menu, ctx->mainmenu_win);
    ctx->menu_sub = derwin(ctx->mainmenu_win, y - 8, x - 12, 6, 6);
    vrmr_fatal_if_null(ctx->menu_sub);
    set_menu_sub(ctx->main_menu, ctx->menu_sub);
    set_menu_format(ctx->main_menu, y - 4, 1);
    set_menu_back(ctx->main_menu, vccnf.color_win);
    set_menu_fore(ctx->main_menu, vccnf.color_win_rev);
    post_menu(ctx->main_menu);
    if (ctx->cur_item >= 0 && (size_t)ctx->cur_item < n_choices &&
            ctx->menu_items[ctx->cur_item] != NULL) {
        (void)set_current_item(
                ctx->main_menu, ctx->menu_items[ctx->cur_item]);
    }
    // welcome message
    mvwprintw(ctx->mainmenu_win, 3, 6, gettext("Select a section."));
}

static void config_menu_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct config_menu_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->panel != NULL && !ctx->child_open)
        (void)show_panel(ctx->panel);
}

static int config_menu_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct config_menu_view_ctx *ctx = view->ctx;
    char *choice_ptr = NULL;

    (void)app;
    if (ctx->main_menu == NULL)
        return 0;

    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->result = ctx->menu_ret;
            view->done = true;
            return 0;

        case KEY_DOWN:
            menu_driver(ctx->main_menu, REQ_DOWN_ITEM);
            break;

        case KEY_UP:
            menu_driver(ctx->main_menu, REQ_UP_ITEM);
            break;

        case KEY_RIGHT:
        case 32: // space
        case 10: // enter
        {
            ITEM *cur = current_item(ctx->main_menu);
            vrmr_fatal_if_null(cur);
            choice_ptr = strdup((char *)item_name(cur));
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        }
    }

    if (choice_ptr != NULL) {
        if (ctx->panel != NULL)
            (void)hide_panel(ctx->panel);

        if (strcmp(choice_ptr, VROPT_GENERAL) == 0) {
            ctx->child_open = true;
            if (edit_genconfig(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_CONNECTIONS) == 0) {
            ctx->child_open = true;
            if (edit_conconfig(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_INTERFACES) == 0) {
            ctx->child_open = true;
            if (edit_intconfig(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_SYSPROT) == 0) {
            ctx->child_open = true;
            if (edit_sysopt(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_CONNTRACK) == 0) {
            ctx->child_open = true;
            if (edit_conntrack_dialog(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_LOGGING) == 0) {
            ctx->child_open = true;
            if (edit_logconfig(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_MODULES) == 0) {
            ctx->child_open = true;
            if (edit_modconfig(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_PLUGINS) == 0) {
            ctx->child_open = true;
            if (edit_plugconfig(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strcmp(choice_ptr, VROPT_CAPS) == 0) {
            ctx->child_open = true;
            if (view_caps(ctx->conf) < 0)
                ctx->menu_ret = -1;
            ctx->child_open = false;
        } else if (strncmp(choice_ptr, gettext("Back"),
                           StrLen(gettext("Back"))) == 0) {
            free(choice_ptr);
            view->result = ctx->menu_ret;
            view->done = true;
            return 0;
        }

        free(choice_ptr);
        choice_ptr = NULL;
    }
    return 0;
}

static void config_menu_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct config_menu_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->main_menu != NULL)
        pos_menu_cursor(ctx->main_menu);
}

static WINDOW *config_menu_view_focus(struct ui_view *view)
{
    struct config_menu_view_ctx *ctx = view->ctx;

    return ctx->mainmenu_win;
}

static const struct ui_topbar *config_menu_view_topbar(struct ui_view *view)
{
    struct config_menu_view_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static void config_menu_view_destroy(struct ui_view *view)
{
    struct config_menu_view_ctx *ctx = view->ctx;

    if (ctx != NULL)
        config_menu_cleanup(ctx);
}

static const struct ui_view_ops config_menu_view_ops = {
    .name = "config-menu",
    .layout = config_menu_view_layout,
    .draw = config_menu_view_draw,
    .key = config_menu_view_key,
    .cursor = config_menu_view_cursor,
    .topbar = config_menu_view_topbar,
    .focus_win = config_menu_view_focus,
    .destroy = config_menu_view_destroy,
};

int config_menu(struct vrmr_config *conf)
{
    struct ui_app *app = ui_app_current();
    struct config_menu_view_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized || conf == NULL)
        return (-1);
    memset(&ctx, 0, sizeof(ctx));
    ctx.conf = conf;
    ctx.cur_item = 0;
    ctx.menu_ret = 0;
    ctx.keys[0] = "F12";
    ctx.keys[1] = "F10";
    ctx.cmds[0] = gettext("help");
    ctx.cmds[1] = gettext("back");
    ctx.topbar.title = gettext("Vuurmuur Config");
    ctx.topbar.keys = (const char **)ctx.keys;
    ctx.topbar.cmds = (const char **)ctx.cmds;
    ctx.topbar.n = 2;
    view = ui_view_new(&config_menu_view_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    return (ctx.menu_ret);
}
