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

static char last_vuurmuur_result = 1;
static char last_vuurmuur_log_result = 1;

static void mm_check_status_zones(
        /*@null@*/ struct vrmr_list *, struct vrmr_zones *);
static void mm_check_status_services(struct vrmr_services *);

struct mm_logfile_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_config *cnf;
    struct vrmr_zones *zones;
    struct vrmr_blocklist *blocklist;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    ITEM **menu_items;
    MENU *main_menu;
    WINDOW *mainmenu_win;
    WINDOW *sub;
    PANEL *panel;
    int selected;
    bool hidden;
    struct ui_topbar topbar;
    const char *keys[1];
    const char *cmds[1];
};

static void mm_logfile_cleanup(struct mm_logfile_ctx *ctx)
{
    size_t i = 0;

    if (ctx->main_menu != NULL) {
        (void)unpost_menu(ctx->main_menu);
        (void)free_menu(ctx->main_menu);
        ctx->main_menu = NULL;
    }
    if (ctx->sub != NULL) {
        (void)ui_delwin(ctx->sub);
        ctx->sub = NULL;
    }
    if (ctx->menu_items != NULL) {
        for (i = 0; i < 8; i++) {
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

static int mm_logfile_enter(struct ui_view *view, struct ui_app *app)
{
    struct mm_logfile_ctx *ctx = view->ctx;

    (void)app;
    ctx->keys[0] = "F10";
    ctx->cmds[0] = gettext("back");
    ctx->topbar.title = gettext("Logview");
    ctx->topbar.keys = (const char **)ctx->keys;
    ctx->topbar.cmds = (const char **)ctx->cmds;
    ctx->topbar.n = 1;
    return 0;
}

static void mm_logfile_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct mm_logfile_ctx *ctx = view->ctx;
    const char *choices[] = {"Traffic.log", "Connections.log", "ConnNew.log",
            "Vuurmuur.log", "Audit.log", "Error.log", "Debug.log",
            gettext("Back"), NULL};
    const char *descriptions[] = {" ", " ", " ", " ", " ", " ", " ", " ",
            NULL};
    int x = 40, y = 9 + 8, startx = 0, starty = 0, maxx = 0, maxy = 0;
    size_t i = 0;

    (void)app;
    (void)area;
    if (ctx->main_menu != NULL) {
        ITEM *cur = current_item(ctx->main_menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0 && idx < 8)
                ctx->selected = idx;
        }
    }
    mm_logfile_cleanup(ctx);

    getmaxyx(stdscr, maxy, maxx);
    startx = (maxx - x) / 2;
    starty = (maxy - y) / 2;

    ctx->menu_items = calloc(8 + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->menu_items);
    for (i = 0; i < 8; ++i)
        ctx->menu_items[i] = new_item(choices[i], descriptions[i]);
    ctx->menu_items[8] = NULL;
    ctx->main_menu = new_menu((ITEM **)ctx->menu_items);
    ctx->mainmenu_win = create_newwin(
            y, x, starty, startx, gettext("Logview"), vccnf.color_win);
    keypad(ctx->mainmenu_win, TRUE);
    ctx->panel = new_panel(ctx->mainmenu_win);
    if (ctx->hidden)
        (void)hide_panel(ctx->panel);
    set_menu_win(ctx->main_menu, ctx->mainmenu_win);
    ctx->sub = derwin(ctx->mainmenu_win, y - 8, x - 12, 6, 6);
    vrmr_fatal_if_null(ctx->sub);
    set_menu_sub(ctx->main_menu, ctx->sub);
    set_menu_format(ctx->main_menu, y - 4, 1);
    set_menu_back(ctx->main_menu, vccnf.color_win);
    set_menu_fore(ctx->main_menu, vccnf.color_win_rev);
    post_menu(ctx->main_menu);
    if (ctx->selected >= 0 && ctx->selected < 8)
        (void)set_current_item(
                ctx->main_menu, ctx->menu_items[ctx->selected]);

    mvwprintw(ctx->mainmenu_win, 3, 6, gettext("Select a log to view."));
}

static int mm_logfile_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct mm_logfile_ctx *ctx = view->ctx;
    char *choice_ptr = NULL;

    (void)app;
    switch (ch) {
        case 27:
        case 'Q':
        case 'q':
        case KEY_F(10):
            view->done = true;
            view->result = 0;
            return 0;
        case KEY_DOWN:
            menu_driver(ctx->main_menu, REQ_DOWN_ITEM);
            return 0;
        case KEY_UP:
            menu_driver(ctx->main_menu, REQ_UP_ITEM);
            return 0;
        case KEY_RIGHT:
        case 32:
        case 10: {
            ITEM *cur = current_item(ctx->main_menu);
            vrmr_fatal_if_null(cur);
            choice_ptr = strdup((char *)item_name(cur));
            break;
        }
    }
    if (choice_ptr == NULL)
        return 0;
    ctx->hidden = true;
    if (ctx->panel != NULL)
        (void)hide_panel(ctx->panel);

    if (strncasecmp(choice_ptr, "traffic.log", 11) == 0) {
        logview_section(ctx->vctx, ctx->cnf, ctx->zones, ctx->blocklist,
                ctx->interfaces, ctx->services, "traffic.log");
    } else if (strncasecmp(choice_ptr, "connections.log", 15) == 0) {
        logview_section(ctx->vctx, ctx->cnf, ctx->zones, ctx->blocklist,
                ctx->interfaces, ctx->services, "connections.log");
    } else if (strncasecmp(choice_ptr, "connnew.log", 11) == 0) {
        logview_section(ctx->vctx, ctx->cnf, ctx->zones, ctx->blocklist,
                ctx->interfaces, ctx->services, "connnew.log");
    } else if (strncasecmp(choice_ptr, "error.log", 9) == 0) {
        logview_section(ctx->vctx, ctx->cnf, ctx->zones, ctx->blocklist,
                ctx->interfaces, ctx->services, "error.log");
    } else if (strncasecmp(choice_ptr, "audit.log", 9) == 0) {
        logview_section(ctx->vctx, ctx->cnf, ctx->zones, ctx->blocklist,
                ctx->interfaces, ctx->services, "audit.log");
    } else if (strncasecmp(choice_ptr, "vuurmuur.log", 12) == 0) {
        logview_section(ctx->vctx, ctx->cnf, ctx->zones, ctx->blocklist,
                ctx->interfaces, ctx->services, "vuurmuur.log");
    } else if (strncasecmp(choice_ptr, "debug.log", 9) == 0) {
        logview_section(ctx->vctx, ctx->cnf, ctx->zones, ctx->blocklist,
                ctx->interfaces, ctx->services, "debug.log");
    } else if (strncasecmp(choice_ptr, gettext("Back"),
                       StrLen(gettext("Back"))) == 0) {
        view->done = true;
        view->result = 0;
    }
    ctx->hidden = false;
    free(choice_ptr);
    return 0;
}

static const struct ui_topbar *mm_logfile_topbar(struct ui_view *view)
{
    struct mm_logfile_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *mm_logfile_focus(struct ui_view *view)
{
    struct mm_logfile_ctx *ctx = view->ctx;

    return ctx->mainmenu_win;
}

static void mm_logfile_cursor(struct ui_view *view, struct ui_app *app)
{
    struct mm_logfile_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->main_menu != NULL)
        pos_menu_cursor(ctx->main_menu);
}

static void mm_logfile_destroy(struct ui_view *view)
{
    struct mm_logfile_ctx *ctx = view->ctx;

    if (ctx != NULL)
        mm_logfile_cleanup(ctx);
}

static const struct ui_view_ops mm_logfile_ops = {
    .name = "logfile-chooser",
    .enter = mm_logfile_enter,
    .layout = mm_logfile_layout,
    .key = mm_logfile_key,
    .topbar = mm_logfile_topbar,
    .focus_win = mm_logfile_focus,
    .cursor = mm_logfile_cursor,
    .destroy = mm_logfile_destroy,
};

static int mm_select_logfile(struct vrmr_ctx *vctx, struct vrmr_config *cnf,
        struct vrmr_zones *zones, struct vrmr_blocklist *blocklist,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services)
{
    struct ui_app *app = ui_app_current();
    struct mm_logfile_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return 0;
    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.cnf = cnf;
    ctx.zones = zones;
    ctx.blocklist = blocklist;
    ctx.interfaces = interfaces;
    ctx.services = services;
    view = ui_view_new(&mm_logfile_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    mm_logfile_cleanup(&ctx);
    return 0;
}

#if 0
static void
set_colors(vc_cnf *cnf)
{
    if(!cnf)
        return;

    init_pair(CP_WIN,      cnf->win_fore, cnf->win_back);
    init_pair(CP_WIN_MARK, COLOR_RED,     cnf->win_back);
    init_pair(CP_WIN_REV,  cnf->win_back, cnf->win_fore);

    cnf->color_win      = (chtype)COLOR_PAIR(CP_WIN);
    cnf->color_win_rev  = (chtype)COLOR_PAIR(CP_WIN_REV);
    cnf->color_win_mark = (chtype)COLOR_PAIR(CP_WIN_MARK);

    return;
}
#endif

static void mm_shm_connect_vuurmuur(void)
{
    /* first try to detach */
    if (vuurmuur_shmp != NULL)
        (void)shmdt(vuurmuur_shmp);

    /* reset */
    vuurmuur_shmid = -1;
    vuurmuur_semid = -1;
    vuurmuur_shmtable = NULL;
    vuurmuur_shmp = NULL;

    /* reconnect */
    vuurmuur_pid = get_vuurmuur_pid("/var/run/vuurmuur.pid", &vuurmuur_shmid);
    if (vuurmuur_shmid >= 0) {
        /* attach to shared memory */
        vuurmuur_shmp = shmat(vuurmuur_shmid, 0, 0);
        if (vuurmuur_shmp == (char *)(-1)) {
            vrmr_error(-1, VR_ERR,
                    gettext("attaching to shared memory failed: %s."),
                    strerror(errno));
            vuurmuur_shmp = NULL;
        } else {
            vuurmuur_shmtable = (struct vrmr_shm_table *)vuurmuur_shmp;
            vuurmuur_semid = vuurmuur_shmtable->sem_id;

            /* now try to connect to the shared memory */
            if (vrmr_lock(vuurmuur_semid)) {
                vuurmuur_shmtable->configtool.connected = 1;
                snprintf(vuurmuur_shmtable->configtool.name,
                        sizeof(vuurmuur_shmtable->configtool.name),
                        "Vuurmuur_conf %s", version_string);
                vrmr_unlock(vuurmuur_semid);
            } else {
                (void)shmdt(vuurmuur_shmp);
                vuurmuur_shmp = NULL;
                vuurmuur_shmtable = NULL;
                vuurmuur_semid = -1;
            }
        }
    }
}

static void mm_shm_connect_vuurmuurlog(void)
{
    /* first try to detach */
    if (vuurmuurlog_shmp != NULL)
        (void)shmdt(vuurmuurlog_shmp);

    /* reset */
    vuurmuurlog_shmid = -1;
    vuurmuurlog_semid = -1;
    vuurmuurlog_shmtable = NULL;
    vuurmuurlog_shmp = NULL;

    vuurmuurlog_pid =
            get_vuurmuur_pid("/var/run/vuurmuur_log.pid", &vuurmuurlog_shmid);
    if (vuurmuurlog_shmid >= 0) {
        /* attach to shared memory */
        vuurmuurlog_shmp = shmat(vuurmuurlog_shmid, 0, 0);
        if (vuurmuurlog_shmp == (char *)(-1)) {
            vrmr_error(-1, VR_ERR,
                    gettext("attaching to shared memory failed: %s."),
                    strerror(errno));
            vuurmuurlog_shmp = NULL;
        } else {
            vuurmuurlog_shmtable = (struct vrmr_shm_table *)vuurmuurlog_shmp;
            vuurmuurlog_semid = vuurmuurlog_shmtable->sem_id;

            /* now try to connect to the shared memory */
            if (vrmr_lock(vuurmuurlog_semid)) {
                vuurmuurlog_shmtable->configtool.connected = 1;
                snprintf(vuurmuurlog_shmtable->configtool.name,
                        sizeof(vuurmuurlog_shmtable->configtool.name),
                        "Vuurmuur_conf %s", version_string);
                vrmr_unlock(vuurmuurlog_semid);
            } else {
                (void)shmdt(vuurmuurlog_shmp);
                vuurmuurlog_shmp = NULL;
                vuurmuurlog_shmtable = NULL;
                vuurmuurlog_semid = -1;
            }
        }
    }
}

ATTR_FMT_PRINTF(3, 4)
static void queue_status_msg(
        /*@null@*/ struct vrmr_list *status_list, int status, const char *fmt,
        ...)
{
    char line[512] = "";
    va_list ap;

    if (status_list == NULL)
        return;

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);

    (void)read_helpline(status_list, line);
    if (status == -1)
        (void)read_helpline(status_list, gettext("(fail).\n"));
    else if (status == 0)
        (void)read_helpline(status_list, gettext("(warn).\n"));
    else
        (void)read_helpline(status_list, ".\n");

    /* one final newline */
    (void)read_helpline(status_list, "\n");
}

/*
 * TODO: check search script
 */
static void mm_check_status_settings(/*@null@*/ struct vrmr_list *status_list)
{
    FILE *fp = NULL;

    /* asume ok */
    vuurmuur_status.settings = 1;

    if (strcmp(vccnf.helpfile_location, "") == 0) {
        vuurmuur_status.settings = 0;
        queue_status_msg(status_list, vuurmuur_status.settings,
                gettext("- The path to the Vuurmuur helpfile was not "
                        "specified, please do so in the Vuurmuur_conf "
                        "Settings\n"));
    } else {
        if (!(fp = fopen(vccnf.helpfile_location, "r"))) {
            vuurmuur_status.settings = 0;
            queue_status_msg(status_list, vuurmuur_status.settings,
                    gettext("- Opening the helpfile failed. Please check the "
                            "file\n"));
        } else {
            fclose(fp);
        }
    }
}

static void mm_check_status_shm(/*@null@*/ struct vrmr_list *status_list)
{
    /* asume ok */
    vuurmuur_status.vuurmuur = 1;
    vuurmuur_status.vuurmuur_log = 1;

    if (last_vuurmuur_result == 0) {
        vuurmuur_status.vuurmuur = 0;
        queue_status_msg(status_list, vuurmuur_status.vuurmuur,
                gettext("- The last time the changes were applied, applying "
                        "the changes failed for Vuurmuur. Please check the "
                        "Error.log\n"));
    }
    if (last_vuurmuur_log_result == 0) {
        vuurmuur_status.vuurmuur_log = 0;
        queue_status_msg(status_list, vuurmuur_status.vuurmuur_log,
                gettext("- The last time the changes were applied, applying "
                        "the changes failed for Vuurmuur_log. Please check the "
                        "Error.log\n"));
    }

    /* shm connection with Vuurmuur */
    if (!vuurmuur_shmp) {
        vuurmuur_status.vuurmuur = -1;
        queue_status_msg(status_list, vuurmuur_status.vuurmuur,
                gettext("- No connection could be established with Vuurmuur. "
                        "Please make sure that it is running\n"));
    } else {
        if (!(vrmr_lock(vuurmuur_semid))) {
            vuurmuur_status.vuurmuur = -1;
            queue_status_msg(status_list, vuurmuur_status.vuurmuur,
                    gettext("- The connection with Vuurmuur seems to be lost. "
                            "Please make sure that it is running\n"));
        } else
            vrmr_unlock(vuurmuur_semid);
    }

    /* shm connection with Vuurmuur_log */
    if (!vuurmuurlog_shmp) {
        vuurmuur_status.vuurmuur_log = 0;
        queue_status_msg(status_list, vuurmuur_status.vuurmuur_log,
                gettext("- No connection could be established with "
                        "Vuurmuur_log. Please make sure that it is running\n"));
    } else {
        if (!(vrmr_lock(vuurmuurlog_semid))) {
            vuurmuur_status.vuurmuur_log = 0;
            queue_status_msg(status_list, vuurmuur_status.vuurmuur_log,
                    gettext("- The connection with Vuurmuur_log seems to be "
                            "lost. Please make sure that it is running\n"));
        } else
            vrmr_unlock(vuurmuurlog_semid);
    }
}

/*
    TODO:
        check if scripts dir exists
*/
static void mm_check_status_config(
        struct vrmr_config *conf, /*@null@*/ struct vrmr_list *status_list)
{
    /* asume ok when we start */
    vuurmuur_status.config = 1;

    if (strcmp(conf->iptables_location, "") == 0) {
        vuurmuur_status.config = -1;
        queue_status_msg(status_list, vuurmuur_status.config,
                gettext("- The path to the 'iptables'-command is not yet "
                        "specified. Please do so in the 'Vuurmuur Config' "
                        "section\n"));
    } else {
        if (!vrmr_check_iptables_command(
                    conf, conf->iptables_location, VRMR_IPTCHK_QUIET)) {
            vuurmuur_status.config = -1;
            queue_status_msg(status_list, vuurmuur_status.config,
                    gettext("- The path to the 'iptables'-command seems to be "
                            "wrong. There was an error while testing it. "
                            "Please check it in your system and correct it in "
                            "the 'Vuurmuur Config' section\n"));
        }
    }

    if (strcmp(conf->iptablesrestore_location, "") == 0) {
        vuurmuur_status.config = -1;
        queue_status_msg(status_list, vuurmuur_status.config,
                gettext("- The path to the 'iptables-restore'-command is "
                        "not yet specified. Please do so in the 'Vuurmuur "
                        "Config' section\n"));
    } else {
        if (!vrmr_check_iptablesrestore_command(
                    conf, conf->iptablesrestore_location, VRMR_IPTCHK_QUIET)) {
            vuurmuur_status.config = -1;
            queue_status_msg(status_list, vuurmuur_status.config,
                    gettext("- The path to the 'iptables-restore'-command "
                            "seems to be wrong. There was an error while "
                            "testing it. Please check it in your system "
                            "and correct it in the 'Vuurmuur Config' "
                            "section\n"));
        }
    }

#ifdef IPV6_ENABLED
    if (strcmp(conf->ip6tables_location, "") == 0) {
        vuurmuur_status.config = -1;
        queue_status_msg(status_list, vuurmuur_status.config,
                gettext("- The path to the 'ip6tables'-command is not yet "
                        "specified. Please do so in the 'Vuurmuur Config' "
                        "section\n"));
    } else {
        if (!vrmr_check_ip6tables_command(
                    conf, conf->ip6tables_location, VRMR_IPTCHK_QUIET)) {
            vuurmuur_status.config = -1;
            queue_status_msg(status_list, vuurmuur_status.config,
                    gettext("- The path to the 'ip6tables'-command seems to be "
                            "wrong. There was an error while testing it. "
                            "Please check it in your system and correct it in "
                            "the 'Vuurmuur Config' section\n"));
        }
    }

    if (strcmp(conf->ip6tablesrestore_location, "") == 0) {
        vuurmuur_status.config = -1;
        queue_status_msg(status_list, vuurmuur_status.config,
                gettext("- The path to the 'ip6tables-restore'-command is "
                        "not yet specified. Please do so in the 'Vuurmuur "
                        "Config' section\n"));
    } else {
        if (!vrmr_check_ip6tablesrestore_command(
                    conf, conf->ip6tablesrestore_location, VRMR_IPTCHK_QUIET)) {
            vuurmuur_status.config = -1;
            queue_status_msg(status_list, vuurmuur_status.config,
                    gettext("- The path to the 'ip6tables-restore'-command "
                            "seems to be wrong. There was an error while "
                            "testing it. Please check it in your system "
                            "and correct it in the 'Vuurmuur Config' "
                            "section\n"));
        }
    }
#endif

    if (strcmp(conf->tc_location, "") != 0) {
        if (!vrmr_check_tc_command(
                    conf, conf->tc_location, VRMR_IPTCHK_QUIET)) {
            vuurmuur_status.config = -1;
            queue_status_msg(status_list, vuurmuur_status.config,
                    gettext("- The path to the 'tc'-command seems to be wrong. "
                            "There was an error while testing it. Please check "
                            "it in your system and correct it in the 'Vuurmuur "
                            "Config' section\n"));
        }
    }
}

/*
 */
static void mm_check_status_services(struct vrmr_services *services)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_service *ser_ptr = NULL;

    vrmr_fatal_if_null(services);

    /* asume ok when we start */
    vuurmuur_status.services = 1;

    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        ser_ptr = d_node->data;

        if (ser_ptr->PortrangeList.len == 0) {
            vuurmuur_status.services = 0;

            queue_status_msg(&vuurmuur_status.StatusList,
                    vuurmuur_status.services,
                    gettext("- No portranges/protocols defined in service "
                            "'%s'\n"),
                    ser_ptr->name);
        }
    }
}

/*
 */
static void mm_check_status_rules(
        struct vrmr_config *conf, struct vrmr_rules *rules)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    char tc_location_not_set = FALSE;

    vrmr_fatal_if_null(rules);

    /* asume ok when we start */
    vuurmuur_status.rules = 1;
    vuurmuur_status.have_shape_rules = FALSE;

    if (strcmp(conf->tc_location, "") == 0)
        tc_location_not_set = TRUE;

    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        if (vrmr_is_shape_rule(rule_ptr->opt) == 1 &&
                rule_ptr->active == TRUE) {
            if (tc_location_not_set == TRUE) {
                queue_status_msg(&vuurmuur_status.StatusList,
                        vuurmuur_status.rules,
                        gettext("- Shaping rules present while the "
                                "'tc'-location is not set. Please set the "
                                "'tc'-location\n"));
                vuurmuur_status.rules = -1;
            }
            vuurmuur_status.have_shape_rules = TRUE;
            return;
        }
    }
}

/*

*/
static void mm_check_status_interfaces(/*@null@*/ struct vrmr_list *status_list,
        struct vrmr_interfaces *interfaces)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char at_least_one_active = FALSE;
    char ipaddress[16] = "";
    int ipresult = 0;

    /* safety */
    vrmr_fatal_if_null(interfaces);

    /* asume ok when we start */
    vuurmuur_status.interfaces = 1;
    vuurmuur_status.have_shape_ifaces = FALSE;

    if (interfaces->list.len == 0) {
        vuurmuur_status.interfaces = 0;
        queue_status_msg(&vuurmuur_status.StatusList,
                vuurmuur_status.interfaces,
                gettext("- No interfaces are defined. Please define one or "
                        "more interfaces\n"));
    }

    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        iface_ptr = d_node->data;

        if (iface_ptr->active == TRUE)
            at_least_one_active = TRUE;

        if (iface_ptr->device[0] == '\0') {
            vuurmuur_status.interfaces = 0;

            queue_status_msg(&vuurmuur_status.StatusList,
                    vuurmuur_status.interfaces,
                    gettext("- The interface '%s' does not have a device. "
                            "Please enter a device in the Interfaces "
                            "Section\n"),
                    iface_ptr->name);
        }

        if (iface_ptr->dynamic == TRUE) {
            /* now try to get the dynamic ipaddress */
            ipresult = vrmr_get_dynamic_ip(iface_ptr->device,
                    iface_ptr->ipv4.ipaddress,
                    sizeof(iface_ptr->ipv4.ipaddress));
            if (ipresult == 0) {
                /* set iface to down */
                iface_ptr->up = FALSE;

                /* clear the ip field */
                memset(iface_ptr->ipv4.ipaddress, 0,
                        sizeof(iface_ptr->ipv4.ipaddress));
            } else if (ipresult < 0) {
                vrmr_error(
                        -1, "Internal Error", "vrmr_get_dynamic_ip() failed");
                return;
            }
        }

        /* check the ip if we have one */
        if (iface_ptr->ipv4.ipaddress[0] != '\0') {
            if (vrmr_check_ipv4address(
                        NULL, NULL, iface_ptr->ipv4.ipaddress, 1) != 1) {
                vuurmuur_status.interfaces = 0;

                queue_status_msg(&vuurmuur_status.StatusList,
                        vuurmuur_status.interfaces,
                        gettext("- The ipaddress '%s' of interface '%s' is "
                                "invalid\n"),
                        iface_ptr->ipv4.ipaddress, iface_ptr->name);
            }
        }

        /* if the interface is up check the ipaddress with the ipaddress we know
         */
        if (iface_ptr->up == TRUE && iface_ptr->active == TRUE &&
                iface_ptr->device_virtual == FALSE) {
            ipresult = vrmr_get_dynamic_ip(
                    iface_ptr->device, ipaddress, sizeof(ipaddress));
            if (ipresult < 0) {
                vrmr_error(
                        -1, "Internal Error", "vrmr_get_dynamic_ip() failed");
                return;
            } else if (ipresult == 0) {
                /* down after all */
                iface_ptr->up = FALSE;

                vrmr_debug(MEDIUM, "interface '%s' is down after all.",
                        iface_ptr->name);
            } else {
                if (strcmp(ipaddress, iface_ptr->ipv4.ipaddress) != 0) {
                    vuurmuur_status.interfaces = 0;

                    queue_status_msg(&vuurmuur_status.StatusList,
                            vuurmuur_status.interfaces,
                            gettext("- The ipaddress '%s' of interface '%s' "
                                    "(%s) does not match the ipaddress of the "
                                    "actual interface (%s)\n"),
                            iface_ptr->ipv4.ipaddress, iface_ptr->name,
                            iface_ptr->device, ipaddress);
                }
            }
        }

        if (iface_ptr->shape == TRUE && iface_ptr->device_virtual == FALSE) {
            vuurmuur_status.have_shape_ifaces = TRUE;
        }
    }

    vrmr_debug(LOW, "vuurmuur_status.have_shape_ifaces: %s.",
            vuurmuur_status.have_shape_ifaces ? "Yes" : "No");
    vrmr_debug(LOW, "vuurmuur_status.have_shape_rules: %s.",
            vuurmuur_status.have_shape_rules ? "Yes" : "No");

    if (vuurmuur_status.have_shape_ifaces == FALSE &&
            vuurmuur_status.have_shape_rules == TRUE) {
        vuurmuur_status.interfaces = 0;
        queue_status_msg(status_list, vuurmuur_status.interfaces,
                gettext("- No interfaces have shaping enabled. Please make "
                        "sure that at least one of the interfaces has shaping "
                        "enabled\n"));
    }

    if (at_least_one_active == FALSE) {
        vuurmuur_status.interfaces = 0;
        queue_status_msg(status_list, vuurmuur_status.interfaces,
                gettext("- No interfaces are active. Please make sure that at "
                        "least one of the interfaces is active\n"));
    }

    vrmr_debug(LOW, "at_least_one_active: %s.",
            at_least_one_active ? "Yes" : "No");
}

/*
 */
static void mm_check_status_zones(
        /*@null@*/ struct vrmr_list *status_list, struct vrmr_zones *zones)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_zone *zone_ptr = NULL;
    char at_least_one_active_network = FALSE;
    char at_least_one_network = FALSE;
    int result = 0;

    vrmr_fatal_if_null(zones);

    /* asume ok when we start */
    vuurmuur_status.zones = 1;

    /* we need zones */
    if (zones->list.len == 0) {
        vuurmuur_status.zones = 0;
        queue_status_msg(&vuurmuur_status.StatusList, vuurmuur_status.zones,
                gettext("- No zones are defined. Please define one or more "
                        "zones, and at least one network\n"));
    }

    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_NETWORK)
            at_least_one_network = TRUE;

        if (zone_ptr->type == VRMR_TYPE_NETWORK && zone_ptr->active == TRUE)
            at_least_one_active_network = TRUE;

        if (zone_ptr->type == VRMR_TYPE_HOST) {
            if (zone_ptr->ipv4.ipaddress[0] == '\0') {
                vuurmuur_status.zones = 0;

                queue_status_msg(&vuurmuur_status.StatusList,
                        vuurmuur_status.zones,
                        gettext("- The host '%s' does not have an IPAddress\n"),
                        zone_ptr->name);
            } else {
                /* check the ip */
                if (zone_ptr->network_parent->ipv4.network[0] != '\0' &&
                        zone_ptr->network_parent->ipv4.netmask[0] != '\0') {
                    result = vrmr_check_ipv4address(
                            zone_ptr->network_parent->ipv4.network,
                            zone_ptr->network_parent->ipv4.netmask,
                            zone_ptr->ipv4.ipaddress, 1);
                    if (result < 0) {
                        vuurmuur_status.zones = 0;

                        queue_status_msg(&vuurmuur_status.StatusList,
                                vuurmuur_status.zones,
                                gettext("- The IPAddress '%s' of host '%s' is "
                                        "invalid\n"),
                                zone_ptr->ipv4.ipaddress, zone_ptr->name);
                    } else if (result == 0) {
                        /* check ip told us that the ip didn't belong to the
                         * network */
                        vuurmuur_status.zones = 0;

                        queue_status_msg(&vuurmuur_status.StatusList,
                                vuurmuur_status.zones,
                                gettext("- The IPAddress '%s' of host '%s' "
                                        "does not belong to network '%s' with "
                                        "netmask '%s'\n"),
                                zone_ptr->ipv4.ipaddress, zone_ptr->name,
                                zone_ptr->network_parent->ipv4.network,
                                zone_ptr->network_parent->ipv4.netmask);
                    }
                }
            }
        } else if (zone_ptr->type == VRMR_TYPE_NETWORK) {
            if (zone_ptr->InterfaceList.len == 0) {
                vuurmuur_status.zones = 0;

                queue_status_msg(&vuurmuur_status.StatusList,
                        vuurmuur_status.zones,
                        gettext("- The network '%s' has no interfaces attached "
                                "to it. Please attach one or more interfaces "
                                "to it in the Zones Section\n"),
                        zone_ptr->name);
            }

            if (zone_ptr->ipv4.network[0] == '\0') {
                vuurmuur_status.zones = 0;

                queue_status_msg(&vuurmuur_status.StatusList,
                        vuurmuur_status.zones,
                        gettext("- The network address for network '%s' is "
                                "missing. See the Zones Section\n"),
                        zone_ptr->name);
            } else {
                /* check the ip */
                result = vrmr_check_ipv4address(
                        NULL, NULL, zone_ptr->ipv4.network, 1);
                if (result < 0) {
                    vuurmuur_status.zones = 0;

                    queue_status_msg(&vuurmuur_status.StatusList,
                            vuurmuur_status.zones,
                            gettext("- The network address '%s' of network "
                                    "'%s' is invalid."),
                            zone_ptr->ipv4.network, zone_ptr->name);
                }
            }

            if (zone_ptr->ipv4.netmask[0] == '\0') {
                vuurmuur_status.zones = 0;

                queue_status_msg(&vuurmuur_status.StatusList,
                        vuurmuur_status.zones,
                        gettext("- The netmask for network '%s' is missing. "
                                "See the Zones Section\n"),
                        zone_ptr->name);
            } else {
                /* check the ip */
                result = vrmr_check_ipv4address(
                        NULL, NULL, zone_ptr->ipv4.netmask, 1);
                if (result < 0) {
                    vuurmuur_status.zones = 0;

                    queue_status_msg(&vuurmuur_status.StatusList,
                            vuurmuur_status.zones,
                            gettext("- The netmask '%s' of network '%s' is "
                                    "invalid. See the Zones Section\n"),
                            zone_ptr->ipv4.netmask, zone_ptr->name);
                }
            }
        }
    }

    if (at_least_one_network == FALSE) {
        vuurmuur_status.zones = 0;
        queue_status_msg(status_list, vuurmuur_status.zones,
                gettext("- No networks are defined. Please make sure that you "
                        "define at least one network. See the Zones "
                        "Section\n"));
    } else if (at_least_one_active_network == FALSE) {
        vuurmuur_status.zones = 0;
        queue_status_msg(status_list, vuurmuur_status.zones,
                gettext("- No networks are active. Please make sure that at "
                        "least one of the networks is active. See the Zones "
                        "Section\n"));
    }
}

static void mm_update_overall_status(void)
{
    /* asume all ok */
    vuurmuur_status.shm = 1;
    vuurmuur_status.backend = 1;
    vuurmuur_status.overall = 1;

    /* backend */
    if (vuurmuur_status.zones == 0 || vuurmuur_status.services == 0 ||
            vuurmuur_status.interfaces == 0 || vuurmuur_status.rules == 0) {
        vuurmuur_status.backend = 0;
    }
    if (vuurmuur_status.zones == -1 || vuurmuur_status.services == -1 ||
            vuurmuur_status.interfaces == -1 || vuurmuur_status.rules == -1) {
        vuurmuur_status.backend = -1;
    }

    /* shm */
    if (vuurmuur_status.vuurmuur == 0 || vuurmuur_status.vuurmuur_log == 0) {
        vuurmuur_status.shm = 0;
    }
    if (vuurmuur_status.vuurmuur == -1 || vuurmuur_status.vuurmuur_log == -1) {
        vuurmuur_status.shm = -1;
    }

    /* overall */
    if (vuurmuur_status.shm == 0 || vuurmuur_status.backend == 0 ||
            //        vuurmuur_status.settings == 0    ||
            vuurmuur_status.config == 0 || vuurmuur_status.system == 0) {
        vuurmuur_status.overall = 0;
    }
    if (vuurmuur_status.shm == -1 || vuurmuur_status.backend == -1 ||
            vuurmuur_status.config == -1 ||
            //        vuurmuur_status.settings == -1   ||
            vuurmuur_status.system == -1) {
        vuurmuur_status.overall = -1;
    }

    vrmr_debug(LOW, "vuurmuur_status.all: %d.", vuurmuur_status.overall);
}

static int mm_reload_shm(struct vrmr_ctx *vctx)
{
#define SHM_REL_NOT_CONN gettext("Not connected")
#define SHM_REL_SUCCESS gettext("Success")
#define SHM_REL_NO_CHANGES gettext("No changes")
#define SHM_REL_ERROR gettext("Error")
#define SHM_REL_TIMEOUT gettext("Timed out")
    WINDOW *wait_win = NULL;
    PANEL *panel[1];
    FORM *form = NULL;
    FIELD **fields;
    FIELD *vuurmuurfld = NULL, *vuurmuurlogfld = NULL;
    int cols = 0, rows = 0;
    size_t n_fields = 0, i = 0;
    int max_height = 0, max_width = 0;
    int vuurmuur_result = 0, vuurmuurlog_result = 0;
    int waittime = 0;
    int vuurmuur_progress = 0, vuurmuurlog_progress = 0;
    unsigned int vuurmuur_epoch = 0, vuurmuurlog_epoch = 0;
    char str[4] = "";
    char failed = 0;

    /* reset the last reload result */
    last_vuurmuur_result = 1;
    last_vuurmuur_log_result = 1;

    getmaxyx(stdscr, max_height, max_width);

    /* create a little wait dialog */
    wait_win = create_newwin(7, 45, (max_height - 7) / 4, (max_width - 45) / 2,
            gettext("One moment please..."), vccnf.color_win);
    vrmr_fatal_if_null(wait_win);
    panel[0] = new_panel(wait_win);

    n_fields = 2;
    fields = (FIELD **)calloc(n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", fields);

    /* overall */
    vuurmuurfld = (fields[0] = new_field_wrap(1, 3, 3, 20, 0, 0));
    set_field_buffer_wrap(vuurmuurfld, 0, "  0");
    set_field_back(vuurmuurfld, vccnf.color_win);
    vuurmuurlogfld = (fields[1] = new_field_wrap(1, 3, 4, 20, 0, 0));
    set_field_buffer_wrap(vuurmuurlogfld, 0, "  0");
    set_field_back(vuurmuurlogfld, vccnf.color_win);
    /* terminate */
    fields[n_fields] = NULL;
    /* Create the form and post it */
    form = new_form(fields);
    scale_form(form, &rows, &cols);
    set_form_win(form, wait_win);
    set_form_sub(form, derwin(wait_win, rows, cols, 1, 1));
    post_form(form);

    mvwprintw(wait_win, 2, 4, gettext("Applying changes ..."));
    mvwprintw(wait_win, 4, 4, "Vuurmuur:            %%");
    mvwprintw(wait_win, 5, 4, "Vuurmuur_log:        %%");
    update_panels();
    doupdate();

    vrmr_audit(gettext("Applying changes ..."));

    /* notify both vuurmuur and vuurmuurlog */
    if (vuurmuur_semid != -1) {
        if (vrmr_lock(vuurmuur_semid)) {
            vuurmuur_shmtable->reload_request_epoch++;
            vuurmuur_epoch = vuurmuur_shmtable->reload_request_epoch;
            vuurmuur_shmtable->backend_changed = 1;
            (void)strlcpy(vuurmuur_shmtable->configtool.username,
                    vctx->user_data.realusername,
                    sizeof(vuurmuur_shmtable->configtool.username));
            vrmr_unlock(vuurmuur_semid);

            vuurmuur_result = VRMR_RR_NO_RESULT_YET;
        }
    } else {
        vuurmuur_result = VRMR_RR_READY;
        vuurmuur_progress = 100;

        (void)snprintf(str, sizeof(str), " - ");
        set_field_buffer_wrap(vuurmuurfld, 0, str);
    }
    if (vuurmuurlog_semid != -1) {
        if (vrmr_lock(vuurmuurlog_semid)) {
            vuurmuurlog_shmtable->reload_request_epoch++;
            vuurmuurlog_epoch = vuurmuurlog_shmtable->reload_request_epoch;
            vuurmuurlog_shmtable->backend_changed = 1;
            (void)strlcpy(vuurmuurlog_shmtable->configtool.username,
                    vctx->user_data.realusername,
                    sizeof(vuurmuurlog_shmtable->configtool.username));
            vrmr_unlock(vuurmuurlog_semid);

            vuurmuurlog_result = VRMR_RR_NO_RESULT_YET;
        }
    } else {
        vuurmuurlog_result = VRMR_RR_READY;
        vuurmuurlog_progress = 100;

        (void)snprintf(str, sizeof(str), " - ");
        set_field_buffer_wrap(vuurmuurlogfld, 0, str);
    }

    /* wait max 60 seconds */
    while (((vuurmuur_result == VRMR_RR_NO_RESULT_YET ||
                    vuurmuur_result == VRMR_RR_RESULT_ACK) ||
                   (vuurmuurlog_result == VRMR_RR_NO_RESULT_YET ||
                           vuurmuurlog_result == VRMR_RR_RESULT_ACK)) &&
            waittime < 60000000) {
        if (vuurmuur_progress < 100) {
            if (vrmr_lock(vuurmuur_semid)) {
                if (vuurmuur_shmtable->reload_result_epoch == vuurmuur_epoch) {
                    if (vuurmuur_shmtable->reload_result != VRMR_RR_READY) {
                        vuurmuur_result = vuurmuur_shmtable->reload_result;
                    }
                    vuurmuur_progress =
                            vuurmuur_shmtable->reload_progress;
                }
                vrmr_unlock(vuurmuur_semid);
            }

            (void)snprintf(str, sizeof(str), "%3d", vuurmuur_progress);
            set_field_buffer_wrap(vuurmuurfld, 0, str);
        }

        if (vuurmuur_progress == 100) {
            if (vuurmuur_semid == -1) {
                wattron(wait_win, vccnf.color_win_red);
                mvwprintw(wait_win, 4, 29, SHM_REL_NOT_CONN);
                wattroff(wait_win, vccnf.color_win_red);
                last_vuurmuur_result = 0;
                failed = 1;
            } else if (vrmr_lock(vuurmuur_semid)) {
                if (vuurmuur_shmtable->reload_result_epoch == vuurmuur_epoch) {
                    vuurmuur_shmtable->reload_result = VRMR_RR_RESULT_ACK;
                    vuurmuur_shmtable->reload_result_epoch = vuurmuur_epoch;
                }
                vrmr_unlock(vuurmuur_semid);

                if (vuurmuur_result == VRMR_RR_SUCCES) {
                    wattron(wait_win, vccnf.color_win_green);
                    mvwprintw(wait_win, 4, 29, SHM_REL_SUCCESS);
                    wattroff(wait_win, vccnf.color_win_green);
                } else if (vuurmuur_result == VRMR_RR_NOCHANGES) {
                    mvwprintw(wait_win, 4, 29, SHM_REL_NO_CHANGES);
                } else {
                    wattron(wait_win, vccnf.color_win_red);
                    mvwprintw(wait_win, 4, 29, SHM_REL_ERROR);
                    wattroff(wait_win, vccnf.color_win_red);

                    last_vuurmuur_result = 0;
                    failed = 1;
                }
            }
        }

        if (vuurmuurlog_progress < 100) {
            if (vrmr_lock(vuurmuurlog_semid)) {
                if (vuurmuurlog_shmtable->reload_result_epoch ==
                        vuurmuurlog_epoch) {
                    if (vuurmuurlog_shmtable->reload_result !=
                            VRMR_RR_READY) {
                        vuurmuurlog_result =
                                vuurmuurlog_shmtable->reload_result;
                    }
                    vuurmuurlog_progress =
                            vuurmuurlog_shmtable->reload_progress;
                }
                vrmr_unlock(vuurmuurlog_semid);
            }

            (void)snprintf(str, sizeof(str), "%3d", vuurmuurlog_progress);
            set_field_buffer_wrap(vuurmuurlogfld, 0, str);
        }

        if (vuurmuurlog_progress == 100) {
            if (vuurmuurlog_semid == -1) {
                wattron(wait_win, vccnf.color_win_red);
                mvwprintw(wait_win, 5, 29, SHM_REL_NOT_CONN);
                wattroff(wait_win, vccnf.color_win_red);
                last_vuurmuur_log_result = 0;
            } else if (vrmr_lock(vuurmuurlog_semid)) {
                if (vuurmuurlog_shmtable->reload_result_epoch ==
                        vuurmuurlog_epoch) {
                    vuurmuurlog_shmtable->reload_result =
                            VRMR_RR_RESULT_ACK;
                    vuurmuurlog_shmtable->reload_result_epoch =
                            vuurmuurlog_epoch;
                }
                vrmr_unlock(vuurmuurlog_semid);

                if (vuurmuurlog_result == VRMR_RR_SUCCES) {
                    wattron(wait_win, vccnf.color_win_green);
                    mvwprintw(wait_win, 5, 29, SHM_REL_SUCCESS);
                    wattroff(wait_win, vccnf.color_win_green);
                } else if (vuurmuurlog_result == VRMR_RR_NOCHANGES) {
                    mvwprintw(wait_win, 5, 29, SHM_REL_NO_CHANGES);
                } else {
                    wattron(wait_win, vccnf.color_win_red);
                    mvwprintw(wait_win, 5, 29, SHM_REL_ERROR);
                    wattroff(wait_win, vccnf.color_win_red);
                    last_vuurmuur_log_result = 0;
                    failed = 1;
                }
            }
        }
        update_panels();
        doupdate();

        /* no result yet, sleep 1 sec, or if the server didn't have a chance to
         * do anything */
        if ((vuurmuur_result == VRMR_RR_NO_RESULT_YET ||
                    vuurmuur_result == VRMR_RR_RESULT_ACK) ||
                (vuurmuurlog_result == VRMR_RR_NO_RESULT_YET ||
                        vuurmuurlog_result == VRMR_RR_RESULT_ACK)) {
            waittime += 1000;
            usleep(1000);
        }
    }

    /* timed out */
    if (vuurmuur_progress < 100) {
        wattron(wait_win, vccnf.color_win_red);
        mvwprintw(wait_win, 4, 29, SHM_REL_TIMEOUT);
        wattroff(wait_win, vccnf.color_win_red);

        last_vuurmuur_result = 0;
        failed = 1;
    }
    /* timed out */
    if (vuurmuurlog_progress < 100) {
        wattron(wait_win, vccnf.color_win_red);
        mvwprintw(wait_win, 5, 29, SHM_REL_TIMEOUT);
        wattroff(wait_win, vccnf.color_win_red);

        last_vuurmuur_log_result = 0;
        failed = 1;
    }
    update_panels();
    doupdate();

    if (failed == 1) {
        vrmr_error(-1, VR_ERR,
                gettext("applying changes failed. Please check error.log."));
    } else {
        sleep(1);
    }

    /* destroy the wait dialog */
    unpost_form(form);
    free_form(form);
    for (i = 0; i < n_fields; i++) {
        free_field(fields[i]);
    }
    free(fields);
    del_panel(panel[0]);
    destroy_win(wait_win);
    update_panels();
    doupdate();
    return (0);
}

struct mm_status_form {
    FIELD *overallfld;
    FIELD *backendfld;
    FIELD *configfld;
    FIELD *settingsfld;
    FIELD *shmfld;
    FIELD *systemfld;
    FIELD **fields;
    size_t n_fields;
    FORM *form;
};

static void mm_status_form_cleanup(struct mm_status_form *status)
{
    size_t i = 0;

    if (status->form != NULL) {
        (void)unpost_form(status->form);
        (void)free_form(status->form);
        status->form = NULL;
    }
    if (status->fields != NULL) {
        for (i = 0; i < status->n_fields; i++) {
            if (status->fields[i] != NULL)
                (void)free_field(status->fields[i]);
        }
        free(status->fields);
    }
    memset(status, 0, sizeof(*status));
}

/*
    we don't use set_field_just here because for some reason it
    doesn't work on the first field.
*/
static void mm_set_status_field(int status, FIELD *fld)
{
    vrmr_debug(HIGH, "status: %d.", status);

    if (status == 1) /* OK */
    {
        /* TRANSLATORS: max 6 characters */
        set_field_buffer_wrap(fld, 0, gettext("  OK  "));
        set_field_back(fld, vccnf.color_win_green);
    } else if (status == 0) /* Attention */
    {
        /* TRANSLATORS: max 6 characters */
        set_field_buffer_wrap(fld, 0, gettext(" Warn "));
        set_field_back(fld, vccnf.color_win_yellow | A_BOLD);
    } else /* Warning */
    {
        /* TRANSLATORS: max 6 characters */
        set_field_buffer_wrap(fld, 0, gettext(" Fail "));
        set_field_back(fld, vccnf.color_win_red | A_BOLD);
    }
}

static void mm_update_status_fields(struct mm_status_form *status)
{
    if (vccnf.draw_status == FALSE)
        return;

    mm_set_status_field(vuurmuur_status.overall, status->overallfld);
    mm_set_status_field(vuurmuur_status.backend, status->backendfld);
    mm_set_status_field(vuurmuur_status.config, status->configfld);
    mm_set_status_field(vuurmuur_status.settings, status->settingsfld);
    mm_set_status_field(vuurmuur_status.shm, status->shmfld);
    mm_set_status_field(vuurmuur_status.system, status->systemfld);
}

static void mm_apply_log_names(struct vrmr_ctx *vctx)
{
    /* only follow a config the daemons accepted: a rejected reload leaves
       them on the old LOGDIR */
    if (last_vuurmuur_result != 1 || last_vuurmuur_log_result != 1)
        return;

    if (vrmr_config_set_log_names(&vctx->conf) == 0)
        vrmr_config_apply_log_names(&vctx->conf);
}

int vc_apply_changes(struct vrmr_ctx *vctx)
{
    int reload_result = 0;

    /* check shm one last time, and don't write to status list */
    mm_check_status_shm(NULL);
    /* hmm vuurmuur not connected, try to do that now */
    if (vuurmuur_status.vuurmuur != 1) {
        mm_shm_connect_vuurmuur();
        mm_check_status_shm(NULL);
    }
    /* hmm vuurmuur_log not connected, try to do that now */
    if (vuurmuur_status.vuurmuur_log != 1) {
        mm_shm_connect_vuurmuurlog();
        mm_check_status_shm(NULL);
    }
    /* update the status */
    mm_update_overall_status();

    /* now see if we can apply */
    if (vuurmuur_status.overall == 1) {
        /* reload the shm */
        reload_result = mm_reload_shm(vctx);
        /* update the vuurmuurlognames because the logs might
           have moved after applying the changes because of
           configuration changes made by the user */
        mm_apply_log_names(vctx);
    } else if (vuurmuur_status.vuurmuur != 1) {
        vrmr_error(-1, VR_ERR,
                gettext("Vuurmuur daemon not running. Can't notify it of any "
                        "changes. Please start it first."));
        reload_result = 0;
    } else if (vuurmuur_status.overall == 0) {
        if ((confirm(gettext("Apply Changes"),
                     gettext("The overall status is not OK. Apply anyway?"),
                     vccnf.color_win_note, vccnf.color_win_note_rev | A_BOLD,
                     0) == 1)) {
            /* reload the shm */
            reload_result = mm_reload_shm(vctx);
            /* update the vuurmuurlognames because the logs might
               have moved after applying the changes because of
               configuration changes made by the user */
            mm_apply_log_names(vctx);
        }
    } else {
        vrmr_error(-1, VR_ERR,
                gettext("will not apply changes if the overall status is "
                        "'fail'."));
        reload_result = 0;
    }

    if (reload_result < 0) {
        mm_check_status_shm(NULL);
        mm_update_overall_status();
    }

    return (0);
}

/*
    the main menu, here you choose between rules, zones, config, logview, etc.
*/

#define MM_ITEM_RULES gettext("Rules")
#define MM_ITEM_BLOCKLIST gettext("BlockList")
#define MM_ITEM_ZONES gettext("Zones")
#define MM_ITEM_INTERFACES gettext("Interfaces")
#define MM_ITEM_SERVICES gettext("Services")
#define MM_ITEM_VRCONFIG gettext("Vuurmuur Config")
#define MM_ITEM_LOGVIEW gettext("Logview")
#define MM_ITEM_STATUS gettext("Status")
#define MM_ITEM_CONNECTIONS gettext("Connections")
#define MM_ITEM_TRAFVOL gettext("Traffic Volume")
#define MM_ITEM_SETTINGS gettext("Vuurmuur_conf Settings")
#define MM_ITEM_APPLYCHANGES gettext("Apply Changes")
#define MM_ITEM_ABOUT gettext("About")
#define MM_ITEM_TOPOLOGY gettext("Topology")
#define MM_ITEM_QUIT gettext("Quit")

struct mm_view_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_rules *rules;
    struct vrmr_zones *zones;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    struct vrmr_blocklist *blocklist;
    struct vrmr_regex *reg;

    ITEM **menu_items;
    size_t n_choices;
    MENU *main_menu;
    WINDOW *mainmenu_win;
    WINDOW *menu_sub;
    PANEL *mm_panel;
    bool draw_status;
    int cur_item;
    WINDOW *form_sub;
    struct mm_status_form status;
    struct ui_topbar topbar;
    const char *key_choices[1];
    const char *cmd_choices[1];
};

static void mm_view_destroy_widgets(struct mm_view_ctx *ctx)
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
    mm_status_form_cleanup(&ctx->status);
    if (ctx->form_sub != NULL) {
        (void)ui_delwin(ctx->form_sub);
        ctx->form_sub = NULL;
    }

    if (ctx->mm_panel != NULL) {
        (void)del_panel(ctx->mm_panel);
        ctx->mm_panel = NULL;
    }
    if (ctx->mainmenu_win != NULL) {
        (void)ui_delwin(ctx->mainmenu_win);
        ctx->mainmenu_win = NULL;
    }
}

static int mm_view_enter(struct ui_view *view, struct ui_app *app)
{
    struct mm_view_ctx *ctx = view->ctx;

    (void)app;
    ctx->key_choices[0] = "F12";
    ctx->cmd_choices[0] = gettext("help");
    ctx->topbar.title = gettext("Main");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 1;
    return 0;
}

static void mm_view_leave(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
}

static void mm_view_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct mm_view_ctx *ctx = view->ctx;
    char draw_status = vccnf.draw_status;
    int x = 0, y = 0, startx = 0, starty = 0, maxx = 0, maxy = 0;
    int cols = 0;
    int rows = 0;
    const char *choices[] = {MM_ITEM_RULES, MM_ITEM_BLOCKLIST, MM_ITEM_ZONES,
            MM_ITEM_INTERFACES, MM_ITEM_SERVICES, MM_ITEM_VRCONFIG,
            MM_ITEM_LOGVIEW, MM_ITEM_STATUS, MM_ITEM_CONNECTIONS,
            MM_ITEM_TRAFVOL, MM_ITEM_SETTINGS, MM_ITEM_APPLYCHANGES,
            MM_ITEM_ABOUT, MM_ITEM_TOPOLOGY, MM_ITEM_QUIT, NULL};
    const char *descriptions[] = {"(F9) ", "(b)  ",
            "(F7) ", "     ", "(F8) ",
            "(F6) ",
            "     ", "(s)  ", "(c)  ", "(a)  ",
            "     ",
            "(F11)", "     ", "(t)  ",
            "(F10)", NULL};
    const size_t n_choices = sizeof(choices) / sizeof(choices[0]) - 1;

    (void)app;
    (void)area;

    /* remember selection across a rebuild */
    if (ctx->main_menu != NULL) {
        ITEM *cur = current_item(ctx->main_menu);
        if (cur != NULL) {
            int idx = item_index(cur);
            if (idx >= 0)
                ctx->cur_item = idx;
        }
    }
    mm_view_destroy_widgets(ctx);

    /* update the status */
    mm_update_overall_status();

    getmaxyx(stdscr, maxy, maxx);
    /* keep the window inside the main area: rows 3..LINES-4 */
    int show_status = draw_status && maxy >= 20 && maxx >= 76;
    if (!show_status)
        draw_status = FALSE;
    ctx->draw_status = (draw_status != FALSE);
    /* main menu width */
    if (draw_status)
        x = 74;
    else
        x = 50;
    /* main menu height */
    if (maxy == 24)
        y = (int)n_choices + 5;
    else
        y = (int)n_choices + 6;
    if (maxy >= 14 && y > maxy - 6)
        y = maxy - 6;
    if (y > maxy - 2 && maxy > 2)
        y = maxy - 2;
    if (y < 8)
        y = (maxy < 8) ? maxy : 8;
    if (x > maxx - 2 && maxx > 2)
        x = maxx - 2;
    if (x < 14)
        x = (maxx < 14) ? maxx : 14;
    /* set the position of the window centered */
    startx = (maxx - x) / 2;
    starty = (maxy - y) / 2;
    if (maxy >= 14) {
        if (starty < 3 && maxy - y >= 3)
            starty = 3;
    }
    if (startx < 0)
        startx = 0;
    if (starty < 0)
        starty = 0;
    /* At 80x24 there are 18 rows: border, welcome, 15 items, border. */
    int sub_y = MAX(2, MIN(5, y - (int)n_choices - 1));
    int sub_h = y - sub_y - 1;
    if (sub_h < 1)
        sub_h = 1;
    int sub_x = (x < 22) ? 1 : 5;
    int sub_w = x - sub_x - 7;
    if (sub_w < 1)
        sub_w = (x > 2) ? x - 2 : 1;
    if (sub_x + sub_w > x - 1)
        sub_w = x - 1 - sub_x;
    if (sub_w < 1)
        sub_w = 1;
    int sy_off = (y < 20) ? -2 : 0;

    ctx->n_choices = n_choices;
    ctx->menu_items = (ITEM **)calloc(n_choices + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", ctx->menu_items);
    for (size_t i = 0; i < n_choices; i++)
        ctx->menu_items[i] = new_item(choices[i], descriptions[i]);
    ctx->menu_items[n_choices] = (ITEM *)NULL;
    ctx->main_menu = new_menu((ITEM **)ctx->menu_items);

    ctx->mainmenu_win = create_newwin(
            y, x, starty, startx, gettext("Main Menu"), vccnf.color_win);
    keypad(ctx->mainmenu_win, TRUE);
    ctx->mm_panel = new_panel(ctx->mainmenu_win);

    set_menu_win(ctx->main_menu, ctx->mainmenu_win);
    ctx->menu_sub = derwin(
            ctx->mainmenu_win, sub_h, sub_w, sub_y, sub_x);
    vrmr_fatal_if_null(ctx->menu_sub);
    set_menu_sub(ctx->main_menu, ctx->menu_sub);
    set_menu_format(ctx->main_menu, sub_h, 1);
    set_menu_back(ctx->main_menu, vccnf.color_win);
    set_menu_fore(ctx->main_menu, vccnf.color_win_rev);
    post_menu(ctx->main_menu);
    if (ctx->cur_item >= 0 && (size_t)ctx->cur_item < n_choices &&
            ctx->menu_items[ctx->cur_item] != NULL) {
        (void)set_current_item(
                ctx->main_menu, ctx->menu_items[ctx->cur_item]);
    }

    /* the form for the status */
    if (draw_status) {
        size_t field_num = 0;
        ctx->status.n_fields = 6;
        ctx->status.fields =
                (FIELD **)calloc(ctx->status.n_fields + 1, sizeof(FIELD *));

        ctx->status.overallfld = (ctx->status.fields[field_num] =
                                          new_field_wrap(1, 6, 5 + sy_off, 0, 0, 0));
        field_num++;
        ctx->status.backendfld = (ctx->status.fields[field_num] =
                                          new_field_wrap(1, 6, 8 + sy_off, 0, 0, 0));
        field_num++;
        ctx->status.configfld = (ctx->status.fields[field_num] =
                                         new_field_wrap(1, 6, 9 + sy_off, 0, 0, 0));
        field_num++;
        ctx->status.settingsfld = (ctx->status.fields[field_num] =
                                           new_field_wrap(1, 6, 10 + sy_off, 0, 0, 0));
        field_num++;
        ctx->status.shmfld = (ctx->status.fields[field_num] =
                                      new_field_wrap(1, 6, 12 + sy_off, 0, 0, 0));
        field_num++;
        ctx->status.systemfld = (ctx->status.fields[field_num] =
                                         new_field_wrap(1, 6, 14 + sy_off, 0, 0, 0));
        field_num++;
        ctx->status.fields[field_num] = NULL;

        mm_update_status_fields(&ctx->status);

        ctx->status.form = new_form(ctx->status.fields);
        scale_form(ctx->status.form, &rows, &cols);
        set_form_win(ctx->status.form, ctx->mainmenu_win);
        int fw_sub_w = cols;
        if (60 + fw_sub_w > x - 1)
            fw_sub_w = x - 60 - 1;
        if (fw_sub_w < 1)
            fw_sub_w = 1;
        int fw_sub_h = rows;
        if (fw_sub_h > y - 1)
            fw_sub_h = y - 1;
        if (fw_sub_h < 1)
            fw_sub_h = 1;
        ctx->form_sub = derwin(ctx->mainmenu_win, fw_sub_h, fw_sub_w, 1, 60);
        vrmr_fatal_if_null(ctx->form_sub);
        set_form_sub(ctx->status.form, ctx->form_sub);

        mvwprintw(ctx->mainmenu_win, MIN(2, sub_y - 1), 19,
                gettext("Welcome to Vuurmuur_conf %s"),
                VUURMUURCONF_VERSION);

        mvwprintw(ctx->mainmenu_win, 6 + sy_off, 45, gettext("Overall"));
        mvwprintw(ctx->mainmenu_win, 6 + sy_off, 59, "[      ]");

        mvwprintw(ctx->mainmenu_win, 9 + sy_off, 45, gettext("Backend"));
        mvwprintw(ctx->mainmenu_win, 9 + sy_off, 59, "[      ]");
        mvwprintw(ctx->mainmenu_win, 10 + sy_off, 45, gettext("Config"));
        mvwprintw(ctx->mainmenu_win, 10 + sy_off, 59, "[      ]");
        mvwprintw(ctx->mainmenu_win, 11 + sy_off, 45, gettext("Settings"));
        mvwprintw(ctx->mainmenu_win, 11 + sy_off, 59, "[      ]");

        mvwprintw(ctx->mainmenu_win, 13 + sy_off, 45, gettext("Daemons"));
        mvwprintw(ctx->mainmenu_win, 13 + sy_off, 59, "[      ]");

        mvwprintw(ctx->mainmenu_win, 15 + sy_off, 45, gettext("System"));
        mvwprintw(ctx->mainmenu_win, 15 + sy_off, 59, "[      ]");

        post_form(ctx->status.form);

        if (vuurmuur_status.overall != 1) {
            mvwprintw(ctx->mainmenu_win, (y >= 20) ? 17 : 15, 45,
                    gettext("Press F5 for details."));
        }

        /* draw a nice box */
        mvwhline(ctx->mainmenu_win, 5 + sy_off, 44, ACS_HLINE, 24);
        mvwaddch(ctx->mainmenu_win, 5 + sy_off, 43, ACS_ULCORNER);
        mvwaddch(ctx->mainmenu_win, 5 + sy_off, 67, ACS_URCORNER);
        mvwvline(ctx->mainmenu_win, 6 + sy_off, 43, ACS_VLINE, 10);
        mvwvline(ctx->mainmenu_win, 6 + sy_off, 67, ACS_VLINE, 10);
        mvwhline(ctx->mainmenu_win, 16 + sy_off, 44, ACS_HLINE, 24);
        mvwaddch(ctx->mainmenu_win, 16 + sy_off, 43, ACS_LLCORNER);
        mvwaddch(ctx->mainmenu_win, 16 + sy_off, 67, ACS_LRCORNER);
    } else {
        mvwprintw(ctx->mainmenu_win, MIN(2, sub_y - 1), 4,
                gettext("Welcome to Vuurmuur_conf %s"),
                VUURMUURCONF_VERSION);
    }
}

static void mm_view_draw(struct ui_view *view, struct ui_app *app)
{
    struct mm_view_ctx *ctx = view->ctx;

    if (ui_app_top(app) != view) {
        if (ctx->mm_panel != NULL)
            (void)hide_panel(ctx->mm_panel);
        return;
    }
    if (ctx->mm_panel != NULL)
        (void)show_panel(ctx->mm_panel);
    ui_shell_set_status(app, "%s", gettext("Ready."));
}

static void mm_view_cursor(struct ui_view *view, struct ui_app *app)
{
    struct mm_view_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->main_menu != NULL)
        pos_menu_cursor(ctx->main_menu);
}

static int mm_view_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct mm_view_ctx *ctx = view->ctx;
    char *choice_ptr = NULL;


    switch (ch) {
        case KEY_DOWN:
            menu_driver(ctx->main_menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(ctx->main_menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(ctx->main_menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(ctx->main_menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(ctx->main_menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(ctx->main_menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(ctx->main_menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(ctx->main_menu, REQ_LAST_ITEM);
            break;
        case KEY_RIGHT:
        case 32:
        case 10: {
            ITEM *cur = current_item(ctx->main_menu);
            if (cur != NULL) {
                choice_ptr = strdup((char *)item_name(cur));
                vrmr_fatal_alloc("strdup", choice_ptr);
            }
            break;
        }
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            ui_app_quit(app, 0);
            return 0;
        case KEY_F(5):
            choice_ptr = strdup("printstatus");
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case KEY_F(9):
            choice_ptr = strdup(MM_ITEM_RULES);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case KEY_F(8):
            choice_ptr = strdup(MM_ITEM_SERVICES);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case KEY_F(7):
            choice_ptr = strdup(MM_ITEM_ZONES);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case KEY_F(6):
            choice_ptr = strdup(MM_ITEM_VRCONFIG);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case KEY_F(11):
            choice_ptr = strdup(MM_ITEM_APPLYCHANGES);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case 'l':
        case 'L':
            choice_ptr = strdup("traffic");
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case 's':
        case 'S':
            choice_ptr = strdup(MM_ITEM_STATUS);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case 'c':
        case 'C':
            choice_ptr = strdup(MM_ITEM_CONNECTIONS);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case 'b':
        case 'B':
            choice_ptr = strdup(MM_ITEM_BLOCKLIST);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case 'a':
        case 'A':
            choice_ptr = strdup(MM_ITEM_TRAFVOL);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case 't':
        case 'T':
            choice_ptr = strdup(MM_ITEM_TOPOLOGY);
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
        case KEY_F(12):
        case '?':
        case 'H':
        case 'h':
            choice_ptr = strdup("showhelp");
            vrmr_fatal_alloc("strdup", choice_ptr);
            break;
    }

    if (choice_ptr != NULL) {
        if (ctx->mm_panel != NULL)
            (void)hide_panel(ctx->mm_panel);

        if (strcmp(choice_ptr, MM_ITEM_RULES) == 0) {
            rules_form(ctx->vctx, ctx->rules, ctx->zones, ctx->interfaces,
                    ctx->services, ctx->reg);
            mm_check_status_rules(&ctx->vctx->conf, ctx->rules);
            mm_check_status_interfaces(NULL, ctx->interfaces);
        } else if (strcmp(choice_ptr, MM_ITEM_ZONES) == 0) {
            zones_section(ctx->vctx, ctx->zones, ctx->interfaces, ctx->rules,
                    ctx->blocklist, ctx->reg);
            mm_check_status_zones(NULL, ctx->zones);
        } else if (strcmp(choice_ptr, MM_ITEM_INTERFACES) == 0) {
            interfaces_section(ctx->vctx, ctx->interfaces, ctx->zones,
                    ctx->rules, ctx->reg);
            mm_check_status_interfaces(NULL, ctx->interfaces);
        } else if (strcmp(choice_ptr, MM_ITEM_SERVICES) == 0) {
            services_section(ctx->vctx, ctx->services, ctx->rules, ctx->reg);
            mm_check_status_services(ctx->services);
        } else if (strcmp(choice_ptr, MM_ITEM_VRCONFIG) == 0) {
            config_menu(&ctx->vctx->conf);
            mm_check_status_config(&ctx->vctx->conf, NULL);
            mm_check_status_rules(&ctx->vctx->conf, ctx->rules);
        } else if (strcmp(choice_ptr, "traffic") == 0) {
            logview_section(ctx->vctx, &ctx->vctx->conf, ctx->zones,
                    ctx->blocklist, ctx->interfaces, ctx->services, NULL);
        } else if (strcmp(choice_ptr, MM_ITEM_LOGVIEW) == 0) {
            mm_select_logfile(ctx->vctx, &ctx->vctx->conf, ctx->zones,
                    ctx->blocklist, ctx->interfaces, ctx->services);
        } else if (strcmp(choice_ptr, MM_ITEM_STATUS) == 0) {
            status_section(&ctx->vctx->conf, ctx->interfaces);
        } else if (strcmp(choice_ptr, MM_ITEM_CONNECTIONS) == 0) {
            connections_section(ctx->vctx, &ctx->vctx->conf, ctx->zones,
                    ctx->interfaces, ctx->services, ctx->blocklist);
        } else if (strcmp(choice_ptr, MM_ITEM_BLOCKLIST) == 0) {
            zones_blocklist(ctx->vctx, ctx->blocklist, ctx->zones, ctx->reg);
        } else if (strcmp(choice_ptr, MM_ITEM_TRAFVOL) == 0) {
            trafvol_section(&ctx->vctx->conf, ctx->interfaces);
        } else if (strcmp(choice_ptr, MM_ITEM_TOPOLOGY) == 0) {
            struct ui_view *topology =
                    topology_view_new(ctx->zones, ctx->interfaces);
            if (ui_app_push(app, topology) != 0)
                ui_view_free(topology);
        } else if (strcmp(choice_ptr, MM_ITEM_SETTINGS) == 0) {
            edit_vcconfig();
            mm_check_status_settings(NULL);
            ui_app_request_layout(app);
        } else if (strcmp(choice_ptr, MM_ITEM_ABOUT) == 0) {
            print_about();
        } else if (strcmp(choice_ptr, "printstatus") == 0) {
            mm_status_checkall(ctx->vctx, &vuurmuur_status.StatusList,
                    ctx->rules, ctx->zones, ctx->interfaces, ctx->services);
            print_status();
        } else if (strncasecmp(choice_ptr, "showhelp", 8) == 0) {
            print_help(":[VUURMUUR:GENERAL]:");
        } else if (strcmp(choice_ptr, MM_ITEM_APPLYCHANGES) == 0) {
            vc_apply_changes(ctx->vctx);
        } else if (strcmp(choice_ptr, MM_ITEM_QUIT) == 0) {
            ui_app_quit(app, 0);
        }

        free(choice_ptr);
        choice_ptr = NULL;

        mm_check_status_shm(NULL);
        if (vuurmuur_status.vuurmuur != 1) {
            mm_shm_connect_vuurmuur();
            mm_check_status_shm(NULL);
        }
        if (vuurmuur_status.vuurmuur_log != 1) {
            mm_shm_connect_vuurmuurlog();
            mm_check_status_shm(NULL);
        }

        mm_update_overall_status();

        if (ctx->draw_status)
            mm_update_status_fields(&ctx->status);
    }
    return 0;
}

static const struct ui_topbar *mm_view_topbar(struct ui_view *view)
{
    struct mm_view_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static WINDOW *mm_view_focus_win(struct ui_view *view)
{
    struct mm_view_ctx *ctx = view->ctx;

    return ctx->mainmenu_win;
}

static void mm_view_destroy(struct ui_view *view)
{
    struct mm_view_ctx *ctx = view->ctx;

    if (ctx == NULL)
        return;
    mm_view_destroy_widgets(ctx);
    free(ctx);
}

static const struct ui_view_ops mm_view_ops = {
    .name = "main-menu",
    .enter = mm_view_enter,
    .leave = mm_view_leave,
    .layout = mm_view_layout,
    .draw = mm_view_draw,
    .key = mm_view_key,
    .topbar = mm_view_topbar,
    .focus_win = mm_view_focus_win,
    .cursor = mm_view_cursor,
    .destroy = mm_view_destroy,
};

struct ui_view *main_menu_view_new(struct vrmr_ctx *vctx,
        struct vrmr_rules *rules, struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services,
        struct vrmr_blocklist *blocklist, struct vrmr_regex *reg)
{
    struct mm_view_ctx *ctx = calloc(1, sizeof(*ctx));

    vrmr_fatal_alloc("calloc", ctx);
    ctx->vctx = vctx;
    ctx->rules = rules;
    ctx->zones = zones;
    ctx->interfaces = interfaces;
    ctx->services = services;
    ctx->blocklist = blocklist;
    ctx->reg = reg;
    ctx->cur_item = 0;
    return ui_view_new(&mm_view_ops, ctx, UI_LAYER_CONTENT);
}

/*
    check all the statusses
*/
void mm_status_checkall(struct vrmr_ctx *vctx,
        /*@null@*/ struct vrmr_list *status_list, struct vrmr_rules *rules,
        struct vrmr_zones *zones, struct vrmr_interfaces *interfaces,
        struct vrmr_services *services)
{
    unsigned int list_len = 0;

    /* if we have one, manage the list */
    if (status_list != NULL) {
        vrmr_list_cleanup(status_list);
        /* send a status of '1', so no status is printed */
        queue_status_msg(status_list, 1,
                gettext("One or more problems were detected in your current "
                        "setup. Below is a list\n"));
        /* store the list length so we can check for changes after all the check
         * functions */
        list_len = status_list->len;
    }

    /* check the services */
    mm_check_status_services(services);

    mm_check_status_rules(&vctx->conf, rules);

    /* check for (active) interfaces */
    mm_check_status_interfaces(status_list, interfaces);

    /* check for (active) networks */
    mm_check_status_zones(status_list, zones);

    /* check config */
    mm_check_status_config(&vctx->conf, status_list);

    /* check settings */
    mm_check_status_settings(status_list);

    /* shm connections */
    mm_check_status_shm(status_list);

    /* update the status */
    mm_update_overall_status();

    /* check for changes to the list */
    if (status_list != NULL) {
        /* if the list_len is still equal, we asume no problems */
        if (status_list->len == list_len) {
            /* nothing was added to the list */
            vrmr_list_cleanup(status_list);
            /* send a status of '1', so no status is printed */
            queue_status_msg(status_list, 1,
                    gettext("No problems were detected in your setup\n"));
        }
    }
}
