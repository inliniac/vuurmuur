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

struct {
    /*  first the menus

        they each have their own data struct because they can
        be shown at the same time, only hosts and groups share
        the data struct
    */

    /* zones */
    WINDOW *win;
    WINDOW *z_sub;
    PANEL *panel[1];
    MENU *menu;
    ITEM **zoneitems;
    size_t zone_n;

    ITEM *z_top, *z_bot;
    PANEL *z_panel_top[1];
    PANEL *z_panel_bot[1];
    WINDOW *z_win_top;
    WINDOW *z_win_bot;

    int z_yle; /**< window y lower edge */
    int z_xre; /**< window x right edge */

    /* networks */
    WINDOW *n_win;
    WINDOW *n_sub;
    PANEL *n_panel[1];
    MENU *n_menu;
    ITEM **networkitems;
    size_t network_n;
    struct vrmr_list network_desc_list;

    ITEM *n_top, *n_bot;
    PANEL *n_panel_top[1];
    PANEL *n_panel_bot[1];
    WINDOW *n_win_top;
    WINDOW *n_win_bot;

    int n_yle; /**< window y lower edge */
    int n_xre; /**< window x right edge */

    /* hosts and groups */
    WINDOW *h_win;
    WINDOW *h_sub;
    PANEL *h_panel[1];
    MENU *h_menu;
    ITEM **hostitems;
    size_t host_n;
    struct vrmr_list group_desc_list;

    ITEM *h_top, *h_bot;
    PANEL *h_panel_top[1];
    PANEL *h_panel_bot[1];
    WINDOW *h_win_top;
    WINDOW *h_win_bot;

    int h_yle; /**< window y lower edge */
    int h_xre; /**< window x right edge */

    /* edit a zone/network/host/group */
    struct {
        PANEL *panel[1];
        WINDOW *win;
        WINDOW *sub;
        FIELD **fields;
        FORM *form;
        size_t n_fields;
    } edit_zone;

    /* edit zone interfaces */
    struct {
        PANEL *panel[1];
        WINDOW *win;
        WINDOW *sub;
        MENU *menu;
        ITEM **items;
        size_t n_items;

        ITEM *top, *bot;
        PANEL *panel_top[1];
        PANEL *panel_bot[1];
        WINDOW *win_top;
        WINDOW *win_bot;

    } edit_iface;

    /* edit zone groups */
    struct {
        PANEL *panel[1];
        WINDOW *win;
        WINDOW *sub;
        MENU *menu;
        ITEM **items;
        size_t n_items;

        ITEM *top, *bot;
        PANEL *panel_top[1];
        PANEL *panel_bot[1];
        WINDOW *win_top;
        WINDOW *win_bot;

    } edit_group;

    char comment[512];

} zonessec_ctx;

struct {
    FIELD *activefld, *activelabelfld, *ipaddressfld, *ipaddresslabelfld,
            *ip6addressfld, *ip6addresslabelfld, *macaddressfld,
            *macaddresslabelfld, *commentfld, *commentlabelfld,
            *warningfld; /* field for the "warning no interfaces" message */
} HostSec;

#define ZONES_FORM_MAX_FIELDS 64

struct zones_form_snapshot {
    size_t n;
    char *buf[ZONES_FORM_MAX_FIELDS];
    bool status[ZONES_FORM_MAX_FIELDS];
    int cur;
};

static int zones_modal_run(struct ui_app *app, struct ui_view *view)
{
    int result = ui_app_modal_run(app, view);

    /* Legacy callers expect a screen/dialog key under the too-small overlay
     * to close that screen, not to terminate the whole application. */
    if (app != NULL && !app->running && app->too_small)
        app->running = true;
    return result;
}

static bool zones_top_is_screen(struct ui_app *app)
{
    struct ui_view *top = ui_app_top(app);

    if (top == NULL || top->ops == NULL || top->ops->name == NULL)
        return false;
    return strncmp(top->ops->name, "zones-", 6) == 0;
}

static bool zones_layout_suppressed(struct ui_view *view, struct ui_app *app)
{
    if (app == NULL || app->legacy_depth <= 0)
        return false;
    if (ui_app_top(app) == view)
        return false;
    return !zones_top_is_screen(app);
}

static void zones_draw_chrome(struct ui_view *view, struct ui_app *app)
{
    const struct ui_topbar *tb = NULL;

    if (view->ops != NULL && view->ops->topbar != NULL)
        tb = view->ops->topbar(view);
    if (app->legacy_depth <= 0)
        return;
    if (tb != NULL && top_win != NULL)
        draw_top_menu_into(
                top_win, tb->title, tb->n, tb->keys, tb->n, tb->cmds);
}

static void zones_set_status(struct ui_app *app, const char *text)
{
    if (app == NULL || text == NULL)
        return;
    ui_shell_set_status(app, "%s", text);
    if (app->legacy_depth > 0 && status_win != NULL)
        (void)status_print(status_win, "%s", text);
}

static int zones_menu_current_index(MENU *menu)
{
    ITEM *cur = NULL;

    if (menu == NULL)
        return -1;
    cur = current_item(menu);
    if (cur == NULL)
        return -1;
    return item_index(cur);
}

static void zones_menu_select_index(MENU *menu, ITEM **items, size_t n,
        int index, int top)
{
    if (menu == NULL || items == NULL || n == 0)
        return;
    if (index < 0 || (size_t)index >= n)
        index = 0;
    if (top < 0 || (size_t)top >= n)
        top = 0;
    if (top > 0)
        (void)set_top_row(menu, top);
    if (items[index] != NULL)
        (void)set_current_item(menu, items[index]);
}

static void zones_form_snapshot_capture(struct zones_form_snapshot *snap)
{
    size_t i = 0;

    memset(snap, 0, sizeof(*snap));
    snap->cur = -1;
    if (zonessec_ctx.edit_zone.form == NULL ||
            zonessec_ctx.edit_zone.fields == NULL)
        return;
    snap->n = zonessec_ctx.edit_zone.n_fields;
    if (snap->n > ZONES_FORM_MAX_FIELDS)
        snap->n = ZONES_FORM_MAX_FIELDS;
    (void)form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_VALIDATION);
    FIELD *cur = current_field(zonessec_ctx.edit_zone.form);
    for (i = 0; i < snap->n; i++) {
        FIELD *f = zonessec_ctx.edit_zone.fields[i];
        if (f == NULL)
            continue;
        const char *b = field_buffer(f, 0);
        if (b != NULL)
            snap->buf[i] = strdup(b);
        snap->status[i] = field_status(f) == TRUE;
        if (f == cur)
            snap->cur = (int)i;
    }
}

static void zones_form_snapshot_restore(struct zones_form_snapshot *snap)
{
    size_t i = 0, n = 0;

    if (zonessec_ctx.edit_zone.form == NULL ||
            zonessec_ctx.edit_zone.fields == NULL)
        return;
    n = snap->n;
    if (n > zonessec_ctx.edit_zone.n_fields)
        n = zonessec_ctx.edit_zone.n_fields;
    for (i = 0; i < n; i++) {
        FIELD *f = zonessec_ctx.edit_zone.fields[i];
        if (f == NULL)
            continue;
        if (snap->buf[i] != NULL)
            set_field_buffer_wrap(f, 0, snap->buf[i]);
        set_field_status(f, snap->status[i] ? TRUE : FALSE);
    }
    if (snap->cur >= 0 && (size_t)snap->cur < n &&
            zonessec_ctx.edit_zone.fields[snap->cur] != NULL)
        (void)set_current_field(zonessec_ctx.edit_zone.form,
                zonessec_ctx.edit_zone.fields[snap->cur]);
}

static void zones_form_snapshot_free(struct zones_form_snapshot *snap)
{
    size_t i = 0;

    for (i = 0; i < snap->n; i++) {
        free(snap->buf[i]);
        snap->buf[i] = NULL;
    }
    snap->n = 0;
}

static void edit_zone_host_init(struct vrmr_ctx *vctx, int height, int width,
        int starty, int startx, struct vrmr_zone *zone_ptr)
{
    int rows, cols, comment_y = 0, /* for the dimentions of */
            comment_x = 0;         /* the comment field */
    unsigned int field_num = 0;
    size_t i = 0;

    /* safety */
    vrmr_fatal_if_null(zone_ptr);

    /* alloc fields */
    zonessec_ctx.edit_zone.n_fields = 11;
    zonessec_ctx.edit_zone.fields = (FIELD **)calloc(
            zonessec_ctx.edit_zone.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.fields);

    /* preload the active field */
    HostSec.activelabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                      new_field_wrap(1, 16, 2, 0, 0, 0));
    set_field_buffer_wrap(HostSec.activelabelfld, 0, STR_CACTIVE);
    field_opts_off(HostSec.activelabelfld, O_AUTOSKIP | O_ACTIVE);

    HostSec.activefld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                 new_field_wrap(1, 3, 3, 1, 0, 0));
    set_field_buffer_wrap(
            HostSec.activefld, 0, zone_ptr->active ? STR_YES : STR_NO);

    HostSec.ipaddresslabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                         new_field_wrap(1, 16, 2, 8, 0, 0));
    set_field_buffer_wrap(HostSec.ipaddresslabelfld, 0, STR_IPADDRESS);
    field_opts_off(HostSec.ipaddresslabelfld, O_AUTOSKIP | O_ACTIVE);

    HostSec.ipaddressfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                    new_field_wrap(1, 16, 3, 9, 0, 0));
    set_field_type(HostSec.ipaddressfld, TYPE_IPV4);
    set_field_buffer_wrap(HostSec.ipaddressfld, 0, zone_ptr->ipv4.ipaddress);
    field_opts_on(HostSec.ipaddressfld, O_BLANK);

    HostSec.ip6addresslabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                          new_field_wrap(1, 16, 4, 8, 0, 0));
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(HostSec.ip6addresslabelfld, 0, STR_IP6ADDRESS);
#endif
    field_opts_off(HostSec.ip6addresslabelfld, O_AUTOSKIP | O_ACTIVE);

    HostSec.ip6addressfld =
            (zonessec_ctx.edit_zone.fields[field_num++] = new_field_wrap(
                     1, VRMR_MAX_IPV6_ADDR_LEN, 5, 9, 0, 0));
    // set_field_type(HostSec.ipaddressfld, TYPE_IPV4);
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(HostSec.ip6addressfld, 0, zone_ptr->ipv6.ip6);
#endif
    field_opts_on(HostSec.ip6addressfld, O_BLANK);

    HostSec.macaddresslabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                          new_field_wrap(1, 16, 6, 8, 0, 0));
    set_field_buffer_wrap(HostSec.macaddresslabelfld, 0, STR_MACADDRESS);
    field_opts_off(HostSec.macaddresslabelfld, O_AUTOSKIP | O_ACTIVE);

    HostSec.macaddressfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                     new_field_wrap(1, 19, 7, 9, 0, 0));
    set_field_buffer_wrap(HostSec.macaddressfld, 0, zone_ptr->mac);
    field_opts_on(HostSec.macaddressfld, O_BLANK);

    /* comment label */
    HostSec.commentlabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                       new_field_wrap(1, 16, 10, 0, 0, 0));
    set_field_buffer_wrap(HostSec.commentlabelfld, 0, gettext("Comment"));
    field_opts_off(HostSec.commentlabelfld, O_AUTOSKIP | O_ACTIVE);

    /* comment field size */
    comment_y = 5;
    comment_x = 48;
    /* create the comment field */
    HostSec.commentfld =
            (zonessec_ctx.edit_zone.fields[field_num++] =
                            new_field_wrap(comment_y, comment_x, 11, 1, 0, 0));

    /* load the comment from the backend */
    if (vctx->zf->ask(vctx->zone_backend, zone_ptr->name, "COMMENT",
                zonessec_ctx.comment, sizeof(zonessec_ctx.comment),
                VRMR_TYPE_HOST, 0) < 0)
        vrmr_error(-1, VR_ERR, gettext("error while loading the comment."));

    set_field_buffer_wrap(HostSec.commentfld, 0, zonessec_ctx.comment);

    HostSec.warningfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                  new_field_wrap(1, 48, 15, 1, 0, 0));
    field_opts_off(HostSec.warningfld, O_AUTOSKIP | O_ACTIVE | O_VISIBLE);
    set_field_just(HostSec.warningfld, JUSTIFY_CENTER);

    vrmr_fatal_if(field_num != zonessec_ctx.edit_zone.n_fields);

    zonessec_ctx.edit_zone.fields[zonessec_ctx.edit_zone.n_fields] = NULL;

    /* create the window & panel */
    zonessec_ctx.edit_zone.win = create_newwin(height, width, starty, startx,
            gettext("Edit Zone: Host"), vccnf.color_win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.panel[0] = new_panel(zonessec_ctx.edit_zone.win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.panel[0]);
    keypad(zonessec_ctx.edit_zone.win, TRUE);

    /* set field options */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        set_field_back(zonessec_ctx.edit_zone.fields[i], vccnf.color_win_rev);
        field_opts_off(zonessec_ctx.edit_zone.fields[i], O_AUTOSKIP);
        set_field_status(zonessec_ctx.edit_zone.fields[i], FALSE);
    }

    set_field_back(HostSec.activelabelfld, vccnf.color_win);
    set_field_back(HostSec.ipaddresslabelfld, vccnf.color_win);
    set_field_back(HostSec.ip6addresslabelfld, vccnf.color_win);
    set_field_back(HostSec.macaddresslabelfld, vccnf.color_win);
    set_field_back(HostSec.commentlabelfld, vccnf.color_win);

#ifndef IPV6_ENABLED
    set_field_back(HostSec.ip6addresslabelfld, vccnf.color_win | A_BOLD);
    field_opts_on(HostSec.ip6addresslabelfld, O_AUTOSKIP);
    field_opts_off(HostSec.ip6addresslabelfld, O_ACTIVE);

    set_field_back(HostSec.ip6addressfld, vccnf.color_win | A_BOLD);
    field_opts_on(HostSec.ip6addressfld, O_AUTOSKIP);
    field_opts_off(HostSec.ip6addressfld, O_ACTIVE);
#endif
    set_field_back(HostSec.warningfld, vccnf.color_win);
    set_field_fore(HostSec.warningfld, vccnf.color_win_warn | A_BOLD);

    /* Create the form and post it */
    zonessec_ctx.edit_zone.form = new_form(zonessec_ctx.edit_zone.fields);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.form);
    scale_form(zonessec_ctx.edit_zone.form, &rows, &cols);
    set_form_win(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.sub =
            derwin(zonessec_ctx.edit_zone.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.sub);
    set_form_sub(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.sub);
    post_form(zonessec_ctx.edit_zone.form);

    /* print labels */
    mvwprintw(zonessec_ctx.edit_zone.win, 1, 2, "%s: %s", gettext("Name"),
            zone_ptr->name);
}

static void edit_zone_host_destroy(void)
{
    size_t i = 0;

    /* unpost form and free the memory */
    if (zonessec_ctx.edit_zone.form != NULL) {
        unpost_form(zonessec_ctx.edit_zone.form);
        free_form(zonessec_ctx.edit_zone.form);
        zonessec_ctx.edit_zone.form = NULL;
    }
    if (zonessec_ctx.edit_zone.fields != NULL) {
        for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
            if (zonessec_ctx.edit_zone.fields[i] != NULL)
                free_field(zonessec_ctx.edit_zone.fields[i]);
        }
        free(zonessec_ctx.edit_zone.fields);
        zonessec_ctx.edit_zone.fields = NULL;
    }
    zonessec_ctx.edit_zone.n_fields = 0;
    if (zonessec_ctx.edit_zone.panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_zone.panel[0]);
        zonessec_ctx.edit_zone.panel[0] = NULL;
    }
    if (zonessec_ctx.edit_zone.sub != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.sub);
        zonessec_ctx.edit_zone.sub = NULL;
    }
    if (zonessec_ctx.edit_zone.win != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.win);
        zonessec_ctx.edit_zone.win = NULL;
    }

    /* clear comment */
    zonessec_ctx.comment[0] = '\0';
}

static int edit_zone_host_save(struct vrmr_ctx *vctx,
        struct vrmr_zone *zone_ptr, struct vrmr_regex *reg)
{
    int active = 0;
    char ipaddress[16] = "", mac[19] = "", comment[512] = "";
#ifdef IPV6_ENABLED
    char ip6address[VRMR_MAX_IPV6_ADDR_LEN] = "";
#endif
    size_t i = 0;
    struct vrmr_zone tmp = *zone_ptr;

    /* safety */
    vrmr_fatal_if_null(zone_ptr);
    vrmr_fatal_if_null(reg);

    config_audit_clear();

    /* check for changed fields */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        /* field changed! */
        if (field_status(zonessec_ctx.edit_zone.fields[i]) == FALSE)
            continue;

        /* active field */
        if (zonessec_ctx.edit_zone.fields[i] == HostSec.activefld) {
            /* for the log and incase something goes wrong */
            active = tmp.active;

            if (strncasecmp(field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                        STR_YES, StrLen(STR_YES)) == 0)
                tmp.active = 1;
            else
                tmp.active = 0;

            /* save to the backend */
            if (vctx->zf->tell(vctx->zone_backend, tmp.name, "ACTIVE",
                        tmp.active ? "Yes" : "No", 1,
                        VRMR_TYPE_HOST) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                config_audit_clear();
                return (-1);
            }

            /* for the log */
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_HOST,
                    tmp.name, STR_HAS_BEEN_CHANGED, STR_ACTIVE,
                    STR_IS_NOW_SET_TO, tmp.active ? STR_YES : STR_NO,
                    STR_WAS, active ? STR_YES : STR_NO);

            tmp.status = VRMR_ST_CHANGED;
        }

        /* ipaddress field */
        else if (zonessec_ctx.edit_zone.fields[i] == HostSec.ipaddressfld) {
            /* for the log and incase something goes wrong */
            (void)strlcpy(
                    ipaddress, tmp.ipv4.ipaddress, sizeof(ipaddress));

            copy_field2buf(tmp.ipv4.ipaddress,
                    field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                    sizeof(tmp.ipv4.ipaddress));

            /*  we dont check for invalid ip
                (check_ip == 0), because this is done
                by the fieldvalidation

                also, we first check if the network
                has the network address and netmask
                set.
             */
            if (tmp.network_parent->ipv4.network[0] == '\0' ||
                    tmp.network_parent->ipv4.netmask[0] == '\0' ||
                    vrmr_check_ipv4address(
                            tmp.network_parent->ipv4.network,
                            tmp.network_parent->ipv4.netmask,
                            tmp.ipv4.ipaddress, 0)) {
                if (vctx->zf->tell(vctx->zone_backend, tmp.name,
                            "IPADDRESS", tmp.ipv4.ipaddress, 1,
                            VRMR_TYPE_HOST) < 0) {
                    vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                    config_audit_clear();
                return (-1);
                }

                /* audit log */
                config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_HOST,
                        tmp.name, STR_HAS_BEEN_CHANGED, STR_IPADDRESS,
                        STR_IS_NOW_SET_TO, tmp.ipv4.ipaddress, STR_WAS,
                        ipaddress);

                tmp.status = VRMR_ST_CHANGED;
            } else {
                vrmr_error(-1, VR_ERR,
                        gettext("ipaddress '%s' doesn't belong in the network "
                                "%s/%s."),
                        tmp.ipv4.ipaddress,
                        tmp.network_parent->ipv4.network,
                        tmp.network_parent->ipv4.netmask);

                /* copy the old ipaddress back */
                (void)strlcpy(tmp.ipv4.ipaddress, ipaddress,
                        sizeof(tmp.ipv4.ipaddress));

                /* error so the user can edit this host again */
                config_audit_clear();
                return (-1);
            }
        }

#ifdef IPV6_ENABLED
        /* ip6address field */
        else if (zonessec_ctx.edit_zone.fields[i] == HostSec.ip6addressfld) {
            /* for the log and incase something goes wrong */
            (void)strlcpy(ip6address, tmp.ipv6.ip6, sizeof(ip6address));

            copy_field2buf(tmp.ipv6.ip6,
                    field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                    sizeof(tmp.ipv6.ip6));

            /* an empty field clears the address, anything else has to be one */
            if (tmp.ipv6.ip6[0] != '\0') {
                char cidr[16] = "";
                int check = 0;

                if (tmp.network_parent != NULL &&
                        tmp.network_parent->ipv6.net6[0] != '\0' &&
                        tmp.network_parent->ipv6.cidr6 >= 0) {
                    snprintf(cidr, sizeof(cidr), "%d",
                            tmp.network_parent->ipv6.cidr6);
                    check = vrmr_check_ipv6address(
                            tmp.network_parent->ipv6.net6, cidr,
                            tmp.ipv6.ip6, 0);
                } else {
                    check = vrmr_check_ipv6address(
                            NULL, NULL, tmp.ipv6.ip6, 0);
                }

                if (check != 1) {
                    vrmr_error(-1, VR_ERR,
                            gettext("ipv6address '%s' is not a valid address "
                                    "for the network it is in."),
                            tmp.ipv6.ip6);

                    (void)strlcpy(tmp.ipv6.ip6, ip6address,
                            sizeof(tmp.ipv6.ip6));

                    /* error so the user can edit this host again */
                    config_audit_clear();
                return (-1);
                }
            }

            if (vctx->zf->tell(vctx->zone_backend, tmp.name,
                        "IPV6ADDRESS", tmp.ipv6.ip6, 1,
                        VRMR_TYPE_HOST) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                config_audit_clear();
                return (-1);
            }

            /* audit log */
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_HOST,
                    tmp.name, STR_HAS_BEEN_CHANGED, STR_IP6ADDRESS,
                    STR_IS_NOW_SET_TO, tmp.ipv6.ip6, STR_WAS, ip6address);

            tmp.status = VRMR_ST_CHANGED;
        }
#endif
        /* MAC field */
        else if (zonessec_ctx.edit_zone.fields[i] == HostSec.macaddressfld) {
            /* for the log and incase something goes wrong */
            (void)strlcpy(mac, tmp.mac, sizeof(mac));

            copy_field2buf(tmp.mac,
                    field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                    sizeof(tmp.mac));

            if (tmp.mac[0] != '\0') {
                /* test against the regex */
                if (regexec(reg->macaddr, tmp.mac, 0, NULL, 0) != 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("MAC Address '%s' is invalid."),
                            tmp.mac);

                    /* for the log and incase something goes wrong */
                    (void)strlcpy(tmp.mac, mac, sizeof(tmp.mac));
                    /* error so the user can edit this host again */
                    config_audit_clear();
                return (-1);
                }
            }

            /* save to backend */
            if (vctx->zf->tell(vctx->zone_backend, tmp.name, "MAC",
                        tmp.mac, 1, VRMR_TYPE_HOST) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                config_audit_clear();
                return (-1);
            }

            /* audit log */
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_HOST,
                    tmp.name, STR_HAS_BEEN_CHANGED, STR_MACADDRESS,
                    STR_IS_NOW_SET_TO, tmp.mac, STR_WAS, mac);

            tmp.status = VRMR_ST_CHANGED;
        }

        /* comment field */
        else if (zonessec_ctx.edit_zone.fields[i] == HostSec.commentfld) {
            (void)field_buffer_trimmed(
                    zonessec_ctx.edit_zone.fields[i], comment, sizeof(comment));
            if (vctx->zf->tell(vctx->zone_backend, tmp.name, "COMMENT",
                        comment, 1, VRMR_TYPE_HOST) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                config_audit_clear();
                return (-1);
            }

            /* example: "host 'pc1.local.lan' has been changed: the comment was
             * changed." */
            config_audit_queue("%s '%s' %s: %s.", STR_HOST, tmp.name,
                    STR_HAS_BEEN_CHANGED, STR_COMMENT_CHANGED);

        } else {
            vrmr_fatal("unknown field");
        }
    }

    if (tmp.ipv4.ipaddress[0] == '\0') {
        vrmr_warning(VR_WARN, gettext("empty IP address. No rules will be "
                                      "created for this host."));
    }

    *zone_ptr = tmp;
    config_audit_commit();
    return (0);
}

static void zones_edit_host_update_warning(struct vrmr_zone *zone_ptr)
{
    if (HostSec.warningfld == NULL || HostSec.activefld == NULL)
        return;
    if (strncasecmp(field_buffer(HostSec.activefld, 0), STR_YES,
                StrLen(STR_YES)) == 0 &&
            vrmr_zones_active(zone_ptr) == 0) {
        set_field_buffer_wrap(HostSec.warningfld, 0,
                gettext("Note: parent zone/network is inactive."));
        field_opts_on(HostSec.warningfld, O_VISIBLE);
        set_field_status(HostSec.warningfld, FALSE);
    } else {
        field_opts_off(HostSec.warningfld, O_VISIBLE);
    }
}

struct zones_edit_host_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_regex *reg;
    struct vrmr_zone *zone_ptr;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    FIELD *cur;
    FIELD *prev;
    struct ui_topbar topbar;
    const char *key_choices[2];
    const char *cmd_choices[2];
};

static int zones_edit_host_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_host_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("back");
    ctx->topbar.title = gettext("Edit Host");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 2;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_edit_host_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_edit_host_ctx *ctx = view->ctx;
    int height = 18, width = 54, startx = 0, starty = 0;
    int rows = 0, cols = 0;
    struct zones_form_snapshot snap;

    (void)app;
    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    memset(&snap, 0, sizeof(snap));
    snap.cur = -1;
    if (ctx->built) {
        zones_form_snapshot_capture(&snap);
        edit_zone_host_destroy();
    }
    ctx->force_rebuild = false;

    VrWinGetOffset(-1, -1, height, width, zonessec_ctx.h_yle + 1,
            zonessec_ctx.n_xre + 1, &starty, &startx);
    edit_zone_host_init(ctx->vctx, height, width, starty, startx, ctx->zone_ptr);
    if (snap.n > 0) {
        zones_form_snapshot_restore(&snap);
        zones_form_snapshot_free(&snap);
    }
    zones_edit_host_update_warning(ctx->zone_ptr);
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);
    ctx->prev = NULL;
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_edit_host_draw(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_host_ctx *ctx = view->ctx;

    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.edit_zone.form != NULL) {
        draw_field_active_mark(ctx->cur, ctx->prev,
                zonessec_ctx.edit_zone.win, zonessec_ctx.edit_zone.form,
                vccnf.color_win_mark | A_BOLD);
    }
    zones_draw_chrome(view, app);
}

static int zones_edit_host_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_edit_host_ctx *ctx = view->ctx;
    FIELD *cur = ctx->cur;
    int not_defined = 0;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    vrmr_fatal_if_null(cur);
    if (cur == HostSec.commentfld) {
        not_defined = !(nav_field_comment(zonessec_ctx.edit_zone.form, ch));
    } else if (cur == HostSec.activefld) {
        not_defined = !(nav_field_yesno(zonessec_ctx.edit_zone.form, ch));
    } else if (cur == HostSec.ipaddressfld ||
               cur == HostSec.ip6addressfld ||
               cur == HostSec.macaddressfld) {
        not_defined = !(nav_field_simpletext(zonessec_ctx.edit_zone.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined) {
        switch (ch) {
            case KEY_DOWN:
            case 10:
            case 9:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_NEXT_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;
            case KEY_UP:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_PREV_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;
            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                if (edit_zone_host_save(ctx->vctx, ctx->zone_ptr, ctx->reg) <
                        0) {
                    if (confirm(gettext("saving host failed."),
                                gettext("Look at the host again?"),
                                vccnf.color_win_rev, vccnf.color_win, 1) == 0)
                        view->done = true;
                } else {
                    view->done = true;
                }
                break;
            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:ZONES:HOST:EDIT]:");
                break;
        }
    }

    ctx->prev = ctx->cur;
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);

    if (ctx->cur == HostSec.ipaddressfld)
        zones_set_status(app,
                gettext("Please enter an ipaddress (mandatory)."));
    else if (ctx->cur == HostSec.macaddressfld)
        zones_set_status(app,
                gettext("Please enter the macaddress (optional)."));
    else if (ctx->cur == HostSec.activefld)
        zones_set_status(app,
                gettext("If set to 'No' no rules will be created for it."));
    else if (ctx->cur == HostSec.commentfld)
        zones_set_status(app, gettext("Enter a optional comment."));

    zones_edit_host_update_warning(ctx->zone_ptr);
    return 0;
}

static void zones_edit_host_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.edit_zone.form != NULL)
        pos_form_cursor(zonessec_ctx.edit_zone.form);
}

static WINDOW *zones_edit_host_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.edit_zone.win;
}

static void zones_edit_host_destroy(struct ui_view *view)
{
    (void)view;
    edit_zone_host_destroy();
}

static const struct ui_topbar *zones_edit_host_topbar(struct ui_view *view)
{
    struct zones_edit_host_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_edit_host_ops = {
    .name = "zones-edit-host",
    .enter = zones_edit_host_enter,
    .layout = zones_edit_host_layout,
    .draw = zones_edit_host_draw,
    .key = zones_edit_host_key,
    .topbar = zones_edit_host_topbar,
    .cursor = zones_edit_host_cursor,
    .focus_win = zones_edit_host_focus,
    .destroy = zones_edit_host_destroy,
};

/*  edit_zone_host

    Returncodes:
         0: ok
        -1: error
*/
static void edit_zone_host(struct vrmr_ctx *vctx, struct vrmr_zones *zones,
        char *name, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct zones_edit_host_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.reg = reg;
    ctx.zone_ptr = vrmr_search_zonedata(zones, name);
    vrmr_fatal_if_null(ctx.zone_ptr);

    view = ui_view_new(&zones_edit_host_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    edit_zone_host_destroy();
    zones_set_status(app, gettext("Ready."));
}

static void zones_section_menu_hosts_init(const struct vrmr_zones *zones,
        const char *zonename, const char *networkname)
{
    int height = 0, width = 0, startx = 0, starty = 0, maxy = 0, result = 0;
    struct vrmr_list_node *d_node = NULL;
    size_t i = 0;

    /* safety */
    vrmr_fatal_if_null(zonename);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(networkname);

    /* get the screensize */
    maxy = getmaxy(stdscr);

    /* count how many hosts there are */
    for (zonessec_ctx.host_n = 0, d_node = zones->list.top; d_node;
            d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        /* only count hosts inside the network and zone */
        if (zone_ptr->type == VRMR_TYPE_HOST &&
                strcmp(zone_ptr->zone_name, zonename) == 0 &&
                strcmp(zone_ptr->network_name, networkname) == 0) {
            zonessec_ctx.host_n++;
        }
    }

    /* alloc the menu items */
    zonessec_ctx.hostitems =
            (ITEM **)calloc(zonessec_ctx.host_n + 1, sizeof(ITEM *));
    vrmr_fatal_if_null(zonessec_ctx.hostitems);

    /* create the menu items */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        /* only add hosts inside the network and zone */
        if (zone_ptr->type == VRMR_TYPE_HOST &&
                strcmp(zone_ptr->zone_name, zonename) == 0 &&
                strcmp(zone_ptr->network_name, networkname) == 0) {
            vrmr_fatal_if(i > zonessec_ctx.host_n);
            zonessec_ctx.hostitems[i] =
                    new_item(zone_ptr->host_name, zone_ptr->ipv4.ipaddress);
            vrmr_fatal_if_null(zonessec_ctx.hostitems[i]);
            i++;
        }
    }
    /* terminate the items */
    zonessec_ctx.hostitems[zonessec_ctx.host_n] = (ITEM *)NULL;

    if (zonessec_ctx.host_n > 0) {
        zonessec_ctx.h_top = zonessec_ctx.hostitems[0];
        zonessec_ctx.h_bot = zonessec_ctx.hostitems[zonessec_ctx.host_n - 1];
    } else {
        zonessec_ctx.h_top = NULL;
        zonessec_ctx.h_bot = NULL;
    }

    /* now create the menu */
    zonessec_ctx.h_menu = new_menu((ITEM **)zonessec_ctx.hostitems);
    vrmr_fatal_if_null(zonessec_ctx.h_menu);

    /* now set the size of the window */
    height = (int)(zonessec_ctx.host_n + 8);
    width = VRMR_MAX_HOST + 18 + 2;

    if (height > maxy - 8) {
        height = maxy - 8;
    }

    /* place on the same y as zones list */
    VrWinGetOffset(
            -1, -1, height, width, 4, zonessec_ctx.n_xre + 1, &starty, &startx);
    zonessec_ctx.h_yle = starty + height;
    zonessec_ctx.h_xre = startx + width;

    zonessec_ctx.h_win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(zonessec_ctx.h_win);
    wbkgd(zonessec_ctx.h_win, vccnf.color_win);
    keypad(zonessec_ctx.h_win, TRUE);
    box(zonessec_ctx.h_win, 0, 0);
    print_in_middle(
            zonessec_ctx.h_win, 1, 0, width, gettext("Hosts"), vccnf.color_win);

    zonessec_ctx.h_panel[0] = new_panel(zonessec_ctx.h_win);
    vrmr_fatal_if_null(zonessec_ctx.h_panel[0]);

    set_menu_win(zonessec_ctx.h_menu, zonessec_ctx.h_win);
    zonessec_ctx.h_sub =
            derwin(zonessec_ctx.h_win, height - 7, width - 2, 3, 1);
    vrmr_fatal_if_null(zonessec_ctx.h_sub);
    set_menu_sub(zonessec_ctx.h_menu, zonessec_ctx.h_sub);

    set_menu_format(zonessec_ctx.h_menu, height - 8, 1);

    mvwaddch(zonessec_ctx.h_win, 2, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.h_win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.h_win, 2, width - 1, ACS_RTEE);

    set_menu_back(zonessec_ctx.h_menu, vccnf.color_win);
    set_menu_fore(zonessec_ctx.h_menu, vccnf.color_win_rev);

    result = post_menu(zonessec_ctx.h_menu);
    vrmr_fatal_if(result != E_OK && result != E_NOT_CONNECTED);

    mvwaddch(zonessec_ctx.h_win, height - 5, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.h_win, height - 5, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.h_win, height - 5, width - 1, ACS_RTEE);

    mvwprintw(zonessec_ctx.h_win, height - 4, 1, "<RET> %s", STR_EDIT);
    mvwprintw(zonessec_ctx.h_win, height - 3, 1, "<INS> %s", STR_NEW);
    mvwprintw(zonessec_ctx.h_win, height - 2, 1, "<DEL> %s", STR_REMOVE);

    /* create the top and bottom fields */
    zonessec_ctx.h_win_top = newwin(1, 6, starty + 2, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.h_win_top);
    wbkgd(zonessec_ctx.h_win_top, vccnf.color_win);
    zonessec_ctx.h_panel_top[0] = new_panel(zonessec_ctx.h_win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.h_win_top, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.h_panel_top[0]);

    zonessec_ctx.h_win_bot =
            newwin(1, 6, starty + height - 5, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.h_win_bot);
    wbkgd(zonessec_ctx.h_win_bot, vccnf.color_win);
    zonessec_ctx.h_panel_bot[0] = new_panel(zonessec_ctx.h_win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.h_win_bot, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.h_panel_bot[0]);
}

static void zones_section_menu_hosts_destroy(void)
{
    size_t i = 0;

    if (zonessec_ctx.h_menu != NULL) {
        (void)unpost_menu(zonessec_ctx.h_menu);
        (void)free_menu(zonessec_ctx.h_menu);
        zonessec_ctx.h_menu = NULL;
    }
    if (zonessec_ctx.h_sub != NULL) {
        (void)ui_delwin(zonessec_ctx.h_sub);
        zonessec_ctx.h_sub = NULL;
    }
    if (zonessec_ctx.hostitems != NULL) {
        for (i = 0; i < zonessec_ctx.host_n; ++i) {
            if (zonessec_ctx.hostitems[i] != NULL)
                (void)free_item(zonessec_ctx.hostitems[i]);
        }
        free(zonessec_ctx.hostitems);
        zonessec_ctx.hostitems = NULL;
    }
    zonessec_ctx.host_n = 0;
    zonessec_ctx.h_top = NULL;
    zonessec_ctx.h_bot = NULL;
    if (zonessec_ctx.h_panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel[0]);
        zonessec_ctx.h_panel[0] = NULL;
    }
    if (zonessec_ctx.h_win != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win);
        zonessec_ctx.h_win = NULL;
    }
    if (zonessec_ctx.h_panel_top[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel_top[0]);
        zonessec_ctx.h_panel_top[0] = NULL;
    }
    if (zonessec_ctx.h_win_top != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win_top);
        zonessec_ctx.h_win_top = NULL;
    }
    if (zonessec_ctx.h_panel_bot[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel_bot[0]);
        zonessec_ctx.h_panel_bot[0] = NULL;
    }
    if (zonessec_ctx.h_win_bot != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win_bot);
        zonessec_ctx.h_win_bot = NULL;
    }
}

/* rename a host or a group */

struct bl_rename_change {
    struct vrmr_list_node *node;
    char *old_item;
};

static int blocklist_record_change(struct bl_rename_change **changes,
        size_t *count, struct vrmr_list_node *node, const char *new_name)
{
    struct bl_rename_change *tmp = NULL;
    char *new_item = NULL;

    new_item = strdup(new_name);
    if (new_item == NULL)
        return (-1);
    tmp = realloc(*changes, (*count + 1) * sizeof(*tmp));
    if (tmp == NULL) {
        free(new_item);
        return (-1);
    }
    *changes = tmp;
    (*changes)[*count].node = node;
    (*changes)[*count].old_item = node->data;
    (*count)++;
    node->data = new_item;
    return (0);
}

static void blocklist_changes_free(struct bl_rename_change *changes,
        size_t count)
{
    for (size_t i = 0; i < count; i++)
        free(changes[i].old_item);
    free(changes);
}

static void blocklist_changes_restore(struct bl_rename_change *changes,
        size_t count)
{
    for (size_t i = 0; i < count; i++) {
        free(changes[i].node->data);
        changes[i].node->data = changes[i].old_item;
        changes[i].old_item = NULL;
    }
}

static int zone_name_format(const struct vrmr_zone *z, int type,
        const char *new_net, const char *new_zone, char *buf, size_t buflen)
{
    int n = 0;

    if (type == VRMR_TYPE_NETWORK) {
        if (z->type == VRMR_TYPE_HOST || z->type == VRMR_TYPE_GROUP)
            n = snprintf(buf, buflen, "%s.%s.%s", z->host_name, new_net,
                    z->zone_name);
        else if (z->type == VRMR_TYPE_NETWORK)
            n = snprintf(buf, buflen, "%s.%s", new_net, z->zone_name);
        else
            n = snprintf(buf, buflen, "%s", z->zone_name);
    } else {
        if (z->type == VRMR_TYPE_HOST || z->type == VRMR_TYPE_GROUP)
            n = snprintf(buf, buflen, "%s.%s.%s", z->host_name,
                    z->network_name, new_zone);
        else if (z->type == VRMR_TYPE_NETWORK)
            n = snprintf(buf, buflen, "%s.%s", z->network_name, new_zone);
        else
            n = snprintf(buf, buflen, "%s", new_zone);
    }
    return ((size_t)n >= buflen) ? -1 : 0;
}

static int zones_rename_host_group(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, struct vrmr_rules *rules,
        struct vrmr_blocklist *blocklist, char *cur_name_ptr,
        char *new_name_ptr, int type, struct vrmr_regex *reg)
{
    int result = 0;
    struct vrmr_zone *target_ptr = NULL, *zone_ptr = NULL, *member_ptr = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL, *grp_d_node = NULL;
    char rules_changed = 0, blocklist_changed = 0, group_changed = 0;
    char old_host_name[VRMR_MAX_HOST_NET_ZONE] = "";
    char old_host_part[VRMR_MAX_HOST] = "";
    char new_host[VRMR_MAX_HOST] = "", new_net[VRMR_MAX_NETWORK] = "",
         vrmr_new_zone[VRMR_MAX_ZONE] = "";
    struct bl_rename_change *bl_changes = NULL;
    size_t bl_count = 0;

    /* safety */
    vrmr_fatal_if_null(cur_name_ptr);
    vrmr_fatal_if_null(new_name_ptr);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(blocklist);
    vrmr_fatal_if(type != VRMR_TYPE_HOST && type != VRMR_TYPE_GROUP);

    /* validate and split the new name */
    if (vrmr_validate_zonename(new_name_ptr, 0, vrmr_new_zone, new_net,
                new_host, reg->zonename, VRMR_VERBOSE) != 0) {
        vrmr_error(-1, VR_ERR, "invalid name '%s'", new_name_ptr);
        return (-1);
    }

    (void)strlcpy(old_host_name, cur_name_ptr, sizeof(old_host_name));
    if (strcmp(old_host_name, new_name_ptr) == 0 ||
            vrmr_search_zonedata(zones, new_name_ptr) != NULL) {
        vrmr_error(-1, VR_ERR, gettext("zone '%s' already exists."),
                new_name_ptr);
        return (-1);
    }

    target_ptr = vrmr_search_zonedata(zones, old_host_name);
    if (target_ptr == NULL) {
        vrmr_error(-1, VR_INTERR, "zone not found");
        return (-1);
    }
    (void)strlcpy(
            old_host_part, target_ptr->host_name, sizeof(old_host_part));

    /* rename in the backend */
    result = vctx->zf->rename(
            vctx->zone_backend, old_host_name, new_name_ptr, type);
    if (result != 0)
        return (-1);

    (void)strlcpy(target_ptr->name, new_name_ptr, sizeof(target_ptr->name));
    (void)strlcpy(target_ptr->host_name, new_host,
            sizeof(target_ptr->host_name));

    /* update rules */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        if (strcmp(rule_ptr->from, old_host_name) == 0) {
            (void)strlcpy(
                    rule_ptr->from, new_name_ptr, sizeof(rule_ptr->from));
            rules_changed = 1;
        }
        if (strcmp(rule_ptr->to, old_host_name) == 0) {
            (void)strlcpy(rule_ptr->to, new_name_ptr, sizeof(rule_ptr->to));
            rules_changed = 1;
        }
    }
    if (rules_changed == 1) {
        if (vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving rules failed."));
            goto rollback;
        }
    }

    /* check the blocklist, remembering old pointers for rollback */
    for (d_node = blocklist->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        char *blocklist_item = d_node->data;

        if (strcmp(blocklist_item, old_host_name) == 0) {
            if (blocklist_record_change(&bl_changes, &bl_count, d_node,
                        new_name_ptr) < 0) {
                vrmr_error(-1, VR_INTERR, "malloc failed");
                goto rollback;
            }
            blocklist_changed = 1;
        }
    }
    if (blocklist_changed == 1) {
        if (vrmr_blocklist_save_list(vctx, &vctx->conf, blocklist) < 0) {
            vrmr_error(-1, VR_ERR,
                    gettext("saving blocklist failed."));
            goto rollback;
        }
    }

    if (type == VRMR_TYPE_GROUP) {
        blocklist_changes_free(bl_changes, bl_count);
        vrmr_audit("%s '%s' %s '%s'.", STR_GROUP, old_host_name,
                STR_HAS_BEEN_RENAMED_TO, new_name_ptr);
        return (0);
    }

    /* update group memberships referencing the renamed host */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_GROUP) {
            for (grp_d_node = zone_ptr->GroupList.top; grp_d_node;
                    grp_d_node = grp_d_node->next) {
                vrmr_fatal_if_null(grp_d_node->data);
                member_ptr = grp_d_node->data;
                if (member_ptr == target_ptr) {
                    group_changed = 1;
                    break;
                }
            }
            if (group_changed == 1) {
                if (vrmr_zones_group_save_members(vctx, zone_ptr) < 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("saving changed group to backend "
                                    "failed."));
                    goto rollback;
                }
                group_changed = 0;
            }
        }
    }

    blocklist_changes_free(bl_changes, bl_count);
    vrmr_audit("%s '%s' %s '%s'.", STR_HOST, old_host_name,
            STR_HAS_BEEN_RENAMED_TO, new_name_ptr);
    return (0);

rollback:
    if (rules_changed == 1) {
        int reverted = 0;

        for (d_node = rules->list.top; d_node; d_node = d_node->next) {
            rule_ptr = d_node->data;
            if (rule_ptr == NULL)
                continue;
            if (strcmp(rule_ptr->from, new_name_ptr) == 0) {
                (void)strlcpy(rule_ptr->from, old_host_name,
                        sizeof(rule_ptr->from));
                reverted = 1;
            }
            if (strcmp(rule_ptr->to, new_name_ptr) == 0) {
                (void)strlcpy(rule_ptr->to, old_host_name,
                        sizeof(rule_ptr->to));
                reverted = 1;
            }
        }
        if (reverted == 1 &&
                vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR,
                    gettext("rolling back rename in rules failed."));
        }
    }

    if (blocklist_changed == 1) {
        blocklist_changes_restore(bl_changes, bl_count);
        if (vrmr_blocklist_save_list(vctx, &vctx->conf, blocklist) < 0) {
            vrmr_error(-1, VR_ERR,
                    gettext("rolling back rename in blocklist failed."));
        }
    }
    blocklist_changes_free(bl_changes, bl_count);

    (void)strlcpy(target_ptr->name, old_host_name, sizeof(target_ptr->name));
    (void)strlcpy(
            target_ptr->host_name, old_host_part, sizeof(target_ptr->host_name));
    if (type == VRMR_TYPE_HOST) {
        for (d_node = zones->list.top; d_node; d_node = d_node->next) {
            zone_ptr = d_node->data;
            if (zone_ptr == NULL || zone_ptr->type != VRMR_TYPE_GROUP)
                continue;
            for (grp_d_node = zone_ptr->GroupList.top; grp_d_node;
                    grp_d_node = grp_d_node->next) {
                if (grp_d_node->data == target_ptr) {
                    (void)vrmr_zones_group_save_members(vctx, zone_ptr);
                    break;
                }
            }
        }
    }

    if (vctx->zf->rename(vctx->zone_backend, new_name_ptr, old_host_name,
                type) != 0) {
        vrmr_error(-1, VR_ERR, gettext("rolling back rename failed."));
    }
    return (-1);
}

struct zones_hosts_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_rules *rules;
    struct vrmr_blocklist *blocklist;
    char *zonename;
    char *networkname;
    struct vrmr_regex *reg;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    bool reset_select;
    bool done;
    struct ui_topbar topbar;
    const char *key_choices[7];
    const char *cmd_choices[7];
};

static int zones_hosts_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_hosts_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "INS";
    ctx->key_choices[2] = "DEL";
    ctx->key_choices[3] = "r";
    ctx->key_choices[4] = "RET";
    ctx->key_choices[5] = "e";
    ctx->key_choices[6] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("new");
    ctx->cmd_choices[2] = gettext("del");
    ctx->cmd_choices[3] = gettext("rename");
    ctx->cmd_choices[4] = gettext("open");
    ctx->cmd_choices[5] = gettext("edit");
    ctx->cmd_choices[6] = gettext("back");
    ctx->topbar.title = gettext("Hosts");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 7;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_hosts_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_hosts_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, selected = 0, top = 0;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    if (ctx->built && !ctx->reset_select) {
        selected = zones_menu_current_index(zonessec_ctx.h_menu);
        top = top_row(zonessec_ctx.h_menu);
    } else {
        selected = 0;
        top = 0;
    }
    if (ctx->built)
        zones_section_menu_hosts_destroy();
    ctx->force_rebuild = false;
    ctx->reset_select = false;
    zones_section_menu_hosts_init(ctx->zones, ctx->zonename, ctx->networkname);
    zones_menu_select_index(zonessec_ctx.h_menu, zonessec_ctx.hostitems,
            zonessec_ctx.host_n, selected, top);
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_hosts_draw(struct ui_view *view, struct ui_app *app)
{
    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.h_top != NULL && !item_visible(zonessec_ctx.h_top))
        (void)show_panel(zonessec_ctx.h_panel_top[0]);
    else
        (void)hide_panel(zonessec_ctx.h_panel_top[0]);
    if (zonessec_ctx.h_bot != NULL && !item_visible(zonessec_ctx.h_bot))
        (void)show_panel(zonessec_ctx.h_panel_bot[0]);
    else
        (void)hide_panel(zonessec_ctx.h_panel_bot[0]);
    zones_draw_chrome(view, app);
}

static int zones_hosts_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_hosts_ctx *ctx = view->ctx;
    size_t size = 0;
    struct vrmr_zone *zone_ptr = NULL;
    char *vrmr_new_zone_ptr = NULL, *temp_ptr = NULL, *cur_zonename_ptr = NULL;
    ITEM *cur = NULL;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    switch (ch) {
        case 27:
        case KEY_LEFT:
        case KEY_F(10):
        case 'q':
        case 'Q':
            view->done = true;
            break;

        case 'r':
        case 'R':
            cur = current_item(zonessec_ctx.h_menu);
            if (cur) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->networkname) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                cur_zonename_ptr = malloc(size);
                vrmr_fatal_alloc("malloc", cur_zonename_ptr);

                (void)strlcpy(cur_zonename_ptr, (char *)item_name(cur), size);
                (void)strlcat(cur_zonename_ptr, ".", size);
                (void)strlcat(cur_zonename_ptr, ctx->networkname, size);
                (void)strlcat(cur_zonename_ptr, ".", size);
                (void)strlcat(cur_zonename_ptr, ctx->zonename, size);

                vrmr_new_zone_ptr = input_box(VRMR_MAX_HOST,
                        gettext("Rename Host"),
                        gettext("Enter the new name of the host"));
                if (vrmr_new_zone_ptr != NULL) {
                    if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL,
                                NULL, NULL, ctx->reg->host_part,
                                VRMR_VERBOSE) == -1) {
                        vrmr_warning(VR_WARN,
                                gettext("invalid hostname '%s'."),
                                vrmr_new_zone_ptr);
                    } else {
                        size = StrMemLen(vrmr_new_zone_ptr) + 1 +
                               StrMemLen(ctx->networkname) + 1 +
                               StrMemLen(ctx->zonename) + 1;
                        temp_ptr = malloc(size);
                        vrmr_fatal_alloc("malloc", temp_ptr);
                        (void)strlcpy(temp_ptr, vrmr_new_zone_ptr, size);
                        (void)strlcat(temp_ptr, ".", size);
                        (void)strlcat(temp_ptr, ctx->networkname, size);
                        (void)strlcat(temp_ptr, ".", size);
                        (void)strlcat(temp_ptr, ctx->zonename, size);

                        if (vrmr_validate_zonename(temp_ptr, 1, NULL, NULL,
                                    NULL, ctx->reg->zonename,
                                    VRMR_VERBOSE) == -1) {
                            vrmr_warning(VR_WARN,
                                    gettext("invalid hostname '%s'."),
                                    temp_ptr);
                        } else if (zones_rename_host_group(ctx->vctx,
                                           ctx->zones, ctx->rules,
                                           ctx->blocklist, cur_zonename_ptr,
                                           temp_ptr, VRMR_TYPE_HOST,
                                           ctx->reg) == 0) {
                            ctx->force_rebuild = true;
                            ctx->reset_select = true;
                            ui_app_request_layout(app);
                        }
                        free(temp_ptr);
                    }
                    free(vrmr_new_zone_ptr);
                }
                free(cur_zonename_ptr);
            }
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            vrmr_new_zone_ptr = input_box(VRMR_MAX_HOST,
                    gettext("New Host"),
                    gettext("Enter the name of the new host"));
            if (vrmr_new_zone_ptr != NULL) {
                if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL, NULL,
                            NULL, ctx->reg->host_part, VRMR_VERBOSE) == -1) {
                    vrmr_warning(VR_WARN,
                            gettext("invalid hostname '%s'."),
                            vrmr_new_zone_ptr);
                } else {
                    size = StrMemLen(vrmr_new_zone_ptr) + 1 +
                           StrMemLen(ctx->networkname) + 1 +
                           StrMemLen(ctx->zonename) + 1;
                    temp_ptr = malloc(size);
                    vrmr_fatal_alloc("malloc", temp_ptr);
                    (void)strlcpy(temp_ptr, vrmr_new_zone_ptr, size);
                    (void)strlcat(temp_ptr, ".", size);
                    (void)strlcat(temp_ptr, ctx->networkname, size);
                    (void)strlcat(temp_ptr, ".", size);
                    (void)strlcat(temp_ptr, ctx->zonename, size);

                    if (vrmr_validate_zonename(temp_ptr, 1, NULL, NULL, NULL,
                                ctx->reg->zonename, VRMR_VERBOSE) == -1) {
                        vrmr_warning(VR_WARN,
                                gettext("invalid hostname '%s'."), temp_ptr);
                    } else if (vrmr_new_zone(ctx->vctx, ctx->zones, temp_ptr,
                                       VRMR_TYPE_HOST) >= 0) {
                        vrmr_audit("%s '%s' %s.", STR_HOST, temp_ptr,
                                STR_HAS_BEEN_CREATED);
                        (void)edit_zone_host(
                                ctx->vctx, ctx->zones, temp_ptr, ctx->reg);
                        ctx->force_rebuild = true;
                        ctx->reset_select = true;
                        ui_app_request_layout(app);
                    }
                    free(temp_ptr);
                }
                free(vrmr_new_zone_ptr);
            }
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            cur = current_item(zonessec_ctx.h_menu);
            if (cur && (confirm(gettext("Delete"), gettext("This host?"),
                              vccnf.color_win_note,
                              vccnf.color_win_note_rev | A_BOLD, 0) == 1)) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->networkname) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                temp_ptr = malloc(size);
                vrmr_fatal_if_null(temp_ptr);
                (void)strlcpy(temp_ptr, (char *)item_name(cur), size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->networkname, size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->zonename, size);

                zone_ptr = vrmr_search_zonedata(ctx->zones, temp_ptr);
                vrmr_fatal_if_null(zone_ptr);
                if (zone_ptr->refcnt_group > 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("host '%s' is still a member of %u "
                                    "group(s)."),
                            zone_ptr->name, zone_ptr->refcnt_group);
                } else if (zone_ptr->refcnt_blocklist > 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("host '%s' is still in the "
                                    "blocklist (%u times)."),
                            zone_ptr->name, zone_ptr->refcnt_blocklist);
                } else if (vrmr_delete_zone(ctx->vctx, ctx->zones, temp_ptr,
                                   zone_ptr->type) < 0) {
                    vrmr_error(0, VR_ERR, gettext("deleting zone failed."));
                } else {
                    vrmr_audit("%s '%s' %s.", STR_HOST, temp_ptr,
                            STR_HAS_BEEN_DELETED);
                    ctx->force_rebuild = true;
                    ctx->reset_select = true;
                    ui_app_request_layout(app);
                }
                free(temp_ptr);
            }
            break;

        case KEY_DOWN:
            menu_driver(zonessec_ctx.h_menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(zonessec_ctx.h_menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(zonessec_ctx.h_menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.h_menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(zonessec_ctx.h_menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.h_menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(zonessec_ctx.h_menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(zonessec_ctx.h_menu, REQ_LAST_ITEM);
            break;

        case 32:
        case KEY_RIGHT:
        case 10:
        case 'e':
        case 'E':
            cur = current_item(zonessec_ctx.h_menu);
            if (cur) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->networkname) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                temp_ptr = malloc(size);
                vrmr_fatal_if_null(temp_ptr);
                (void)strlcpy(temp_ptr, (char *)item_name(cur), size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->networkname, size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->zonename, size);

                zone_ptr = vrmr_search_zonedata(ctx->zones, temp_ptr);
                vrmr_fatal_if_null(zone_ptr);
                vrmr_fatal_if(zone_ptr->type != VRMR_TYPE_HOST);

                (void)edit_zone_host(
                        ctx->vctx, ctx->zones, zone_ptr->name, ctx->reg);
                free(temp_ptr);
                ctx->force_rebuild = true;
                ctx->reset_select = true;
                ui_app_request_layout(app);
            }
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:ZONES:HOSTS]:");
            break;
    }
    return 0;
}

static void zones_hosts_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.h_menu != NULL)
        pos_menu_cursor(zonessec_ctx.h_menu);
}

static WINDOW *zones_hosts_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.h_win;
}

static void zones_hosts_destroy(struct ui_view *view)
{
    (void)view;
    zones_section_menu_hosts_destroy();
}

static const struct ui_topbar *zones_hosts_topbar(struct ui_view *view)
{
    struct zones_hosts_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_hosts_ops = {
    .name = "zones-hosts",
    .enter = zones_hosts_enter,
    .layout = zones_hosts_layout,
    .draw = zones_hosts_draw,
    .key = zones_hosts_key,
    .topbar = zones_hosts_topbar,
    .cursor = zones_hosts_cursor,
    .focus_win = zones_hosts_focus,
    .destroy = zones_hosts_destroy,
};

static int zones_section_menu_hosts(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, struct vrmr_rules *rules,
        struct vrmr_blocklist *blocklist, char *zonename, char *networkname,
        struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct zones_hosts_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(zonename);
    vrmr_fatal_if_null(networkname);
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(blocklist);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.rules = rules;
    ctx.blocklist = blocklist;
    ctx.zonename = zonename;
    ctx.networkname = networkname;
    ctx.reg = reg;

    view = ui_view_new(&zones_hosts_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    zones_section_menu_hosts_destroy();
    zones_set_status(app, gettext("Ready."));
    return 0;
}

static void edit_zone_group_members_init(
        struct vrmr_zones *zones, struct vrmr_zone *group_ptr)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_zone *member_ptr = NULL;
    int i = 0;
    int height = 30,
        width = 54, /* max width of host_name (32) + box (2) + 4 + 16 */
            startx = 0, starty = 0, max_height = 0;

    /* safety */
    vrmr_fatal_if_null(group_ptr);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if(group_ptr->type != VRMR_TYPE_GROUP);

    zonessec_ctx.edit_group.n_items = group_ptr->GroupList.len;

    zonessec_ctx.edit_group.items = (ITEM **)calloc(
            zonessec_ctx.edit_group.n_items + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", zonessec_ctx.edit_group.items);

    max_height = getmaxy(stdscr);
    height = (int)(zonessec_ctx.edit_group.n_items +
                   7); /* 7 because: 3 above the list, 4 below */
    if (height >= max_height - 6) {
        height = max_height - 6;
    }
    /* place on the same y as zones list */
    VrWinGetOffset(
            -1, -1, height, width, 4, zonessec_ctx.h_xre + 1, &starty, &startx);

    /* load the items */
    for (i = 0, d_node = group_ptr->GroupList.top; d_node;
            d_node = d_node->next, i++) {
        vrmr_fatal_if_null(d_node->data);
        member_ptr = d_node->data;

        /* load all interfaces into memory */
        zonessec_ctx.edit_group.items[i] =
                new_item(member_ptr->host_name, member_ptr->ipv4.ipaddress);
        vrmr_fatal_if_null(zonessec_ctx.edit_group.items[i]);
    }
    zonessec_ctx.edit_group.items[zonessec_ctx.edit_group.n_items] =
            (ITEM *)NULL;

    if (zonessec_ctx.edit_group.n_items > 0) {
        zonessec_ctx.edit_group.top = zonessec_ctx.edit_group.items[0];
        zonessec_ctx.edit_group.bot =
                zonessec_ctx.edit_group
                        .items[zonessec_ctx.edit_group.n_items - 1];
    } else {
        zonessec_ctx.edit_group.top = NULL;
        zonessec_ctx.edit_group.bot = NULL;
    }

    /* create win and panel */
    zonessec_ctx.edit_group.win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(zonessec_ctx.edit_group.win);
    zonessec_ctx.edit_group.panel[0] = new_panel(zonessec_ctx.edit_group.win);
    vrmr_fatal_if_null(zonessec_ctx.edit_group.panel[0]);
    wbkgd(zonessec_ctx.edit_group.win, vccnf.color_win);
    keypad(zonessec_ctx.edit_group.win, TRUE);

    zonessec_ctx.edit_group.menu =
            new_menu((ITEM **)zonessec_ctx.edit_group.items);
    vrmr_fatal_if_null(zonessec_ctx.edit_group.menu);
    set_menu_win(zonessec_ctx.edit_group.menu, zonessec_ctx.edit_group.win);
    zonessec_ctx.edit_group.sub =
            derwin(zonessec_ctx.edit_group.win, height - 6, width - 2, 3, 1);
    vrmr_fatal_if_null(zonessec_ctx.edit_group.sub);
    set_menu_sub(zonessec_ctx.edit_group.menu, zonessec_ctx.edit_group.sub);
    set_menu_format(zonessec_ctx.edit_group.menu, height - 7, 1);

    /* markup */
    box(zonessec_ctx.edit_group.win, 0, 0);
    print_in_middle(zonessec_ctx.edit_group.win, 1, 0, width,
            gettext("Members"), vccnf.color_win);
    mvwaddch(zonessec_ctx.edit_group.win, 2, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.edit_group.win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.edit_group.win, 2, width - 1, ACS_RTEE);

    set_menu_back(zonessec_ctx.edit_group.menu, vccnf.color_win);
    set_menu_fore(zonessec_ctx.edit_group.menu, vccnf.color_win_rev);

    post_menu(zonessec_ctx.edit_group.menu);

    mvwaddch(zonessec_ctx.edit_group.win, height - 4, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.edit_group.win, height - 4, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.edit_group.win, height - 4, width - 1, ACS_RTEE);

    mvwprintw(zonessec_ctx.edit_group.win, height - 3, 2, "<INS> %s", STR_NEW);
    mvwprintw(
            zonessec_ctx.edit_group.win, height - 2, 2, "<DEL> %s", STR_REMOVE);

    /* create the top and bottom fields */
    zonessec_ctx.edit_group.win_top = newwin(1, 6, starty + 2, width - 8);
    vrmr_fatal_if_null(zonessec_ctx.edit_group.win_top);
    wbkgd(zonessec_ctx.edit_group.win_top, vccnf.color_win);
    zonessec_ctx.edit_group.panel_top[0] =
            new_panel(zonessec_ctx.edit_group.win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.edit_group.win_top, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.edit_group.panel_top[0]);

    zonessec_ctx.edit_group.win_bot =
            newwin(1, 6, starty + height - 4, width - 8);
    vrmr_fatal_if_null(zonessec_ctx.edit_group.win_bot);
    wbkgd(zonessec_ctx.edit_group.win_bot, vccnf.color_win);
    zonessec_ctx.edit_group.panel_bot[0] =
            new_panel(zonessec_ctx.edit_group.win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.edit_group.win_bot, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.edit_group.panel_bot[0]);
}

static void edit_zone_group_members_destroy(void)
{
    size_t i = 0;

    if (zonessec_ctx.edit_group.menu != NULL) {
        (void)unpost_menu(zonessec_ctx.edit_group.menu);
        (void)free_menu(zonessec_ctx.edit_group.menu);
        zonessec_ctx.edit_group.menu = NULL;
    }
    if (zonessec_ctx.edit_group.sub != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_group.sub);
        zonessec_ctx.edit_group.sub = NULL;
    }
    if (zonessec_ctx.edit_group.items != NULL) {
        for (i = 0; i < zonessec_ctx.edit_group.n_items; i++) {
            if (zonessec_ctx.edit_group.items[i] != NULL)
                (void)free_item(zonessec_ctx.edit_group.items[i]);
        }
        free(zonessec_ctx.edit_group.items);
        zonessec_ctx.edit_group.items = NULL;
    }
    zonessec_ctx.edit_group.n_items = 0;
    zonessec_ctx.edit_group.top = NULL;
    zonessec_ctx.edit_group.bot = NULL;
    if (zonessec_ctx.edit_group.panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_group.panel[0]);
        zonessec_ctx.edit_group.panel[0] = NULL;
    }
    if (zonessec_ctx.edit_group.panel_top[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_group.panel_top[0]);
        zonessec_ctx.edit_group.panel_top[0] = NULL;
    }
    if (zonessec_ctx.edit_group.panel_bot[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_group.panel_bot[0]);
        zonessec_ctx.edit_group.panel_bot[0] = NULL;
    }
    if (zonessec_ctx.edit_group.win != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_group.win);
        zonessec_ctx.edit_group.win = NULL;
    }
    if (zonessec_ctx.edit_group.win_top != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_group.win_top);
        zonessec_ctx.edit_group.win_top = NULL;
    }
    if (zonessec_ctx.edit_group.win_bot != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_group.win_bot);
        zonessec_ctx.edit_group.win_bot = NULL;
    }
}

/*  edit_zone_group_members_delmem

    Deletes the member 'member_name' from the GroupList of
    the group 'group_ptr'.
*/
static void edit_zone_group_members_delmem(
        struct vrmr_ctx *vctx, struct vrmr_zone *group_ptr, char *member_name)
{
    int result = 0;
    char logname[VRMR_MAX_HOST_NET_ZONE] = "";

    snprintf(logname, sizeof(logname), "%s.%s.%s", member_name,
            group_ptr->network_name, group_ptr->zone_name);

    result = vrmr_zones_group_rem_member(vctx, group_ptr, member_name);
    if (result == 0) {
        vrmr_audit("%s '%s' %s: %s: '%s'.", STR_GROUP, group_ptr->name,
                STR_HAS_BEEN_CHANGED, logname, STR_A_MEMBER_HAS_BEEN_REMOVED);
    }
}

/*  edit_zone_group_members_newmem

    Displays a menu with hosts to chose from to add to the
    group 'group_ptr'.
*/
static void edit_zone_group_members_newmem(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, struct vrmr_zone *group_ptr)
{
    struct vrmr_list_node *d_node = NULL;
    const char **choices;
    char *choice_ptr = NULL, search_name[VRMR_MAX_HOST_NET_ZONE] = "";
    size_t n_choices = 0;
    struct vrmr_zone *zonelist_ptr = NULL;
    int result = 0;

    /* safety */
    vrmr_fatal_if_null(group_ptr);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if(group_ptr->type != VRMR_TYPE_GROUP);

    /* first count the number of hosts in this network */
    for (n_choices = 0, d_node = zones->list.top; d_node;
            d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        zonelist_ptr = d_node->data;

        if (zonelist_ptr->type == VRMR_TYPE_HOST) {
            /* check if the host belongs to our zone */
            if (strcmp(group_ptr->zone_name, zonelist_ptr->zone_name) == 0) {
                /* check if the host belongs to our network */
                if (strcmp(group_ptr->network_name,
                            zonelist_ptr->network_name) == 0) {
                    n_choices++;
                }
            }
        }
    }

    if (n_choices == 0) {
        vrmr_warning(VR_WARN,
                gettext("please add some hosts to the network first."));
        return;
    }

    /* alloc the mem */
    choices = calloc(n_choices + 1, VRMR_MAX_HOST);
    vrmr_fatal_alloc("calloc", choices);

    /* now init the new mem */
    size_t i = 0;
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_HOST &&
                strcmp(group_ptr->zone_name, zone_ptr->zone_name) == 0 &&
                strcmp(group_ptr->network_name, zone_ptr->network_name) == 0) {
            vrmr_fatal_if(i > n_choices);
            choices[i] = zone_ptr->host_name;
            i++;
        }
    }

    /* let the user select one. If he/she doesn't select one, fine, bail out. */
    if (!(choice_ptr = selectbox(gettext("New member"),
                  gettext("Select a host"), n_choices, choices, 1, NULL))) {
        /* no choice was made, so quit quietly. */
        free(choices);
        return;
    }

    /* clean up */
    free(choices);

    /* assemble the full zonename... */
    snprintf(search_name, sizeof(search_name), "%s.%s.%s", choice_ptr,
            group_ptr->network_name, group_ptr->zone_name);

    /* and free the hostname */
    free(choice_ptr);

    /* add the member */
    result = vrmr_zones_group_add_member(vctx, zones, group_ptr, search_name);
    if (result == 0) {
        vrmr_audit("%s '%s' %s: %s: %s.", STR_GROUP, group_ptr->name,
                STR_HAS_BEEN_CHANGED, STR_A_MEMBER_HAS_BEEN_ADDED, search_name);
    }
}

/*  edit_group_members

    Displays the grouplist and allows the user to add
    and remove members.

    Returncodes:
         0: ok
        -1: error
*/
struct zones_group_members_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_zone *zone_ptr;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    bool reset_select;
    struct ui_topbar topbar;
};

static int zones_group_members_enter(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_group_members_layout(struct ui_view *view,
        struct ui_app *app, struct ui_rect area)
{
    struct zones_group_members_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, selected = 0, top = 0;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    if (ctx->built && !ctx->reset_select) {
        selected = zones_menu_current_index(zonessec_ctx.edit_group.menu);
        top = top_row(zonessec_ctx.edit_group.menu);
    } else {
        selected = 0;
        top = 0;
    }
    if (ctx->built)
        edit_zone_group_members_destroy();
    ctx->force_rebuild = false;
    ctx->reset_select = false;
    edit_zone_group_members_init(ctx->zones, ctx->zone_ptr);
    zones_menu_select_index(zonessec_ctx.edit_group.menu,
            zonessec_ctx.edit_group.items, zonessec_ctx.edit_group.n_items,
            selected, top);
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_group_members_draw(struct ui_view *view, struct ui_app *app)
{
    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.edit_group.top != NULL &&
            !item_visible(zonessec_ctx.edit_group.top))
        (void)show_panel(zonessec_ctx.edit_group.panel_top[0]);
    else
        (void)hide_panel(zonessec_ctx.edit_group.panel_top[0]);
    if (zonessec_ctx.edit_group.bot != NULL &&
            !item_visible(zonessec_ctx.edit_group.bot))
        (void)show_panel(zonessec_ctx.edit_group.panel_bot[0]);
    else
        (void)hide_panel(zonessec_ctx.edit_group.panel_bot[0]);
    zones_draw_chrome(view, app);
}

static int zones_group_members_key(
        struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_group_members_ctx *ctx = view->ctx;
    ITEM *cur = NULL;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    switch (ch) {
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->done = true;
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            edit_zone_group_members_newmem(ctx->vctx, ctx->zones, ctx->zone_ptr);
            ctx->force_rebuild = true;
            ctx->reset_select = true;
            ui_app_request_layout(app);
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            cur = current_item(zonessec_ctx.edit_group.menu);
            if (cur) {
                char *n = (char *)item_name(cur);
                edit_zone_group_members_delmem(ctx->vctx, ctx->zone_ptr, n);
                ctx->force_rebuild = true;
                ctx->reset_select = true;
                ui_app_request_layout(app);
            }
            break;

        case KEY_DOWN:
            menu_driver(zonessec_ctx.edit_group.menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(zonessec_ctx.edit_group.menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(zonessec_ctx.edit_group.menu, REQ_SCR_DPAGE) !=
                    E_OK) {
                while (menu_driver(zonessec_ctx.edit_group.menu,
                               REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(zonessec_ctx.edit_group.menu, REQ_SCR_UPAGE) !=
                    E_OK) {
                while (menu_driver(zonessec_ctx.edit_group.menu,
                               REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(zonessec_ctx.edit_group.menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(zonessec_ctx.edit_group.menu, REQ_LAST_ITEM);
            break;
    }
    return 0;
}

static void zones_group_members_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.edit_group.menu != NULL)
        pos_menu_cursor(zonessec_ctx.edit_group.menu);
}

static WINDOW *zones_group_members_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.edit_group.win;
}

static void zones_group_members_destroy(struct ui_view *view)
{
    (void)view;
    edit_zone_group_members_destroy();
}

static const struct ui_view_ops zones_group_members_ops = {
    .name = "zones-group-members",
    .enter = zones_group_members_enter,
    .layout = zones_group_members_layout,
    .draw = zones_group_members_draw,
    .key = zones_group_members_key,
    .cursor = zones_group_members_cursor,
    .focus_win = zones_group_members_focus,
    .destroy = zones_group_members_destroy,
};

/*  edit_group_members

    Displays the grouplist and allows the user to add
    and remove members.

    Returncodes:
         0: ok
        -1: error
*/
static void edit_zone_group_members(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, struct vrmr_zone *zone_ptr)
{
    struct ui_app *app = ui_app_current();
    struct zones_group_members_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(zone_ptr);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.zone_ptr = zone_ptr;

    view = ui_view_new(&zones_group_members_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    edit_zone_group_members_destroy();
    zones_set_status(app, gettext("Ready."));
}

struct {
    FIELD *activefld, *activelabelfld,

            *commentfld, *commentlabelfld,

            *warningfld; /* field for warnings */

} GroupSec;

static void edit_zone_group_init(
        struct vrmr_ctx *vctx, const char *name, struct vrmr_zone *zone_ptr)
{
    int rows, cols, max_height = 0, height = 0, width = 0, startx = 0,
                    starty = 0, comment_y = 0, comment_x = 0;
    size_t i, field_num = 0;

    /* safety */
    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(zone_ptr);

    max_height = getmaxy(stdscr);
    height = 17;
    if (height > max_height - 8)
        height = max_height - 8;
    width = 54;
    VrWinGetOffset(-1, -1, height, width, zonessec_ctx.h_yle + 1,
            zonessec_ctx.n_xre + 1, &starty, &startx);

    memset(&GroupSec, 0, sizeof(GroupSec));
    zonessec_ctx.edit_zone.n_fields = 5;

    zonessec_ctx.edit_zone.fields = (FIELD **)calloc(
            zonessec_ctx.edit_zone.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", zonessec_ctx.edit_zone.fields);

    /* preload the active field */
    GroupSec.activelabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                       new_field_wrap(1, 16, 2, 0, 0, 0));
    set_field_buffer_wrap(GroupSec.activelabelfld, 0, gettext("Active"));
    field_opts_off(GroupSec.activelabelfld, O_AUTOSKIP | O_ACTIVE);

    GroupSec.activefld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                  new_field_wrap(1, 3, 3, 1, 0, 0));
    set_field_buffer_wrap(
            GroupSec.activefld, 0, zone_ptr->active ? STR_YES : STR_NO);

    /* comment label */
    GroupSec.commentlabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                        new_field_wrap(1, 16, 5, 0, 0, 0));
    set_field_buffer_wrap(GroupSec.commentlabelfld, 0, gettext("Comment"));
    field_opts_off(GroupSec.commentlabelfld, O_AUTOSKIP | O_ACTIVE);

    /* comment field size */
    comment_y = 5;
    comment_x = 48;
    /* create the comment field */
    GroupSec.commentfld =
            (zonessec_ctx.edit_zone.fields[field_num++] =
                            new_field_wrap(comment_y, comment_x, 6, 1, 0, 0));

    /* load the comment from the backend */
    if (vctx->zf->ask(vctx->zone_backend, zone_ptr->name, "COMMENT",
                zonessec_ctx.comment, sizeof(zonessec_ctx.comment),
                VRMR_TYPE_GROUP, 0) < 0)
        vrmr_error(-1, VR_ERR, gettext("error while loading the comment."));

    set_field_buffer_wrap(GroupSec.commentfld, 0, zonessec_ctx.comment);

    /* comment label */
    GroupSec.warningfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                   new_field_wrap(1, 48, 11, 1, 0, 0));
    field_opts_off(GroupSec.warningfld, O_AUTOSKIP | O_ACTIVE | O_VISIBLE);
    set_field_just(GroupSec.warningfld, JUSTIFY_CENTER);

    vrmr_fatal_if(field_num != zonessec_ctx.edit_zone.n_fields);

    /* terminate */
    zonessec_ctx.edit_zone.fields[zonessec_ctx.edit_zone.n_fields] = NULL;

    zonessec_ctx.edit_zone.win = create_newwin(height, width, starty, startx,
            gettext("Edit Zone: Group"), vccnf.color_win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.panel[0] = new_panel(zonessec_ctx.edit_zone.win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.panel[0]);

    /* set field options */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        set_field_back(zonessec_ctx.edit_zone.fields[i], vccnf.color_win_rev);
        field_opts_off(zonessec_ctx.edit_zone.fields[i], O_AUTOSKIP);
        set_field_status(zonessec_ctx.edit_zone.fields[i], FALSE);
    }
    set_field_back(GroupSec.activelabelfld, vccnf.color_win);
    set_field_back(GroupSec.commentlabelfld, vccnf.color_win);

    set_field_back(GroupSec.warningfld, vccnf.color_win);
    set_field_fore(GroupSec.warningfld, vccnf.color_win_warn | A_BOLD);

    /* Create the form and post it */
    zonessec_ctx.edit_zone.form = new_form(zonessec_ctx.edit_zone.fields);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.form);
    /* Calculate the area required for the form */
    scale_form(zonessec_ctx.edit_zone.form, &rows, &cols);
    keypad(zonessec_ctx.edit_zone.win, TRUE);

    /* Set main window and sub window */
    set_form_win(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.sub =
            derwin(zonessec_ctx.edit_zone.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.sub);
    set_form_sub(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.sub);
    post_form(zonessec_ctx.edit_zone.form);

    /* draw labels */
    mvwprintw(zonessec_ctx.edit_zone.win, 1, 2, "%s: %s", gettext("Name"),
            zone_ptr->name);
    mvwprintw(zonessec_ctx.edit_zone.win, 13, 2,
            gettext("Press <F6> to manage the members of this group."));
}

static int edit_zone_group_save(
        struct vrmr_ctx *vctx, struct vrmr_zone *group_ptr)
{
    int retval = 0, active = 0;
    char comment[512] = "";
    size_t i = 0;
    struct vrmr_zone tmp = *group_ptr;

    /* safety */
    vrmr_fatal_if_null(group_ptr);

    config_audit_clear();

    /* check for changed fields */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        if (field_status(zonessec_ctx.edit_zone.fields[i]) == FALSE)
            continue;

        /* active field */
        if (zonessec_ctx.edit_zone.fields[i] == GroupSec.activefld) {
            tmp.status = VRMR_ST_CHANGED;

            active = tmp.active;

            if (strncasecmp(field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                        STR_YES, StrLen(STR_YES)) == 0) {
                tmp.active = 1;
            } else if (strncasecmp(field_buffer(
                                           zonessec_ctx.edit_zone.fields[i], 0),
                               STR_NO, StrLen(STR_NO)) == 0) {
                tmp.active = 0;
            } else {
                tmp.active = -1;
            }

            if (vctx->zf->tell(vctx->zone_backend, tmp.name, "ACTIVE",
                        tmp.active ? "Yes" : "No", 1,
                        VRMR_TYPE_GROUP) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                retval = -1;
            }

            /* for the log */
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_GROUP,
                    tmp.name, STR_HAS_BEEN_CHANGED, STR_ACTIVE,
                    STR_IS_NOW_SET_TO, tmp.active ? STR_YES : STR_NO,
                    STR_WAS, active ? STR_YES : STR_NO);
        } else if (zonessec_ctx.edit_zone.fields[i] == GroupSec.commentfld) {
            (void)field_buffer_trimmed(
                    zonessec_ctx.edit_zone.fields[i], comment, sizeof(comment));
            if (vctx->zf->tell(vctx->zone_backend, tmp.name, "COMMENT",
                        comment, 1, VRMR_TYPE_GROUP) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                retval = -1;
            }

            /* example: "group 'it-dept.local.lan' has been changed: the comment
             * was changed." */
            config_audit_queue("%s '%s' %s: %s.", STR_GROUP, tmp.name,
                    STR_HAS_BEEN_CHANGED, STR_COMMENT_CHANGED);
        } else if (zonessec_ctx.edit_zone.fields[i] == GroupSec.warningfld) {
            /* do nothing */
        } else {
            vrmr_fatal("unknown field");
        }
    }

    if (retval == 0) {
        *group_ptr = tmp;
        config_audit_commit();
    } else {
        config_audit_clear();
    }
    return (retval);
}

static void edit_zone_group_destroy(void)
{
    size_t i = 0;

    /* Un post form and free the memory */
    if (zonessec_ctx.edit_zone.form != NULL) {
        unpost_form(zonessec_ctx.edit_zone.form);
        free_form(zonessec_ctx.edit_zone.form);
        zonessec_ctx.edit_zone.form = NULL;
    }
    if (zonessec_ctx.edit_zone.fields != NULL) {
        for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
            if (zonessec_ctx.edit_zone.fields[i] != NULL)
                free_field(zonessec_ctx.edit_zone.fields[i]);
        }
        free(zonessec_ctx.edit_zone.fields);
        zonessec_ctx.edit_zone.fields = NULL;
    }
    zonessec_ctx.edit_zone.n_fields = 0;
    if (zonessec_ctx.edit_zone.panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_zone.panel[0]);
        zonessec_ctx.edit_zone.panel[0] = NULL;
    }
    if (zonessec_ctx.edit_zone.sub != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.sub);
        zonessec_ctx.edit_zone.sub = NULL;
    }
    if (zonessec_ctx.edit_zone.win != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.win);
        zonessec_ctx.edit_zone.win = NULL;
    }

    /* clear comment string */
    zonessec_ctx.comment[0] = '\0';
}

static void zones_edit_group_update_warning(struct vrmr_zone *zone_ptr)
{
    if (GroupSec.warningfld == NULL || GroupSec.activefld == NULL)
        return;
    if (zone_ptr->GroupList.len == 0) {
        set_field_buffer_wrap(
                GroupSec.warningfld, 0, gettext("Warning: no members!"));
        field_opts_on(GroupSec.warningfld, O_VISIBLE);
        set_field_status(GroupSec.warningfld, FALSE);
    } else if (strncasecmp(field_buffer(GroupSec.activefld, 0), STR_YES,
                       StrLen(STR_YES)) == 0 &&
               vrmr_zones_active(zone_ptr) == 0) {
        set_field_buffer_wrap(GroupSec.warningfld, 0,
                gettext("Note: parent zone/network is inactive."));
        field_opts_on(GroupSec.warningfld, O_VISIBLE);
        set_field_status(GroupSec.warningfld, FALSE);
    } else {
        field_opts_off(GroupSec.warningfld, O_VISIBLE);
    }
}

static void zones_edit_group_draw_count(struct vrmr_zone *zone_ptr)
{
    if (zonessec_ctx.edit_zone.win != NULL)
        mvwprintw(zonessec_ctx.edit_zone.win, 4, 37, "%s: %4d",
                gettext("Members"), zone_ptr->GroupList.len);
}

struct zones_edit_group_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_zone *zone_ptr;
    char *name;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    int retval;
    FIELD *cur;
    FIELD *prev;
    struct ui_topbar topbar;
    const char *key_choices[3];
    const char *cmd_choices[3];
};

static int zones_edit_group_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_group_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F6";
    ctx->key_choices[2] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("members");
    ctx->cmd_choices[2] = gettext("back");
    ctx->topbar.title = gettext("Edit Group");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 3;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_edit_group_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_edit_group_ctx *ctx = view->ctx;
    int rows = 0, cols = 0;
    struct zones_form_snapshot snap;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    memset(&snap, 0, sizeof(snap));
    snap.cur = -1;
    if (ctx->built) {
        zones_form_snapshot_capture(&snap);
        edit_zone_group_destroy();
    }
    ctx->force_rebuild = false;

    edit_zone_group_init(ctx->vctx, ctx->name, ctx->zone_ptr);
    if (snap.n > 0) {
        zones_form_snapshot_restore(&snap);
        zones_form_snapshot_free(&snap);
    }
    zones_edit_group_update_warning(ctx->zone_ptr);
    zones_edit_group_draw_count(ctx->zone_ptr);
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);
    ctx->prev = NULL;
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_edit_group_draw(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_group_ctx *ctx = view->ctx;

    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.edit_zone.form != NULL) {
        draw_field_active_mark(ctx->cur, ctx->prev,
                zonessec_ctx.edit_zone.win, zonessec_ctx.edit_zone.form,
                vccnf.color_win_mark | A_BOLD);
    }
    zones_draw_chrome(view, app);
}

static int zones_edit_group_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_edit_group_ctx *ctx = view->ctx;
    FIELD *cur = ctx->cur;
    int not_defined = 0;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    vrmr_fatal_if_null(cur);
    if (cur == GroupSec.commentfld) {
        not_defined = !(nav_field_comment(zonessec_ctx.edit_zone.form, ch));
    } else if (cur == GroupSec.activefld) {
        not_defined = !(nav_field_yesno(zonessec_ctx.edit_zone.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined == 1) {
        switch (ch) {
            case KEY_F(6):
            case 'e':
            case 'E':
                edit_zone_group_members(
                        ctx->vctx, ctx->zones, ctx->zone_ptr);
                break;

            case 27:
            case 'q':
            case 'Q':
            case KEY_F(10):
                if (edit_zone_group_save(ctx->vctx, ctx->zone_ptr) < 0)
                    ctx->retval = -1;
                view->done = true;
                break;

            case KEY_DOWN:
            case 9:
            case 10:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_NEXT_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;

            case KEY_UP:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_PREV_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:ZONES:GROUP:EDIT]:");
                break;
        }
    }

    ctx->prev = ctx->cur;
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);
    zones_edit_group_update_warning(ctx->zone_ptr);
    zones_edit_group_draw_count(ctx->zone_ptr);
    return 0;
}

static void zones_edit_group_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.edit_zone.form != NULL)
        pos_form_cursor(zonessec_ctx.edit_zone.form);
}

static WINDOW *zones_edit_group_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.edit_zone.win;
}

static void zones_edit_group_destroy_view(struct ui_view *view)
{
    (void)view;
    edit_zone_group_destroy();
}

static const struct ui_topbar *zones_edit_group_topbar(struct ui_view *view)
{
    struct zones_edit_group_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_edit_group_ops = {
    .name = "zones-edit-group",
    .enter = zones_edit_group_enter,
    .layout = zones_edit_group_layout,
    .draw = zones_edit_group_draw,
    .key = zones_edit_group_key,
    .topbar = zones_edit_group_topbar,
    .cursor = zones_edit_group_cursor,
    .focus_win = zones_edit_group_focus,
    .destroy = zones_edit_group_destroy_view,
};

/*  edit_zone_group

    Edit a group :-)

    Returncodes:
        0: ok
        -1: error
*/
static int edit_zone_group(
        struct vrmr_ctx *vctx, struct vrmr_zones *zones, char *name)
{
    struct ui_app *app = ui_app_current();
    struct zones_edit_group_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.name = name;
    ctx.zone_ptr = vrmr_search_zonedata(zones, name);
    vrmr_fatal_if_null(ctx.zone_ptr);

    view = ui_view_new(&zones_edit_group_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    edit_zone_group_destroy();
    zones_set_status(app, gettext("Ready."));
    return ctx.retval;
}

static void zones_section_menu_groups_init(
        const struct vrmr_zones *zones, char *zonename, char *networkname)
{
    size_t i = 0;
    int height, width, starty, startx, maxy;
    struct vrmr_list_node *d_node = NULL;
    char temp[32], *desc_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(zonename);
    vrmr_fatal_if_null(networkname);

    /* get screensize */
    maxy = getmaxy(stdscr);

    /* count how many zones there are */
    zonessec_ctx.host_n = 0;

    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_GROUP &&
                strcmp(zone_ptr->zone_name, zonename) == 0 &&
                strcmp(zone_ptr->network_name, networkname) == 0) {
            zonessec_ctx.host_n++;
        }
    }

    vrmr_list_setup(&zonessec_ctx.group_desc_list, free);

    zonessec_ctx.hostitems =
            (ITEM **)calloc(zonessec_ctx.host_n + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", zonessec_ctx.hostitems);

    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_GROUP &&
                strcmp(zone_ptr->zone_name, zonename) == 0 &&
                strcmp(zone_ptr->network_name, networkname) == 0) {
            snprintf(temp, sizeof(temp), "%6u %s", zone_ptr->GroupList.len,
                    gettext("members"));

            desc_ptr = strdup(temp);
            vrmr_fatal_alloc("strdup", desc_ptr);

            vrmr_fatal_if(vrmr_list_append(&zonessec_ctx.group_desc_list,
                                  desc_ptr) == NULL);

            vrmr_fatal_if(i > zonessec_ctx.host_n);
            zonessec_ctx.hostitems[i] = new_item(zone_ptr->host_name, desc_ptr);
            vrmr_fatal_if_null(zonessec_ctx.hostitems[i]);
            i++;
        }
    }
    zonessec_ctx.hostitems[zonessec_ctx.host_n] = (ITEM *)NULL;

    if (zonessec_ctx.host_n > 0) {
        zonessec_ctx.h_top = zonessec_ctx.hostitems[0];
        zonessec_ctx.h_bot = zonessec_ctx.hostitems[zonessec_ctx.host_n - 1];
    } else {
        zonessec_ctx.h_top = NULL;
        zonessec_ctx.h_bot = NULL;
    }

    zonessec_ctx.h_menu = new_menu((ITEM **)zonessec_ctx.hostitems);
    vrmr_fatal_if_null(zonessec_ctx.h_menu);

    height = (int)(zonessec_ctx.host_n + 9);
    if (height > maxy - 8) {
        height = maxy - 8;
    }
    width = 54; // same as edit zone: group win

    /* place on the same y as zones list */
    VrWinGetOffset(
            -1, -1, height, width, 4, zonessec_ctx.n_xre + 1, &starty, &startx);
    zonessec_ctx.h_yle = starty + height;
    zonessec_ctx.h_xre = startx + width;

    zonessec_ctx.h_win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(zonessec_ctx.h_win);
    wbkgd(zonessec_ctx.h_win, vccnf.color_win);
    keypad(zonessec_ctx.h_win, TRUE);
    box(zonessec_ctx.h_win, 0, 0);
    print_in_middle(zonessec_ctx.h_win, 1, 0, width, gettext("Groups"),
            vccnf.color_win);

    zonessec_ctx.h_panel[0] = new_panel(zonessec_ctx.h_win);
    vrmr_fatal_if_null(zonessec_ctx.h_panel[0]);

    set_menu_win(zonessec_ctx.h_menu, zonessec_ctx.h_win);
    zonessec_ctx.h_sub =
            derwin(zonessec_ctx.h_win, height - 7, width - 2, 3, 1);
    vrmr_fatal_if_null(zonessec_ctx.h_sub);
    set_menu_sub(zonessec_ctx.h_menu, zonessec_ctx.h_sub);
    set_menu_format(zonessec_ctx.h_menu, height - 8, 1);

    mvwaddch(zonessec_ctx.h_win, 2, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.h_win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.h_win, 2, width - 1, ACS_RTEE);

    set_menu_back(zonessec_ctx.h_menu, vccnf.color_win);
    set_menu_fore(zonessec_ctx.h_menu, vccnf.color_win_rev);

    post_menu(zonessec_ctx.h_menu);

    mvwaddch(zonessec_ctx.h_win, height - 5, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.h_win, height - 5, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.h_win, height - 5, width - 1, ACS_RTEE);

    mvwprintw(zonessec_ctx.h_win, height - 4, 1, "<RET> %s", STR_EDIT);
    mvwprintw(zonessec_ctx.h_win, height - 3, 1, "<INS> %s", STR_NEW);
    mvwprintw(zonessec_ctx.h_win, height - 2, 1, "<DEL> %s", STR_REMOVE);

    /* create the top and bottom fields */
    zonessec_ctx.h_win_top = newwin(1, 6, starty + 2, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.h_win_top);
    wbkgd(zonessec_ctx.h_win_top, vccnf.color_win);
    zonessec_ctx.h_panel_top[0] = new_panel(zonessec_ctx.h_win_top);
    vrmr_fatal_if_null(zonessec_ctx.h_panel_top[0]);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.h_win_top, "(%s)", gettext("more"));
    //    hide_panel(zonessec_ctx.h_panel_top[0]);

    zonessec_ctx.h_win_bot =
            newwin(1, 6, starty + height - 5, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.h_win_bot);
    wbkgd(zonessec_ctx.h_win_bot, vccnf.color_win);
    zonessec_ctx.h_panel_bot[0] = new_panel(zonessec_ctx.h_win_bot);
    vrmr_fatal_if_null(zonessec_ctx.h_panel_bot[0]);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.h_win_bot, "(%s)", gettext("more"));
    //    hide_panel(zonessec_ctx.h_panel_bot[0]);
}

static void zones_section_menu_groups_destroy(void)
{
    size_t i = 0;

    if (zonessec_ctx.h_menu != NULL) {
        (void)unpost_menu(zonessec_ctx.h_menu);
        (void)free_menu(zonessec_ctx.h_menu);
        zonessec_ctx.h_menu = NULL;
    }
    if (zonessec_ctx.h_sub != NULL) {
        (void)ui_delwin(zonessec_ctx.h_sub);
        zonessec_ctx.h_sub = NULL;
    }
    if (zonessec_ctx.hostitems != NULL) {
        for (i = 0; i < zonessec_ctx.host_n; ++i) {
            if (zonessec_ctx.hostitems[i] != NULL)
                (void)free_item(zonessec_ctx.hostitems[i]);
        }
        free(zonessec_ctx.hostitems);
        zonessec_ctx.hostitems = NULL;
    }
    vrmr_list_cleanup(&zonessec_ctx.group_desc_list);
    zonessec_ctx.host_n = 0;
    zonessec_ctx.h_top = NULL;
    zonessec_ctx.h_bot = NULL;
    if (zonessec_ctx.h_panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel[0]);
        zonessec_ctx.h_panel[0] = NULL;
    }
    if (zonessec_ctx.h_win != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win);
        zonessec_ctx.h_win = NULL;
    }
    if (zonessec_ctx.h_panel_top[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel_top[0]);
        zonessec_ctx.h_panel_top[0] = NULL;
    }
    if (zonessec_ctx.h_win_top != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win_top);
        zonessec_ctx.h_win_top = NULL;
    }
    if (zonessec_ctx.h_panel_bot[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel_bot[0]);
        zonessec_ctx.h_panel_bot[0] = NULL;
    }
    if (zonessec_ctx.h_win_bot != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win_bot);
        zonessec_ctx.h_win_bot = NULL;
    }
}

struct zones_groups_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_rules *rules;
    struct vrmr_blocklist *blocklist;
    char *zonename;
    char *networkname;
    struct vrmr_regex *reg;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    bool reset_select;
    struct ui_topbar topbar;
    const char *key_choices[7];
    const char *cmd_choices[7];
};

static int zones_groups_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_groups_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "INS";
    ctx->key_choices[2] = "DEL";
    ctx->key_choices[3] = "r";
    ctx->key_choices[4] = "RET";
    ctx->key_choices[5] = "e";
    ctx->key_choices[6] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("new");
    ctx->cmd_choices[2] = gettext("del");
    ctx->cmd_choices[3] = gettext("rename");
    ctx->cmd_choices[4] = gettext("open");
    ctx->cmd_choices[5] = gettext("edit");
    ctx->cmd_choices[6] = gettext("back");
    ctx->topbar.title = gettext("Groups");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 7;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_groups_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_groups_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, selected = 0, top = 0;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    if (ctx->built && !ctx->reset_select) {
        selected = zones_menu_current_index(zonessec_ctx.h_menu);
        top = top_row(zonessec_ctx.h_menu);
    } else {
        selected = 0;
        top = 0;
    }
    if (ctx->built)
        zones_section_menu_groups_destroy();
    ctx->force_rebuild = false;
    ctx->reset_select = false;
    zones_section_menu_groups_init(ctx->zones, ctx->zonename, ctx->networkname);
    zones_menu_select_index(zonessec_ctx.h_menu, zonessec_ctx.hostitems,
            zonessec_ctx.host_n, selected, top);
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_groups_draw(struct ui_view *view, struct ui_app *app)
{
    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.h_top != NULL && !item_visible(zonessec_ctx.h_top))
        (void)show_panel(zonessec_ctx.h_panel_top[0]);
    else
        (void)hide_panel(zonessec_ctx.h_panel_top[0]);
    if (zonessec_ctx.h_bot != NULL && !item_visible(zonessec_ctx.h_bot))
        (void)show_panel(zonessec_ctx.h_panel_bot[0]);
    else
        (void)hide_panel(zonessec_ctx.h_panel_bot[0]);
    zones_draw_chrome(view, app);
}

static int zones_groups_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_groups_ctx *ctx = view->ctx;
    size_t size = 0;
    struct vrmr_zone *zone_ptr = NULL;
    char *vrmr_new_zone_ptr = NULL, *temp_ptr = NULL, *cur_zonename_ptr = NULL;
    ITEM *cur = NULL;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    switch (ch) {
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            view->done = true;
            break;

        case 'r':
        case 'R':
            cur = current_item(zonessec_ctx.h_menu);
            if (cur) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->networkname) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                cur_zonename_ptr = malloc(size);
                vrmr_fatal_alloc("malloc", cur_zonename_ptr);
                (void)strlcpy(cur_zonename_ptr, (char *)item_name(cur), size);
                (void)strlcat(cur_zonename_ptr, ".", size);
                (void)strlcat(cur_zonename_ptr, ctx->networkname, size);
                (void)strlcat(cur_zonename_ptr, ".", size);
                (void)strlcat(cur_zonename_ptr, ctx->zonename, size);

                vrmr_new_zone_ptr = input_box(VRMR_MAX_HOST,
                        gettext("Rename Group"),
                        gettext("Enter the new name of the group"));
                if (vrmr_new_zone_ptr != NULL) {
                    if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL,
                                NULL, NULL, ctx->reg->host_part,
                                VRMR_VERBOSE) == -1) {
                        vrmr_warning(VR_WARN,
                                gettext("invalid groupname '%s'."),
                                vrmr_new_zone_ptr);
                    } else {
                        size = StrMemLen(vrmr_new_zone_ptr) + 1 +
                               StrMemLen(ctx->networkname) + 1 +
                               StrMemLen(ctx->zonename) + 1;
                        temp_ptr = malloc(size);
                        vrmr_fatal_alloc("malloc", temp_ptr);
                        (void)strlcpy(temp_ptr, vrmr_new_zone_ptr, size);
                        (void)strlcat(temp_ptr, ".", size);
                        (void)strlcat(temp_ptr, ctx->networkname, size);
                        (void)strlcat(temp_ptr, ".", size);
                        (void)strlcat(temp_ptr, ctx->zonename, size);

                        if (vrmr_validate_zonename(temp_ptr, 1, NULL, NULL,
                                    NULL, ctx->reg->zonename,
                                    VRMR_VERBOSE) == -1) {
                            vrmr_warning(VR_WARN,
                                    gettext("invalid groupname '%s'."),
                                    temp_ptr);
                        } else if (zones_rename_host_group(ctx->vctx,
                                           ctx->zones, ctx->rules,
                                           ctx->blocklist, cur_zonename_ptr,
                                           temp_ptr, VRMR_TYPE_GROUP,
                                           ctx->reg) == 0) {
                            ctx->force_rebuild = true;
                            ctx->reset_select = true;
                            ui_app_request_layout(app);
                        }
                        free(temp_ptr);
                    }
                    free(vrmr_new_zone_ptr);
                }
                free(cur_zonename_ptr);
            }
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            vrmr_new_zone_ptr = input_box(VRMR_MAX_HOST,
                    gettext("New Group"),
                    gettext("Enter the name of the new group"));
            if (vrmr_new_zone_ptr != NULL) {
                if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL, NULL,
                            NULL, ctx->reg->host_part, VRMR_VERBOSE) == -1) {
                    vrmr_warning(VR_WARN,
                            gettext("invalid groupname '%s'."),
                            vrmr_new_zone_ptr);
                } else {
                    size = StrMemLen(vrmr_new_zone_ptr) + 1 +
                           StrMemLen(ctx->networkname) + 1 +
                           StrMemLen(ctx->zonename) + 1;
                    temp_ptr = malloc(size);
                    vrmr_fatal_alloc("malloc", temp_ptr);
                    (void)strlcpy(temp_ptr, vrmr_new_zone_ptr, size);
                    (void)strlcat(temp_ptr, ".", size);
                    (void)strlcat(temp_ptr, ctx->networkname, size);
                    (void)strlcat(temp_ptr, ".", size);
                    (void)strlcat(temp_ptr, ctx->zonename, size);

                    if (vrmr_validate_zonename(temp_ptr, 1, NULL, NULL, NULL,
                                ctx->reg->zonename, VRMR_VERBOSE) == 0) {
                        if (vrmr_new_zone(ctx->vctx, ctx->zones, temp_ptr,
                                    VRMR_TYPE_GROUP) >= 0) {
                            vrmr_audit("%s '%s' %s.", STR_GROUP, temp_ptr,
                                    STR_HAS_BEEN_CREATED);
                            (void)edit_zone_group(
                                    ctx->vctx, ctx->zones, temp_ptr);
                            ctx->force_rebuild = true;
                            ctx->reset_select = true;
                            ui_app_request_layout(app);
                        } else {
                            vrmr_error(-1, VR_ERR,
                                    gettext("failed to create new group."));
                        }
                    } else {
                        vrmr_warning(VR_WARN,
                                gettext("groupname '%s' is invalid."),
                                temp_ptr);
                    }
                    free(temp_ptr);
                }
                free(vrmr_new_zone_ptr);
            }
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            cur = current_item(zonessec_ctx.h_menu);
            if (cur && (confirm(gettext("Delete"), gettext("This group?"),
                              vccnf.color_win_note,
                              vccnf.color_win_note_rev | A_BOLD, 0) == 1)) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->networkname) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                temp_ptr = malloc(size);
                vrmr_fatal_alloc("malloc", temp_ptr);
                (void)strlcpy(temp_ptr, (char *)item_name(cur), size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->networkname, size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->zonename, size);

                zone_ptr = vrmr_search_zonedata(ctx->zones, temp_ptr);
                vrmr_fatal_if_null(zone_ptr);
                if (zone_ptr->refcnt_blocklist > 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("group '%s' is still in the "
                                    "blocklist (%u times)."),
                            zone_ptr->name, zone_ptr->refcnt_blocklist);
                } else if (vrmr_delete_zone(ctx->vctx, ctx->zones, temp_ptr,
                                   zone_ptr->type) < 0) {
                    vrmr_error(-1, VR_ERR, gettext("deleting group failed."));
                } else {
                    vrmr_audit("%s '%s' %s.", STR_GROUP, temp_ptr,
                            STR_HAS_BEEN_DELETED);
                    ctx->force_rebuild = true;
                    ctx->reset_select = true;
                    ui_app_request_layout(app);
                }
                free(temp_ptr);
            }
            break;

        case KEY_DOWN:
            menu_driver(zonessec_ctx.h_menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(zonessec_ctx.h_menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(zonessec_ctx.h_menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.h_menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(zonessec_ctx.h_menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.h_menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(zonessec_ctx.h_menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(zonessec_ctx.h_menu, REQ_LAST_ITEM);
            break;

        case 32:
        case KEY_RIGHT:
        case 10:
        case 'e':
        case 'E':
            cur = current_item(zonessec_ctx.h_menu);
            if (cur) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->networkname) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                temp_ptr = malloc(size);
                vrmr_fatal_alloc("malloc", temp_ptr);
                (void)strlcpy(temp_ptr, (char *)item_name(cur), size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->networkname, size);
                (void)strlcat(temp_ptr, ".", size);
                (void)strlcat(temp_ptr, ctx->zonename, size);

                zone_ptr = vrmr_search_zonedata(ctx->zones, temp_ptr);
                vrmr_fatal_if_null(zone_ptr);
                (void)edit_zone_group(
                        ctx->vctx, ctx->zones, zone_ptr->name);
                free(temp_ptr);
                ctx->force_rebuild = true;
                ctx->reset_select = true;
                ui_app_request_layout(app);
            }
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:ZONES:GROUPS]:");
            break;
    }
    return 0;
}

static void zones_groups_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.h_menu != NULL)
        pos_menu_cursor(zonessec_ctx.h_menu);
}

static WINDOW *zones_groups_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.h_win;
}

static void zones_groups_destroy(struct ui_view *view)
{
    (void)view;
    zones_section_menu_groups_destroy();
}

static const struct ui_topbar *zones_groups_topbar(struct ui_view *view)
{
    struct zones_groups_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_groups_ops = {
    .name = "zones-groups",
    .enter = zones_groups_enter,
    .layout = zones_groups_layout,
    .draw = zones_groups_draw,
    .key = zones_groups_key,
    .topbar = zones_groups_topbar,
    .cursor = zones_groups_cursor,
    .focus_win = zones_groups_focus,
    .destroy = zones_groups_destroy,
};

static void zones_section_menu_groups(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, struct vrmr_rules *rules,
        struct vrmr_blocklist *blocklist, char *zonename, char *networkname,
        struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct zones_groups_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(zonename);
    vrmr_fatal_if_null(networkname);
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(blocklist);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.rules = rules;
    ctx.blocklist = blocklist;
    ctx.zonename = zonename;
    ctx.networkname = networkname;
    ctx.reg = reg;

    view = ui_view_new(&zones_groups_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    zones_section_menu_groups_destroy();
    zones_set_status(app, gettext("Ready."));
}

/* rename a network or a zone */
static int zones_rename_network_zone(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, struct vrmr_rules *rules,
        struct vrmr_blocklist *blocklist, char *cur_name_ptr,
        char *new_name_ptr, int type, struct vrmr_regex *reg)
{
    int result = 0;
    struct vrmr_zone *target_ptr = NULL, *zone_ptr = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    char old_name[VRMR_MAX_NET_ZONE] = "", new_host[VRMR_MAX_HOST] = "",
         new_net[VRMR_MAX_NETWORK] = "", vrmr_new_zone[VRMR_MAX_ZONE] = "",
         old_host[VRMR_MAX_HOST] = "", old_net[VRMR_MAX_NETWORK] = "",
         old_zone[VRMR_MAX_ZONE] = "";
    char target_old_name[VRMR_MAX_HOST_NET_ZONE] = "";
    char target_old_host_name[VRMR_MAX_HOST] = "";
    char target_old_network_name[VRMR_MAX_NETWORK] = "";
    char target_old_zone_name[VRMR_MAX_ZONE] = "";
    struct bl_rename_change *bl_changes = NULL;
    size_t bl_count = 0;
    int blocklist_changed = 0, rules_changed = 0;

    /* safety */
    vrmr_fatal_if_null(cur_name_ptr);
    vrmr_fatal_if_null(new_name_ptr);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(blocklist);
    vrmr_fatal_if(type != VRMR_TYPE_NETWORK && type != VRMR_TYPE_ZONE);

    /* validate and split the new name */
    if (vrmr_validate_zonename(new_name_ptr, 0, vrmr_new_zone, new_net,
                new_host, reg->zonename, VRMR_VERBOSE) != 0) {
        vrmr_error(-1, VR_INTERR, "invalid name '%s'", new_name_ptr);
        return (-1);
    }

    /* validate and split the old name */
    if (vrmr_validate_zonename(cur_name_ptr, 0, old_zone, old_net, old_host,
                reg->zonename, VRMR_VERBOSE) != 0) {
        vrmr_error(-1, VR_INTERR, "invalid name '%s'", cur_name_ptr);
        return (-1);
    }

    (void)strlcpy(old_name, cur_name_ptr, sizeof(old_name));
    if (strcmp(old_name, new_name_ptr) == 0 ||
            vrmr_search_zonedata(zones, new_name_ptr) != NULL) {
        vrmr_error(-1, VR_ERR, gettext("zone '%s' already exists."),
                new_name_ptr);
        return (-1);
    }

    target_ptr = vrmr_search_zonedata(zones, old_name);
    if (target_ptr == NULL) {
        vrmr_error(-1, VR_INTERR, "zone not found");
        return (-1);
    }
    (void)strlcpy(target_old_name, target_ptr->name,
            sizeof(target_old_name));
    (void)strlcpy(target_old_host_name, target_ptr->host_name,
            sizeof(target_old_host_name));
    (void)strlcpy(target_old_network_name, target_ptr->network_name,
            sizeof(target_old_network_name));
    (void)strlcpy(target_old_zone_name, target_ptr->zone_name,
            sizeof(target_old_zone_name));

    /* remember old names/rules for rollback */
    struct zone_snapshot {
        struct vrmr_zone *zone;
        char name[VRMR_MAX_HOST_NET_ZONE];
        char host_name[VRMR_MAX_HOST];
        char network_name[VRMR_MAX_NETWORK];
        char zone_name[VRMR_MAX_ZONE];
    } *zsnaps = NULL;
    size_t zsnap_count = 0;
    struct rule_snapshot {
        struct vrmr_rule *rule;
        char from[VRMR_MAX_RULE_LENGTH];
        char to[VRMR_MAX_RULE_LENGTH];
    } *rsnaps = NULL;
    size_t rsnap_count = 0;

    /* rename in the backend */
    result = vctx->zf->rename(vctx->zone_backend, old_name, new_name_ptr, type);
    if (result != 0)
        return (-1);

    (void)strlcpy(target_ptr->name, new_name_ptr, sizeof(target_ptr->name));
    if (type == VRMR_TYPE_ZONE) {
        (void)strlcpy(target_ptr->zone_name, vrmr_new_zone,
                sizeof(target_ptr->zone_name));
    } else {
        (void)strlcpy(target_ptr->network_name, new_net,
                sizeof(target_ptr->network_name));
    }

    /* check the blocklist */
    for (d_node = blocklist->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        char *blocklist_item = d_node->data;

        if (vrmr_check_ipv4address(NULL, NULL, blocklist_item, 1) != 1) {
            zone_ptr = vrmr_search_zonedata(zones, blocklist_item);
            if (zone_ptr != NULL) {
                int match = 0;

                if (type == VRMR_TYPE_NETWORK) {
                    match = (strcmp(zone_ptr->network_name, old_net) == 0 &&
                            strcmp(zone_ptr->zone_name, old_zone) == 0);
                } else {
                    match = (strcmp(zone_ptr->zone_name, old_zone) == 0);
                }
                if (match) {
                    char new_item[VRMR_MAX_HOST_NET_ZONE] = "";

                    if (zone_name_format(zone_ptr, type, new_net,
                                vrmr_new_zone, new_item, sizeof(new_item)) <
                            0) {
                        vrmr_error(-1, VR_INTERR, "buffer overflow");
                        goto rollback;
                    }
                    if (blocklist_record_change(&bl_changes, &bl_count, d_node,
                                new_item) < 0) {
                        vrmr_error(-1, VR_INTERR, "malloc failed");
                        goto rollback;
                    }
                    blocklist_changed = 1;
                }
            }
        }
    }
    if (blocklist_changed == 1) {
        if (vrmr_blocklist_save_list(vctx, &vctx->conf, blocklist) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving blocklist failed."));
            goto rollback;
        }
    }

    /* update all hosts, groups, networks */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        zone_ptr = d_node->data;
        int affected = 0;

        if (type == VRMR_TYPE_ZONE) {
            if ((zone_ptr->type == VRMR_TYPE_HOST ||
                        zone_ptr->type == VRMR_TYPE_GROUP ||
                        zone_ptr->type == VRMR_TYPE_NETWORK) &&
                    strcmp(old_zone, zone_ptr->zone_name) == 0)
                affected = 1;
        } else {
            if ((zone_ptr->type == VRMR_TYPE_HOST ||
                        zone_ptr->type == VRMR_TYPE_GROUP) &&
                    strcmp(old_net, zone_ptr->network_name) == 0 &&
                    strcmp(old_zone, zone_ptr->zone_name) == 0)
                affected = 1;
        }
        if (!affected || zone_ptr == target_ptr)
            continue;

        struct zone_snapshot *zt = realloc(
                zsnaps, (zsnap_count + 1) * sizeof(*zsnaps));
        if (zt == NULL) {
            vrmr_error(-1, VR_INTERR, "malloc failed");
            goto rollback;
        }
        zsnaps = zt;
        zsnaps[zsnap_count].zone = zone_ptr;
        (void)strlcpy(zsnaps[zsnap_count].name, zone_ptr->name,
                sizeof(zsnaps[0].name));
        (void)strlcpy(zsnaps[zsnap_count].host_name, zone_ptr->host_name,
                sizeof(zsnaps[0].host_name));
        (void)strlcpy(zsnaps[zsnap_count].network_name,
                zone_ptr->network_name, sizeof(zsnaps[0].network_name));
        (void)strlcpy(zsnaps[zsnap_count].zone_name, zone_ptr->zone_name,
                sizeof(zsnaps[0].zone_name));
        zsnap_count++;

        if (type == VRMR_TYPE_ZONE) {
            (void)strlcpy(zone_ptr->zone_name, vrmr_new_zone,
                    sizeof(zone_ptr->zone_name));
        } else {
            (void)strlcpy(zone_ptr->network_name, new_net,
                    sizeof(zone_ptr->network_name));
        }
        if (zone_ptr->type == VRMR_TYPE_HOST ||
                zone_ptr->type == VRMR_TYPE_GROUP) {
            snprintf(zone_ptr->name, sizeof(zone_ptr->name), "%s.%s.%s",
                    zone_ptr->host_name, zone_ptr->network_name,
                    zone_ptr->zone_name);
        } else if (zone_ptr->type == VRMR_TYPE_NETWORK) {
            snprintf(zone_ptr->name, sizeof(zone_ptr->name), "%s.%s",
                    zone_ptr->network_name, zone_ptr->zone_name);
        }
    }

    /* update rules */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        rule_ptr = d_node->data;

        int from_bcast = (strstr(rule_ptr->from, "(broadcast)") != NULL);
        int to_bcast = (strstr(rule_ptr->to, "(broadcast)") != NULL);
        int from_match = 0, to_match = 0;
        char from_host[VRMR_MAX_HOST] = "", from_net[VRMR_MAX_NETWORK] = "",
             from_zone[VRMR_MAX_ZONE] = "";
        char to_host[VRMR_MAX_HOST] = "", to_net[VRMR_MAX_NETWORK] = "",
             to_zone[VRMR_MAX_ZONE] = "";

        if (strncasecmp(rule_ptr->from, "firewall", 8) != 0 &&
                strcmp(rule_ptr->from, "") != 0) {
            if (vrmr_validate_zonename(rule_ptr->from, 0, from_zone, from_net,
                        from_host, reg->zonename, VRMR_VERBOSE) != 0) {
                vrmr_error(-1, VR_INTERR, "invalid name '%s'", rule_ptr->from);
                goto rollback;
            }
            if ((type == VRMR_TYPE_NETWORK &&
                        strcmp(from_net, old_net) == 0 &&
                        strcmp(from_zone, old_zone) == 0) ||
                    (type == VRMR_TYPE_ZONE &&
                            strcmp(from_zone, old_zone) == 0))
                from_match = 1;
        }
        if (strncasecmp(rule_ptr->to, "firewall", 8) != 0 &&
                strcmp(rule_ptr->to, "") != 0) {
            if (vrmr_validate_zonename(rule_ptr->to, 0, to_zone, to_net,
                        to_host, reg->zonename, VRMR_VERBOSE) != 0) {
                vrmr_error(-1, VR_INTERR, "invalid name '%s'", rule_ptr->to);
                goto rollback;
            }
            if ((type == VRMR_TYPE_NETWORK &&
                        strcmp(to_net, old_net) == 0 &&
                        strcmp(to_zone, old_zone) == 0) ||
                    (type == VRMR_TYPE_ZONE &&
                            strcmp(to_zone, old_zone) == 0))
                to_match = 1;
        }
        if (!from_match && !to_match)
            continue;

        struct rule_snapshot *rs = realloc(
                rsnaps, (rsnap_count + 1) * sizeof(*rsnaps));
        if (rs == NULL) {
            vrmr_error(-1, VR_INTERR, "malloc failed");
            goto rollback;
        }
        rsnaps = rs;
        rsnaps[rsnap_count].rule = rule_ptr;
        (void)strlcpy(rsnaps[rsnap_count].from, rule_ptr->from,
                sizeof(rsnaps[0].from));
        (void)strlcpy(rsnaps[rsnap_count].to, rule_ptr->to,
                sizeof(rsnaps[0].to));
        rsnap_count++;

        char *fields[2] = {rule_ptr->from, rule_ptr->to};
        size_t fsz[2] = {sizeof(rule_ptr->from), sizeof(rule_ptr->to)};
        for (int f = 0; f < 2; f++) {
            if ((f == 0 && !from_match) || (f == 1 && !to_match))
                continue;
            const char *rhost = (f == 0) ? from_host : to_host;
            const char *rnet = (f == 0) ? from_net : to_net;
            const char *rzone = (f == 0) ? from_zone : to_zone;
            int bcast = (f == 0) ? from_bcast : to_bcast;
            char tmp[VRMR_MAX_RULE_LENGTH] = "";
            int n = 0;

            if (type == VRMR_TYPE_NETWORK) {
                if (rhost[0] == '\0')
                    n = snprintf(tmp, sizeof(tmp), "%s.%s%s", new_net, rzone,
                            bcast ? "(broadcast)" : "");
                else
                    n = snprintf(tmp, sizeof(tmp), "%s.%s.%s%s", rhost,
                            new_net, rzone, bcast ? "(broadcast)" : "");
            } else {
                if (rhost[0] == '\0')
                    n = snprintf(tmp, sizeof(tmp), "%s.%s%s", rnet,
                            vrmr_new_zone, bcast ? "(broadcast)" : "");
                else
                    n = snprintf(tmp, sizeof(tmp), "%s.%s.%s%s", rhost, rnet,
                            vrmr_new_zone, bcast ? "(broadcast)" : "");
            }
            if (n < 0 || (size_t)n >= sizeof(tmp)) {
                vrmr_error(-1, VR_INTERR, "buffer overflow");
                goto rollback;
            }
            (void)strlcpy(fields[f], tmp, fsz[f]);
            rules_changed = 1;
        }
    }
    if (rules_changed == 1) {
        if (vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving rules failed."));
            goto rollback;
        }
    }

    free(zsnaps);
    free(rsnaps);
    blocklist_changes_free(bl_changes, bl_count);
    if (type == VRMR_TYPE_ZONE)
        vrmr_audit("%s '%s' %s '%s'.", STR_ZONE, old_name,
                STR_HAS_BEEN_RENAMED_TO, new_name_ptr);
    else
        vrmr_audit("%s '%s' %s '%s'.", STR_NETWORK, old_name,
                STR_HAS_BEEN_RENAMED_TO, new_name_ptr);
    return (0);

rollback:
    if (rules_changed == 1) {
        for (size_t i = 0; i < rsnap_count; i++) {
            (void)strlcpy(rsnaps[i].rule->from, rsnaps[i].from,
                    sizeof(rsnaps[i].rule->from));
            (void)strlcpy(rsnaps[i].rule->to, rsnaps[i].to,
                    sizeof(rsnaps[i].rule->to));
        }
        if (vrmr_rules_save_list(vctx, rules, &vctx->conf) < 0) {
            vrmr_error(-1, VR_ERR,
                    gettext("rolling back rename in rules failed."));
        }
    }
    for (size_t i = 0; i < zsnap_count; i++) {
        (void)strlcpy(zsnaps[i].zone->name, zsnaps[i].name,
                sizeof(zsnaps[i].zone->name));
        (void)strlcpy(zsnaps[i].zone->host_name, zsnaps[i].host_name,
                sizeof(zsnaps[i].zone->host_name));
        (void)strlcpy(zsnaps[i].zone->network_name,
                zsnaps[i].network_name,
                sizeof(zsnaps[i].zone->network_name));
        (void)strlcpy(zsnaps[i].zone->zone_name, zsnaps[i].zone_name,
                sizeof(zsnaps[i].zone->zone_name));
    }
    (void)strlcpy(target_ptr->name, target_old_name, sizeof(target_ptr->name));
    (void)strlcpy(target_ptr->host_name, target_old_host_name,
            sizeof(target_ptr->host_name));
    (void)strlcpy(target_ptr->network_name, target_old_network_name,
            sizeof(target_ptr->network_name));
    (void)strlcpy(target_ptr->zone_name, target_old_zone_name,
            sizeof(target_ptr->zone_name));
    if (blocklist_changed == 1) {
        blocklist_changes_restore(bl_changes, bl_count);
        if (vrmr_blocklist_save_list(vctx, &vctx->conf, blocklist) < 0) {
            vrmr_error(-1, VR_ERR,
                    gettext("rolling back rename in blocklist failed."));
        }
    }
    blocklist_changes_free(bl_changes, bl_count);
    free(zsnaps);
    free(rsnaps);

    if (vctx->zf->rename(vctx->zone_backend, new_name_ptr, old_name,
                type) != 0) {
        vrmr_error(-1, VR_ERR, gettext("rolling back rename failed."));
    }
    return (-1);
}

static int edit_zone_network_interfaces_newiface(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zone *zone_ptr)
{
    struct vrmr_list_node *d_node = NULL;
    const char **choices;
    char *choice_ptr = NULL;
    size_t n_choices = 0, i = 0;
    struct vrmr_interface *iface_ptr = NULL;
    int result = 0;

    /* safety */
    vrmr_fatal_if_null(zone_ptr);
    vrmr_fatal_if_null(interfaces);

    /* check if there are interfaces defined to choose from */
    if ((n_choices = interfaces->list.len) == 0) {
        vrmr_warning(VR_WARN, gettext("no interfaces found. Please define an "
                                      "interface first."));
        return (0);
    }

    /* get some mem */
    choices = calloc(n_choices + 1, VRMR_MAX_INTERFACE);
    vrmr_fatal_alloc("calloc", choices);

    /* load the interfaces */
    for (i = n_choices - 1, d_node = interfaces->list.bot; d_node;
            d_node = d_node->prev) {
        vrmr_fatal_if_null(d_node->data);
        iface_ptr = d_node->data;
        choices[i] = iface_ptr->name;
        i--;
    }

    /* ask the user to select an interface */
    if (!(choice_ptr = selectbox(gettext("New interface"),
                  gettext("Select an interface"), n_choices, choices, 1,
                  NULL))) {
        /* no choice */
        free(choices);
        return (0);
    }

    /* cleanup */
    free(choices);

    /* add the int */
    result = vrmr_zones_network_add_iface(interfaces, zone_ptr, choice_ptr);
    if (result < 0) {
        free(choice_ptr);
        return (-1);
    }

    /* save the new interface list */
    if (vrmr_zones_network_save_interfaces(vctx, zone_ptr) < 0) {
        vrmr_error(-1, VR_ERR, gettext("saving the interfaces failed."));
        free(choice_ptr);
        return (-1);
    }

    vrmr_audit("%s '%s' %s: %s: '%s'.", STR_INTERFACE, zone_ptr->name,
            STR_HAS_BEEN_CHANGED, STR_AN_IFACE_HAS_BEEN_ADDED, choice_ptr);

    free(choice_ptr);
    return (0);
}

static void edit_zone_network_interfaces_init(struct vrmr_zone *zone_ptr)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    int i = 0;
    int height = 30,
        width = 34, // max width of interface (32) + box (2)
            startx = 5, starty = 5, max_height = 0;

    /* safety */
    vrmr_fatal_if_null(zone_ptr);
    vrmr_fatal_if(zone_ptr->type != VRMR_TYPE_NETWORK);

    zonessec_ctx.edit_iface.n_items = zone_ptr->InterfaceList.len;

    zonessec_ctx.edit_iface.items = (ITEM **)calloc(
            zonessec_ctx.edit_iface.n_items + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", zonessec_ctx.edit_iface.items);

    max_height = getmaxy(stdscr);

    height = (int)(zonessec_ctx.edit_iface.n_items +
                   7); // 7 because: 3 above the list, 4 below
    if (height >= max_height - starty - 3) {
        height = max_height - 6;
        starty = 3;
    }

    for (i = 0, d_node = zone_ptr->InterfaceList.top; d_node;
            d_node = d_node->next, i++) {
        vrmr_fatal_if_null(d_node->data);
        iface_ptr = d_node->data;

        /* load all interfaces into memory */
        zonessec_ctx.edit_iface.items[i] = new_item(iface_ptr->name, NULL);
        vrmr_fatal_if_null(zonessec_ctx.edit_iface.items[i]);
    }
    zonessec_ctx.edit_iface.items[zonessec_ctx.edit_iface.n_items] =
            (ITEM *)NULL;

    if (zonessec_ctx.edit_iface.n_items > 0) {
        zonessec_ctx.edit_iface.top = zonessec_ctx.edit_iface.items[0];
        zonessec_ctx.edit_iface.bot =
                zonessec_ctx.edit_iface
                        .items[zonessec_ctx.edit_iface.n_items - 1];
    } else {
        zonessec_ctx.edit_iface.top = NULL;
        zonessec_ctx.edit_iface.bot = NULL;
    }

    /* create the window */
    zonessec_ctx.edit_iface.win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(zonessec_ctx.edit_iface.win);
    zonessec_ctx.edit_iface.panel[0] = new_panel(zonessec_ctx.edit_iface.win);
    vrmr_fatal_if_null(zonessec_ctx.edit_iface.panel[0]);
    wbkgd(zonessec_ctx.edit_iface.win, vccnf.color_win);
    keypad(zonessec_ctx.edit_iface.win, TRUE);

    zonessec_ctx.edit_iface.menu =
            new_menu((ITEM **)zonessec_ctx.edit_iface.items);
    vrmr_fatal_if_null(zonessec_ctx.edit_iface.menu);
    set_menu_win(zonessec_ctx.edit_iface.menu, zonessec_ctx.edit_iface.win);
    zonessec_ctx.edit_iface.sub =
            derwin(zonessec_ctx.edit_iface.win, height - 6, width - 2, 3, 1);
    vrmr_fatal_if_null(zonessec_ctx.edit_iface.sub);
    set_menu_sub(zonessec_ctx.edit_iface.menu, zonessec_ctx.edit_iface.sub);
    set_menu_format(zonessec_ctx.edit_iface.menu, height - 7, 1);

    box(zonessec_ctx.edit_iface.win, 0, 0);
    print_in_middle(zonessec_ctx.edit_iface.win, 1, 0, width,
            gettext("Interfaces"), vccnf.color_win);
    mvwaddch(zonessec_ctx.edit_iface.win, 2, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.edit_iface.win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.edit_iface.win, 2, width - 1, ACS_RTEE);
    set_menu_back(zonessec_ctx.edit_iface.menu, vccnf.color_win);
    set_menu_fore(zonessec_ctx.edit_iface.menu, vccnf.color_win_rev);
    post_menu(zonessec_ctx.edit_iface.menu);

    mvwaddch(zonessec_ctx.edit_iface.win, height - 4, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.edit_iface.win, height - 4, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.edit_iface.win, height - 4, width - 1, ACS_RTEE);

    mvwprintw(zonessec_ctx.edit_iface.win, height - 3, 2, "<INS> %s", STR_NEW);
    mvwprintw(
            zonessec_ctx.edit_iface.win, height - 2, 2, "<DEL> %s", STR_REMOVE);

    /* create the top and bottom fields */
    zonessec_ctx.edit_iface.win_top = newwin(1, 6, starty + 2, width - 6);
    vrmr_fatal_if_null(zonessec_ctx.edit_iface.win_top);
    wbkgd(zonessec_ctx.edit_iface.win_top, vccnf.color_win);
    zonessec_ctx.edit_iface.panel_top[0] =
            new_panel(zonessec_ctx.edit_iface.win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.edit_iface.win_top, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.edit_iface.panel_top[0]);

    zonessec_ctx.edit_iface.win_bot =
            newwin(1, 6, starty + height - 4, width - 6);
    vrmr_fatal_if_null(zonessec_ctx.edit_iface.win_bot);
    wbkgd(zonessec_ctx.edit_iface.win_bot, vccnf.color_win);
    zonessec_ctx.edit_iface.panel_bot[0] =
            new_panel(zonessec_ctx.edit_iface.win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.edit_iface.win_bot, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.edit_iface.panel_bot[0]);
}

static void edit_zone_network_interfaces_destroy(void)
{
    size_t i = 0;

    /* un post form and free the memory */
    if (zonessec_ctx.edit_iface.menu != NULL) {
        (void)unpost_menu(zonessec_ctx.edit_iface.menu);
        (void)free_menu(zonessec_ctx.edit_iface.menu);
        zonessec_ctx.edit_iface.menu = NULL;
    }
    if (zonessec_ctx.edit_iface.sub != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_iface.sub);
        zonessec_ctx.edit_iface.sub = NULL;
    }
    if (zonessec_ctx.edit_iface.items != NULL) {
        for (i = 0; i < zonessec_ctx.edit_iface.n_items; i++) {
            if (zonessec_ctx.edit_iface.items[i] != NULL)
                (void)free_item(zonessec_ctx.edit_iface.items[i]);
        }
        free(zonessec_ctx.edit_iface.items);
        zonessec_ctx.edit_iface.items = NULL;
    }
    zonessec_ctx.edit_iface.n_items = 0;
    zonessec_ctx.edit_iface.top = NULL;
    zonessec_ctx.edit_iface.bot = NULL;
    if (zonessec_ctx.edit_iface.panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_iface.panel[0]);
        zonessec_ctx.edit_iface.panel[0] = NULL;
    }
    if (zonessec_ctx.edit_iface.panel_top[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_iface.panel_top[0]);
        zonessec_ctx.edit_iface.panel_top[0] = NULL;
    }
    if (zonessec_ctx.edit_iface.panel_bot[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_iface.panel_bot[0]);
        zonessec_ctx.edit_iface.panel_bot[0] = NULL;
    }
    if (zonessec_ctx.edit_iface.win != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_iface.win);
        zonessec_ctx.edit_iface.win = NULL;
    }
    if (zonessec_ctx.edit_iface.win_top != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_iface.win_top);
        zonessec_ctx.edit_iface.win_top = NULL;
    }
    if (zonessec_ctx.edit_iface.win_bot != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_iface.win_bot);
        zonessec_ctx.edit_iface.win_bot = NULL;
    }
}

struct zones_network_ifaces_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_interfaces *interfaces;
    struct vrmr_zone *zone_ptr;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    bool reset_select;
    struct ui_topbar topbar;
};

static int zones_network_ifaces_enter(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_network_ifaces_layout(struct ui_view *view,
        struct ui_app *app, struct ui_rect area)
{
    struct zones_network_ifaces_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, selected = 0, top = 0;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    if (ctx->built && !ctx->reset_select) {
        selected = zones_menu_current_index(zonessec_ctx.edit_iface.menu);
        top = top_row(zonessec_ctx.edit_iface.menu);
    } else {
        selected = 0;
        top = 0;
    }
    if (ctx->built)
        edit_zone_network_interfaces_destroy();
    ctx->force_rebuild = false;
    ctx->reset_select = false;
    edit_zone_network_interfaces_init(ctx->zone_ptr);
    zones_menu_select_index(zonessec_ctx.edit_iface.menu,
            zonessec_ctx.edit_iface.items, zonessec_ctx.edit_iface.n_items,
            selected, top);
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_network_ifaces_draw(struct ui_view *view, struct ui_app *app)
{
    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.edit_iface.top != NULL &&
            !item_visible(zonessec_ctx.edit_iface.top))
        (void)show_panel(zonessec_ctx.edit_iface.panel_top[0]);
    else
        (void)hide_panel(zonessec_ctx.edit_iface.panel_top[0]);
    if (zonessec_ctx.edit_iface.bot != NULL &&
            !item_visible(zonessec_ctx.edit_iface.bot))
        (void)show_panel(zonessec_ctx.edit_iface.panel_bot[0]);
    else
        (void)hide_panel(zonessec_ctx.edit_iface.panel_bot[0]);
    zones_draw_chrome(view, app);
}

static int zones_network_ifaces_key(
        struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_network_ifaces_ctx *ctx = view->ctx;
    ITEM *cur = NULL;
    char save_iface[VRMR_MAX_INTERFACE] = "";

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    switch (ch) {
        case 27:
        case KEY_LEFT:
        case 'q':
        case 'Q':
        case KEY_F(10):
            view->done = true;
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            (void)edit_zone_network_interfaces_newiface(
                    ctx->vctx, ctx->interfaces, ctx->zone_ptr);
            ctx->force_rebuild = true;
            ctx->reset_select = true;
            ui_app_request_layout(app);
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            cur = current_item(zonessec_ctx.edit_iface.menu);
            if (cur) {
                (void)strlcpy(save_iface, (char *)item_name(cur),
                        sizeof(save_iface));
                if (vrmr_zones_network_rem_iface(ctx->vctx, ctx->zone_ptr,
                            (char *)item_name(cur)) < 0) {
                    view->done = true;
                } else {
                    vrmr_audit("%s '%s' %s: %s '%s'.", STR_NETWORK,
                            ctx->zone_ptr->name, STR_HAS_BEEN_CHANGED,
                            STR_AN_IFACE_HAS_BEEN_REMOVED, save_iface);
                    ctx->force_rebuild = true;
                    ctx->reset_select = true;
                    ui_app_request_layout(app);
                }
            }
            break;

        case KEY_DOWN:
            menu_driver(zonessec_ctx.edit_iface.menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(zonessec_ctx.edit_iface.menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(zonessec_ctx.edit_iface.menu, REQ_SCR_DPAGE) !=
                    E_OK) {
                while (menu_driver(zonessec_ctx.edit_iface.menu,
                               REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(zonessec_ctx.edit_iface.menu, REQ_SCR_UPAGE) !=
                    E_OK) {
                while (menu_driver(zonessec_ctx.edit_iface.menu,
                               REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(zonessec_ctx.edit_iface.menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(zonessec_ctx.edit_iface.menu, REQ_LAST_ITEM);
            break;
    }
    return 0;
}

static void zones_network_ifaces_cursor(struct ui_view *view,
        struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.edit_iface.menu != NULL)
        pos_menu_cursor(zonessec_ctx.edit_iface.menu);
}

static WINDOW *zones_network_ifaces_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.edit_iface.win;
}

static void zones_network_ifaces_destroy(struct ui_view *view)
{
    (void)view;
    edit_zone_network_interfaces_destroy();
}

static const struct ui_view_ops zones_network_ifaces_ops = {
    .name = "zones-network-interfaces",
    .enter = zones_network_ifaces_enter,
    .layout = zones_network_ifaces_layout,
    .draw = zones_network_ifaces_draw,
    .key = zones_network_ifaces_key,
    .cursor = zones_network_ifaces_cursor,
    .focus_win = zones_network_ifaces_focus,
    .destroy = zones_network_ifaces_destroy,
};

static void edit_zone_network_interfaces(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zone *zone_ptr)
{
    struct ui_app *app = ui_app_current();
    struct zones_network_ifaces_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(zone_ptr);
    vrmr_fatal_if_null(interfaces);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.interfaces = interfaces;
    ctx.zone_ptr = zone_ptr;

    view = ui_view_new(&zones_network_ifaces_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    edit_zone_network_interfaces_destroy();
}

struct {
    FIELD *activefld, *activelabelfld,

            *networkfld, *networklabelfld,

            *netmaskfld, *netmasklabelfld,

            *network6fld, *network6labelfld,

            *cidr6fld, *cidr6labelfld,

            *commentfld, *commentlabelfld,

            /* anti spoofing */
            *loopbackfld, *loopbacklabelfld, *loopbackbracketsfld,

            *classafld, *classalabelfld, *classabracketsfld,

            *classbfld, *classblabelfld, *classbbracketsfld,

            *classcfld, *classclabelfld, *classcbracketsfld,

            *classdfld, *classdlabelfld, *classdbracketsfld,

            *classefld, *classelabelfld, *classebracketsfld,

            *testnetfld, *testnetlabelfld, *testnetbracketsfld,

            *lnklocnetfld, *lnklocnetlabelfld, *lnklocnetbracketsfld,

            *iana08fld, *iana08labelfld, *iana08bracketsfld,

            *brdsrcfld, *brdsrclabelfld, *brdsrcbracketsfld,

            *brddstfld, *brddstlabelfld, *brddstbracketsfld,

            *dhcpsrvfld, *dhcpsrvlabelfld, *dhcpsrvbracketsfld,

            *dhcpclifld, *dhcpclilabelfld, *dhcpclibracketsfld,

            *warningfld; /* field for the "warning no interfaces" message */

} NetworkSec;

/*  interfaces_save_protectrules

    Save the protectrules to the backend.

    Returncodes:
         0: ok
        -1: error
*/
static int zones_network_save_protectrules(
        struct vrmr_ctx *vctx, struct vrmr_zone *network_ptr)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    char rule_str[VRMR_MAX_RULE_LENGTH] = "";

    /* safety */
    vrmr_fatal_if_null(network_ptr);

    /* write to backend */
    if (network_ptr->ProtectList.len == 0) {
        /* clear */
        if (vctx->zf->tell(vctx->zone_backend, network_ptr->name, "RULE", "", 1,
                    VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
            return (-1);
        }
    } else {
        /* write to backend */
        for (d_node = network_ptr->ProtectList.top; d_node;
                d_node = d_node->next) {
            vrmr_fatal_if_null(d_node->data);
            rule_ptr = d_node->data;

            if (rule_ptr->action == VRMR_AT_PROTECT)
                snprintf(rule_str, sizeof(rule_str),
                        "protect against %s from %s", rule_ptr->danger,
                        rule_ptr->source);
            else
                snprintf(rule_str, sizeof(rule_str), "%s %s",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service);

            /* the first one needs to be in overwrite mode */
            if (d_node == network_ptr->ProtectList.top) {
                /* save to backend */
                if (vctx->zf->tell(vctx->zone_backend, network_ptr->name,
                            "RULE", rule_str, 1, VRMR_TYPE_NETWORK) < 0) {
                    vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                    return (-1);
                }
            } else {
                /* save to backend */
                if (vctx->zf->tell(vctx->zone_backend, network_ptr->name,
                            "RULE", rule_str, 0, VRMR_TYPE_NETWORK) < 0) {
                    vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                    return (-1);
                }
            }
        }
    }
    return (0);
}

/*
    returncodes:
        -1: error
         0: ok
*/
static int edit_zone_network_save_protectrules(
        struct vrmr_ctx *vctx, struct vrmr_zone *network_ptr)
{
    struct vrmr_rule *rule_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(network_ptr);

    /* cleanup the existing list */
    vrmr_list_cleanup(&network_ptr->ProtectList);

    if (field_buffer(NetworkSec.dhcpsrvfld, 0)[0] == 'X') {
        rule_ptr =
                rules_create_protect_rule("accept", NULL, "dhcp-server", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.dhcpclifld, 0)[0] == 'X') {
        rule_ptr =
                rules_create_protect_rule("accept", NULL, "dhcp-client", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.loopbackfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "loopback");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.classafld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "class-a");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.classbfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "class-b");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.classcfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "class-c");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.classdfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "class-d");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.classefld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "class-e");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.testnetfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "test-net");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.lnklocnetfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "lnk-loc-net");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.iana08fld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "iana-0/8");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.brdsrcfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "brdcst-src");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(NetworkSec.brddstfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", network_ptr->name, "spoofing", "brdcst-dst");
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&network_ptr->ProtectList, rule_ptr) == NULL);
    }

    /* now let try to write this to the backend */
    if (zones_network_save_protectrules(vctx, network_ptr) < 0) {
        vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
        return (-1);
    }

    return (0);
}

static void edit_zone_network_init(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, char *name, int height, int width, int starty,
        int startx, struct vrmr_zone *zone_ptr)
{
    int rows, cols, comment_y = 0, comment_x = 0;
    size_t i = 0, field_num = 0;

    /* safety */
    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(zone_ptr);
    vrmr_fatal_if_null(zones);

    zonessec_ctx.edit_zone.n_fields = 52;
    zonessec_ctx.edit_zone.fields = (FIELD **)calloc(
            zonessec_ctx.edit_zone.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.fields);

    /* active toggle */
    NetworkSec.activelabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 16, 2, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.activelabelfld, 0, gettext("Active"));
    field_opts_off(NetworkSec.activelabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.activefld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 3, 3, 1, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            NetworkSec.activefld, 0, zone_ptr->active ? STR_YES : STR_NO);

    /* network */
    NetworkSec.networklabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                          new_field_wrap(1, 8, 5, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.networklabelfld, 0, gettext("Network"));
    field_opts_off(NetworkSec.networklabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.networkfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                     new_field_wrap(1, 16, 6, 1, 0, 0));
    set_field_type(NetworkSec.networkfld, TYPE_IPV4);
    field_num++;
    set_field_buffer_wrap(NetworkSec.networkfld, 0, zone_ptr->ipv4.network);

    /* network */
    NetworkSec.netmasklabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                          new_field_wrap(1, 8, 7, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.netmasklabelfld, 0, gettext("Netmask"));
    field_opts_off(NetworkSec.netmasklabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.netmaskfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                     new_field_wrap(1, 16, 8, 1, 0, 0));
    set_field_type(NetworkSec.netmaskfld, TYPE_IPV4);
    field_num++;
    set_field_buffer_wrap(NetworkSec.netmaskfld, 0, zone_ptr->ipv4.netmask);

    /* network */
    NetworkSec.network6labelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                           new_field_wrap(1, 12, 9, 0, 0, 0));
    field_num++;
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(
            NetworkSec.network6labelfld, 0, gettext("IPv6 Network"));
#endif
    field_opts_off(NetworkSec.network6labelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.network6fld =
            (zonessec_ctx.edit_zone.fields[field_num++] = new_field_wrap(
                     1, VRMR_MAX_IPV6_ADDR_LEN, 10, 1, 0, 0));
    // set_field_type(NetworkSec.networkfld, TYPE_IPV4);
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(NetworkSec.network6fld, 0, zone_ptr->ipv6.net6);
#endif

    /* cidr */
    NetworkSec.cidr6labelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                        new_field_wrap(1, 9, 11, 0, 0, 0));
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(NetworkSec.cidr6labelfld, 0, gettext("IPv6 CIDR"));
#endif
    field_opts_off(NetworkSec.cidr6labelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.cidr6fld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                   new_field_wrap(1, 3, 12, 1, 0, 0));
#ifdef IPV6_ENABLED
    char cidr[8] = "";
    snprintf(cidr, sizeof(cidr), "%d", zone_ptr->ipv6.cidr6);
    set_field_buffer_wrap(NetworkSec.cidr6fld, 0, cidr);
#endif

    /* anti-spoof loopback */
    NetworkSec.loopbacklabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                           new_field_wrap(1, 8, 4, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.loopbacklabelfld, 0, gettext("Loopback"));
    field_opts_off(NetworkSec.loopbacklabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.loopbackbracketsfld =
            (zonessec_ctx.edit_zone.fields[field_num] =
                            new_field_wrap(1, 3, 4, 32, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.loopbackbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.loopbackbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.loopbackfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                      new_field_wrap(1, 1, 4, 33, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.loopbackfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "loopback")
                    ? "X"
                    : " ");

    /* anti-spoof class-a */
    NetworkSec.classalabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 8, 5, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classalabelfld, 0, gettext("Class A"));
    field_opts_off(NetworkSec.classalabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classabracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 5, 32, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classabracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.classabracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classafld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 5, 33, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classafld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "class-a")
                    ? "X"
                    : " ");

    /* anti-spoof class-b */
    NetworkSec.classblabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 8, 6, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classblabelfld, 0, gettext("Class B"));
    field_opts_off(NetworkSec.classblabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classbbracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 6, 32, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classbbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.classbbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classbfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 6, 33, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classbfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "class-b")
                    ? "X"
                    : " ");

    /* anti-spoof class-c */
    NetworkSec.classclabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 8, 7, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classclabelfld, 0, gettext("Class C"));
    field_opts_off(NetworkSec.classclabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classcbracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 7, 32, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classcbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.classcbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classcfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 7, 33, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classcfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "class-c")
                    ? "X"
                    : " ");

    /* anti-spoof class-d */
    NetworkSec.classdlabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 8, 8, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classdlabelfld, 0, gettext("Class D"));
    field_opts_off(NetworkSec.classdlabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classdbracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 8, 32, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classdbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.classdbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classdfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 8, 33, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classdfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "class-d")
                    ? "X"
                    : " ");

    /* anti-spoof class-e */
    NetworkSec.classelabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 8, 9, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classelabelfld, 0, gettext("Class E"));
    field_opts_off(NetworkSec.classelabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classebracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 9, 32, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classebracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.classebracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.classefld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 9, 33, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.classefld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "class-e")
                    ? "X"
                    : " ");

    /* anti-spoof testnet */
    NetworkSec.testnetlabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                          new_field_wrap(1, 14, 4, 37, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.testnetlabelfld, 0, gettext("Test-net"));
    field_opts_off(NetworkSec.testnetlabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.testnetbracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                             new_field_wrap(1, 3, 4, 52, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.testnetbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.testnetbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.testnetfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                     new_field_wrap(1, 1, 4, 53, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.testnetfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "test-net")
                    ? "X"
                    : " ");

    /* anti-spoof link local net */
    NetworkSec.lnklocnetlabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 14, 5, 37, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            NetworkSec.lnklocnetlabelfld, 0, gettext("Link local net"));
    field_opts_off(NetworkSec.lnklocnetlabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.lnklocnetbracketsfld =
            (zonessec_ctx.edit_zone.fields[field_num] =
                            new_field_wrap(1, 3, 5, 52, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.lnklocnetbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.lnklocnetbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.lnklocnetfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                       new_field_wrap(1, 1, 5, 53, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.lnklocnetfld, 0,
            protectrule_loaded(&zone_ptr->ProtectList, "protect", "spoofing",
                    "lnk-loc-net")
                    ? "X"
                    : " ");

    /* anti-spoof link local net */
    NetworkSec.iana08labelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 14, 6, 37, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            NetworkSec.iana08labelfld, 0, gettext("0.0.0.0/8 res."));
    field_opts_off(NetworkSec.iana08labelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.iana08bracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 6, 52, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.iana08bracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.iana08bracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.iana08fld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 6, 53, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.iana08fld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "iana-0/8")
                    ? "X"
                    : " ");

    /* anti-spoof link local net */
    NetworkSec.brdsrclabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 14, 7, 37, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            NetworkSec.brdsrclabelfld, 0, gettext("Broadcast src."));
    field_opts_off(NetworkSec.brdsrclabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.brdsrcbracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 7, 52, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.brdsrcbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.brdsrcbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.brdsrcfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 7, 53, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.brdsrcfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "brdcst-src")
                    ? "X"
                    : " ");

    /* anti-spoof link local net */
    NetworkSec.brddstlabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                         new_field_wrap(1, 14, 8, 37, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            NetworkSec.brddstlabelfld, 0, gettext("Broadcast dst."));
    field_opts_off(NetworkSec.brddstlabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.brddstbracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                            new_field_wrap(1, 3, 8, 52, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.brddstbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.brddstbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.brddstfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                    new_field_wrap(1, 1, 8, 53, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.brddstfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "protect", "spoofing", "brdcst-dst")
                    ? "X"
                    : " ");

    /* DHCP Server */
    NetworkSec.dhcpsrvlabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                          new_field_wrap(1, 14, 4, 57, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            NetworkSec.dhcpsrvlabelfld, 0, gettext("DHCP Server"));
    field_opts_off(NetworkSec.dhcpsrvlabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.dhcpsrvbracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                             new_field_wrap(1, 3, 4, 71, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.dhcpsrvbracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.dhcpsrvbracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.dhcpsrvfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                     new_field_wrap(1, 1, 4, 72, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.dhcpsrvfld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "accept", "dhcp-server", NULL)
                    ? "X"
                    : " ");

    /* DHCP Client */
    NetworkSec.dhcpclilabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                          new_field_wrap(1, 14, 5, 57, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            NetworkSec.dhcpclilabelfld, 0, gettext("DHCP Client"));
    field_opts_off(NetworkSec.dhcpclilabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.dhcpclibracketsfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                             new_field_wrap(1, 3, 5, 71, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.dhcpclibracketsfld, 0, "[ ]");
    field_opts_off(NetworkSec.dhcpclibracketsfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.dhcpclifld = (zonessec_ctx.edit_zone.fields[field_num] =
                                     new_field_wrap(1, 1, 5, 72, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.dhcpclifld, 0,
            protectrule_loaded(
                    &zone_ptr->ProtectList, "accept", "dhcp-client", NULL)
                    ? "X"
                    : " ");

    /* comment field */
    comment_y = 5;
    comment_x = 48;

    /* comment */
    NetworkSec.commentlabelfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                          new_field_wrap(1, 16, 13, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(NetworkSec.commentlabelfld, 0, gettext("Comment"));
    field_opts_off(NetworkSec.commentlabelfld, O_AUTOSKIP | O_ACTIVE);

    NetworkSec.commentfld =
            (zonessec_ctx.edit_zone.fields[field_num] =
                            new_field_wrap(comment_y, comment_x, 14, 1, 0, 0));
    field_num++;

    NetworkSec.warningfld = (zonessec_ctx.edit_zone.fields[field_num] =
                                     new_field_wrap(1, width - 4, 1, 0, 0, 0));

    field_opts_off(NetworkSec.warningfld, O_VISIBLE | O_ACTIVE);
    field_num++;

    /* terminate */
    zonessec_ctx.edit_zone.fields[field_num] = NULL;

    vrmr_fatal_if(zonessec_ctx.edit_zone.n_fields != field_num);

    /* read the comment from backend */
    if (vctx->zf->ask(vctx->zone_backend, zone_ptr->name, "COMMENT",
                zonessec_ctx.comment, sizeof(zonessec_ctx.comment),
                VRMR_TYPE_NETWORK, 0) < 0)
        vrmr_error(-1, VR_ERR, gettext("error while loading the comment."));

    set_field_buffer_wrap(NetworkSec.commentfld, 0, zonessec_ctx.comment);

    /* create window and panel */
    zonessec_ctx.edit_zone.win = create_newwin(height, width, starty, startx,
            gettext("Edit Zone: Network"), vccnf.color_win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.panel[0] = new_panel(zonessec_ctx.edit_zone.win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.panel[0]);
    keypad(zonessec_ctx.edit_zone.win, TRUE);

    /* set field options */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        set_field_back(zonessec_ctx.edit_zone.fields[i], vccnf.color_win);
        field_opts_off(zonessec_ctx.edit_zone.fields[i], O_AUTOSKIP);
        set_field_status(zonessec_ctx.edit_zone.fields[i], FALSE);
    }

    set_field_back(NetworkSec.activefld, vccnf.color_win_rev);
    set_field_back(NetworkSec.networkfld, vccnf.color_win_rev);
    set_field_back(NetworkSec.netmaskfld, vccnf.color_win_rev);
    set_field_back(NetworkSec.network6fld, vccnf.color_win_rev);
    set_field_back(NetworkSec.cidr6fld, vccnf.color_win_rev);
    set_field_back(NetworkSec.commentfld, vccnf.color_win_rev);

    set_field_fore(NetworkSec.warningfld, vccnf.color_win_warn | A_BOLD);
    set_field_just(NetworkSec.warningfld, JUSTIFY_CENTER);

#ifndef IPV6_ENABLED
    set_field_back(NetworkSec.network6labelfld, vccnf.color_win | A_BOLD);
    field_opts_on(NetworkSec.network6labelfld, O_AUTOSKIP);
    field_opts_off(NetworkSec.network6labelfld, O_ACTIVE);

    set_field_back(NetworkSec.network6fld, vccnf.color_win | A_BOLD);
    field_opts_on(NetworkSec.network6fld, O_AUTOSKIP);
    field_opts_off(NetworkSec.network6fld, O_ACTIVE);

    set_field_back(NetworkSec.cidr6labelfld, vccnf.color_win | A_BOLD);
    field_opts_on(NetworkSec.cidr6labelfld, O_AUTOSKIP);
    field_opts_off(NetworkSec.cidr6labelfld, O_ACTIVE);

    set_field_back(NetworkSec.cidr6fld, vccnf.color_win | A_BOLD);
    field_opts_on(NetworkSec.cidr6fld, O_AUTOSKIP);
    field_opts_off(NetworkSec.cidr6fld, O_ACTIVE);
#endif

    /* Create the form and post it */
    zonessec_ctx.edit_zone.form = new_form(zonessec_ctx.edit_zone.fields);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.form);
    scale_form(zonessec_ctx.edit_zone.form, &rows, &cols);
    set_form_win(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.sub =
            derwin(zonessec_ctx.edit_zone.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.sub);
    set_form_sub(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.sub);
    post_form(zonessec_ctx.edit_zone.form);

    /* the labels */
    mvwprintw(zonessec_ctx.edit_zone.win, 1, 2, "%s: %s", gettext("Name"),
            zone_ptr->name);
    mvwprintw(zonessec_ctx.edit_zone.win, 3, 30, gettext("Anti-spoofing"));

    //    mvwprintw(zonessec_ctx.edit_zone.win, 12, 54, "Press <F6> to assign");
    //    mvwprintw(zonessec_ctx.edit_zone.win, 13, 54, "(an) interface(s) to");
    //    mvwprintw(zonessec_ctx.edit_zone.win, 14, 54, "this network.");

    mvwprintw(zonessec_ctx.edit_zone.win, 12, 62, "%s", gettext("Hosts"));
    mvwprintw(zonessec_ctx.edit_zone.win, 12, 70, "%4d",
            vrmr_count_zones(zones, VRMR_TYPE_HOST, zone_ptr->network_name,
                    zone_ptr->zone_name));
    mvwprintw(zonessec_ctx.edit_zone.win, 13, 62, "%s", gettext("Groups"));
    mvwprintw(zonessec_ctx.edit_zone.win, 13, 70, "%4d",
            vrmr_count_zones(zones, VRMR_TYPE_GROUP, zone_ptr->network_name,
                    zone_ptr->zone_name));
}

/*  edit_zone_network_save

    Returncodes:
         1: ok, changes
         0: ok, no changes
        -1: error
*/
static int validate_network_pair(const char *network, const char *netmask)
{
    struct in_addr naddr, maddr;
    uint32_t n = 0, m = 0, inv = 0;

    if (network == NULL || netmask == NULL || network[0] == '\0' ||
            netmask[0] == '\0')
        return (-1);
    if (inet_pton(AF_INET, network, &naddr) != 1 ||
            inet_pton(AF_INET, netmask, &maddr) != 1)
        return (-1);
    n = ntohl(naddr.s_addr);
    m = ntohl(maddr.s_addr);
    inv = ~m;
    if ((inv & (inv + 1)) != 0)
        return (-1);
    if ((n & m) != n)
        return (-1);
    return (0);
}

static int edit_zone_network_save(
        struct vrmr_ctx *vctx, struct vrmr_zone *zone_ptr)
{
    int retval = 0;
    char old_network[16] = "", old_netmask[16] = "";
    char old_network6[VRMR_MAX_IPV6_ADDR_LEN] = "";
    char comment[512] = "", cidrstr[16] = "";
    int old_cidr = 0;
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_zone tmp = *zone_ptr;
    int active = 0;
    size_t i = 0;
    int ch_active = 0, ch_network = 0, ch_netmask = 0, ch_network6 = 0;
    int ch_cidr = 0, ch_comment = 0, rules_changed = 0;
    vrmr_fatal_if_null(zone_ptr);
    config_audit_clear();
    vrmr_list_setup(&tmp.ProtectList, free);
    old_network[0] = '\0';
    old_netmask[0] = '\0';
    old_network6[0] = '\0';
    old_cidr = tmp.ipv6.cidr6;
    active = tmp.active;

    /* first pass: collect and validate edited fields on the draft */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        if (field_status(zonessec_ctx.edit_zone.fields[i]) == FALSE)
            continue;

        if (zonessec_ctx.edit_zone.fields[i] == NetworkSec.activefld) {
            ch_active = 1;
            retval = 1;
            if (strncasecmp(field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                        STR_YES, StrLen(STR_YES)) == 0) {
                tmp.active = 1;
            } else {
                tmp.active = 0;
            }
        } else if (zonessec_ctx.edit_zone.fields[i] == NetworkSec.networkfld) {
            ch_network = 1;
            retval = 1;
            (void)strlcpy(old_network, tmp.ipv4.network,
                    sizeof(old_network));
            copy_field2buf(tmp.ipv4.network,
                    field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                    sizeof(tmp.ipv4.network));
        } else if (zonessec_ctx.edit_zone.fields[i] == NetworkSec.netmaskfld) {
            ch_netmask = 1;
            retval = 1;
            (void)strlcpy(old_netmask, tmp.ipv4.netmask,
                    sizeof(old_netmask));
            copy_field2buf(tmp.ipv4.netmask,
                    field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                    sizeof(tmp.ipv4.netmask));
        } else if (zonessec_ctx.edit_zone.fields[i] == NetworkSec.network6fld) {
#ifdef IPV6_ENABLED
            ch_network6 = 1;
            retval = 1;
            (void)strlcpy(old_network6, tmp.ipv6.net6, sizeof(old_network6));
            copy_field2buf(tmp.ipv6.net6,
                    field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                    sizeof(tmp.ipv6.net6));
            if (tmp.ipv6.net6[0] != '\0' &&
                    vrmr_check_ipv6address(NULL, NULL, tmp.ipv6.net6, 0) !=
                            1) {
                vrmr_error(-1, VR_ERR,
                        gettext("network address '%s' is not a valid ipv6 "
                                "address."),
                        tmp.ipv6.net6);
                config_audit_clear();
                vrmr_list_cleanup(&tmp.ProtectList);
                return (-1);
            }
#endif
        } else if (zonessec_ctx.edit_zone.fields[i] == NetworkSec.cidr6fld) {
#ifdef IPV6_ENABLED
            ch_cidr = 1;
            retval = 1;
            copy_field2buf(cidrstr,
                    field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                    sizeof(cidrstr));
            if (cidrstr[0] != '\0') {
                char *end = NULL;
                long v = 0;

                if (vrmr_check_ipv6cidr(cidrstr) < 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("'%s' is not a valid ipv6 cidr."),
                            cidrstr);
                    config_audit_clear();
                    vrmr_list_cleanup(&tmp.ProtectList);
                    return (-1);
                }
                v = strtol(cidrstr, &end, 10);
                tmp.ipv6.cidr6 = (int)v;
            } else {
                tmp.ipv6.cidr6 = -1;
            }
#endif
        } else if (zonessec_ctx.edit_zone.fields[i] == NetworkSec.commentfld) {
            ch_comment = 1;
            retval = 1;
            (void)field_buffer_trimmed(
                    zonessec_ctx.edit_zone.fields[i], comment, sizeof(comment));
        } else if (zonessec_ctx.edit_zone.fields[i] == NetworkSec.loopbackfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.classafld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.classbfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.classcfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.classdfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.classefld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.testnetfld ||
                   zonessec_ctx.edit_zone.fields[i] ==
                           NetworkSec.lnklocnetfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.iana08fld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.brdsrcfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.brddstfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.dhcpsrvfld ||
                   zonessec_ctx.edit_zone.fields[i] == NetworkSec.dhcpclifld) {
            retval = 1;
            rules_changed = 1;
        }
    }

    if ((ch_network || ch_netmask) &&
            validate_network_pair(tmp.ipv4.network, tmp.ipv4.netmask) < 0) {
        vrmr_error(-1, VR_ERR,
                gettext("network '%s' is not valid for netmask '%s'."),
                tmp.ipv4.network, tmp.ipv4.netmask);
        config_audit_clear();
        vrmr_list_cleanup(&tmp.ProtectList);
        return (-1);
    }

    /* second pass: write all validated fields to the backend */
    if (ch_active) {
        if (vctx->zf->tell(vctx->zone_backend, tmp.name, "ACTIVE",
                    tmp.active ? "Yes" : "No", 1, VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
            goto fail;
        }
        tmp.status = VRMR_ST_CHANGED;
        config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_NETWORK,
                tmp.name, STR_HAS_BEEN_CHANGED, STR_ACTIVE,
                STR_IS_NOW_SET_TO, tmp.active ? STR_YES : STR_NO, STR_WAS,
                active ? STR_YES : STR_NO);
    }
    if (ch_network) {
        if (vctx->zf->tell(vctx->zone_backend, tmp.name, "NETWORK",
                    tmp.ipv4.network, 1, VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
            goto fail;
        }
        tmp.status = VRMR_ST_CHANGED;
        config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_NETWORK,
                tmp.name, STR_HAS_BEEN_CHANGED, STR_NETADDR, STR_IS_NOW_SET_TO,
                tmp.ipv4.network, STR_WAS, old_network);
    }
    if (ch_netmask) {
        if (vctx->zf->tell(vctx->zone_backend, tmp.name, "NETMASK",
                    tmp.ipv4.netmask, 1, VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
            goto fail;
        }
        tmp.status = VRMR_ST_CHANGED;
        config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_NETWORK,
                tmp.name, STR_HAS_BEEN_CHANGED, STR_NETMASK, STR_IS_NOW_SET_TO,
                tmp.ipv4.netmask, STR_WAS, old_netmask);
    }
#ifdef IPV6_ENABLED
    if (ch_network6) {
        if (vctx->zf->tell(vctx->zone_backend, tmp.name, "IPV6NETWORK",
                    tmp.ipv6.net6, 1, VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
            goto fail;
        }
        tmp.status = VRMR_ST_CHANGED;
        config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').",
                STR_IP6NETWORK, tmp.name, STR_HAS_BEEN_CHANGED, STR_NETADDR,
                STR_IS_NOW_SET_TO, tmp.ipv6.net6, STR_WAS, old_network6);
    }
    if (ch_cidr) {
        if (vctx->zf->tell(vctx->zone_backend, tmp.name, "IPV6CIDR", cidrstr,
                    1, VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
            goto fail;
        }
        tmp.status = VRMR_ST_CHANGED;
        config_audit_queue("%s '%s' %s: %s %s '%d' (%s: '%d').", STR_IP6CIDR,
                tmp.name, STR_HAS_BEEN_CHANGED, STR_NETMASK, STR_IS_NOW_SET_TO,
                tmp.ipv6.cidr6, STR_WAS, old_cidr);
    }
#else
    (void)old_network6;
    (void)ch_network6;
    (void)cidrstr;
    (void)old_cidr;
    (void)ch_cidr;
#endif
    if (ch_comment) {
        if (vctx->zf->tell(vctx->zone_backend, tmp.name, "COMMENT", comment,
                    1, VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
            goto fail;
        }
        config_audit_queue("%s '%s' %s: %s.", STR_NETWORK, tmp.name,
                STR_HAS_BEEN_CHANGED, STR_COMMENT_CHANGED);
    }
    if (rules_changed == 1) {
        if (edit_zone_network_save_protectrules(vctx, &tmp) < 0)
            goto fail;
        tmp.status = VRMR_ST_CHANGED;
        config_audit_queue("%s '%s' %s: %s: %s: %u (%s).", STR_NETWORK,
                tmp.name, STR_HAS_BEEN_CHANGED, STR_RULES_ARE_CHANGED,
                STR_NUMBER_OF_RULES, tmp.ProtectList.len, STR_LISTED_BELOW);
        for (i = 1, d_node = tmp.ProtectList.top; d_node;
                d_node = d_node->next, i++) {
            vrmr_fatal_if_null(d_node->data);
            rule_ptr = d_node->data;
            if (rule_ptr->action == VRMR_AT_PROTECT) {
                if (rule_ptr->source[0] != '\0')
                    config_audit_queue("%2d: %s against %s from %s", (int)i,
                            vrmr_rules_itoaction(rule_ptr->action),
                            rule_ptr->danger, rule_ptr->source);
                else
                    config_audit_queue("%2d: %s against %s", (int)i,
                            vrmr_rules_itoaction(rule_ptr->action),
                            rule_ptr->danger);
            } else {
                config_audit_queue("%2d: %s %s", (int)i,
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service);
            }
        }
    }

    if (rules_changed == 1) {
        struct vrmr_list new_prot = tmp.ProtectList;

        vrmr_list_cleanup(&zone_ptr->ProtectList);
        *zone_ptr = tmp;
        zone_ptr->ProtectList = new_prot;
    } else {
        struct vrmr_list old_prot = zone_ptr->ProtectList;

        *zone_ptr = tmp;
        zone_ptr->ProtectList = old_prot;
    }
    vrmr_list_setup(&tmp.ProtectList, free);
    config_audit_commit();
    return (retval);

fail:
    config_audit_clear();
    vrmr_list_cleanup(&tmp.ProtectList);
    return (-1);
}

static void edit_zone_network_destroy(void)
{
    size_t i = 0;

    /* unpost form and free the memory */
    if (zonessec_ctx.edit_zone.form != NULL) {
        unpost_form(zonessec_ctx.edit_zone.form);
        free_form(zonessec_ctx.edit_zone.form);
        zonessec_ctx.edit_zone.form = NULL;
    }
    if (zonessec_ctx.edit_zone.fields != NULL) {
        for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
            if (zonessec_ctx.edit_zone.fields[i] != NULL)
                free_field(zonessec_ctx.edit_zone.fields[i]);
        }
        free(zonessec_ctx.edit_zone.fields);
        zonessec_ctx.edit_zone.fields = NULL;
    }
    zonessec_ctx.edit_zone.n_fields = 0;
    if (zonessec_ctx.edit_zone.panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_zone.panel[0]);
        zonessec_ctx.edit_zone.panel[0] = NULL;
    }
    if (zonessec_ctx.edit_zone.sub != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.sub);
        zonessec_ctx.edit_zone.sub = NULL;
    }
    if (zonessec_ctx.edit_zone.win != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.win);
        zonessec_ctx.edit_zone.win = NULL;
    }
    /* reset the comment field */
    zonessec_ctx.comment[0] = '\0';
}

static void zones_edit_network_update_warning(struct vrmr_zone *zone_ptr)
{
    if (NetworkSec.warningfld == NULL || NetworkSec.activefld == NULL)
        return;
    if (zone_ptr->InterfaceList.len == 0) {
        set_field_buffer_wrap(NetworkSec.warningfld, 0,
                gettext("Warning: no interfaces attached!"));
        field_opts_on(NetworkSec.warningfld, O_VISIBLE);
        set_field_status(NetworkSec.warningfld, FALSE);
    } else if (strncasecmp(field_buffer(NetworkSec.activefld, 0), STR_YES,
                       StrLen(STR_YES)) == 0 &&
               vrmr_zones_active(zone_ptr) == 0) {
        set_field_buffer_wrap(NetworkSec.warningfld, 0,
                gettext("Note: parent zone is inactive."));
        field_opts_on(NetworkSec.warningfld, O_VISIBLE);
        set_field_status(NetworkSec.warningfld, FALSE);
    } else {
        field_opts_off(NetworkSec.warningfld, O_VISIBLE);
    }
}

struct zones_edit_network_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_interfaces *interfaces;
    struct vrmr_zone *zone_ptr;
    char *name;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    int retval;
    FIELD *cur;
    FIELD *prev;
    struct ui_topbar topbar;
    const char *key_choices[3];
    const char *cmd_choices[3];
};

static int zones_edit_network_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_network_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F6";
    ctx->key_choices[2] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("interfaces");
    ctx->cmd_choices[2] = gettext("back");
    ctx->topbar.title = gettext("Network");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 3;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_edit_network_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_edit_network_ctx *ctx = view->ctx;
    int height = 21, width = 78, startx = 0, starty = 0;
    int rows = 0, cols = 0;
    struct zones_form_snapshot snap;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    memset(&snap, 0, sizeof(snap));
    snap.cur = -1;
    if (ctx->built) {
        zones_form_snapshot_capture(&snap);
        edit_zone_network_destroy();
    }
    ctx->force_rebuild = false;

    VrWinGetOffset(-1, -1, height, width, 4, zonessec_ctx.n_xre + 1, &starty,
            &startx);
    edit_zone_network_init(ctx->vctx, ctx->zones, ctx->name, height, width,
            starty, startx, ctx->zone_ptr);
    if (snap.n > 0) {
        zones_form_snapshot_restore(&snap);
        zones_form_snapshot_free(&snap);
    }
    zones_edit_network_update_warning(ctx->zone_ptr);
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);
    ctx->prev = NULL;
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_edit_network_draw(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_network_ctx *ctx = view->ctx;

    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.edit_zone.form != NULL) {
        draw_field_active_mark(ctx->cur, ctx->prev,
                zonessec_ctx.edit_zone.win, zonessec_ctx.edit_zone.form,
                vccnf.color_win_mark | A_BOLD);
    }
    zones_draw_chrome(view, app);
}

static int zones_edit_network_key(
        struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_edit_network_ctx *ctx = view->ctx;
    FIELD *cur = ctx->cur;
    int not_defined = 0;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    vrmr_fatal_if_null(cur);
    if (cur == NetworkSec.commentfld) {
        not_defined = !(nav_field_comment(zonessec_ctx.edit_zone.form, ch));
    } else if (cur == NetworkSec.activefld) {
        not_defined = !(nav_field_yesno(zonessec_ctx.edit_zone.form, ch));
    } else if (cur == NetworkSec.networkfld ||
               cur == NetworkSec.network6fld ||
               cur == NetworkSec.netmaskfld || cur == NetworkSec.cidr6fld) {
        not_defined = !(nav_field_simpletext(zonessec_ctx.edit_zone.form, ch));
    } else if (cur == NetworkSec.loopbackfld || cur == NetworkSec.classafld ||
               cur == NetworkSec.classbfld || cur == NetworkSec.classcfld ||
               cur == NetworkSec.classdfld || cur == NetworkSec.classefld ||
               cur == NetworkSec.testnetfld ||
               cur == NetworkSec.lnklocnetfld ||
               cur == NetworkSec.iana08fld || cur == NetworkSec.brdsrcfld ||
               cur == NetworkSec.brddstfld || cur == NetworkSec.dhcpsrvfld ||
               cur == NetworkSec.dhcpclifld) {
        not_defined = !(nav_field_toggleX(zonessec_ctx.edit_zone.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined == 1) {
        switch (ch) {
            case KEY_F(6):
            case 'e':
            case 'E':
                edit_zone_network_interfaces(
                        ctx->vctx, ctx->interfaces, ctx->zone_ptr);
                break;

            case KEY_DOWN:
            case 10:
            case 9:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_NEXT_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;

            case KEY_UP:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_PREV_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;

            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                if (edit_zone_network_save(ctx->vctx, ctx->zone_ptr) < 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("saving to backend failed"));
                    ctx->retval = -1;
                }
                view->done = true;
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:ZONES:NETWORK:EDIT]:");
                break;
        }
    }

    ctx->prev = ctx->cur;
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);
    zones_edit_network_update_warning(ctx->zone_ptr);
    return 0;
}

static void zones_edit_network_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.edit_zone.form != NULL)
        pos_form_cursor(zonessec_ctx.edit_zone.form);
}

static WINDOW *zones_edit_network_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.edit_zone.win;
}

static void zones_edit_network_destroy_view(struct ui_view *view)
{
    (void)view;
    edit_zone_network_destroy();
}

static const struct ui_topbar *zones_edit_network_topbar(struct ui_view *view)
{
    struct zones_edit_network_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_edit_network_ops = {
    .name = "zones-edit-network",
    .enter = zones_edit_network_enter,
    .layout = zones_edit_network_layout,
    .draw = zones_edit_network_draw,
    .key = zones_edit_network_key,
    .topbar = zones_edit_network_topbar,
    .cursor = zones_edit_network_cursor,
    .focus_win = zones_edit_network_focus,
    .destroy = zones_edit_network_destroy_view,
};

/*  edit_zone_network

    The TmpZone crap here is the fault of edit_zone_network_save.
    See the comment above that function for more horror...

    Returncodes:
         1: ok, changes
         0: ok, no changes
        -1: error
*/
static int edit_zone_network(struct vrmr_ctx *vctx, struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, char *name)
{
    struct ui_app *app = ui_app_current();
    struct zones_edit_network_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(interfaces);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.interfaces = interfaces;
    ctx.name = name;
    ctx.zone_ptr = vrmr_search_zonedata(zones, name);
    vrmr_fatal_if_null(ctx.zone_ptr);

    view = ui_view_new(&zones_edit_network_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    edit_zone_network_destroy();
    zones_set_status(app, gettext("Ready."));
    return ctx.retval;
}

static void zones_section_menu_networks_init(
        const struct vrmr_zones *zones, char *zonename)
{
    int height, width, startx, starty, maxy;
    struct vrmr_list_node *d_node = NULL;
    char temp[64] = "", /* set to twice 32 because it
           can contain widec */
            *desc_ptr = NULL;
    size_t i = 0;

    /* safety */
    vrmr_fatal_if_null(zonename);
    vrmr_fatal_if_null(zones);

    /* get screen dimentions */
    maxy = getmaxy(stdscr);

    /* count how many networks there are */
    zonessec_ctx.network_n = 0;

    /* count the networks */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_NETWORK &&
                strcmp(zone_ptr->zone_name, zonename) == 0)
            zonessec_ctx.network_n++;
    }

    vrmr_list_setup(&zonessec_ctx.network_desc_list, free);

    zonessec_ctx.networkitems =
            (ITEM **)calloc(zonessec_ctx.network_n + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", zonessec_ctx.networkitems);

    /* now load the items */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_NETWORK &&
                strcmp(zone_ptr->zone_name, zonename) == 0) {
            if (zone_ptr->ipv4.network[0] == '\0' ||
                    zone_ptr->ipv4.netmask[0] == '\0')
                /* TRANSLATORS: max 32 chars */
                snprintf(temp, sizeof(temp),
                        gettext("No network/netmask defined."));
            else
                snprintf(temp, sizeof(temp), "%s/%s", zone_ptr->ipv4.network,
                        zone_ptr->ipv4.netmask);

            desc_ptr = strdup(temp);
            vrmr_fatal_alloc("strdup", desc_ptr);

            vrmr_fatal_if(vrmr_list_append(&zonessec_ctx.network_desc_list,
                                  desc_ptr) == NULL);

            vrmr_fatal_if(i > zonessec_ctx.network_n);
            zonessec_ctx.networkitems[i] =
                    new_item(zone_ptr->network_name, desc_ptr);
            vrmr_fatal_if_null(zonessec_ctx.networkitems[i]);
            i++;
        }
    }
    zonessec_ctx.networkitems[zonessec_ctx.network_n] = (ITEM *)NULL;

    if (zonessec_ctx.network_n > 0) {
        zonessec_ctx.n_top = zonessec_ctx.networkitems[0];
        zonessec_ctx.n_bot =
                zonessec_ctx.networkitems[zonessec_ctx.network_n - 1];
    } else {
        zonessec_ctx.n_top = NULL;
        zonessec_ctx.n_bot = NULL;
    }

    zonessec_ctx.n_menu = new_menu((ITEM **)zonessec_ctx.networkitems);
    vrmr_fatal_if_null(zonessec_ctx.n_menu);

    starty = 4;
    height = (int)(zonessec_ctx.network_n + 9);
    width = VRMR_MAX_NETWORK + 32 + 4;

    if (maxy < starty + height + 4) {
        height = maxy - (2 * starty);
    }

    /* place on the same y as zones list */
    VrWinGetOffset(
            -1, -1, height, width, 4, zonessec_ctx.z_xre + 1, &starty, &startx);
    zonessec_ctx.n_yle = starty + height;
    zonessec_ctx.n_xre = startx + width;

    zonessec_ctx.n_win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(zonessec_ctx.n_win);
    zonessec_ctx.n_panel[0] = new_panel(zonessec_ctx.n_win);
    vrmr_fatal_if_null(zonessec_ctx.n_panel[0]);
    wbkgd(zonessec_ctx.n_win, vccnf.color_win);
    keypad(zonessec_ctx.n_win, TRUE);

    set_menu_win(zonessec_ctx.n_menu, zonessec_ctx.n_win);
    zonessec_ctx.n_sub =
            derwin(zonessec_ctx.n_win, height - 8, width - 2, 3, 1);
    vrmr_fatal_if_null(zonessec_ctx.n_sub);
    set_menu_sub(zonessec_ctx.n_menu, zonessec_ctx.n_sub);
    set_menu_format(zonessec_ctx.n_menu, height - 9, 1);

    box(zonessec_ctx.n_win, 0, 0);
    print_in_middle(zonessec_ctx.n_win, 1, 0, width, gettext("Networks"),
            vccnf.color_win);
    mvwaddch(zonessec_ctx.n_win, 2, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.n_win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.n_win, 2, width - 1, ACS_RTEE);

    set_menu_back(zonessec_ctx.n_menu, vccnf.color_win);
    set_menu_fore(zonessec_ctx.n_menu, vccnf.color_win_rev);
    post_menu(zonessec_ctx.n_menu);

    mvwaddch(zonessec_ctx.n_win, height - 6, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.n_win, height - 6, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.n_win, height - 6, width - 1, ACS_RTEE);

    mvwprintw(zonessec_ctx.n_win, height - 5, 2, "<RET> %s",
            gettext("to enter the hosts/groups of this network"));
    mvwprintw(zonessec_ctx.n_win, height - 4, 2, "<INS> %s", STR_NEW);
    mvwprintw(zonessec_ctx.n_win, height - 3, 2, "<DEL> %s", STR_REMOVE);
    mvwprintw(zonessec_ctx.n_win, height - 2, 2, "< e > %s", STR_EDIT);

    /* create the top and bottom fields */
    zonessec_ctx.n_win_top = newwin(1, 6, starty + 2, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.n_win_top);
    wbkgd(zonessec_ctx.n_win_top, vccnf.color_win);
    zonessec_ctx.n_panel_top[0] = new_panel(zonessec_ctx.n_win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.n_win_top, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.n_panel_top[0]);

    zonessec_ctx.n_win_bot =
            newwin(1, 6, starty + height - 6, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.n_win_bot);
    wbkgd(zonessec_ctx.n_win_bot, vccnf.color_win);
    zonessec_ctx.n_panel_bot[0] = new_panel(zonessec_ctx.n_win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.n_win_bot, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.n_panel_bot[0]);
}

static void zones_section_menu_networks_destroy(void)
{
    size_t i = 0;

    if (zonessec_ctx.n_menu != NULL) {
        (void)unpost_menu(zonessec_ctx.n_menu);
        (void)free_menu(zonessec_ctx.n_menu);
        zonessec_ctx.n_menu = NULL;
    }
    if (zonessec_ctx.n_sub != NULL) {
        (void)ui_delwin(zonessec_ctx.n_sub);
        zonessec_ctx.n_sub = NULL;
    }
    if (zonessec_ctx.networkitems != NULL) {
        for (i = 0; i < zonessec_ctx.network_n; ++i) {
            if (zonessec_ctx.networkitems[i] != NULL)
                (void)free_item(zonessec_ctx.networkitems[i]);
        }
        free(zonessec_ctx.networkitems);
        zonessec_ctx.networkitems = NULL;
    }
    zonessec_ctx.network_n = 0;
    zonessec_ctx.n_top = NULL;
    zonessec_ctx.n_bot = NULL;
    vrmr_list_cleanup(&zonessec_ctx.network_desc_list);
    if (zonessec_ctx.n_panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.n_panel[0]);
        zonessec_ctx.n_panel[0] = NULL;
    }
    if (zonessec_ctx.n_win != NULL) {
        (void)ui_delwin(zonessec_ctx.n_win);
        zonessec_ctx.n_win = NULL;
    }
    if (zonessec_ctx.n_panel_top[0] != NULL) {
        (void)del_panel(zonessec_ctx.n_panel_top[0]);
        zonessec_ctx.n_panel_top[0] = NULL;
    }
    if (zonessec_ctx.n_win_top != NULL) {
        (void)ui_delwin(zonessec_ctx.n_win_top);
        zonessec_ctx.n_win_top = NULL;
    }
    if (zonessec_ctx.n_panel_bot[0] != NULL) {
        (void)del_panel(zonessec_ctx.n_panel_bot[0]);
        zonessec_ctx.n_panel_bot[0] = NULL;
    }
    if (zonessec_ctx.n_win_bot != NULL) {
        (void)ui_delwin(zonessec_ctx.n_win_bot);
        zonessec_ctx.n_win_bot = NULL;
    }
}

struct zones_networks_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_interfaces *interfaces;
    struct vrmr_rules *rules;
    struct vrmr_blocklist *blocklist;
    char *zonename;
    struct vrmr_regex *reg;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    bool reset_select;
    struct ui_topbar topbar;
    const char *key_choices[7];
    const char *cmd_choices[7];
};

static int zones_networks_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_networks_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "INS";
    ctx->key_choices[2] = "DEL";
    ctx->key_choices[3] = "r";
    ctx->key_choices[4] = "RET";
    ctx->key_choices[5] = "e";
    ctx->key_choices[6] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("new");
    ctx->cmd_choices[2] = gettext("del");
    ctx->cmd_choices[3] = gettext("rename");
    ctx->cmd_choices[4] = gettext("open");
    ctx->cmd_choices[5] = gettext("edit");
    ctx->cmd_choices[6] = gettext("back");
    ctx->topbar.title = gettext("Networks");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 7;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_networks_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_networks_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, selected = 0, top = 0;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    if (ctx->built && !ctx->reset_select) {
        selected = zones_menu_current_index(zonessec_ctx.n_menu);
        top = top_row(zonessec_ctx.n_menu);
    } else {
        selected = 0;
        top = 0;
    }
    if (ctx->built)
        zones_section_menu_networks_destroy();
    ctx->force_rebuild = false;
    ctx->reset_select = false;
    zones_section_menu_networks_init(ctx->zones, ctx->zonename);
    zones_menu_select_index(zonessec_ctx.n_menu, zonessec_ctx.networkitems,
            zonessec_ctx.network_n, selected, top);
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_networks_draw(struct ui_view *view, struct ui_app *app)
{
    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.n_top != NULL && !item_visible(zonessec_ctx.n_top))
        (void)show_panel(zonessec_ctx.n_panel_top[0]);
    else
        (void)hide_panel(zonessec_ctx.n_panel_top[0]);
    if (zonessec_ctx.n_bot != NULL && !item_visible(zonessec_ctx.n_bot))
        (void)show_panel(zonessec_ctx.n_panel_bot[0]);
    else
        (void)hide_panel(zonessec_ctx.n_panel_bot[0]);
    zones_draw_chrome(view, app);
}

static int zones_networks_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_networks_ctx *ctx = view->ctx;
    int result = 0;
    size_t size = 0;
    char *vrmr_new_zone_ptr = NULL, *zonename_ptr = NULL,
         *cur_zonename_ptr = NULL, *temp_ptr = NULL, *choice_ptr = NULL;
    const char *choices[] = {
            gettext("Hosts"), gettext("Groups"), gettext("Network")};
    ITEM *cur = NULL;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    switch (ch) {
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            view->done = true;
            break;

        case 'r':
        case 'R':
            cur = current_item(zonessec_ctx.n_menu);
            if (cur) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                cur_zonename_ptr = malloc(size);
                vrmr_fatal_alloc("malloc", cur_zonename_ptr);
                (void)strlcpy(cur_zonename_ptr, (char *)item_name(cur), size);
                (void)strlcat(cur_zonename_ptr, ".", size);
                (void)strlcat(cur_zonename_ptr, ctx->zonename, size);

                vrmr_new_zone_ptr = input_box(VRMR_MAX_HOST,
                        gettext("Rename Network"),
                        gettext("Enter the new name of the network"));
                if (vrmr_new_zone_ptr != NULL) {
                    if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL,
                                NULL, NULL, ctx->reg->network_part,
                                VRMR_VERBOSE) == -1) {
                        vrmr_warning(VR_WARN,
                                gettext("invalid networkname '%s'."),
                                vrmr_new_zone_ptr);
                    } else {
                        size = StrMemLen(vrmr_new_zone_ptr) + 1 +
                               StrMemLen(ctx->zonename) + 1;
                        temp_ptr = malloc(size);
                        vrmr_fatal_alloc("malloc", temp_ptr);
                        (void)strlcpy(temp_ptr, vrmr_new_zone_ptr, size);
                        (void)strlcat(temp_ptr, ".", size);
                        (void)strlcat(temp_ptr, ctx->zonename, size);

                        if (vrmr_validate_zonename(temp_ptr, 1, NULL, NULL,
                                    NULL, ctx->reg->zonename,
                                    VRMR_VERBOSE) == 0) {
                            if (zones_rename_network_zone(ctx->vctx,
                                        ctx->zones, ctx->rules, ctx->blocklist,
                                        cur_zonename_ptr, temp_ptr,
                                        VRMR_TYPE_NETWORK, ctx->reg) < 0) {
                                vrmr_error(-1, VR_ERR,
                                        gettext("renaming network failed."));
                            } else {
                                ctx->force_rebuild = true;
                                ctx->reset_select = true;
                                ui_app_request_layout(app);
                            }
                        } else {
                            vrmr_warning(VR_WARN,
                                    gettext("'%s' is an invalid name for a "
                                            "network."),
                                    vrmr_new_zone_ptr);
                        }
                        free(temp_ptr);
                    }
                    free(vrmr_new_zone_ptr);
                }
                free(cur_zonename_ptr);
            }
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            vrmr_new_zone_ptr = input_box(VRMR_MAX_NETWORK,
                    gettext("New Network"),
                    gettext("Enter the name of the new network"));
            if (vrmr_new_zone_ptr != NULL) {
                if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL, NULL,
                            NULL, ctx->reg->network_part, VRMR_VERBOSE) ==
                        -1) {
                    vrmr_warning(VR_WARN,
                            gettext("invalid networkname '%s'."),
                            vrmr_new_zone_ptr);
                } else {
                    size = StrMemLen(vrmr_new_zone_ptr) + 1 +
                           StrMemLen(ctx->zonename) + 1;
                    temp_ptr = malloc(size);
                    vrmr_fatal_alloc("malloc", temp_ptr);
                    (void)strlcpy(temp_ptr, vrmr_new_zone_ptr, size);
                    (void)strlcat(temp_ptr, ".", size);
                    (void)strlcat(temp_ptr, ctx->zonename, size);

                    if (vrmr_validate_zonename(temp_ptr, 1, NULL, NULL, NULL,
                                ctx->reg->zonename, VRMR_VERBOSE) == 0) {
                        if (vrmr_new_zone(ctx->vctx, ctx->zones, temp_ptr,
                                    VRMR_TYPE_NETWORK) < 0) {
                            vrmr_error(-1, VR_ERR,
                                    gettext("adding network failed."));
                        } else {
                            vrmr_audit("%s '%s' %s.", STR_NETWORK, temp_ptr,
                                    STR_HAS_BEEN_CREATED);
                            (void)edit_zone_network(ctx->vctx, ctx->zones,
                                    ctx->interfaces, temp_ptr);
                            ctx->force_rebuild = true;
                            ctx->reset_select = true;
                            ui_app_request_layout(app);
                        }
                    } else {
                        vrmr_warning(VR_WARN,
                                gettext("'%s' is an invalid name for a "
                                        "network."),
                                vrmr_new_zone_ptr);
                    }
                    free(temp_ptr);
                }
                free(vrmr_new_zone_ptr);
            }
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            cur = current_item(zonessec_ctx.n_menu);
            if (cur) {
                if (vrmr_count_zones(ctx->zones, VRMR_TYPE_HOST,
                            (char *)item_name(cur), ctx->zonename) <= 0 &&
                        vrmr_count_zones(ctx->zones, VRMR_TYPE_GROUP,
                                (char *)item_name(cur), ctx->zonename) <= 0) {
                    if (confirm(gettext("Delete"),
                                gettext("This network?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 0) == 1) {
                        size = StrMemLen((char *)item_name(cur)) + 1 +
                               StrMemLen(ctx->zonename) + 1;
                        zonename_ptr = malloc(size);
                        vrmr_fatal_alloc("malloc", zonename_ptr);
                        (void)strlcpy(zonename_ptr, (char *)item_name(cur),
                                size);
                        (void)strlcat(zonename_ptr, ".", size);
                        (void)strlcat(zonename_ptr, ctx->zonename, size);

                        result = vrmr_delete_zone(ctx->vctx, ctx->zones,
                                zonename_ptr, VRMR_TYPE_NETWORK);
                        if (result < 0) {
                            vrmr_error(result, VR_ERR,
                                    gettext("deleting network failed."));
                        } else {
                            vrmr_audit("%s '%s' %s.", STR_NETWORK,
                                    zonename_ptr, STR_HAS_BEEN_DELETED);
                            ctx->force_rebuild = true;
                            ctx->reset_select = true;
                            ui_app_request_layout(app);
                        }
                        free(zonename_ptr);
                    }
                } else {
                    vrmr_error(-1, VR_ERR,
                            gettext("unable to delete: network not empty."));
                }
            }
            break;

        case KEY_DOWN:
            menu_driver(zonessec_ctx.n_menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(zonessec_ctx.n_menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(zonessec_ctx.n_menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.n_menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(zonessec_ctx.n_menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.n_menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(zonessec_ctx.n_menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(zonessec_ctx.n_menu, REQ_LAST_ITEM);
            break;

        case KEY_RIGHT:
        case 10:
        case 'b':
        case 'B':
            cur = current_item(zonessec_ctx.n_menu);
            choice_ptr = selectbox(gettext("Select"),
                    gettext("Hosts, Groups or this Network"), 3, choices, 1,
                    NULL);
            if (choice_ptr != NULL && cur != NULL) {
                if (strcmp(choice_ptr, gettext("Hosts")) == 0) {
                    (void)zones_section_menu_hosts(ctx->vctx, ctx->zones,
                            ctx->rules, ctx->blocklist, ctx->zonename,
                            (char *)item_name(cur), ctx->reg);
                } else if (strcmp(choice_ptr, gettext("Groups")) == 0) {
                    zones_section_menu_groups(ctx->vctx, ctx->zones,
                            ctx->rules, ctx->blocklist, ctx->zonename,
                            (char *)item_name(cur), ctx->reg);
                } else {
                    size = StrMemLen((char *)item_name(cur)) + 1 +
                           StrMemLen(ctx->zonename) + 1;
                    zonename_ptr = malloc(size);
                    vrmr_fatal_alloc("malloc", zonename_ptr);
                    (void)strlcpy(zonename_ptr, (char *)item_name(cur), size);
                    (void)strlcat(zonename_ptr, ".", size);
                    (void)strlcat(zonename_ptr, ctx->zonename, size);
                    if (edit_zone_network(ctx->vctx, ctx->zones,
                                ctx->interfaces, zonename_ptr) == 1) {
                        ctx->force_rebuild = true;
                        ctx->reset_select = true;
                        ui_app_request_layout(app);
                    }
                    free(zonename_ptr);
                }
                free(choice_ptr);
            }
            break;

        case 'g':
        case 'G':
            cur = current_item(zonessec_ctx.n_menu);
            if (cur) {
                zones_section_menu_groups(ctx->vctx, ctx->zones, ctx->rules,
                        ctx->blocklist, ctx->zonename, (char *)item_name(cur),
                        ctx->reg);
            }
            break;

        case 'h':
        case 'H':
            cur = current_item(zonessec_ctx.n_menu);
            if (cur) {
                (void)zones_section_menu_hosts(ctx->vctx, ctx->zones,
                        ctx->rules, ctx->blocklist, ctx->zonename,
                        (char *)item_name(cur), ctx->reg);
            }
            break;

        case 'e':
        case 'E':
        case 32:
            cur = current_item(zonessec_ctx.n_menu);
            if (cur) {
                size = StrMemLen((char *)item_name(cur)) + 1 +
                       StrMemLen(ctx->zonename) + 1;
                zonename_ptr = malloc(size);
                vrmr_fatal_alloc("malloc", zonename_ptr);
                (void)strlcpy(zonename_ptr, (char *)item_name(cur), size);
                (void)strlcat(zonename_ptr, ".", size);
                (void)strlcat(zonename_ptr, ctx->zonename, size);
                if (edit_zone_network(ctx->vctx, ctx->zones,
                            ctx->interfaces, zonename_ptr) == 1) {
                    ctx->force_rebuild = true;
                    ctx->reset_select = true;
                    ui_app_request_layout(app);
                }
                free(zonename_ptr);
            }
            break;

        case '?':
        case KEY_F(12):
            print_help(":[VUURMUUR:ZONES:NETWORKS]:");
            break;
    }
    return 0;
}

static void zones_networks_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.n_menu != NULL)
        pos_menu_cursor(zonessec_ctx.n_menu);
}

static WINDOW *zones_networks_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.n_win;
}

static void zones_networks_destroy(struct ui_view *view)
{
    (void)view;
    zones_section_menu_networks_destroy();
}

static const struct ui_topbar *zones_networks_topbar(struct ui_view *view)
{
    struct zones_networks_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_networks_ops = {
    .name = "zones-networks",
    .enter = zones_networks_enter,
    .layout = zones_networks_layout,
    .draw = zones_networks_draw,
    .key = zones_networks_key,
    .topbar = zones_networks_topbar,
    .cursor = zones_networks_cursor,
    .focus_win = zones_networks_focus,
    .destroy = zones_networks_destroy,
};

static void zones_section_menu_networks(struct vrmr_ctx *vctx,
        struct vrmr_zones *zones, struct vrmr_interfaces *interfaces,
        struct vrmr_rules *rules, struct vrmr_blocklist *blocklist,
        char *zonename, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct zones_networks_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(zonename);
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(interfaces);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(rules);
    vrmr_fatal_if_null(blocklist);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.interfaces = interfaces;
    ctx.rules = rules;
    ctx.blocklist = blocklist;
    ctx.zonename = zonename;
    ctx.reg = reg;

    view = ui_view_new(&zones_networks_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    zones_section_menu_networks_destroy();
    zones_set_status(app, gettext("Ready."));
}

struct {
    FIELD *activefld, *activelabelfld,

            *commentfld, *commentlabelfld;
} ZoneSec;

static void edit_zone_zone_init(struct vrmr_ctx *vctx, struct vrmr_zones *zones,
        char *name, int height, int width, int starty, int startx,
        struct vrmr_zone *zone_ptr)
{
    int rows, cols;
    size_t i = 0;
    int comment_y = 0, comment_x = 0;
    unsigned int field_num = 0;

    /* safety */
    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(zone_ptr);
    vrmr_fatal_if_null(zones);

    /* alloc fields */
    zonessec_ctx.edit_zone.n_fields = 4;

    zonessec_ctx.edit_zone.fields = (FIELD **)calloc(
            zonessec_ctx.edit_zone.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", zonessec_ctx.edit_zone.fields);

    ZoneSec.activelabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                      new_field_wrap(1, 16, 2, 0, 0, 0));
    set_field_buffer_wrap(ZoneSec.activelabelfld, 0, gettext("Active"));
    field_opts_off(ZoneSec.activelabelfld, O_AUTOSKIP | O_ACTIVE);

    ZoneSec.activefld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                 new_field_wrap(1, 3, 3, 1, 0, 0));
    set_field_buffer_wrap(
            ZoneSec.activefld, 0, zone_ptr->active ? STR_YES : STR_NO);

    ZoneSec.commentlabelfld = (zonessec_ctx.edit_zone.fields[field_num++] =
                                       new_field_wrap(1, 16, 5, 0, 0, 0));
    set_field_buffer_wrap(ZoneSec.commentlabelfld, 0, gettext("Comment"));
    field_opts_off(ZoneSec.commentlabelfld, O_AUTOSKIP | O_ACTIVE);

    /* comment field size */
    comment_y = 5;
    comment_x = 48;
    /* create and label the comment field */
    ZoneSec.commentfld =
            (zonessec_ctx.edit_zone.fields[field_num++] =
                            new_field_wrap(comment_y, comment_x, 6, 1, 0, 0));
    /* load the comment from the backend */
    if (vctx->zf->ask(vctx->zone_backend, zone_ptr->name, "COMMENT",
                zonessec_ctx.comment, sizeof(zonessec_ctx.comment),
                VRMR_TYPE_ZONE, 0) < 0)
        vrmr_error(-1, "Error", "error while loading the comment.");

    set_field_buffer_wrap(ZoneSec.commentfld, 0, zonessec_ctx.comment);

    vrmr_fatal_if(field_num != zonessec_ctx.edit_zone.n_fields);
    zonessec_ctx.edit_zone.fields[zonessec_ctx.edit_zone.n_fields] = NULL;

    /* create the window and panel */
    zonessec_ctx.edit_zone.win = create_newwin(height, width, starty, startx,
            gettext("Edit Zone: Zone"), vccnf.color_win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.panel[0] = new_panel(zonessec_ctx.edit_zone.win);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.panel[0]);
    keypad(zonessec_ctx.edit_zone.win, TRUE);

    /* set the options */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        set_field_back(zonessec_ctx.edit_zone.fields[i], vccnf.color_win_rev);
        field_opts_off(zonessec_ctx.edit_zone.fields[i], O_AUTOSKIP);
        set_field_status(zonessec_ctx.edit_zone.fields[i], FALSE);
    }
    set_field_back(ZoneSec.activelabelfld, vccnf.color_win);
    set_field_back(ZoneSec.commentlabelfld, vccnf.color_win);

    /* Create the form and post it */
    zonessec_ctx.edit_zone.form = new_form(zonessec_ctx.edit_zone.fields);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.form);
    scale_form(zonessec_ctx.edit_zone.form, &rows, &cols);
    set_form_win(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.win);
    zonessec_ctx.edit_zone.sub =
            derwin(zonessec_ctx.edit_zone.win, rows, cols, 1, 2);
    vrmr_fatal_if_null(zonessec_ctx.edit_zone.sub);
    set_form_sub(zonessec_ctx.edit_zone.form, zonessec_ctx.edit_zone.sub);
    post_form(zonessec_ctx.edit_zone.form);

    /* draw labels and other information */
    mvwprintw(zonessec_ctx.edit_zone.win, 1, 2, "%s: %s", gettext("Name"),
            zone_ptr->name);

    mvwprintw(zonessec_ctx.edit_zone.win, 3, 35, "%s", gettext("Networks"));
    mvwprintw(zonessec_ctx.edit_zone.win, 3, 45, "%4d",
            vrmr_count_zones(zones, VRMR_TYPE_NETWORK, NULL, zone_ptr->name));
    mvwprintw(zonessec_ctx.edit_zone.win, 4, 35, "%s", gettext("Hosts"));
    mvwprintw(zonessec_ctx.edit_zone.win, 4, 45, "%4d",
            vrmr_count_zones(zones, VRMR_TYPE_HOST, NULL, zone_ptr->name));
    mvwprintw(zonessec_ctx.edit_zone.win, 5, 35, "%s", gettext("Groups"));
    mvwprintw(zonessec_ctx.edit_zone.win, 5, 45, "%4d",
            vrmr_count_zones(zones, VRMR_TYPE_GROUP, NULL, zone_ptr->name));
}

static int edit_zone_zone_save(
        struct vrmr_ctx *vctx, struct vrmr_zone *zone_ptr)
{
    int retval = 0, active = 0;
    char comment[512] = "";
    size_t i = 0;
    struct vrmr_zone tmp = *zone_ptr;

    /* safety */
    vrmr_fatal_if_null(zone_ptr);

    config_audit_clear();

    /* check for changed fields */
    for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
        /* check is field is changed */
        if (field_status(zonessec_ctx.edit_zone.fields[i]) == FALSE)
            continue;

        /* active */
        if (zonessec_ctx.edit_zone.fields[i] == ZoneSec.activefld) {
            tmp.status = VRMR_ST_CHANGED;

            active = tmp.active;

            if (strncasecmp(field_buffer(zonessec_ctx.edit_zone.fields[i], 0),
                        STR_YES, StrLen(STR_YES)) == 0) {
                tmp.active = TRUE;
            } else {
                tmp.active = FALSE;
            }

            /* save to backend */
            if (vctx->zf->tell(vctx->zone_backend, tmp.name, "ACTIVE",
                        tmp.active ? "Yes" : "No", 1,
                        VRMR_TYPE_ZONE) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                retval = -1;
            }

            /* for the log */
            config_audit_queue("%s '%s' %s: %s %s '%s' (%s: '%s').", STR_ZONE,
                    tmp.name, STR_HAS_BEEN_CHANGED, STR_ACTIVE,
                    STR_IS_NOW_SET_TO, tmp.active ? STR_YES : STR_NO,
                    STR_WAS, active ? STR_YES : STR_NO);
        }
        /* comment */
        else if (zonessec_ctx.edit_zone.fields[i] == ZoneSec.commentfld) {
            /* save the comment field to the backend */
            (void)field_buffer_trimmed(
                    zonessec_ctx.edit_zone.fields[i], comment, sizeof(comment));
            if (vctx->zf->tell(vctx->zone_backend, tmp.name, "COMMENT",
                        comment, 1, VRMR_TYPE_ZONE) < 0) {
                vrmr_error(-1, VR_ERR, gettext("saving to backend failed"));
                retval = -1;
            }

            /* example: "network 'ext' has been changed: the comment was
             * changed." */
            config_audit_queue("%s '%s' %s: %s.", STR_ZONE, tmp.name,
                    STR_HAS_BEEN_CHANGED, STR_COMMENT_CHANGED);
        } else {
            vrmr_fatal("unknown field");
        }
    }
    if (retval == 0) {
        *zone_ptr = tmp;
        config_audit_commit();
    } else {
        config_audit_clear();
    }
    return (retval);
}

static void edit_zone_zone_destroy(void)
{
    size_t i = 0;

    if (zonessec_ctx.edit_zone.form != NULL) {
        unpost_form(zonessec_ctx.edit_zone.form);
        free_form(zonessec_ctx.edit_zone.form);
        zonessec_ctx.edit_zone.form = NULL;
    }
    if (zonessec_ctx.edit_zone.fields != NULL) {
        for (i = 0; i < zonessec_ctx.edit_zone.n_fields; i++) {
            if (zonessec_ctx.edit_zone.fields[i] != NULL)
                free_field(zonessec_ctx.edit_zone.fields[i]);
        }
        free(zonessec_ctx.edit_zone.fields);
        zonessec_ctx.edit_zone.fields = NULL;
    }
    zonessec_ctx.edit_zone.n_fields = 0;
    if (zonessec_ctx.edit_zone.panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.edit_zone.panel[0]);
        zonessec_ctx.edit_zone.panel[0] = NULL;
    }
    if (zonessec_ctx.edit_zone.sub != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.sub);
        zonessec_ctx.edit_zone.sub = NULL;
    }
    if (zonessec_ctx.edit_zone.win != NULL) {
        (void)ui_delwin(zonessec_ctx.edit_zone.win);
        zonessec_ctx.edit_zone.win = NULL;
    }
    // clear comment string
    zonessec_ctx.comment[0] = '\0';
}

struct zones_edit_zone_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_zone *zone_ptr;
    char *name;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    int retval;
    FIELD *cur;
    FIELD *prev;
    struct ui_topbar topbar;
    const char *key_choices[2];
    const char *cmd_choices[2];
};

static int zones_edit_zone_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_zone_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("back");
    ctx->topbar.title = gettext("Edit Zone");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 2;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_edit_zone_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_edit_zone_ctx *ctx = view->ctx;
    int height = 20, width = 54, startx = 0, starty = 0;
    int rows = 0, cols = 0;
    struct zones_form_snapshot snap;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    memset(&snap, 0, sizeof(snap));
    snap.cur = -1;
    if (ctx->built) {
        zones_form_snapshot_capture(&snap);
        edit_zone_zone_destroy();
    }
    ctx->force_rebuild = false;

    VrWinGetOffset(-1, -1, height, width, 4, zonessec_ctx.z_xre + 1, &starty,
            &startx);
    edit_zone_zone_init(ctx->vctx, ctx->zones, ctx->name, height, width, starty,
            startx, ctx->zone_ptr);
    if (snap.n > 0) {
        zones_form_snapshot_restore(&snap);
        zones_form_snapshot_free(&snap);
    }
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);
    ctx->prev = NULL;
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_edit_zone_draw(struct ui_view *view, struct ui_app *app)
{
    struct zones_edit_zone_ctx *ctx = view->ctx;

    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.edit_zone.form != NULL) {
        draw_field_active_mark(ctx->cur, ctx->prev,
                zonessec_ctx.edit_zone.win, zonessec_ctx.edit_zone.form,
                vccnf.color_win_mark | A_BOLD);
    }
    zones_draw_chrome(view, app);
}

static int zones_edit_zone_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_edit_zone_ctx *ctx = view->ctx;
    FIELD *cur = ctx->cur;
    int not_defined = 0;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    vrmr_fatal_if_null(cur);
    if (cur == ZoneSec.commentfld) {
        not_defined = !(nav_field_comment(zonessec_ctx.edit_zone.form, ch));
    } else if (cur == ZoneSec.activefld) {
        not_defined = !(nav_field_yesno(zonessec_ctx.edit_zone.form, ch));
    } else {
        not_defined = 1;
    }

    if (not_defined == 1) {
        switch (ch) {
            case KEY_DOWN:
            case 10:
            case 9:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_NEXT_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;

            case KEY_UP:
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_PREV_FIELD);
                form_driver_wrap(zonessec_ctx.edit_zone.form, REQ_BEG_LINE);
                break;

            case 27:
            case KEY_F(10):
            case 'q':
            case 'Q':
                if (edit_zone_zone_save(ctx->vctx, ctx->zone_ptr) < 0)
                    ctx->retval = -1;
                view->done = true;
                break;

            case KEY_F(12):
            case 'h':
            case 'H':
            case '?':
                print_help(":[VUURMUUR:ZONES:ZONE:EDIT]:");
                break;
        }
    }

    ctx->prev = ctx->cur;
    ctx->cur = current_field(zonessec_ctx.edit_zone.form);
    vrmr_fatal_if_null(ctx->cur);
    return 0;
}

static void zones_edit_zone_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.edit_zone.form != NULL)
        pos_form_cursor(zonessec_ctx.edit_zone.form);
}

static WINDOW *zones_edit_zone_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.edit_zone.win;
}

static void zones_edit_zone_destroy_view(struct ui_view *view)
{
    (void)view;
    edit_zone_zone_destroy();
}

static const struct ui_topbar *zones_edit_zone_topbar(struct ui_view *view)
{
    struct zones_edit_zone_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_edit_zone_ops = {
    .name = "zones-edit-zone",
    .enter = zones_edit_zone_enter,
    .layout = zones_edit_zone_layout,
    .draw = zones_edit_zone_draw,
    .key = zones_edit_zone_key,
    .topbar = zones_edit_zone_topbar,
    .cursor = zones_edit_zone_cursor,
    .focus_win = zones_edit_zone_focus,
    .destroy = zones_edit_zone_destroy_view,
};

/*  edit_zone_zone

    Edits a zone!

    Returncodes:
        0: ok
        -1: error
*/
static int edit_zone_zone(
        struct vrmr_ctx *vctx, struct vrmr_zones *zones, char *name)
{
    struct ui_app *app = ui_app_current();
    struct zones_edit_zone_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(name);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.name = name;
    ctx.zone_ptr = vrmr_search_zonedata(zones, name);
    vrmr_fatal_if_null(ctx.zone_ptr);

    view = ui_view_new(&zones_edit_zone_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    edit_zone_zone_destroy();
    zones_set_status(app, gettext("Ready."));
    return ctx.retval;
}

static void zones_section_init(struct vrmr_zones *zones)
{
    int height, width, startx, starty, maxy;
    size_t zones_cnt = 0;
    struct vrmr_list_node *d_node = NULL;

    vrmr_fatal_if_null(zones);

    maxy = getmaxy(stdscr);

    /* count how many zones there are */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;
        zones_cnt += (zone_ptr->type == VRMR_TYPE_ZONE);
    }
    zonessec_ctx.zone_n = zones_cnt;

    zonessec_ctx.zoneitems =
            (ITEM **)calloc(zonessec_ctx.zone_n + 1, sizeof(ITEM *));
    vrmr_fatal_alloc("calloc", zonessec_ctx.zoneitems);

    size_t i = 0;
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        const struct vrmr_zone *zone_ptr = d_node->data;

        if (zone_ptr->type == VRMR_TYPE_ZONE) {
            vrmr_fatal_if(i >= zonessec_ctx.zone_n);
            zonessec_ctx.zoneitems[i] = new_item(zone_ptr->name, NULL);
            vrmr_fatal_if_null(zonessec_ctx.zoneitems[i]);
            i++;
        }
    }
    zonessec_ctx.zoneitems[zonessec_ctx.zone_n] = (ITEM *)NULL;

    if (zonessec_ctx.zone_n > 0) {
        zonessec_ctx.z_top = zonessec_ctx.zoneitems[0];
        zonessec_ctx.z_bot = zonessec_ctx.zoneitems[zonessec_ctx.zone_n - 1];
    } else {
        zonessec_ctx.z_top = NULL;
        zonessec_ctx.z_bot = NULL;
    }

    zonessec_ctx.menu = new_menu((ITEM **)zonessec_ctx.zoneitems);
    vrmr_fatal_if_null(zonessec_ctx.menu);

    height = (int)(zonessec_ctx.zone_n + 9);
    width = 45;
    startx = 1;
    starty = 4;

    if (maxy < starty + height + 4) {
        starty = 4;
        height = maxy - (2 * starty);
    }

    zonessec_ctx.z_yle = starty + height;
    zonessec_ctx.z_xre = startx + width;

    zonessec_ctx.win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(zonessec_ctx.win);
    zonessec_ctx.panel[0] = new_panel(zonessec_ctx.win);
    vrmr_fatal_if_null(zonessec_ctx.panel[0]);
    wbkgd(zonessec_ctx.win, vccnf.color_win);
    keypad(zonessec_ctx.win, TRUE);

    set_menu_win(zonessec_ctx.menu, zonessec_ctx.win);
    zonessec_ctx.z_sub =
            derwin(zonessec_ctx.win, height - 8, width - 2, 3, 1);
    vrmr_fatal_if_null(zonessec_ctx.z_sub);
    set_menu_sub(zonessec_ctx.menu, zonessec_ctx.z_sub);
    set_menu_format(zonessec_ctx.menu, height - 9, 1);

    box(zonessec_ctx.win, 0, 0);
    print_in_middle(
            zonessec_ctx.win, 1, 0, width, gettext("Zones"), vccnf.color_win);
    mvwaddch(zonessec_ctx.win, 2, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.win, 2, width - 1, ACS_RTEE);

    set_menu_back(zonessec_ctx.menu, vccnf.color_win);
    set_menu_fore(zonessec_ctx.menu, vccnf.color_win_rev);
    post_menu(zonessec_ctx.menu);

    mvwaddch(zonessec_ctx.win, height - 6, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.win, height - 6, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.win, height - 6, width - 1, ACS_RTEE);

    /* print labels */
    mvwprintw(zonessec_ctx.win, height - 5, 2, "<RET> %s",
            gettext("to enter the networks of this zone"));
    mvwprintw(zonessec_ctx.win, height - 4, 2, "<INS> %s", STR_NEW);
    mvwprintw(zonessec_ctx.win, height - 3, 2, "<DEL> %s", STR_REMOVE);
    mvwprintw(zonessec_ctx.win, height - 2, 2, "< e > %s", STR_EDIT);

    /* create the top and bottom fields */
    zonessec_ctx.z_win_top = newwin(1, 6, starty + 2, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.z_win_top);
    wbkgd(zonessec_ctx.z_win_top, vccnf.color_win);
    zonessec_ctx.z_panel_top[0] = new_panel(zonessec_ctx.z_win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.z_win_top, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.z_panel_top[0]);

    zonessec_ctx.z_win_bot =
            newwin(1, 6, starty + height - 6, startx + width - 8);
    vrmr_fatal_if_null(zonessec_ctx.z_win_bot);
    wbkgd(zonessec_ctx.z_win_bot, vccnf.color_win);
    zonessec_ctx.z_panel_bot[0] = new_panel(zonessec_ctx.z_win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.z_win_bot, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.z_panel_bot[0]);
}

static void zones_section_destroy(void)
{
    size_t i = 0;

    if (zonessec_ctx.menu != NULL) {
        (void)unpost_menu(zonessec_ctx.menu);
        (void)free_menu(zonessec_ctx.menu);
        zonessec_ctx.menu = NULL;
    }
    if (zonessec_ctx.z_sub != NULL) {
        (void)ui_delwin(zonessec_ctx.z_sub);
        zonessec_ctx.z_sub = NULL;
    }
    if (zonessec_ctx.zoneitems != NULL) {
        for (i = 0; i < zonessec_ctx.zone_n; ++i) {
            if (zonessec_ctx.zoneitems[i] != NULL)
                (void)free_item(zonessec_ctx.zoneitems[i]);
        }
        free(zonessec_ctx.zoneitems);
        zonessec_ctx.zoneitems = NULL;
    }
    zonessec_ctx.zone_n = 0;
    zonessec_ctx.z_top = NULL;
    zonessec_ctx.z_bot = NULL;
    if (zonessec_ctx.panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.panel[0]);
        zonessec_ctx.panel[0] = NULL;
    }
    if (zonessec_ctx.win != NULL) {
        (void)ui_delwin(zonessec_ctx.win);
        zonessec_ctx.win = NULL;
    }
    if (zonessec_ctx.z_panel_top[0] != NULL) {
        (void)del_panel(zonessec_ctx.z_panel_top[0]);
        zonessec_ctx.z_panel_top[0] = NULL;
    }
    if (zonessec_ctx.z_win_top != NULL) {
        (void)ui_delwin(zonessec_ctx.z_win_top);
        zonessec_ctx.z_win_top = NULL;
    }
    if (zonessec_ctx.z_panel_bot[0] != NULL) {
        (void)del_panel(zonessec_ctx.z_panel_bot[0]);
        zonessec_ctx.z_panel_bot[0] = NULL;
    }
    if (zonessec_ctx.z_win_bot != NULL) {
        (void)ui_delwin(zonessec_ctx.z_win_bot);
        zonessec_ctx.z_win_bot = NULL;
    }
}

struct zones_list_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_zones *zones;
    struct vrmr_interfaces *interfaces;
    struct vrmr_rules *rules;
    struct vrmr_blocklist *blocklist;
    struct vrmr_regex *reg;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    bool reset_select;
    int retval;
    struct ui_topbar topbar;
    const char *key_choices[7];
    const char *cmd_choices[7];
};

static int zones_list_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_list_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "INS";
    ctx->key_choices[2] = "DEL";
    ctx->key_choices[3] = "r";
    ctx->key_choices[4] = "RET";
    ctx->key_choices[5] = "e";
    ctx->key_choices[6] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("new");
    ctx->cmd_choices[2] = gettext("del");
    ctx->cmd_choices[3] = gettext("rename");
    ctx->cmd_choices[4] = gettext("open");
    ctx->cmd_choices[5] = gettext("edit");
    ctx->cmd_choices[6] = gettext("back");
    ctx->topbar.title = gettext("Zones");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 7;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_list_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_list_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, selected = 0, top = 0;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    if (ctx->built && !ctx->reset_select) {
        selected = zones_menu_current_index(zonessec_ctx.menu);
        top = top_row(zonessec_ctx.menu);
    } else {
        selected = 0;
        top = 0;
    }
    if (ctx->built)
        zones_section_destroy();
    ctx->force_rebuild = false;
    ctx->reset_select = false;
    zones_section_init(ctx->zones);
    zones_menu_select_index(zonessec_ctx.menu, zonessec_ctx.zoneitems,
            zonessec_ctx.zone_n, selected, top);
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_list_draw(struct ui_view *view, struct ui_app *app)
{
    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.z_top != NULL && !item_visible(zonessec_ctx.z_top))
        (void)show_panel(zonessec_ctx.z_panel_top[0]);
    else
        (void)hide_panel(zonessec_ctx.z_panel_top[0]);
    if (zonessec_ctx.z_bot != NULL && !item_visible(zonessec_ctx.z_bot))
        (void)show_panel(zonessec_ctx.z_panel_bot[0]);
    else
        (void)hide_panel(zonessec_ctx.z_panel_bot[0]);
    zones_draw_chrome(view, app);
}

static int zones_list_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_list_ctx *ctx = view->ctx;
    int result = 0;
    char *vrmr_new_zone_ptr = NULL, save_zone_name[VRMR_MAX_ZONE] = "";
    ITEM *cur = NULL;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    switch (ch) {
        case 27:
        case KEY_F(10):
        case 'q':
        case 'Q':
            view->done = true;
            break;

        case 'r':
        case 'R':
            cur = current_item(zonessec_ctx.menu);
            if (cur) {
                vrmr_new_zone_ptr = input_box(VRMR_MAX_HOST,
                        gettext("Rename Zone"),
                        gettext("Enter the new name of the zone"));
                if (vrmr_new_zone_ptr != NULL) {
                    if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL,
                                NULL, NULL, ctx->reg->zone_part,
                                VRMR_VERBOSE) == 0) {
                        if (zones_rename_network_zone(ctx->vctx, ctx->zones,
                                    ctx->rules, ctx->blocklist,
                                    (char *)item_name(cur),
                                    vrmr_new_zone_ptr, VRMR_TYPE_ZONE,
                                    ctx->reg) == 0) {
                            ctx->force_rebuild = true;
                            ctx->reset_select = true;
                            ui_app_request_layout(app);
                        }
                    }
                    free(vrmr_new_zone_ptr);
                }
            }
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            vrmr_new_zone_ptr = input_box(VRMR_MAX_ZONE,
                    gettext("New Zone"),
                    gettext("Enter the name of the new zone"));
            if (vrmr_new_zone_ptr != NULL) {
                if (vrmr_validate_zonename(vrmr_new_zone_ptr, 1, NULL, NULL,
                            NULL, ctx->reg->zone_part, VRMR_VERBOSE) == 0) {
                    if (vrmr_new_zone(ctx->vctx, ctx->zones,
                                vrmr_new_zone_ptr, VRMR_TYPE_ZONE) < 0) {
                        vrmr_error(result, VR_ERR, "adding zone failed");
                    } else {
                        vrmr_audit("%s '%s' %s.", STR_ZONE,
                                vrmr_new_zone_ptr, STR_HAS_BEEN_CREATED);
                        (void)edit_zone_zone(
                                ctx->vctx, ctx->zones, vrmr_new_zone_ptr);
                        ctx->force_rebuild = true;
                        ctx->reset_select = true;
                        ui_app_request_layout(app);
                    }
                }
                free(vrmr_new_zone_ptr);
            }
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            cur = current_item(zonessec_ctx.menu);
            if (cur) {
                if (vrmr_count_zones(ctx->zones, VRMR_TYPE_NETWORK, NULL,
                            (char *)item_name(cur)) <= 0 &&
                        vrmr_count_zones(ctx->zones, VRMR_TYPE_HOST, NULL,
                                (char *)item_name(cur)) <= 0 &&
                        vrmr_count_zones(ctx->zones, VRMR_TYPE_GROUP, NULL,
                                (char *)item_name(cur)) <= 0) {
                    if (confirm(gettext("Delete"), gettext("This zone?"),
                                vccnf.color_win_note,
                                vccnf.color_win_note_rev | A_BOLD, 0) == 1) {
                        (void)strlcpy(save_zone_name,
                                (char *)item_name(cur),
                                sizeof(save_zone_name));
                        result = vrmr_delete_zone(ctx->vctx, ctx->zones,
                                (char *)item_name(cur), VRMR_TYPE_ZONE);
                        if (result < 0) {
                            vrmr_error(result, VR_ERR,
                                    gettext("deleting zone failed"));
                        } else {
                            vrmr_audit("%s '%s' %s.", STR_ZONE,
                                    save_zone_name, STR_HAS_BEEN_DELETED);
                            ctx->force_rebuild = true;
                            ctx->reset_select = true;
                            ui_app_request_layout(app);
                        }
                    }
                } else {
                    vrmr_error(-1, VR_ERR,
                            gettext("unable to delete: zone not empty."));
                }
            }
            break;

        case KEY_DOWN:
            menu_driver(zonessec_ctx.menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(zonessec_ctx.menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(zonessec_ctx.menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(zonessec_ctx.menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(zonessec_ctx.menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(zonessec_ctx.menu, REQ_LAST_ITEM);
            break;

        case 'e':
        case 'E':
        case 32:
            cur = current_item(zonessec_ctx.menu);
            if (cur) {
                (void)edit_zone_zone(
                        ctx->vctx, ctx->zones, (char *)item_name(cur));
            }
            break;

        case KEY_RIGHT:
        case 10:
        case 'b':
        case 'B':
            cur = current_item(zonessec_ctx.menu);
            if (cur) {
                char *n = (char *)item_name(cur);
                zones_section_menu_networks(ctx->vctx, ctx->zones,
                        ctx->interfaces, ctx->rules, ctx->blocklist, n,
                        ctx->reg);
            }
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:ZONES:ZONES]:");
            break;
    }
    return 0;
}

static void zones_list_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.menu != NULL)
        pos_menu_cursor(zonessec_ctx.menu);
}

static WINDOW *zones_list_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.win;
}

static void zones_list_destroy(struct ui_view *view)
{
    (void)view;
    zones_section_destroy();
}

static const struct ui_topbar *zones_list_topbar(struct ui_view *view)
{
    struct zones_list_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_list_ops = {
    .name = "zones-list",
    .enter = zones_list_enter,
    .layout = zones_list_layout,
    .draw = zones_list_draw,
    .key = zones_list_key,
    .topbar = zones_list_topbar,
    .cursor = zones_list_cursor,
    .focus_win = zones_list_focus,
    .destroy = zones_list_destroy,
};

int zones_section(struct vrmr_ctx *vctx, struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, struct vrmr_rules *rules,
        struct vrmr_blocklist *blocklist, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct zones_list_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(interfaces);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(app);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.zones = zones;
    ctx.interfaces = interfaces;
    ctx.rules = rules;
    ctx.blocklist = blocklist;
    ctx.reg = reg;

    /* Zones screens are fully view-managed now: let the shell rebuild and
     * redraw normally when the terminal is resized. */
    ui_app_legacy_leave(app);
    view = ui_view_new(&zones_list_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    zones_section_destroy();
    zones_set_status(app, gettext("Ready."));
    return ctx.retval;
}

static void zones_blocklist_init(struct vrmr_blocklist *blocklist)
{
    int i = 0, result = 0;
    int height = 0, width = 0, startx = 0, starty = 0, maxx = 0, maxy = 0;
    struct vrmr_list_node *d_node = NULL;
    char *string = NULL;

    /* get the screensize */
    getmaxyx(stdscr, maxy, maxx);

    /* number of items */
    zonessec_ctx.host_n = blocklist->list.len;

    /* allow the menu items */
    zonessec_ctx.hostitems =
            (ITEM **)calloc(zonessec_ctx.host_n + 1, sizeof(ITEM *));
    vrmr_fatal_if_null(zonessec_ctx.hostitems);

    /* create the menu items */
    for (d_node = blocklist->list.top, i = 0; d_node;
            d_node = d_node->next, i++) {
        vrmr_fatal_if_null(d_node->data);
        string = d_node->data;

        zonessec_ctx.hostitems[i] = new_item(string, NULL);
        vrmr_fatal_if_null(zonessec_ctx.hostitems[i]);
    }
    zonessec_ctx.hostitems[zonessec_ctx.host_n] = (ITEM *)NULL;

    if (zonessec_ctx.host_n > 0) {
        zonessec_ctx.h_top = zonessec_ctx.hostitems[0];
        zonessec_ctx.h_bot = zonessec_ctx.hostitems[zonessec_ctx.host_n - 1];
    } else {
        zonessec_ctx.h_top = NULL;
        zonessec_ctx.h_bot = NULL;
    }

    /* now create the menu */
    zonessec_ctx.h_menu = new_menu((ITEM **)zonessec_ctx.hostitems);
    vrmr_fatal_if_null(zonessec_ctx.h_menu);

    /* now set the size of the window */
    height = (int)(zonessec_ctx.host_n + 7);
    width = VRMR_MAX_HOST_NET_ZONE + 2;
    startx = 1;
    starty = 4;

    if (maxy < starty + height + 4) {
        starty = 4;
        height = maxy - (2 * starty);
    }

    if (maxx < startx + width + 3) {
        startx = 1;
        width = maxx - 2 * startx;
    }

    zonessec_ctx.h_win = newwin(height, width, starty, startx);
    vrmr_fatal_if_null(zonessec_ctx.h_win);
    wbkgd(zonessec_ctx.h_win, vccnf.color_win);
    keypad(zonessec_ctx.h_win, TRUE);
    box(zonessec_ctx.h_win, 0, 0);
    print_in_middle(zonessec_ctx.h_win, 1, 0, width, gettext("BlockList"),
            vccnf.color_win);

    zonessec_ctx.h_panel[0] = new_panel(zonessec_ctx.h_win);
    vrmr_fatal_if_null(zonessec_ctx.h_panel[0]);

    set_menu_win(zonessec_ctx.h_menu, zonessec_ctx.h_win);
    zonessec_ctx.h_sub =
            derwin(zonessec_ctx.h_win, height - 6, width - 2, 3, 1);
    vrmr_fatal_if_null(zonessec_ctx.h_sub);
    set_menu_sub(zonessec_ctx.h_menu, zonessec_ctx.h_sub);
    set_menu_format(zonessec_ctx.h_menu, height - 7, 1);

    mvwaddch(zonessec_ctx.h_win, 2, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.h_win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.h_win, 2, width - 1, ACS_RTEE);

    set_menu_back(zonessec_ctx.h_menu, vccnf.color_win);
    set_menu_fore(zonessec_ctx.h_menu, vccnf.color_win_rev);

    result = post_menu(zonessec_ctx.h_menu);
    vrmr_fatal_if(result != E_OK && result != E_NOT_CONNECTED);

    mvwaddch(zonessec_ctx.h_win, height - 4, 0, ACS_LTEE);
    mvwhline(zonessec_ctx.h_win, height - 4, 1, ACS_HLINE, width - 2);
    mvwaddch(zonessec_ctx.h_win, height - 4, width - 1, ACS_RTEE);

    mvwprintw(zonessec_ctx.h_win, height - 3, 1, "<INS> %s", STR_NEW);
    mvwprintw(zonessec_ctx.h_win, height - 2, 1, "<DEL> %s", STR_REMOVE);

    /* create the top and bottom fields */
    zonessec_ctx.h_win_top = newwin(1, 6, starty + 2, width - 8);
    vrmr_fatal_if_null(zonessec_ctx.h_win_top);
    wbkgd(zonessec_ctx.h_win_top, vccnf.color_win);
    zonessec_ctx.h_panel_top[0] = new_panel(zonessec_ctx.h_win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.h_win_top, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.h_panel_top[0]);

    zonessec_ctx.h_win_bot = newwin(1, 6, starty + height - 4, width - 8);
    vrmr_fatal_if_null(zonessec_ctx.h_win_bot);
    wbkgd(zonessec_ctx.h_win_bot, vccnf.color_win);
    zonessec_ctx.h_panel_bot[0] = new_panel(zonessec_ctx.h_win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(zonessec_ctx.h_win_bot, "(%s)", gettext("more"));
    hide_panel(zonessec_ctx.h_panel_bot[0]);
}

static void zones_blocklist_destroy(void)
{
    size_t i = 0;

    if (zonessec_ctx.h_menu != NULL) {
        (void)unpost_menu(zonessec_ctx.h_menu);
        (void)free_menu(zonessec_ctx.h_menu);
        zonessec_ctx.h_menu = NULL;
    }
    if (zonessec_ctx.h_sub != NULL) {
        (void)ui_delwin(zonessec_ctx.h_sub);
        zonessec_ctx.h_sub = NULL;
    }
    if (zonessec_ctx.hostitems != NULL) {
        for (i = 0; i < zonessec_ctx.host_n; ++i) {
            if (zonessec_ctx.hostitems[i] != NULL)
                (void)free_item(zonessec_ctx.hostitems[i]);
        }
        free(zonessec_ctx.hostitems);
        zonessec_ctx.hostitems = NULL;
    }
    zonessec_ctx.host_n = 0;
    zonessec_ctx.h_top = NULL;
    zonessec_ctx.h_bot = NULL;
    if (zonessec_ctx.h_panel[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel[0]);
        zonessec_ctx.h_panel[0] = NULL;
    }
    if (zonessec_ctx.h_win != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win);
        zonessec_ctx.h_win = NULL;
    }
    if (zonessec_ctx.h_panel_top[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel_top[0]);
        zonessec_ctx.h_panel_top[0] = NULL;
    }
    if (zonessec_ctx.h_win_top != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win_top);
        zonessec_ctx.h_win_top = NULL;
    }
    if (zonessec_ctx.h_panel_bot[0] != NULL) {
        (void)del_panel(zonessec_ctx.h_panel_bot[0]);
        zonessec_ctx.h_panel_bot[0] = NULL;
    }
    if (zonessec_ctx.h_win_bot != NULL) {
        (void)ui_delwin(zonessec_ctx.h_win_bot);
        zonessec_ctx.h_win_bot = NULL;
    }
}

int zones_blocklist_add_one(struct vrmr_ctx *vctx,
        struct vrmr_blocklist *blocklist, struct vrmr_zones *zones)
{
    char *new_ipaddress = NULL, *choice_ptr = NULL, choice_type = 0;
    const char *choices[] = {
            gettext("IPAddress"), gettext("Host"), gettext("Group")};
    const char **zone_choices = NULL;
    char *hostgroup = NULL;
    size_t i = 0;
    char changes = FALSE;
    struct vrmr_zone *zone_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    /* safety */
    vrmr_fatal_if_null(vctx);
    vrmr_fatal_if_null(blocklist);
    vrmr_fatal_if_null(zones);

    choice_ptr = selectbox(gettext("Select"),
            gettext("What do you want to block?"), 3, choices, 1, NULL);
    if (choice_ptr != NULL) {
        if (strcasecmp(choice_ptr, gettext("IPAddress")) == 0) {
            new_ipaddress = input_box(16, gettext("New IPAddress"),
                    gettext("Enter the IPAddress to be blocked"));
            if (new_ipaddress != NULL) {
                if (vrmr_check_ipv4address(NULL, NULL, new_ipaddress, 1) != 1) {
                    vrmr_warning(VR_WARN,
                            gettext("'%s' is not a valid ipaddress."),
                            new_ipaddress);
                } else {
                    if (vrmr_blocklist_add_one(zones, blocklist,
                                /*load_ips*/ FALSE, /*no_refcnt*/ FALSE,
                                new_ipaddress) < 0) {
                        vrmr_error(-1, VR_INTERR, "blocklist_add_one() failed");
                        free(new_ipaddress);
                        free(choice_ptr);
                        return (-1);
                    }

                    if (vrmr_blocklist_save_list(
                                vctx, &vctx->conf, blocklist) < 0) {
                        vrmr_error(-1, VR_ERR,
                                gettext("saving the blocklist failed."));
                        (void)vrmr_blocklist_rem_one(
                                zones, blocklist, new_ipaddress);
                        free(new_ipaddress);
                        free(choice_ptr);
                        return (-1);
                    }

                    vrmr_audit("%s '%s' %s.", STR_IPADDRESS, new_ipaddress,
                            STR_HAS_BEEN_ADDED_TO_THE_BLOCKLIST);
                    changes = TRUE;
                }
                free(new_ipaddress);
                new_ipaddress = NULL;
            }
        } else if (strcasecmp(choice_ptr, gettext("Host")) == 0 ||
                   strcasecmp(choice_ptr, gettext("Group")) == 0) {
            (void)vrmr_list_setup(&zonessec_ctx.group_desc_list, free);

            if (strcasecmp(choice_ptr, gettext("Host")) == 0)
                choice_type = VRMR_TYPE_HOST;
            else
                choice_type = VRMR_TYPE_GROUP;

            for (d_node = zones->list.top, i = 0; d_node;
                    d_node = d_node->next) {
                vrmr_fatal_if_null(d_node->data);
                zone_ptr = d_node->data;

                if (zone_ptr->type == choice_type)
                    i++;
            }

            if (i == 0) {
                vrmr_warning(VR_WARN, gettext("please create one or more "
                                              "hosts/groups first."));
                free(choice_ptr);
                return (0);
            }

            zone_choices = calloc(i + 1, VRMR_MAX_HOST_NET_ZONE);
            vrmr_fatal_alloc("calloc", zone_choices);

            for (d_node = zones->list.top, i = 0; d_node;
                    d_node = d_node->next) {
                vrmr_fatal_if_null(d_node->data);
                zone_ptr = d_node->data;

                if (zone_ptr->type == choice_type) {
                    zone_choices[i] = zone_ptr->name;
                    i++;
                }
            }
            zone_choices[i] = NULL;

            if ((hostgroup = selectbox(gettext("Select"),
                         gettext("Select a host or group to block"), i,
                         zone_choices, 2, NULL))) {
                if (vrmr_blocklist_add_one(zones, blocklist,
                            /*load_ips*/ FALSE, /*no_refcnt*/ FALSE,
                            hostgroup) < 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("adding host/group to list failed"));
                    free(hostgroup);
                    free(zone_choices);
                    free(choice_ptr);
                    return (-1);
                }

                if (vrmr_blocklist_save_list(
                            vctx, &vctx->conf, blocklist) < 0) {
                    vrmr_error(-1, VR_ERR,
                            gettext("saving the blocklist failed."));
                    (void)vrmr_blocklist_rem_one(
                            zones, blocklist, hostgroup);
                    free(hostgroup);
                    free(zone_choices);
                    free(choice_ptr);
                    return (-1);
                }

                if (choice_type == VRMR_TYPE_HOST)
                    vrmr_audit("%s '%s' %s.", STR_HOST, hostgroup,
                            STR_HAS_BEEN_ADDED_TO_THE_BLOCKLIST);
                else
                    vrmr_audit("%s '%s' %s.", STR_GROUP, hostgroup,
                            STR_HAS_BEEN_ADDED_TO_THE_BLOCKLIST);

                changes = TRUE;
                free(hostgroup);
            }

            free(zone_choices);
            zone_choices = NULL;
        }
        free(choice_ptr);
    }

    return (changes ? 1 : 0);
}

int zones_blocklist_reload(struct vrmr_ctx *vctx,
        struct vrmr_blocklist *blocklist, struct vrmr_zones *zones)
{
    while (blocklist->list.len > 0) {
        char item[VRMR_MAX_HOST_NET_ZONE] = "";
        char *top_item = blocklist->list.top->data;

        if (top_item == NULL)
            break;
        (void)strlcpy(item, top_item, sizeof(item));
        if (vrmr_blocklist_rem_one(zones, blocklist, item) < 0)
            break;
    }
    vrmr_list_cleanup(&blocklist->list);
    if (vrmr_blocklist_init_list(vctx, &vctx->conf, zones, blocklist,
                /*load_ips*/ FALSE, /*no_refcnt*/ FALSE) < 0) {
        vrmr_error(-1, VR_ERR,
                gettext("reloading the blocklist failed."));
        return (-1);
    }
    return (0);
}

struct zones_blocklist_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_blocklist *blocklist;
    struct vrmr_zones *zones;
    struct vrmr_regex *reg;
    bool built;
    int built_rows;
    int built_cols;
    bool force_rebuild;
    bool reset_select;
    int retval;
    struct ui_topbar topbar;
    const char *key_choices[4];
    const char *cmd_choices[4];
};

static int zones_blocklist_enter(struct ui_view *view, struct ui_app *app)
{
    struct zones_blocklist_ctx *ctx = view->ctx;

    (void)view;
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "INS";
    ctx->key_choices[2] = "DEL";
    ctx->key_choices[3] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("new");
    ctx->cmd_choices[2] = gettext("del");
    ctx->cmd_choices[3] = gettext("back");
    ctx->topbar.title = gettext("BlockList");
    ctx->topbar.keys = (const char **)ctx->key_choices;
    ctx->topbar.cmds = (const char **)ctx->cmd_choices;
    ctx->topbar.n = 4;
    ui_shell_set_status(app, "%s", gettext("Ready."));
    return 0;
}

static void zones_blocklist_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct zones_blocklist_ctx *ctx = view->ctx;
    int rows = 0, cols = 0, selected = 0, top = 0;

    (void)area;
    if (zones_layout_suppressed(view, app) && ctx->built)
        return;
    getmaxyx(stdscr, rows, cols);
    if (!ctx->force_rebuild && ctx->built && rows == ctx->built_rows &&
            cols == ctx->built_cols && ui_app_top(app) != view)
        return;

    if (ctx->built && !ctx->reset_select) {
        selected = zones_menu_current_index(zonessec_ctx.h_menu);
        top = top_row(zonessec_ctx.h_menu);
    } else {
        selected = 0;
        top = 0;
    }
    if (ctx->built)
        zones_blocklist_destroy();
    ctx->force_rebuild = false;
    ctx->reset_select = false;
    zones_blocklist_init(ctx->blocklist);
    zones_menu_select_index(zonessec_ctx.h_menu, zonessec_ctx.hostitems,
            zonessec_ctx.host_n, selected, top);
    ctx->built = true;
    ctx->built_rows = rows;
    ctx->built_cols = cols;
}

static void zones_blocklist_draw(struct ui_view *view, struct ui_app *app)
{
    if (ui_app_top(app) != view)
        return;
    if (zonessec_ctx.h_top != NULL && !item_visible(zonessec_ctx.h_top))
        (void)show_panel(zonessec_ctx.h_panel_top[0]);
    else
        (void)hide_panel(zonessec_ctx.h_panel_top[0]);
    if (zonessec_ctx.h_bot != NULL && !item_visible(zonessec_ctx.h_bot))
        (void)show_panel(zonessec_ctx.h_panel_bot[0]);
    else
        (void)hide_panel(zonessec_ctx.h_panel_bot[0]);
    zones_draw_chrome(view, app);
}

static int zones_blocklist_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct zones_blocklist_ctx *ctx = view->ctx;
    char saveitemname[VRMR_MAX_HOST_NET_ZONE] = "";
    ITEM *cur = NULL;

    if (ch == KEY_RESIZE) {
        ui_app_request_layout(app);
        return 0;
    }
    switch (ch) {
        case 27:
        case KEY_LEFT:
        case KEY_F(10):
        case 'q':
        case 'Q':
            view->done = true;
            break;

        case KEY_IC:
        case 'i':
        case 'I':
            if (zones_blocklist_reload(ctx->vctx, ctx->blocklist, ctx->zones) <
                    0) {
                vrmr_error(-1, VR_ERR,
                        gettext("reloading the blocklist failed."));
                view->done = true;
            } else {
                zones_blocklist_destroy();
                zones_blocklist_init(ctx->blocklist);
                ui_app_legacy_enter(app);
                int added = zones_blocklist_add_one(
                        ctx->vctx, ctx->blocklist, ctx->zones);
                ui_app_legacy_leave(app);
                if (added == 1) {
                    ctx->force_rebuild = true;
                    ctx->reset_select = true;
                    ui_app_request_layout(app);
                }
            }
            break;

        case KEY_DC:
        case 'd':
        case 'D':
            if (ctx->blocklist->list.len > 0) {
                ui_app_legacy_enter(app);
                int confirmed = confirm(gettext("Remove"),
                        gettext("This IP/Host/Group?"),
                        vccnf.color_win_note,
                        vccnf.color_win_note_rev | A_BOLD, 0);
                ui_app_legacy_leave(app);
                if (confirmed == 1) {
                    cur = current_item(zonessec_ctx.h_menu);
                    vrmr_fatal_if_null(cur);
                    char *itemname = (char *)item_name(cur);
                    vrmr_fatal_if_null(itemname);
                    vrmr_debug(HIGH, "itemname to remove: '%s'.", itemname);
                    (void)strlcpy(saveitemname, itemname,
                            sizeof(saveitemname));

                    if (zones_blocklist_reload(ctx->vctx, ctx->blocklist,
                                ctx->zones) < 0) {
                        vrmr_error(-1, VR_ERR,
                                gettext("reloading the blocklist failed."));
                        view->done = true;
                    } else {
                        if (vrmr_blocklist_rem_one(ctx->zones,
                                    ctx->blocklist, saveitemname) == 0) {
                            if (vrmr_blocklist_save_list(ctx->vctx,
                                        &ctx->vctx->conf,
                                        ctx->blocklist) < 0) {
                                vrmr_error(-1, VR_ERR,
                                        gettext("saving the blocklist "
                                                "failed."));
                                (void)vrmr_blocklist_add_one(ctx->zones,
                                        ctx->blocklist, FALSE, FALSE,
                                        saveitemname);
                            } else {
                                vrmr_audit("'%s' %s.", saveitemname,
                                        STR_HAS_BEEN_REMOVED_FROM_THE_BLOCKLIST);
                            }
                        }
                        ctx->force_rebuild = true;
                        ctx->reset_select = true;
                        ui_app_request_layout(app);
                    }
                }
            }
            break;

        case KEY_DOWN:
            menu_driver(zonessec_ctx.h_menu, REQ_DOWN_ITEM);
            break;
        case KEY_UP:
            menu_driver(zonessec_ctx.h_menu, REQ_UP_ITEM);
            break;
        case KEY_NPAGE:
            if (menu_driver(zonessec_ctx.h_menu, REQ_SCR_DPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.h_menu, REQ_DOWN_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_PPAGE:
            if (menu_driver(zonessec_ctx.h_menu, REQ_SCR_UPAGE) != E_OK) {
                while (menu_driver(zonessec_ctx.h_menu, REQ_UP_ITEM) == E_OK)
                    ;
            }
            break;
        case KEY_HOME:
            menu_driver(zonessec_ctx.h_menu, REQ_FIRST_ITEM);
            break;
        case KEY_END:
            menu_driver(zonessec_ctx.h_menu, REQ_LAST_ITEM);
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:BLOCKLIST]:");
            break;
    }
    return 0;
}

static void zones_blocklist_cursor(struct ui_view *view, struct ui_app *app)
{
    (void)view;
    (void)app;
    if (zonessec_ctx.h_menu != NULL)
        pos_menu_cursor(zonessec_ctx.h_menu);
}

static WINDOW *zones_blocklist_focus(struct ui_view *view)
{
    (void)view;
    return zonessec_ctx.h_win;
}

static void zones_blocklist_destroy_view(struct ui_view *view)
{
    (void)view;
    zones_blocklist_destroy();
}

static const struct ui_topbar *zones_blocklist_topbar(struct ui_view *view)
{
    struct zones_blocklist_ctx *ctx = view->ctx;

    return &ctx->topbar;
}

static const struct ui_view_ops zones_blocklist_ops = {
    .name = "zones-blocklist",
    .enter = zones_blocklist_enter,
    .layout = zones_blocklist_layout,
    .draw = zones_blocklist_draw,
    .key = zones_blocklist_key,
    .topbar = zones_blocklist_topbar,
    .cursor = zones_blocklist_cursor,
    .focus_win = zones_blocklist_focus,
    .destroy = zones_blocklist_destroy_view,
};

int zones_blocklist(struct vrmr_ctx *vctx, struct vrmr_blocklist *blocklist,
        struct vrmr_zones *zones, struct vrmr_regex *reg)
{
    struct ui_app *app = ui_app_current();
    struct zones_blocklist_ctx ctx;
    struct ui_view *view = NULL;

    vrmr_fatal_if_null(blocklist);
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(reg);
    vrmr_fatal_if_null(app);

    /* refresh from backend so concurrent script --block updates are kept */
    if (zones_blocklist_reload(vctx, blocklist, zones) < 0)
        return (-1);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.blocklist = blocklist;
    ctx.zones = zones;
    ctx.reg = reg;

    /* The blocklist list is view-managed; dialogs opened from it temporarily
     * keep the legacy shell behavior so their resize layout matches the
     * existing snapshots. */
    ui_app_legacy_leave(app);
    view = ui_view_new(&zones_blocklist_ops, &ctx, UI_LAYER_MODAL);
    (void)zones_modal_run(app, view);
    zones_blocklist_destroy();
    zones_set_status(app, gettext("Ready."));
    return ctx.retval;
}
