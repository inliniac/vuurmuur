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
    WINDOW *win;
    PANEL *panel[1];
    MENU *menu;
    ITEM **items;

    unsigned int list_items;

    /* for the (more) indicators */
    ITEM *top, *bot;
    PANEL *panel_top[1];
    PANEL *panel_bot[1];
    WINDOW *win_top;
    WINDOW *win_bot;

    int i_yle;
    int i_xre;

    struct {
        WINDOW *win;
        PANEL *panel[1];
        FORM *form;
        FIELD **fields;
        size_t n_fields;
    } edit;

    char comment[512];
    struct vrmr_list desc_list;

} ifsec_ctx;

struct tcpmss_iface_cnf {
    struct vrmr_interface *iface_ptr;
    char enabled;
    struct vrmr_ctx *vctx;
};

static void VrTcpmssIfaceSetup(
        struct tcpmss_iface_cnf *c, struct vrmr_interface *iface_ptr)
{
    vrmr_fatal_if_null(c);
    vrmr_fatal_if_null(iface_ptr);

    c->iface_ptr = iface_ptr;
    c->enabled = iface_ptr->tcpmss_clamp;
}

static int VrTcpmssIfaceSave(void *ctx, char *name, char *value)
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

static void VrTcpmssIface(
        struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr)
{
    struct vrmr_gui_win *win = NULL;
    struct vrmr_gui_form *form = NULL;
    int ch = 0, result = 0;
    struct tcpmss_iface_cnf config;
    config.vctx = vctx;

    VrTcpmssIfaceSetup(&config, iface_ptr);

    /* create the window and put it in the middle of the screen */
    win = VrNewWin(11, 51, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(win);
    VrWinSetTitle(win, gettext("Tcpmss"));

    form = VrNewForm(
            9, 58, 1, 1, vccnf.color_win, vccnf.color_win_rev | A_BOLD);
    VrFormSetSaveFunc(form, VrTcpmssIfaceSave, &config);
    VrFormAddLabelField(form, 1, 25, 1, 1, vccnf.color_win,
            gettext("Enable TCP MSS clamping"));
    VrFormAddCheckboxField(form, 1, 28, vccnf.color_win, "S", config.enabled);
    VrFormConnectToWin(form, win);
    VrFormPost(form);
    update_panels();
    doupdate();

    /* user input */
    char quit = FALSE;
    while (quit == FALSE) {
        VrFormDrawMarker(win, form);

        ch = VrWinGetch(win);

        /* check OK/Cancel buttons */
        result = VrFormCheckOKCancel(form, ch);
        if (result != 0) {
            break;
        }

        if (VrFormDefaultNavigation(form, ch) == FALSE) {
            switch (ch) {
                case KEY_DOWN:
                case 10: // enter
                    form_driver_wrap(form->f, REQ_NEXT_FIELD);
                    form_driver_wrap(form->f, REQ_BEG_LINE);
                    break;
                case 27:
                case 'q':
                case 'Q':
                case KEY_F(10):
                    quit = TRUE;
                    break;
                case KEY_F(12):
                case 'h':
                case 'H':
                case '?':
                    print_help(":[VUURMUUR:INTERFACES:TCPMSS]:");
                    break;
            }
        }
    }

    VrFormUnPost(form);
    VrDelForm(form);
    VrDelWin(win);
    update_panels();
    doupdate();
}

struct shape_iface_cnf {
    struct vrmr_interface *iface_ptr;
    char in[10], out[10];
    char in_unit[5], out_unit[5];
    char enabled;
    struct vrmr_ctx *vctx;
};

static void VrShapeIfaceSetup(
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

static int VrShapeIfaceSave(void *ctx, char *name, char *value)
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
                    gettext("bandwidth unit must be 'kbit' or 'mbit'."));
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
                    gettext("bandwidth unit must be 'kbit' or 'mbit'."));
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

void VrShapeIface(struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr)
{
    struct vrmr_gui_win *win = NULL;
    struct vrmr_gui_form *form = NULL;
    int ch = 0, result = 0;
    struct shape_iface_cnf config;
    config.vctx = vctx;

    VrShapeIfaceSetup(&config, iface_ptr);

    /* create the window and put it in the middle of the screen */
    win = VrNewWin(11, 51, 0, 0, vccnf.color_win);
    vrmr_fatal_if_null(win);
    VrWinSetTitle(win, gettext("Shaping"));
    form = VrNewForm(
            9, 58, 1, 1, vccnf.color_win, vccnf.color_win_rev | A_BOLD);
    VrFormSetSaveFunc(form, VrShapeIfaceSave, &config);

    VrFormAddLabelField(
            form, 1, 25, 1, 1, vccnf.color_win, gettext("Enable shaping"));
    VrFormAddCheckboxField(form, 1, 28, vccnf.color_win, "S", config.enabled);
    VrFormAddLabelField(
            form, 1, 25, 3, 1, vccnf.color_win, gettext("Incoming bandwidth"));
    VrFormAddTextField(
            form, 1, 10, 3, 28, vccnf.color_win_rev | A_BOLD, "in", config.in);
    VrFormAddTextField(form, 1, 5, 3, 41, vccnf.color_win_rev | A_BOLD, "unit1",
            config.in_unit);
    VrFormAddLabelField(
            form, 1, 25, 5, 1, vccnf.color_win, gettext("Outgoing bandwidth"));
    VrFormAddTextField(form, 1, 10, 5, 28, vccnf.color_win_rev | A_BOLD, "out",
            config.out);
    VrFormAddTextField(form, 1, 5, 5, 41, vccnf.color_win_rev | A_BOLD, "unit2",
            config.out_unit);

    VrFormConnectToWin(form, win);
    VrFormPost(form);
    update_panels();
    doupdate();

    /* user input */
    char quit = FALSE;
    while (quit == FALSE) {
        VrFormDrawMarker(win, form);

        ch = VrWinGetch(win);

        /* check OK/Cancel buttons */
        result = VrFormCheckOKCancel(form, ch);
        if (result != 0) {
            break;
        }

        char *b = field_buffer(form->cur, 1);
        if (ch == 32 && (strcmp(b, "unit1") == 0 || strcmp(b, "unit2") == 0)) {
            int h, w, i;
            field_info(form->cur, &i, &i, &h, &w, &i, &i);

            char *u = VrShapeUnitMenu(field_buffer(form->cur, 0),
                    h + 2 + win->y, w - 1 + win->x, 0);
            vrmr_debug(NONE, "u %s", u);
            if (u) {
                set_field_buffer_wrap(form->cur, 0, u);
                free(u);
            }
        } else if (VrFormDefaultNavigation(form, ch) == FALSE) {
            switch (ch) {
                case KEY_DOWN:
                case 10: // enter
                    form_driver_wrap(form->f, REQ_NEXT_FIELD);
                    form_driver_wrap(form->f, REQ_BEG_LINE);
                    break;
                case 27:
                case 'q':
                case 'Q':
                case KEY_F(10):
                    quit = TRUE;
                    break;
                case KEY_F(12):
                case 'h':
                case 'H':
                case '?':
                    print_help(":[VUURMUUR:INTERFACES:SHAPE]:");
                    break;
            }
        }
    }

    VrFormUnPost(form);
    VrDelForm(form);
    VrDelWin(win);
    update_panels();
    doupdate();
}

struct {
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

            *icmpredirectfld, *icmpredirectlabelfld, *icmpredirectbracketsfld,

            *sendredirectfld, *sendredirectlabelfld, *sendredirectbracketsfld,

            *rpfilterfld, *rpfilterlabelfld, *rpfilterbracketsfld,

            *logmartiansfld, *logmartianslabelfld, *logmartiansbracketsfld;
} IfSec;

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

static void edit_interface_init(struct vrmr_ctx *vctx, int height, int width,
        int starty, int startx, struct vrmr_interface *iface_ptr)
{
    int rows, cols,
            comment_y = 0, // number of lines of the commentfield
            comment_x = 0; // number of colums of the commentfield
    size_t field_num = 0;
    size_t i = 0;

    ifsec_ctx.edit.n_fields = 34;
    ifsec_ctx.edit.fields =
            (FIELD **)calloc(ifsec_ctx.edit.n_fields + 1, sizeof(FIELD *));
    vrmr_fatal_alloc("calloc", ifsec_ctx.edit.fields);

    /*
        create the fields
    */

    /* active */
    IfSec.activelabelfld = (ifsec_ctx.edit.fields[field_num] =
                                    new_field_wrap(1, 16, 2, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.activelabelfld, 0, STR_CACTIVE);
    field_opts_off(IfSec.activelabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.activefld = (ifsec_ctx.edit.fields[field_num] =
                               new_field_wrap(1, 3, 3, 1, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            IfSec.activefld, 0, iface_ptr->active ? STR_YES : STR_NO);

    /* device */
    IfSec.devicelabelfld = (ifsec_ctx.edit.fields[field_num] =
                                    new_field_wrap(1, 16, 5, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.devicelabelfld, 0, STR_CDEVICE);
    field_opts_off(IfSec.devicelabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.devicefld = (ifsec_ctx.edit.fields[field_num] =
                               new_field_wrap(1, 12, 6, 1, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.devicefld, 0, iface_ptr->device);

    /* ipaddress */
    IfSec.ipaddresslabelfld = (ifsec_ctx.edit.fields[field_num] =
                                       new_field_wrap(1, 16, 7, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.ipaddresslabelfld, 0, STR_IPADDRESS);
    field_opts_off(IfSec.ipaddresslabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.ipaddressfld = (ifsec_ctx.edit.fields[field_num] =
                                  new_field_wrap(1, 16, 8, 1, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.ipaddressfld, 0, iface_ptr->ipv4.ipaddress);

    /* if ipaddress is dynamic, we don't want to edit the ipaddress */
    if (iface_ptr->dynamic)
        field_opts_off(IfSec.ipaddressfld, O_AUTOSKIP | O_ACTIVE);

    /* ip6address */
    IfSec.ip6addresslabelfld = (ifsec_ctx.edit.fields[field_num++] =
                                        new_field_wrap(1, 16, 9, 0, 0, 0));
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(IfSec.ip6addresslabelfld, 0, STR_IP6ADDRESS);
#endif
    field_opts_off(IfSec.ip6addresslabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.ip6addressfld = (ifsec_ctx.edit.fields[field_num++] = new_field_wrap(
                                   1, VRMR_MAX_IPV6_ADDR_LEN, 10, 1, 0, 0));
    // set_field_type(IfSec.ip6addressfld, TYPE_IPV6);
#ifdef IPV6_ENABLED
    set_field_buffer_wrap(IfSec.ip6addressfld, 0, iface_ptr->ipv6.ip6);
#endif

    /* dynamic ip toggle */
    IfSec.dynamicbracketsfld = (ifsec_ctx.edit.fields[field_num] =
                                        new_field_wrap(1, 3, 6, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.dynamicbracketsfld, 0, "[ ]");
    field_opts_off(IfSec.dynamicbracketsfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.dynamiclabelfld = (ifsec_ctx.edit.fields[field_num] =
                                     new_field_wrap(1, 18, 5, 19, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.dynamiclabelfld, 0, STR_CDYNAMICIP);
    field_opts_off(IfSec.dynamiclabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.dynamicfld = (ifsec_ctx.edit.fields[field_num] =
                                new_field_wrap(1, 1, 6, 21, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.dynamicfld, 0, iface_ptr->dynamic ? "X" : " ");

    /* is the device virtual */
    IfSec.devicevirtualbracketsfld =
            (ifsec_ctx.edit.fields[field_num] =
                            new_field_wrap(1, 3, 8, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.devicevirtualbracketsfld, 0, "[ ]");
    field_opts_off(IfSec.devicevirtualbracketsfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.devicevirtuallabelfld = (ifsec_ctx.edit.fields[field_num] =
                                           new_field_wrap(1, 18, 7, 19, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.devicevirtuallabelfld, 0, STR_CVIRTUAL);
    field_opts_off(IfSec.devicevirtuallabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.devicevirtualfld = (ifsec_ctx.edit.fields[field_num] =
                                      new_field_wrap(1, 1, 8, 21, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            IfSec.devicevirtualfld, 0, iface_ptr->device_virtual ? "X" : " ");

    /* protect label */
    IfSec.labelfld = (ifsec_ctx.edit.fields[field_num] =
                              new_field_wrap(1, 16, 2, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.labelfld, 0, gettext("Protection"));
    field_opts_off(IfSec.labelfld, O_AUTOSKIP | O_ACTIVE);

    /* source routed packets */
    IfSec.srcrtpktsbracketsfld = (ifsec_ctx.edit.fields[field_num] =
                                          new_field_wrap(1, 3, 4, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.srcrtpktsbracketsfld, 0, "[ ]");
    field_opts_off(IfSec.srcrtpktsbracketsfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.srcrtpktslabelfld = (ifsec_ctx.edit.fields[field_num] =
                                       new_field_wrap(1, 14, 4, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.srcrtpktslabelfld, 0, "Src-rt-pkts");
    field_opts_off(IfSec.srcrtpktslabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.srcrtpktsfld = (ifsec_ctx.edit.fields[field_num] =
                                  new_field_wrap(1, 1, 4, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.srcrtpktsfld, 0,
            protectrule_loaded(&iface_ptr->ProtectList, "protect",
                    "source-routed-packets", NULL)
                    ? "X"
                    : " ");

    /* icmp redirects */
    IfSec.icmpredirectbracketsfld = (ifsec_ctx.edit.fields[field_num] =
                                             new_field_wrap(1, 3, 5, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.icmpredirectbracketsfld, 0, "[ ]");
    field_opts_off(IfSec.icmpredirectbracketsfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.icmpredirectlabelfld = (ifsec_ctx.edit.fields[field_num] =
                                          new_field_wrap(1, 14, 5, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.icmpredirectlabelfld, 0, "Icmp-redirect");
    field_opts_off(IfSec.icmpredirectlabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.icmpredirectfld = (ifsec_ctx.edit.fields[field_num] =
                                     new_field_wrap(1, 1, 5, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.icmpredirectfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "icmp-redirect", NULL)
                    ? "X"
                    : " ");

    /* send redirect */
    IfSec.sendredirectbracketsfld = (ifsec_ctx.edit.fields[field_num] =
                                             new_field_wrap(1, 3, 6, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.sendredirectbracketsfld, 0, "[ ]");
    field_opts_off(IfSec.sendredirectbracketsfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.sendredirectlabelfld = (ifsec_ctx.edit.fields[field_num] =
                                          new_field_wrap(1, 14, 6, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.sendredirectlabelfld, 0, "Send-redirect");
    field_opts_off(IfSec.sendredirectlabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.sendredirectfld = (ifsec_ctx.edit.fields[field_num] =
                                     new_field_wrap(1, 1, 6, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.sendredirectfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "send-redirect", NULL)
                    ? "X"
                    : " ");

    /* rp filter */
    IfSec.rpfilterbracketsfld = (ifsec_ctx.edit.fields[field_num] =
                                         new_field_wrap(1, 3, 7, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.rpfilterbracketsfld, 0, "[ ]");
    field_opts_off(IfSec.rpfilterbracketsfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.rpfilterlabelfld = (ifsec_ctx.edit.fields[field_num] =
                                      new_field_wrap(1, 14, 7, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.rpfilterlabelfld, 0, "Rp-filter");
    field_opts_off(IfSec.rpfilterlabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.rpfilterfld = (ifsec_ctx.edit.fields[field_num] =
                                 new_field_wrap(1, 1, 7, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.rpfilterfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "rp-filter", NULL)
                    ? "X"
                    : " ");

    /* log martians */
    IfSec.logmartiansbracketsfld = (ifsec_ctx.edit.fields[field_num] =
                                            new_field_wrap(1, 3, 8, 54, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.logmartiansbracketsfld, 0, "[ ]");
    field_opts_off(IfSec.logmartiansbracketsfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.logmartianslabelfld = (ifsec_ctx.edit.fields[field_num] =
                                         new_field_wrap(1, 14, 8, 38, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.logmartianslabelfld, 0, "Log martians");
    field_opts_off(IfSec.logmartianslabelfld, O_AUTOSKIP | O_ACTIVE);

    IfSec.logmartiansfld = (ifsec_ctx.edit.fields[field_num] =
                                    new_field_wrap(1, 1, 8, 55, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.logmartiansfld, 0,
            protectrule_loaded(
                    &iface_ptr->ProtectList, "protect", "log-martians", NULL)
                    ? "X"
                    : " ");

    /* comment */
    IfSec.commentlabelfld = (ifsec_ctx.edit.fields[field_num] =
                                     new_field_wrap(1, 16, 12, 0, 0, 0));
    field_num++;
    set_field_buffer_wrap(IfSec.commentlabelfld, 0, gettext("Comment"));
    field_opts_off(IfSec.commentlabelfld, O_AUTOSKIP | O_ACTIVE);

    comment_y = 5;
    comment_x = 48;

    IfSec.commentfld = (ifsec_ctx.edit.fields[field_num] = new_field_wrap(
                                comment_y, comment_x, 13, 1, 0, 0));
    field_num++;
    if (vctx->af->ask(vctx->ifac_backend, iface_ptr->name, "COMMENT",
                ifsec_ctx.comment, sizeof(ifsec_ctx.comment),
                VRMR_TYPE_INTERFACE, 0) < 0)
        vrmr_error(-1, VR_ERR, gettext("error while loading the comment."));

    set_field_buffer_wrap(IfSec.commentfld, 0, ifsec_ctx.comment);

    /* now check if the interface is currently up */
    if (vrmr_interfaces_iface_up(iface_ptr) == 1)
        iface_ptr->up = TRUE;
    else
        iface_ptr->up = FALSE;

    /* up? */
    IfSec.interfaceuplabelfld = (ifsec_ctx.edit.fields[field_num] =
                                         new_field_wrap(1, 18, 2, 19, 0, 0));
    field_num++;
    /* TRANSLATORS: max 18 chars */
    set_field_buffer_wrap(
            IfSec.interfaceuplabelfld, 0, gettext("Is interface up?"));
    field_opts_off(IfSec.interfaceuplabelfld, O_ACTIVE);

    IfSec.interfaceupfld = (ifsec_ctx.edit.fields[field_num] =
                                    new_field_wrap(1, 6, 3, 20, 0, 0));
    field_num++;
    set_field_buffer_wrap(
            IfSec.interfaceupfld, 0, iface_ptr->up ? STR_YES : STR_NO);
    field_opts_off(IfSec.interfaceupfld, O_ACTIVE);

    /* terminate the fields */
    ifsec_ctx.edit.fields[ifsec_ctx.edit.n_fields] = NULL;

    vrmr_fatal_if(ifsec_ctx.edit.n_fields != field_num);

    /* create the window & panel */
    VrWinGetOffset(-1, -1, height, width, starty, startx, &starty, &startx);

    ifsec_ctx.edit.win = create_newwin(height, width, starty, startx,
            gettext("Edit Interface"), vccnf.color_win);
    ifsec_ctx.edit.panel[0] = new_panel(ifsec_ctx.edit.win);
    keypad(ifsec_ctx.edit.win, TRUE);

    for (i = 0; i < ifsec_ctx.edit.n_fields; i++) {
        set_field_back(ifsec_ctx.edit.fields[i], vccnf.color_win_rev);
        field_opts_off(ifsec_ctx.edit.fields[i], O_AUTOSKIP);
        set_field_status(ifsec_ctx.edit.fields[i], FALSE);
    }

    /* disable ipv6 if not supported */
#ifndef IPV6_ENABLED
    set_field_back(IfSec.ip6addresslabelfld, vccnf.color_win | A_BOLD);
    field_opts_on(IfSec.ip6addresslabelfld, O_AUTOSKIP);
    field_opts_off(IfSec.ip6addresslabelfld, O_ACTIVE);

    set_field_back(IfSec.ip6addressfld, vccnf.color_win | A_BOLD);
    field_opts_on(IfSec.ip6addressfld, O_AUTOSKIP);
    field_opts_off(IfSec.ip6addressfld, O_ACTIVE);
#endif

    /* labels are blue-white */
    set_field_back(IfSec.activelabelfld, vccnf.color_win);
    set_field_back(IfSec.ipaddresslabelfld, vccnf.color_win);
    set_field_back(IfSec.ip6addresslabelfld, vccnf.color_win);
    set_field_back(IfSec.devicelabelfld, vccnf.color_win);
    set_field_back(IfSec.commentlabelfld, vccnf.color_win);
    set_field_back(IfSec.interfaceuplabelfld, vccnf.color_win);
    set_field_back(IfSec.dynamicfld, vccnf.color_win);
    set_field_back(IfSec.dynamiclabelfld, vccnf.color_win);
    set_field_back(IfSec.dynamicbracketsfld, vccnf.color_win);
    set_field_back(IfSec.devicevirtualfld, vccnf.color_win);
    set_field_back(IfSec.devicevirtuallabelfld, vccnf.color_win);
    set_field_back(IfSec.devicevirtualbracketsfld, vccnf.color_win);

    /* the toggles */
    set_field_back(IfSec.labelfld, vccnf.color_win);
    set_field_back(IfSec.srcrtpktsfld, vccnf.color_win);
    set_field_back(IfSec.srcrtpktslabelfld, vccnf.color_win);
    set_field_back(IfSec.srcrtpktsbracketsfld, vccnf.color_win);
    set_field_back(IfSec.icmpredirectfld, vccnf.color_win);
    set_field_back(IfSec.icmpredirectlabelfld, vccnf.color_win);
    set_field_back(IfSec.icmpredirectbracketsfld, vccnf.color_win);
    set_field_back(IfSec.sendredirectfld, vccnf.color_win);
    set_field_back(IfSec.sendredirectlabelfld, vccnf.color_win);
    set_field_back(IfSec.sendredirectbracketsfld, vccnf.color_win);
    set_field_back(IfSec.rpfilterfld, vccnf.color_win);
    set_field_back(IfSec.rpfilterlabelfld, vccnf.color_win);
    set_field_back(IfSec.rpfilterbracketsfld, vccnf.color_win);
    set_field_back(IfSec.logmartiansfld, vccnf.color_win);
    set_field_back(IfSec.logmartianslabelfld, vccnf.color_win);
    set_field_back(IfSec.logmartiansbracketsfld, vccnf.color_win);
    set_field_back(IfSec.interfaceupfld, vccnf.color_win);

    // Create the form and post it
    ifsec_ctx.edit.form = new_form(ifsec_ctx.edit.fields);
    scale_form(ifsec_ctx.edit.form, &rows, &cols);
    set_form_win(ifsec_ctx.edit.form, ifsec_ctx.edit.win);
    set_form_sub(
            ifsec_ctx.edit.form, derwin(ifsec_ctx.edit.win, rows, cols, 1, 2));
    post_form(ifsec_ctx.edit.form);

    mvwprintw(ifsec_ctx.edit.win, 1, 2, "%s: %s", gettext("Name"),
            iface_ptr->name);

    wrefresh(ifsec_ctx.edit.win);
}

static void edit_interface_destroy(void)
{
    size_t i = 0;

    // Un post form and free the memory
    unpost_form(ifsec_ctx.edit.form);
    free_form(ifsec_ctx.edit.form);
    for (i = 0; i < ifsec_ctx.edit.n_fields; i++) {
        free_field(ifsec_ctx.edit.fields[i]);
    }
    free(ifsec_ctx.edit.fields);
    del_panel(ifsec_ctx.edit.panel[0]);
    destroy_win(ifsec_ctx.edit.win);
    update_panels();
    doupdate();
    strlcpy(ifsec_ctx.comment, "", sizeof(ifsec_ctx.comment));
}

static void edit_interface_temp_free(struct vrmr_interface *iface_ptr)
{
    if (iface_ptr == NULL)
        return;
    vrmr_list_cleanup(&iface_ptr->ProtectList);
    free(iface_ptr);
}

static int edit_interface_save_rules(
        struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr)
{
    struct vrmr_rule *rule_ptr = NULL;

    /* safety */
    vrmr_fatal_if_null(iface_ptr);

    vrmr_list_cleanup(&iface_ptr->ProtectList);

    if (field_buffer(IfSec.srcrtpktsfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "source-routed-packets", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(IfSec.icmpredirectfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "icmp-redirect", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(IfSec.sendredirectfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "send-redirect", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(IfSec.rpfilterfld, 0)[0] == 'X') {
        rule_ptr = rules_create_protect_rule(
                "protect", iface_ptr->name, "rp-filter", NULL);
        vrmr_fatal_if_null(rule_ptr);
        vrmr_fatal_if(
                vrmr_list_append(&iface_ptr->ProtectList, rule_ptr) == NULL);
    }

    if (field_buffer(IfSec.logmartiansfld, 0)[0] == 'X') {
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
        struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr)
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
    for (size_t i = 0; i < ifsec_ctx.edit.n_fields; i++) {
        if (field_status(ifsec_ctx.edit.fields[i]) == FALSE)
            continue;

        if (ifsec_ctx.edit.fields[i] == IfSec.ipaddressfld) {
            char ip[sizeof(tempiface_ptr->ipv4.ipaddress)] = "";

            copy_field2buf(ip, field_buffer(ifsec_ctx.edit.fields[i], 0),
                    sizeof(ip));
            if (ip[0] != '\0' &&
                    vrmr_check_ipv4address(NULL, NULL, ip, 1) != 1) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid ipv4 address."), ip);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }
        } else if (ifsec_ctx.edit.fields[i] == IfSec.ip6addressfld) {
#ifdef IPV6_ENABLED
            char ip6[sizeof(tempiface_ptr->ipv6.ip6)] = "";

            copy_field2buf(ip6, field_buffer(ifsec_ctx.edit.fields[i], 0),
                    sizeof(ip6));
            if (ip6[0] != '\0' &&
                    vrmr_check_ipv6address(NULL, NULL, ip6, 1) != 1) {
                vrmr_error(-1, VR_ERR,
                        gettext("'%s' is not a valid ipv6 address."), ip6);
                edit_interface_temp_free(tempiface_ptr);
                return (-2);
            }
#endif
        } else if (ifsec_ctx.edit.fields[i] == IfSec.devicefld) {
            char device[sizeof(tempiface_ptr->device)] = "";

            copy_field2buf(device,
                    field_buffer(ifsec_ctx.edit.fields[i], 0),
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
    for (size_t i = 0; i < ifsec_ctx.edit.n_fields; i++) {
        if (field_status(ifsec_ctx.edit.fields[i]) == FALSE)
            continue;

        /* changes! */
        retval = 1;

        /* active */
        if (ifsec_ctx.edit.fields[i] == IfSec.activefld) {
            status = VRMR_ST_CHANGED;

            if (strncasecmp(field_buffer(ifsec_ctx.edit.fields[i], 0), STR_YES,
                        StrLen(STR_YES)) == 0) {
                tempiface_ptr->active = 1;
            } else if (strncasecmp(field_buffer(ifsec_ctx.edit.fields[i], 0),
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
        } else if (ifsec_ctx.edit.fields[i] == IfSec.ipaddressfld) {
            // ipaddress
            status = VRMR_ST_CHANGED;

            copy_field2buf(tempiface_ptr->ipv4.ipaddress,
                    field_buffer(ifsec_ctx.edit.fields[i], 0),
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
        } else if (ifsec_ctx.edit.fields[i] == IfSec.ip6addressfld) {
#ifdef IPV6_ENABLED
            // ipaddress
            status = VRMR_ST_CHANGED;

            copy_field2buf(tempiface_ptr->ipv6.ip6,
                    field_buffer(ifsec_ctx.edit.fields[i], 0),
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
        } else if (ifsec_ctx.edit.fields[i] == IfSec.dynamicfld) {
            // active
            status = VRMR_ST_CHANGED;

            if (strncasecmp(field_buffer(ifsec_ctx.edit.fields[i], 0), "X",
                        1) == 0) {
                tempiface_ptr->dynamic = 1;

                result = vctx->af->tell(vctx->ifac_backend, tempiface_ptr->name,
                        "IPADDRESS", "dynamic", 1, VRMR_TYPE_INTERFACE);
                if (result < 0) {
                    vrmr_error(-1, VR_ERR, "%s", STR_SAVING_TO_BACKEND_FAILED);
                    edit_interface_temp_free(tempiface_ptr);
                    return (-1);
                }
            } else if (strncasecmp(field_buffer(ifsec_ctx.edit.fields[i], 0),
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
        } else if (ifsec_ctx.edit.fields[i] == IfSec.devicefld) {
            status = VRMR_ST_CHANGED;

            copy_field2buf(tempiface_ptr->device,
                    field_buffer(ifsec_ctx.edit.fields[i], 0),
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
                    strncasecmp(field_buffer(ifsec_ctx.edit.fields[i], 0), "X",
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
        } else if (ifsec_ctx.edit.fields[i] == IfSec.commentfld) {
            (void)field_buffer_trimmed(
                    ifsec_ctx.edit.fields[i], comment, sizeof(comment));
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
        } else if (ifsec_ctx.edit.fields[i] == IfSec.devicevirtualfld) {
            status = VRMR_ST_CHANGED;

            if (strncasecmp(field_buffer(ifsec_ctx.edit.fields[i], 0), "X",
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
        else if (ifsec_ctx.edit.fields[i] == IfSec.srcrtpktsfld ||
                 ifsec_ctx.edit.fields[i] == IfSec.icmpredirectfld ||
                 ifsec_ctx.edit.fields[i] == IfSec.sendredirectfld ||
                 ifsec_ctx.edit.fields[i] == IfSec.rpfilterfld ||
                 ifsec_ctx.edit.fields[i] == IfSec.logmartiansfld) {
            status = VRMR_ST_CHANGED;

            if (edit_interface_save_rules(vctx, tempiface_ptr) < 0) {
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
static int edit_interface(
        struct vrmr_ctx *vctx, struct vrmr_interfaces *interfaces, char *name)
{
    int height, width, startx, starty;
    struct vrmr_interface *iface_ptr = NULL;
    FIELD *cur = NULL, *prev = NULL;
    char quit = 0, advanced_mode = vccnf.advanced_mode;

    /* top menu */
    const char *key_choices[] = {"F12", "F5", "F6", "F7", "F10"};
    int key_choices_n = 5;
    const char *cmd_choices[] = {gettext("help"), gettext("advanced"),
            gettext("shaping"), gettext("tcpmss"), gettext("back")};
    int cmd_choices_n = 5;
    int retval = 0;

    height = 20;
    width = 62;
    VrWinGetOffset(
            -1, -1, height, width, 4, ifsec_ctx.i_xre + 1, &starty, &startx);

    /* TODO: advanced option */

    /* search the interface in memory */
    iface_ptr = vrmr_search_interface(interfaces, name);
    vrmr_fatal_if_null(iface_ptr);

    edit_interface_init(vctx, height, width, starty, startx, iface_ptr);
    cur = current_field(ifsec_ctx.edit.form);

    draw_top_menu(top_win, gettext("Edit Interface"), key_choices_n,
            key_choices, cmd_choices_n, cmd_choices);

    // Loop through to get user requests
edit_interface_again:
    while (quit == 0) {
        if (advanced_mode) {
            field_opts_on(IfSec.devicevirtuallabelfld, O_VISIBLE);
            field_opts_on(IfSec.devicevirtualbracketsfld, O_VISIBLE);
            field_opts_on(IfSec.devicevirtualfld, O_VISIBLE);

            if (field_buffer(IfSec.devicevirtualfld, 0)[0] != 'X') {
                field_opts_on(IfSec.labelfld, O_VISIBLE);

                field_opts_on(IfSec.srcrtpktslabelfld, O_VISIBLE);
                field_opts_on(IfSec.srcrtpktsbracketsfld, O_VISIBLE);
                field_opts_on(IfSec.srcrtpktsfld, O_VISIBLE);

                field_opts_on(IfSec.icmpredirectlabelfld, O_VISIBLE);
                field_opts_on(IfSec.icmpredirectbracketsfld, O_VISIBLE);
                field_opts_on(IfSec.icmpredirectfld, O_VISIBLE);

                field_opts_on(IfSec.sendredirectlabelfld, O_VISIBLE);
                field_opts_on(IfSec.sendredirectbracketsfld, O_VISIBLE);
                field_opts_on(IfSec.sendredirectfld, O_VISIBLE);

                field_opts_on(IfSec.rpfilterlabelfld, O_VISIBLE);
                field_opts_on(IfSec.rpfilterbracketsfld, O_VISIBLE);
                field_opts_on(IfSec.rpfilterfld, O_VISIBLE);

                field_opts_on(IfSec.logmartianslabelfld, O_VISIBLE);
                field_opts_on(IfSec.logmartiansbracketsfld, O_VISIBLE);
                field_opts_on(IfSec.logmartiansfld, O_VISIBLE);
            }
        }

        if (!advanced_mode) {
            field_opts_off(IfSec.devicevirtualfld, O_VISIBLE);
            field_opts_off(IfSec.devicevirtuallabelfld, O_VISIBLE);
            field_opts_off(IfSec.devicevirtualbracketsfld, O_VISIBLE);
        }

        if (!advanced_mode ||
                field_buffer(IfSec.devicevirtualfld, 0)[0] == 'X') {
            field_opts_off(IfSec.labelfld, O_VISIBLE);

            field_opts_off(IfSec.srcrtpktslabelfld, O_VISIBLE);
            field_opts_off(IfSec.srcrtpktsbracketsfld, O_VISIBLE);
            field_opts_off(IfSec.srcrtpktsfld, O_VISIBLE);

            field_opts_off(IfSec.icmpredirectlabelfld, O_VISIBLE);
            field_opts_off(IfSec.icmpredirectbracketsfld, O_VISIBLE);
            field_opts_off(IfSec.icmpredirectfld, O_VISIBLE);

            field_opts_off(IfSec.sendredirectlabelfld, O_VISIBLE);
            field_opts_off(IfSec.sendredirectbracketsfld, O_VISIBLE);
            field_opts_off(IfSec.sendredirectfld, O_VISIBLE);

            field_opts_off(IfSec.rpfilterlabelfld, O_VISIBLE);
            field_opts_off(IfSec.rpfilterbracketsfld, O_VISIBLE);
            field_opts_off(IfSec.rpfilterfld, O_VISIBLE);

            field_opts_off(IfSec.logmartianslabelfld, O_VISIBLE);
            field_opts_off(IfSec.logmartiansbracketsfld, O_VISIBLE);
            field_opts_off(IfSec.logmartiansfld, O_VISIBLE);
        }

        draw_field_active_mark(cur, prev, ifsec_ctx.edit.win,
                ifsec_ctx.edit.form, vccnf.color_win_mark | A_BOLD);

        int not_defined = 0;
        int ch = wgetch(ifsec_ctx.edit.win);

        /* comment */
        if (cur == IfSec.commentfld) {
            not_defined = !(nav_field_comment(ifsec_ctx.edit.form, ch));
        }
        /* active */
        else if (cur == IfSec.activefld) {
            not_defined = !(nav_field_yesno(ifsec_ctx.edit.form, ch));
        }
        /* dynamic */
        else if (cur == IfSec.dynamicfld) {
            not_defined = !(nav_field_toggleX(ifsec_ctx.edit.form, ch));

            /* set the ipaddress field to active/inactive */
            if (strncmp(field_buffer(cur, 0), "X", 1) == 0)
                field_opts_off(IfSec.ipaddressfld, O_AUTOSKIP | O_ACTIVE);
            else
                field_opts_on(IfSec.ipaddressfld, O_ACTIVE);

        }
        /* device virtual */
        else if (cur == IfSec.devicevirtualfld || cur == IfSec.srcrtpktsfld ||
                 cur == IfSec.icmpredirectfld || cur == IfSec.sendredirectfld ||
                 cur == IfSec.rpfilterfld || cur == IfSec.logmartiansfld) {
            not_defined = !(nav_field_toggleX(ifsec_ctx.edit.form, ch));
        } else if (cur == IfSec.ipaddressfld || cur == IfSec.ip6addressfld) {
            not_defined = !(nav_field_simpletext(ifsec_ctx.edit.form, ch));
        } else if (cur == IfSec.devicefld && ch == 0x20) {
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
                const char *cur_ptr = (char *)field_buffer(cur, 0);
                char *ptr;
                if ((ptr = selectbox(gettext("Device"),
                             gettext("Select device"), x, devs, 1, cur_ptr))) {
                    set_field_buffer_wrap(cur, 0, ptr);
                    free(ptr);
                }
                free(devs);
            }
            vrmr_list_cleanup(&iflist);
        } else if (cur == IfSec.devicefld) {
            not_defined = !(nav_field_simpletext(ifsec_ctx.edit.form, ch));
        } else {
            not_defined = 1;
        }

        // Keys special for this window
        if (not_defined == 1) {
            switch (ch) {
                case 9: // tab
                case KEY_DOWN:
                case 10: // enter

                    form_driver_wrap(ifsec_ctx.edit.form, REQ_NEXT_FIELD);
                    form_driver_wrap(ifsec_ctx.edit.form, REQ_END_LINE);
                    break;

                case KEY_UP:

                    form_driver_wrap(ifsec_ctx.edit.form, REQ_PREV_FIELD);
                    form_driver_wrap(ifsec_ctx.edit.form, REQ_END_LINE);
                    break;

                case 27:
                case KEY_F(10):
                case 'q':
                case 'Q':

                    quit = 1;
                    break;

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

                    if (!advanced_mode)
                        advanced_mode = 1;
                    else
                        advanced_mode = 0;

                    break;
                case KEY_F(6):
                case 's':
                case 'S':
                    if (field_buffer(IfSec.devicevirtualfld, 0)[0] != 'X')
                        VrShapeIface(vctx, iface_ptr);
                    else
                        vrmr_warning(
                                VR_WARN, gettext("shaping is not supported on "
                                                 "a virtual interface."));
                    break;
                case KEY_F(7):
                case 't':
                case 'T':
                    if (field_buffer(IfSec.devicevirtualfld, 0)[0] != 'X')
                        VrTcpmssIface(vctx, iface_ptr);
                    else
                        vrmr_warning(
                                VR_WARN, gettext("tcpmss is not supported on a "
                                                 "virtual interface."));
                    break;
            }
        }

        prev = cur;
        cur = current_field(ifsec_ctx.edit.form);

        wrefresh(ifsec_ctx.edit.win);
        pos_form_cursor(ifsec_ctx.edit.form);
    }

    /* update the screen */
    update_panels();
    doupdate();

    /* save changes; validation errors keep the dialog open for correction */
    retval = edit_interface_save(vctx, iface_ptr);
    if (retval == -2) {
        quit = 0;
        prev = NULL;
        cur = current_field(ifsec_ctx.edit.form);
        wrefresh(ifsec_ctx.edit.win);
        goto edit_interface_again;
    }

    /* destroy */
    edit_interface_destroy();

    return (retval);
}

static int init_interfaces_section(struct vrmr_interfaces *interfaces)
{
    int retval = 0, i = 0;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    int height = 0, width = 0, startx = 0, starty = 0;
    char temp[32 + 4 + 4] = "", *desc_ptr = NULL;
    size_t size = 0;

    width = VRMR_MAX_INTERFACE + sizeof(temp) + 4;
    startx = 1;
    starty = 4;

    ifsec_ctx.list_items = interfaces->list.len;

    vrmr_list_setup(&ifsec_ctx.desc_list, free);

    if (!(ifsec_ctx.items = (ITEM **)calloc(
                  ifsec_ctx.list_items + 1, sizeof(ITEM *)))) {
        vrmr_error(-1, VR_ERR, gettext("calloc failed: %s"), strerror(errno));
        return (-1);
    }

    for (d_node = interfaces->list.top; d_node; d_node = d_node->next, i++) {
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

        if (vrmr_list_append(&ifsec_ctx.desc_list, desc_ptr) == NULL) {
            vrmr_error(-1, VR_INTERR, "vrmr_list_append() failed");
            return (-1);
        }

        /* load all interfaces into memory */
        if (!(ifsec_ctx.items[i] = new_item(iface_ptr->name, desc_ptr))) {
            vrmr_error(-1, VR_INTERR, "new_item() failed");
            return (-1);
        }
    }
    ifsec_ctx.items[ifsec_ctx.list_items] = (ITEM *)NULL;

    if (ifsec_ctx.list_items > 0) {
        ifsec_ctx.top = ifsec_ctx.items[0];
        ifsec_ctx.bot = ifsec_ctx.items[ifsec_ctx.list_items - 1];
    } else {
        ifsec_ctx.top = NULL;
        ifsec_ctx.bot = NULL;
    }

    /* set height */
    height = (int)ifsec_ctx.list_items + 8;
    if (height > LINES - 8)
        height = LINES - 8;

    ifsec_ctx.i_yle = starty + height;
    ifsec_ctx.i_xre = startx + width;

    // TODO
    ifsec_ctx.win = newwin(height, width, starty, startx);
    wbkgd(ifsec_ctx.win, vccnf.color_win);
    keypad(ifsec_ctx.win, TRUE);

    // TODO
    ifsec_ctx.panel[0] = new_panel(ifsec_ctx.win);

    // TODO
    ifsec_ctx.menu = new_menu((ITEM **)ifsec_ctx.items);
    set_menu_win(ifsec_ctx.menu, ifsec_ctx.win);
    set_menu_sub(
            ifsec_ctx.menu, derwin(ifsec_ctx.win, height - 7, width - 2, 3, 1));

    // TODO
    set_menu_format(ifsec_ctx.menu, height - 8, 1);

    box(ifsec_ctx.win, 0, 0);
    print_in_middle(
            ifsec_ctx.win, 1, 0, width, gettext("Interfaces"), vccnf.color_win);
    mvwaddch(ifsec_ctx.win, 2, 0, ACS_LTEE);
    mvwhline(ifsec_ctx.win, 2, 1, ACS_HLINE, width - 2);
    mvwaddch(ifsec_ctx.win, 2, width - 1, ACS_RTEE);

    set_menu_back(ifsec_ctx.menu, vccnf.color_win);
    set_menu_fore(ifsec_ctx.menu, vccnf.color_win_rev);

    // TODO
    post_menu(ifsec_ctx.menu);

    mvwaddch(ifsec_ctx.win, height - 5, 0, ACS_LTEE);
    mvwhline(ifsec_ctx.win, height - 5, 1, ACS_HLINE, width - 2);
    mvwaddch(ifsec_ctx.win, height - 5, width - 1, ACS_RTEE);

    mvwprintw(ifsec_ctx.win, height - 4, 2, "<RET> %s", STR_EDIT);
    mvwprintw(ifsec_ctx.win, height - 3, 2, "<INS> %s", STR_NEW);
    mvwprintw(ifsec_ctx.win, height - 2, 2, "<DEL> %s", STR_REMOVE);
    mvwprintw(ifsec_ctx.win, height - 4, 28, "(*) %s",
            gettext("interface IP is dynamic"));

    /* create the top and bottom fields */
    if (!(ifsec_ctx.win_top = newwin(1, 6, starty + 2, width - 8))) {
        vrmr_error(-1, VR_ERR, gettext("creating window failed."));
        return (-1);
    }
    wbkgd(ifsec_ctx.win_top, vccnf.color_win);
    ifsec_ctx.panel_top[0] = new_panel(ifsec_ctx.win_top);
    /* TRANSLATORS: max 4 chars */
    wprintw(ifsec_ctx.win_top, "(%s)", gettext("more"));
    hide_panel(ifsec_ctx.panel_top[0]);

    if (!(ifsec_ctx.win_bot = newwin(1, 6, starty + height - 5, width - 8))) {
        vrmr_error(-1, VR_ERR, gettext("creating window failed."));
        return (-1);
    }
    wbkgd(ifsec_ctx.win_bot, vccnf.color_win);
    ifsec_ctx.panel_bot[0] = new_panel(ifsec_ctx.win_bot);
    /* TRANSLATORS: max 4 chars */
    wprintw(ifsec_ctx.win_bot, "(%s)", gettext("more"));
    hide_panel(ifsec_ctx.panel_bot[0]);

    update_panels();
    doupdate();

    return (retval);
}

static int destroy_interfaces_section(void)
{
    int retval = 0;
    size_t i = 0;

    unpost_menu(ifsec_ctx.menu);
    free_menu(ifsec_ctx.menu);
    for (i = 0; i < ifsec_ctx.list_items; ++i)
        free_item(ifsec_ctx.items[i]);

    free(ifsec_ctx.items);

    del_panel(ifsec_ctx.panel[0]);
    destroy_win(ifsec_ctx.win);

    vrmr_list_cleanup(&ifsec_ctx.desc_list);

    del_panel(ifsec_ctx.panel_top[0]);
    destroy_win(ifsec_ctx.win_top);
    del_panel(ifsec_ctx.panel_bot[0]);
    destroy_win(ifsec_ctx.win_bot);

    return (retval);
}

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
                                gettext("saving to backend failed"));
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
            vrmr_error(-1, VR_ERR, gettext("saving rules failed."));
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
                    gettext("rolling back interface rename in rules "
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
                                gettext("rolling back interface rename in "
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
                gettext("rolling back interface rename failed."));
    }
    return (-1);
}

static int interfaces_section_vrmr_delete_interface(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, char *cur_name_ptr)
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

    /* example: "interface 'lan' has been deleted." */
    vrmr_audit("%s '%s' %s.", STR_INTERFACE, save_name, STR_HAS_BEEN_DELETED);
    return (0);
}

void interfaces_section(struct vrmr_ctx *vctx,
        struct vrmr_interfaces *interfaces, struct vrmr_zones *zones,
        struct vrmr_rules *rules, struct vrmr_regex *reg)
{
    int result = 0, quit = 0, reload = 0;
    int ch = 0;
    char *new_name_ptr = NULL, *cur_name_ptr = NULL;
    ITEM *cur = NULL;

    /* top menu */
    const char *key_choices[] = {"F12", "INS", "DEL", "r", "RET", "F10"};
    int key_choices_n = 6;
    const char *cmd_choices[] = {gettext("help"), gettext("new"),
            gettext("del"), gettext("rename"), gettext("edit"),
            gettext("back")};
    int cmd_choices_n = 6;

    result = init_interfaces_section(interfaces);
    if (result < 0)
        return;

    draw_top_menu(top_win, gettext("Interfaces"), key_choices_n, key_choices,
            cmd_choices_n, cmd_choices);

    // refresh screen
    update_panels();
    doupdate();

    while (quit == 0) {
        if (reload == 1) {
            result = destroy_interfaces_section();
            if (result < 0)
                return;

            result = init_interfaces_section(interfaces);
            if (result < 0)
                return;

            // refresh screen
            update_panels();
            doupdate();
            reload = 0;
        }

        while (quit == 0 && reload == 0) {
            if (ifsec_ctx.top != NULL && !item_visible(ifsec_ctx.top))
                show_panel(ifsec_ctx.panel_top[0]);
            else
                hide_panel(ifsec_ctx.panel_top[0]);

            if (ifsec_ctx.bot != NULL && !item_visible(ifsec_ctx.bot))
                show_panel(ifsec_ctx.panel_bot[0]);
            else
                hide_panel(ifsec_ctx.panel_bot[0]);

            update_panels();
            doupdate();

            /* restore the cursor */
            pos_menu_cursor(ifsec_ctx.menu);

            ch = wgetch(ifsec_ctx.win);
            switch (ch) {
                case 27:
                case 'q':
                case 'Q':
                case KEY_F(10): // quit

                    quit = 1;
                    break;

                case 'r':
                case 'R':

                    cur = current_item(ifsec_ctx.menu);
                    if (cur) {
                        cur_name_ptr = (char *)item_name(cur);
                        if (cur_name_ptr) {
                            new_name_ptr =
                                    input_box(32, gettext("Rename Interface"),
                                            STR_PLEASE_ENTER_THE_NAME);
                            if (new_name_ptr != NULL) {
                                if (vrmr_validate_interfacename(new_name_ptr,
                                            reg->interfacename) == 0) {
                                    result = rename_interface(vctx, interfaces,
                                            zones, rules, cur_name_ptr,
                                            new_name_ptr);
                                    if (result == 0) {
                                        reload = 1;
                                    } else {
                                        vrmr_error(-1, VR_ERR, "%s",
                                                STR_RENAME_FAILED);
                                    }
                                } else {
                                    vrmr_error(-1, VR_ERR, "%s.",
                                            STR_INVALID_NAME);
                                }
                                free(new_name_ptr);
                            }
                        }
                    }
                    break;

                case KEY_IC: // insert
                case 'i':
                case 'I':

                    new_name_ptr = input_box(32, gettext("New Interface"),
                            STR_PLEASE_ENTER_THE_NAME);
                    if (new_name_ptr != NULL) {
                        if (vrmr_validate_interfacename(
                                    new_name_ptr, reg->interfacename) == 0) {
                            result = vrmr_new_interface(
                                    vctx, interfaces, new_name_ptr);
                            if (result == 0) {
                                /* example: "interface '%s' has been created."
                                 */
                                vrmr_audit("%s '%s' %s.", STR_INTERFACE,
                                        new_name_ptr, STR_HAS_BEEN_CREATED);

                                edit_interface(vctx, interfaces, new_name_ptr);
                                draw_top_menu(top_win, gettext("Interfaces"),
                                        key_choices_n, key_choices,
                                        cmd_choices_n, cmd_choices);

                                reload = 1;
                            } else {
                                vrmr_error(-1, VR_ERR,
                                        gettext("creating new interface "
                                                "failed."));
                            }
                        } else {
                            vrmr_error(-1, VR_ERR, "%s.", STR_INVALID_NAME);
                        }
                        free(new_name_ptr);
                    }
                    break;

                case KEY_DC: // delete
                case 'd':
                case 'D':

                    cur = current_item(ifsec_ctx.menu);
                    if (cur) {
                        if (confirm(gettext("Delete"), gettext("Are you sure?"),
                                    vccnf.color_win_note,
                                    vccnf.color_win_note_rev | A_BOLD,
                                    0) == 1) {
                            char *n = (char *)item_name(cur);

                            result = interfaces_section_vrmr_delete_interface(
                                    vctx, interfaces, n);
                            if (result < 0) {
                                vrmr_error(-1, VR_ERR,
                                        gettext("deleting interface %s "
                                                "failed."),
                                        (char *)item_name(cur));
                            }

                            reload = 1;
                        }
                    }
                    break;

                case KEY_DOWN:
                    menu_driver(ifsec_ctx.menu, REQ_DOWN_ITEM);
                    break;
                case KEY_UP:
                    menu_driver(ifsec_ctx.menu, REQ_UP_ITEM);
                    break;
                case KEY_NPAGE:
                    if (menu_driver(ifsec_ctx.menu, REQ_SCR_DPAGE) != E_OK) {
                        while (menu_driver(ifsec_ctx.menu, REQ_DOWN_ITEM) ==
                                E_OK)
                            ;
                    }
                    break;
                case KEY_PPAGE:
                    if (menu_driver(ifsec_ctx.menu, REQ_SCR_UPAGE) != E_OK) {
                        while (menu_driver(ifsec_ctx.menu, REQ_UP_ITEM) == E_OK)
                            ;
                    }
                    break;
                case KEY_HOME:
                    menu_driver(ifsec_ctx.menu, REQ_FIRST_ITEM); // home
                    break;
                case KEY_END:
                    menu_driver(ifsec_ctx.menu, REQ_LAST_ITEM); // end
                    break;

                case 32: // space
                case KEY_RIGHT:
                case 10: // enter
                case 'e':
                case 'E':

                    cur = current_item(ifsec_ctx.menu);
                    if (cur) {
                        if (edit_interface(vctx, interfaces,
                                    (char *)item_name(cur)) == 1)
                            reload = 1;

                        draw_top_menu(top_win, gettext("Interfaces"),
                                key_choices_n, key_choices, cmd_choices_n,
                                cmd_choices);
                    }
                    break;

                case KEY_F(12):
                case 'h':
                case 'H':
                case '?':

                    print_help(":[VUURMUUR:INTERFACES]:");
                    break;

/*              case 'b':

                    bandwidth_get_iface("eth0");
                    break;
*/          }
        }
    }

    // TODO
    (void)destroy_interfaces_section();

    // refresh screen
    update_panels();
    doupdate();
}
