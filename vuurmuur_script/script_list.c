/***************************************************************************
 *   Copyright (C) 2005-2019 by Victor Julien                              *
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

#include "vuurmuur_script.h"

static int script_list_matches(const struct vuurmuur_script *vr_script,
        const char *name)
{
    return strcasecmp(vr_script->name, "any") == 0 ||
           strcmp(name, vr_script->name) == 0;
}

static void script_list_missing_error(int type, const char *name)
{
    if (type == VRMR_TYPE_ZONE)
        vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR, "zone '%s' doesn't exist.", name);
    else if (type == VRMR_TYPE_NETWORK)
        vrmr_error(
                VRS_ERR_NOT_FOUND, VR_ERR, "network '%s' doesn't exist.", name);
    else if (type == VRMR_TYPE_HOST)
        vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR, "host '%s' doesn't exist.", name);
    else if (type == VRMR_TYPE_GROUP)
        vrmr_error(
                VRS_ERR_NOT_FOUND, VR_ERR, "group '%s' doesn't exist.", name);
    else if (type == VRMR_TYPE_SERVICE)
        vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR, "service '%s' doesn't exist.",
                name);
    else if (type == VRMR_TYPE_INTERFACE)
        vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR, "interface '%s' doesn't exist.",
                name);
    else if (type == VRMR_TYPE_RULE)
        vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR, "ruleset '%s' doesn't exist.",
                name);
}

int script_list(struct vuurmuur_script *vr_script)
{
    char found = FALSE;
    int only_any = strcasecmp(vr_script->name, "any") == 0;

    if (vr_script->type == VRMR_TYPE_ZONE ||
            vr_script->type == VRMR_TYPE_NETWORK ||
            vr_script->type == VRMR_TYPE_HOST ||
            vr_script->type == VRMR_TYPE_GROUP) {
        while (vr_script->vctx.zf->list(vr_script->vctx.zone_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_ZONES) != NULL) {
            if (vr_script->zonetype == vr_script->type &&
                    script_list_matches(vr_script, vr_script->bdat)) {
                printf("%s\n", vr_script->bdat);
                found = TRUE;
            }
        }
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        while (vr_script->vctx.sf->list(vr_script->vctx.serv_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_SERVICES) != NULL) {
            if (script_list_matches(vr_script, vr_script->bdat)) {
                printf("%s\n", vr_script->bdat);
                found = TRUE;
            }
        }
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        while (vr_script->vctx.af->list(vr_script->vctx.ifac_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_INTERFACES) != NULL) {
            if (script_list_matches(vr_script, vr_script->bdat)) {
                printf("%s\n", vr_script->bdat);
                found = TRUE;
            }
        }
    } else if (vr_script->type == VRMR_TYPE_RULE) {
        while (vr_script->vctx.rf->list(vr_script->vctx.rule_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_RULES) != NULL) {
            if (script_list_matches(vr_script, vr_script->bdat)) {
                printf("%s\n", vr_script->bdat);
                found = TRUE;
            }
        }
    } else {
        vrmr_error(VRS_ERR_INTERNAL, VR_INTERR, "unknown type %d.",
                vr_script->type);
        return (VRS_ERR_INTERNAL);
    }

    if (!only_any && found == FALSE) {
        script_list_missing_error(vr_script->type, vr_script->name);
        return (VRS_ERR_NOT_FOUND);
    }

    return (0);
}
