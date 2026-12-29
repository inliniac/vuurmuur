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

int script_delete(struct vuurmuur_script *vr_script)
{
    char found = FALSE;

    /*
        first check if the object exists
    */
    if (vr_script->type == VRMR_TYPE_ZONE ||
            vr_script->type == VRMR_TYPE_NETWORK ||
            vr_script->type == VRMR_TYPE_HOST ||
            vr_script->type == VRMR_TYPE_GROUP) {
        while (vr_script->vctx.zf->list(vr_script->vctx.zone_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_ZONES) != NULL) {
            if (vr_script->zonetype == vr_script->type &&
                    strcmp(vr_script->bdat, vr_script->name) == 0) {
                found = TRUE;
            }
        }

        if (found == FALSE) {
            if (vr_script->type == VRMR_TYPE_ZONE)
                vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR,
                        "zone '%s' doesn't exist.", vr_script->name);
            else if (vr_script->type == VRMR_TYPE_NETWORK)
                vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR,
                        "network '%s' doesn't exist.", vr_script->name);
            else if (vr_script->type == VRMR_TYPE_HOST)
                vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR,
                        "host '%s' doesn't exist.", vr_script->name);
            else if (vr_script->type == VRMR_TYPE_GROUP)
                vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR,
                        "group '%s' doesn't exist.", vr_script->name);

            return (VRS_ERR_NOT_FOUND);
        }
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        while (vr_script->vctx.sf->list(vr_script->vctx.serv_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_SERVICES) != NULL) {
            if (strcmp(vr_script->bdat, vr_script->name) == 0) {
                found = TRUE;
            }
        }

        if (found == FALSE) {
            vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR, "service '%s' doesn't exist.",
                    vr_script->name);
            return (VRS_ERR_NOT_FOUND);
        }
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        while (vr_script->vctx.af->list(vr_script->vctx.ifac_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_INTERFACES) != NULL) {
            if (strcmp(vr_script->bdat, vr_script->name) == 0) {
                found = TRUE;
            }
        }

        if (found == FALSE) {
            vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR,
                    "interface '%s' doesn't exist.", vr_script->name);
            return (VRS_ERR_NOT_FOUND);
        }
    } else if (vr_script->type == VRMR_TYPE_RULE) {
        while (vr_script->vctx.rf->list(vr_script->vctx.rule_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_RULES) != NULL) {
            if (strcmp(vr_script->bdat, vr_script->name) == 0) {
                found = TRUE;
            }
        }

        if (found == FALSE) {
            vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR, "ruleset '%s' doesn't exist.",
                    vr_script->name);
            return (VRS_ERR_NOT_FOUND);
        }
    }

    struct script_refs refs;
    int refs_loaded = 0;
    int retval = 0;
    char zone_type_name[32] = "";

    if (vr_script->type == VRMR_TYPE_ZONE ||
            vr_script->type == VRMR_TYPE_NETWORK ||
            vr_script->type == VRMR_TYPE_HOST ||
            vr_script->type == VRMR_TYPE_GROUP) {
        if (script_refs_load(vr_script, &refs, TRUE, FALSE, FALSE, TRUE,
                    TRUE) < 0)
            return (VRS_ERR_COMMAND_FAILED);
        refs_loaded = 1;
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        if (script_refs_load(vr_script, &refs, FALSE, TRUE, FALSE, TRUE,
                    FALSE) < 0)
            return (VRS_ERR_COMMAND_FAILED);
        refs_loaded = 1;
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        if (script_refs_load(vr_script, &refs, TRUE, FALSE, TRUE, TRUE,
                    FALSE) < 0)
            return (VRS_ERR_COMMAND_FAILED);
        refs_loaded = 1;
    }

    /*
        now remove it, refusing objects that are still referenced
    */
    if (vr_script->type == VRMR_TYPE_ZONE ||
            vr_script->type == VRMR_TYPE_NETWORK ||
            vr_script->type == VRMR_TYPE_HOST ||
            vr_script->type == VRMR_TYPE_GROUP) {
        struct vrmr_zone *zone_ptr =
                vrmr_search_zonedata(&vr_script->vctx.zones, vr_script->name);
        if (zone_ptr == NULL) {
            vrmr_error(VRS_ERR_NOT_FOUND, VR_ERR,
                    "object '%s' not found in memory", vr_script->name);
            retval = VRS_ERR_NOT_FOUND;
            goto out;
        }

        if (vr_script->type == VRMR_TYPE_ZONE) {
            (void)strlcpy(zone_type_name, "zone", sizeof(zone_type_name));
            if (vrmr_count_zones(&vr_script->vctx.zones, VRMR_TYPE_NETWORK,
                        NULL, vr_script->name) > 0 ||
                    vrmr_count_zones(&vr_script->vctx.zones, VRMR_TYPE_HOST,
                            NULL, vr_script->name) > 0 ||
                    vrmr_count_zones(&vr_script->vctx.zones,
                            VRMR_TYPE_GROUP, NULL, vr_script->name) > 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "zone '%s' is not empty.", vr_script->name);
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        } else if (vr_script->type == VRMR_TYPE_NETWORK) {
            (void)strlcpy(zone_type_name, "network", sizeof(zone_type_name));
            if (vrmr_count_zones(&vr_script->vctx.zones, VRMR_TYPE_HOST,
                        vr_script->name_net, vr_script->name_zone) > 0 ||
                    vrmr_count_zones(&vr_script->vctx.zones,
                            VRMR_TYPE_GROUP, vr_script->name_net,
                            vr_script->name_zone) > 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "network '%s' is not empty.", vr_script->name);
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        } else if (vr_script->type == VRMR_TYPE_HOST) {
            (void)strlcpy(zone_type_name, "host", sizeof(zone_type_name));
            if (zone_ptr->refcnt_group > 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "host '%s' is still a member of %u group(s).",
                        zone_ptr->name, zone_ptr->refcnt_group);
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
            if (zone_ptr->refcnt_blocklist > 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "host '%s' is still in the blocklist (%u times).",
                        zone_ptr->name, zone_ptr->refcnt_blocklist);
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        } else {
            (void)strlcpy(zone_type_name, "group", sizeof(zone_type_name));
            if (zone_ptr->refcnt_blocklist > 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "group '%s' is still in the blocklist (%u times).",
                        zone_ptr->name, zone_ptr->refcnt_blocklist);
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        if (script_refs_blocklist_uses(vr_script, vr_script->name)) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "%s '%s' is still in the blocklist.", zone_type_name,
                    vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (script_refs_rule_uses_zone(vr_script, vr_script->name,
                    vr_script->type)) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "%s '%s' is still referenced by a rule.", zone_type_name,
                    vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }

        if (vrmr_delete_zone(&vr_script->vctx, &vr_script->vctx.zones,
                    vr_script->name, vr_script->type) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "removing %s '%s' failed", zone_type_name,
                    vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }

        if (vr_script->type == VRMR_TYPE_ZONE)
            logchange(vr_script, "zone '%s' removed.", vr_script->name);
        else if (vr_script->type == VRMR_TYPE_NETWORK)
            logchange(vr_script, "network '%s' removed.", vr_script->name);
        else if (vr_script->type == VRMR_TYPE_HOST)
            logchange(vr_script, "host '%s' removed.", vr_script->name);
        else
            logchange(vr_script, "group '%s' removed.", vr_script->name);
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        if (script_refs_rule_uses_service(vr_script, vr_script->name)) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "service '%s' is still referenced by a rule.",
                    vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (vrmr_delete_service(&vr_script->vctx, &vr_script->vctx.services,
                    vr_script->name, VRMR_TYPE_SERVICE) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "removing service '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }

        logchange(vr_script, "service '%s' removed.", vr_script->name);
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        if (script_refs_rule_uses_interface(vr_script, vr_script->name)) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "interface '%s' is still referenced by a rule.",
                    vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (vrmr_delete_interface(&vr_script->vctx,
                    &vr_script->vctx.interfaces, vr_script->name) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "removing interface '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }

        logchange(vr_script, "interface '%s' removed.", vr_script->name);
    } else if (vr_script->type == VRMR_TYPE_RULE) {
        if (vr_script->vctx.rf->del(vr_script->vctx.rule_backend,
                    vr_script->name, VRMR_TYPE_RULE, 0) < 0) {
            vrmr_error(-1, VR_ERR, "removing ruleset '%s' failed",
                    vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }

        logchange(vr_script, "ruleset '%s' removed.", vr_script->name);
    } else {
        vrmr_error(VRS_ERR_INTERNAL, VR_INTERR, "unknown type %d.",
                vr_script->type);
        retval = VRS_ERR_INTERNAL;
        goto out;
    }

out:
    if (refs_loaded)
        script_refs_free(vr_script, &refs);
    return (retval);
}
