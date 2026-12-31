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

static void script_rename_rollback_backend(struct vuurmuur_script *vr_script)
{
    int r = -1;

    switch (vr_script->type) {
        case VRMR_TYPE_ZONE:
        case VRMR_TYPE_NETWORK:
        case VRMR_TYPE_HOST:
        case VRMR_TYPE_GROUP:
            r = vr_script->vctx.zf->rename(vr_script->vctx.zone_backend,
                    vr_script->set, vr_script->name, vr_script->type);
            break;
        case VRMR_TYPE_SERVICE:
            r = vr_script->vctx.sf->rename(vr_script->vctx.serv_backend,
                    vr_script->set, vr_script->name, VRMR_TYPE_SERVICE);
            break;
        case VRMR_TYPE_INTERFACE:
            r = vr_script->vctx.af->rename(vr_script->vctx.ifac_backend,
                    vr_script->set, vr_script->name, VRMR_TYPE_INTERFACE);
            break;
        case VRMR_TYPE_RULE:
            r = vr_script->vctx.rf->rename(vr_script->vctx.rule_backend,
                    vr_script->set, vr_script->name, VRMR_TYPE_RULE);
            break;
        default:
            return;
    }
    if (r < 0) {
        vrmr_error(-1, VR_ERR,
                "rolling back rename from '%s' to '%s' failed",
                vr_script->set, vr_script->name);
    }
}

int script_rename(struct vuurmuur_script *vr_script)
{
    char found = FALSE;
    char set_zone[VRMR_MAX_ZONE] = "",
         set_net[VRMR_MAX_NETWORK] = "",
         set_host[VRMR_MAX_HOST] = "";

    /*
        see if the source object exists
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

    /*
        make sure the --set name is valid
    */
    if (vr_script->type == VRMR_TYPE_ZONE ||
            vr_script->type == VRMR_TYPE_NETWORK ||
            vr_script->type == VRMR_TYPE_HOST ||
            vr_script->type == VRMR_TYPE_GROUP) {
        /* validate and split the new name */
        if (vrmr_validate_zonename_for_type(vr_script->set, vr_script->type,
                    set_zone, set_net, set_host,
                    vr_script->vctx.reg.zonename, VRMR_VERBOSE) != 0) {
            if (vr_script->type == VRMR_TYPE_ZONE)
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid zone name '%s'", vr_script->set);
            else if (vr_script->type == VRMR_TYPE_NETWORK)
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid network name '%s'", vr_script->set);
            else if (vr_script->type == VRMR_TYPE_HOST)
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid host name '%s'", vr_script->set);
            else if (vr_script->type == VRMR_TYPE_GROUP)
                vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                        "invalid group name '%s'", vr_script->set);

            return (VRS_ERR_COMMANDLINE);
        }
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        if (vrmr_validate_servicename(
                    vr_script->set, vr_script->vctx.reg.servicename) != 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR, "invalid service name '%s'",
                    vr_script->set);
            return (VRS_ERR_COMMANDLINE);
        }
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        if (vrmr_validate_interfacename(
                    vr_script->set, vr_script->vctx.reg.interfacename) != 0) {
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR,
                    "invalid interface name '%s'", vr_script->set);
            return (VRS_ERR_COMMANDLINE);
        }
    } else if (vr_script->type == VRMR_TYPE_RULE) {
        if (strcmp(vr_script->set, "blocklist") == 0 ||
                strcmp(vr_script->set, "rules") == 0) {
            /* ok */
        } else {
            /* error */
            vrmr_error(VRS_ERR_COMMANDLINE, VR_ERR, "invalid ruleset name '%s'",
                    vr_script->set);
            return (VRS_ERR_COMMANDLINE);
        }
    }

    /* make sure the target doesn't already exist */
    found = FALSE; /* reset */

    if (vr_script->type == VRMR_TYPE_ZONE ||
            vr_script->type == VRMR_TYPE_NETWORK ||
            vr_script->type == VRMR_TYPE_HOST ||
            vr_script->type == VRMR_TYPE_GROUP) {
        while (vr_script->vctx.zf->list(vr_script->vctx.zone_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_ZONES) != NULL) {
            /* a name must stay unique across host/group/network/zone,
             * mirroring vrmr_new_zone()'s type-agnostic lookup */
            if (strcmp(vr_script->bdat, vr_script->set) == 0) {
                found = TRUE;
            }
        }

        if (found == TRUE) {
            if (vr_script->type == VRMR_TYPE_ZONE)
                vrmr_error(VRS_ERR_ALREADY_EXISTS, VR_ERR,
                        "zone '%s' already exists.", vr_script->set);
            else if (vr_script->type == VRMR_TYPE_NETWORK)
                vrmr_error(VRS_ERR_ALREADY_EXISTS, VR_ERR,
                        "network '%s' already exists.", vr_script->set);
            else if (vr_script->type == VRMR_TYPE_HOST)
                vrmr_error(VRS_ERR_ALREADY_EXISTS, VR_ERR,
                        "host '%s' already exists.", vr_script->set);
            else if (vr_script->type == VRMR_TYPE_GROUP)
                vrmr_error(VRS_ERR_ALREADY_EXISTS, VR_ERR,
                        "group '%s' already exists.", vr_script->set);

            return (VRS_ERR_ALREADY_EXISTS);
        }
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        while (vr_script->vctx.sf->list(vr_script->vctx.serv_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_SERVICES) != NULL) {
            if (strcmp(vr_script->bdat, vr_script->set) == 0) {
                found = TRUE;
            }
        }

        if (found == TRUE) {
            vrmr_error(VRS_ERR_ALREADY_EXISTS, VR_ERR,
                    "service '%s' already exists.", vr_script->set);
            return (VRS_ERR_ALREADY_EXISTS);
        }
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        while (vr_script->vctx.af->list(vr_script->vctx.ifac_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_INTERFACES) != NULL) {
            if (strcmp(vr_script->bdat, vr_script->set) == 0) {
                found = TRUE;
            }
        }

        if (found == TRUE) {
            vrmr_error(VRS_ERR_ALREADY_EXISTS, VR_ERR,
                    "interface '%s' already exists.", vr_script->set);
            return (VRS_ERR_ALREADY_EXISTS);
        }
    } else if (vr_script->type == VRMR_TYPE_RULE) {
        while (vr_script->vctx.rf->list(vr_script->vctx.rule_backend,
                       vr_script->bdat, &vr_script->zonetype,
                       VRMR_BT_RULES) != NULL) {
            if (strcmp(vr_script->bdat, vr_script->set) == 0) {
                found = TRUE;
            }
        }

        if (found == TRUE) {
            vrmr_error(VRS_ERR_ALREADY_EXISTS, VR_ERR,
                    "ruleset '%s' already exists.", vr_script->set);
            return (VRS_ERR_ALREADY_EXISTS);
        }
    }

    /* load the objects that can reference the renamed one before touching
     * the backend, so the reference updates see the pre-rename names */
    struct script_refs refs;
    int refs_loaded = 0;
    int changed = 0;
    int retval = 0;
    int backend_renamed = 0;
    int rules_touched = 0;
    int blocklist_touched = 0;
    struct script_via_snapshot *via_snaps = NULL;
    size_t via_snap_count = 0;

    if (vr_script->type == VRMR_TYPE_ZONE ||
            vr_script->type == VRMR_TYPE_NETWORK ||
            vr_script->type == VRMR_TYPE_HOST ||
            vr_script->type == VRMR_TYPE_GROUP) {
        if (script_refs_load(vr_script, &refs, TRUE, FALSE, FALSE, TRUE,
                    TRUE) < 0)
            return (VRS_ERR_COMMAND_FAILED);
        refs_loaded = 1;
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        if (script_refs_load(vr_script, &refs, FALSE, FALSE, FALSE, TRUE,
                    FALSE) < 0)
            return (VRS_ERR_COMMAND_FAILED);
        refs_loaded = 1;
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        if (script_refs_load(vr_script, &refs, TRUE, FALSE, TRUE, TRUE,
                    FALSE) < 0)
            return (VRS_ERR_COMMAND_FAILED);
        refs_loaded = 1;
    }

    /* do the actual rename */
    if (vr_script->type == VRMR_TYPE_ZONE) {
        if (vr_script->vctx.zf->rename(vr_script->vctx.zone_backend,
                    vr_script->name, vr_script->set, VRMR_TYPE_ZONE) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renaming zone '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        backend_renamed = 1;

        /* every network, host and group in the zone gets a new full name */
        struct vrmr_list_node *znode = NULL;
        for (znode = vr_script->vctx.zones.list.top; znode;
                znode = znode->next) {
            struct vrmr_zone *zone_ptr = znode->data;
            if (zone_ptr == NULL)
                continue;

            if (strcmp(zone_ptr->zone_name, vr_script->name_zone) != 0)
                continue;
            if (zone_ptr->type == VRMR_TYPE_ZONE &&
                    strcmp(zone_ptr->name, vr_script->name) != 0)
                continue;

            (void)strlcpy(zone_ptr->zone_name, set_zone,
                    sizeof(zone_ptr->zone_name));
            if (zone_ptr->type == VRMR_TYPE_ZONE) {
                (void)strlcpy(zone_ptr->name, set_zone,
                        sizeof(zone_ptr->name));
            } else if (zone_ptr->type == VRMR_TYPE_NETWORK) {
                snprintf(zone_ptr->name, sizeof(zone_ptr->name), "%s.%s",
                        zone_ptr->network_name, zone_ptr->zone_name);
            } else if (zone_ptr->type == VRMR_TYPE_HOST ||
                    zone_ptr->type == VRMR_TYPE_GROUP) {
                snprintf(zone_ptr->name, sizeof(zone_ptr->name), "%s.%s.%s",
                        zone_ptr->host_name, zone_ptr->network_name,
                        zone_ptr->zone_name);
            }
        }
        for (znode = vr_script->vctx.zones.list.top; znode;
                znode = znode->next) {
            struct vrmr_zone *zone_ptr = znode->data;
            if (zone_ptr == NULL || zone_ptr->type == VRMR_TYPE_ZONE)
                continue;
            zone_ptr->zone_parent = vrmr_search_zonedata(
                    &vr_script->vctx.zones, zone_ptr->zone_name);
            if (zone_ptr->type == VRMR_TYPE_HOST ||
                    zone_ptr->type == VRMR_TYPE_GROUP) {
                char net_name[VRMR_MAX_NET_ZONE] = "";
                snprintf(net_name, sizeof(net_name), "%s.%s",
                        zone_ptr->network_name, zone_ptr->zone_name);
                zone_ptr->network_parent = vrmr_search_zonedata(
                        &vr_script->vctx.zones, net_name);
            }
        }

        if (script_refs_rewrite_zone_rules(vr_script, VRMR_TYPE_ZONE,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating rule references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            rules_touched = 1;
            if (vrmr_rules_save_list(&vr_script->vctx,
                        &vr_script->vctx.rules, &vr_script->vctx.conf) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving rules failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }
        if (script_refs_rewrite_blocklist(vr_script, VRMR_TYPE_ZONE,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating blocklist references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (script_refs_rewrite_via(vr_script, VRMR_TYPE_ZONE,
                    vr_script->name, vr_script->set, &via_snaps,
                    &via_snap_count) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating VIA references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            blocklist_touched = 1;
            if (vrmr_blocklist_save_list(&vr_script->vctx,
                        &vr_script->vctx.conf,
                        &vr_script->vctx.blocklist) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving the blocklist failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        logchange(vr_script, "zone '%s' renamed to '%s'.", vr_script->name,
                vr_script->set);
    } else if (vr_script->type == VRMR_TYPE_NETWORK) {
        if (vr_script->vctx.zf->rename(vr_script->vctx.zone_backend,
                    vr_script->name, vr_script->set, VRMR_TYPE_NETWORK) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renaming network '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        backend_renamed = 1;

        /* the network and the hosts/groups inside it get new full names */
        struct vrmr_list_node *znode = NULL;
        for (znode = vr_script->vctx.zones.list.top; znode;
                znode = znode->next) {
            struct vrmr_zone *zone_ptr = znode->data;
            if (zone_ptr == NULL)
                continue;

            if (strcmp(zone_ptr->network_name, vr_script->name_net) != 0 ||
                    strcmp(zone_ptr->zone_name, vr_script->name_zone) != 0)
                continue;
            if (zone_ptr->type == VRMR_TYPE_ZONE)
                continue;

            (void)strlcpy(zone_ptr->network_name, set_net,
                    sizeof(zone_ptr->network_name));
            (void)strlcpy(zone_ptr->zone_name, set_zone,
                    sizeof(zone_ptr->zone_name));
            if (zone_ptr->type == VRMR_TYPE_NETWORK) {
                snprintf(zone_ptr->name, sizeof(zone_ptr->name), "%s.%s",
                        zone_ptr->network_name, zone_ptr->zone_name);
            } else if (zone_ptr->type == VRMR_TYPE_HOST ||
                    zone_ptr->type == VRMR_TYPE_GROUP) {
                snprintf(zone_ptr->name, sizeof(zone_ptr->name), "%s.%s.%s",
                        zone_ptr->host_name, zone_ptr->network_name,
                        zone_ptr->zone_name);
            }
        }
        for (znode = vr_script->vctx.zones.list.top; znode;
                znode = znode->next) {
            struct vrmr_zone *zone_ptr = znode->data;
            if (zone_ptr == NULL || zone_ptr->type == VRMR_TYPE_ZONE)
                continue;
            zone_ptr->zone_parent = vrmr_search_zonedata(
                    &vr_script->vctx.zones, zone_ptr->zone_name);
            if (zone_ptr->type == VRMR_TYPE_HOST ||
                    zone_ptr->type == VRMR_TYPE_GROUP) {
                char net_name[VRMR_MAX_NET_ZONE] = "";
                snprintf(net_name, sizeof(net_name), "%s.%s",
                        zone_ptr->network_name, zone_ptr->zone_name);
                zone_ptr->network_parent = vrmr_search_zonedata(
                        &vr_script->vctx.zones, net_name);
            }
        }

        if (script_refs_rewrite_zone_rules(vr_script, VRMR_TYPE_NETWORK,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating rule references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            rules_touched = 1;
            if (vrmr_rules_save_list(&vr_script->vctx,
                        &vr_script->vctx.rules, &vr_script->vctx.conf) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving rules failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }
        if (script_refs_rewrite_blocklist(vr_script, VRMR_TYPE_NETWORK,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating blocklist references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (script_refs_rewrite_via(vr_script, VRMR_TYPE_NETWORK,
                    vr_script->name, vr_script->set, &via_snaps,
                    &via_snap_count) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating VIA references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            blocklist_touched = 1;
            if (vrmr_blocklist_save_list(&vr_script->vctx,
                        &vr_script->vctx.conf,
                        &vr_script->vctx.blocklist) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving the blocklist failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        logchange(vr_script, "network '%s' renamed to '%s'.", vr_script->name,
                vr_script->set);
    } else if (vr_script->type == VRMR_TYPE_HOST) {
        if (vr_script->vctx.zf->rename(vr_script->vctx.zone_backend,
                    vr_script->name, vr_script->set, VRMR_TYPE_HOST) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renaming host '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        backend_renamed = 1;

        struct vrmr_zone *target_ptr =
                vrmr_search_zonedata(&vr_script->vctx.zones, vr_script->name);
        if (target_ptr == NULL) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renamed host '%s' not found in memory", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        (void)strlcpy(target_ptr->name, vr_script->set,
                sizeof(target_ptr->name));
        (void)strlcpy(target_ptr->host_name, set_host,
                sizeof(target_ptr->host_name));
        (void)strlcpy(target_ptr->network_name, set_net,
                sizeof(target_ptr->network_name));
        (void)strlcpy(target_ptr->zone_name, set_zone,
                sizeof(target_ptr->zone_name));
        target_ptr->zone_parent = vrmr_search_zonedata(
                &vr_script->vctx.zones, target_ptr->zone_name);
        {
            char net_name[VRMR_MAX_NET_ZONE] = "";
            snprintf(net_name, sizeof(net_name), "%s.%s",
                    target_ptr->network_name, target_ptr->zone_name);
            target_ptr->network_parent =
                    vrmr_search_zonedata(&vr_script->vctx.zones, net_name);
        }

        if (script_refs_rewrite_zone_rules(vr_script, VRMR_TYPE_HOST,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating rule references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            rules_touched = 1;
            if (vrmr_rules_save_list(&vr_script->vctx,
                        &vr_script->vctx.rules, &vr_script->vctx.conf) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving rules failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }
        if (script_refs_rewrite_blocklist(vr_script, VRMR_TYPE_HOST,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating blocklist references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            blocklist_touched = 1;
            if (vrmr_blocklist_save_list(&vr_script->vctx,
                        &vr_script->vctx.conf,
                        &vr_script->vctx.blocklist) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving the blocklist failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        /* groups in the same network rewrite the member host name; groups
         * in another network lose the moved host */
        struct vrmr_list_node *znode = NULL;
        for (znode = vr_script->vctx.zones.list.top; znode;
                znode = znode->next) {
            struct vrmr_zone *group_ptr = znode->data;
            if (group_ptr == NULL || group_ptr->type != VRMR_TYPE_GROUP)
                continue;

            int keep_member = strcmp(group_ptr->network_name, set_net) == 0 &&
                              strcmp(group_ptr->zone_name, set_zone) == 0;
            int group_changed = 0;
            struct vrmr_list_node *mnode = group_ptr->GroupList.top;
            while (mnode != NULL) {
                struct vrmr_list_node *next = mnode->next;
                if (mnode->data == target_ptr) {
                    group_changed = 1;
                    if (!keep_member) {
                        if (vrmr_list_remove_node(
                                    &group_ptr->GroupList, mnode) < 0) {
                            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                                    "removing host from group '%s' failed",
                                    group_ptr->name);
                            retval = VRS_ERR_COMMAND_FAILED;
                            goto out;
                        }
                        if (group_ptr->group_member_count > 0)
                            group_ptr->group_member_count--;
                        if (target_ptr->refcnt_group > 0)
                            target_ptr->refcnt_group--;
                    }
                }
                mnode = next;
            }
            if (group_changed == 1 &&
                    vrmr_zones_group_save_members(&vr_script->vctx,
                            group_ptr) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving changed group '%s' failed", group_ptr->name);
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        logchange(vr_script, "host '%s' renamed to '%s'.", vr_script->name,
                vr_script->set);
    } else if (vr_script->type == VRMR_TYPE_GROUP) {
        if (vr_script->vctx.zf->rename(vr_script->vctx.zone_backend,
                    vr_script->name, vr_script->set, VRMR_TYPE_GROUP) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renaming group '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        backend_renamed = 1;

        struct vrmr_zone *target_ptr =
                vrmr_search_zonedata(&vr_script->vctx.zones, vr_script->name);
        if (target_ptr == NULL) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renamed group '%s' not found in memory",
                    vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        (void)strlcpy(target_ptr->name, vr_script->set,
                sizeof(target_ptr->name));
        (void)strlcpy(target_ptr->host_name, set_host,
                sizeof(target_ptr->host_name));
        (void)strlcpy(target_ptr->network_name, set_net,
                sizeof(target_ptr->network_name));
        (void)strlcpy(target_ptr->zone_name, set_zone,
                sizeof(target_ptr->zone_name));
        target_ptr->zone_parent = vrmr_search_zonedata(
                &vr_script->vctx.zones, target_ptr->zone_name);
        {
            char net_name[VRMR_MAX_NET_ZONE] = "";
            snprintf(net_name, sizeof(net_name), "%s.%s",
                    target_ptr->network_name, target_ptr->zone_name);
            target_ptr->network_parent =
                    vrmr_search_zonedata(&vr_script->vctx.zones, net_name);
        }

        if (script_refs_rewrite_zone_rules(vr_script, VRMR_TYPE_GROUP,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating rule references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            rules_touched = 1;
            if (vrmr_rules_save_list(&vr_script->vctx,
                        &vr_script->vctx.rules, &vr_script->vctx.conf) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving rules failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }
        if (script_refs_rewrite_blocklist(vr_script, VRMR_TYPE_GROUP,
                    vr_script->name, vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating blocklist references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            blocklist_touched = 1;
            if (vrmr_blocklist_save_list(&vr_script->vctx,
                        &vr_script->vctx.conf,
                        &vr_script->vctx.blocklist) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving the blocklist failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        logchange(vr_script, "group '%s' renamed to '%s'.", vr_script->name,
                vr_script->set);
    } else if (vr_script->type == VRMR_TYPE_SERVICE) {
        if (vr_script->vctx.sf->rename(vr_script->vctx.serv_backend,
                    vr_script->name, vr_script->set, VRMR_TYPE_SERVICE) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renaming service '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        backend_renamed = 1;

        if (script_refs_rewrite_service_rules(vr_script, vr_script->name,
                    vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating rule references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            rules_touched = 1;
            if (vrmr_rules_save_list(&vr_script->vctx,
                        &vr_script->vctx.rules, &vr_script->vctx.conf) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving rules failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        logchange(vr_script, "service '%s' renamed to '%s'.", vr_script->name,
                vr_script->set);
    } else if (vr_script->type == VRMR_TYPE_INTERFACE) {
        if (vr_script->vctx.af->rename(vr_script->vctx.ifac_backend,
                    vr_script->name, vr_script->set, VRMR_TYPE_INTERFACE) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renaming interface '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        backend_renamed = 1;

        if (script_refs_rewrite_interface_rules(vr_script, vr_script->name,
                    vr_script->set, &changed) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating rule references failed");
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        if (changed == 1) {
            rules_touched = 1;
            if (vrmr_rules_save_list(&vr_script->vctx,
                        &vr_script->vctx.rules, &vr_script->vctx.conf) < 0) {
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "saving rules failed");
                retval = VRS_ERR_COMMAND_FAILED;
                goto out;
            }
        }

        struct vrmr_interface *iface_ptr = vrmr_search_interface(
                &vr_script->vctx.interfaces, vr_script->name);
        if (iface_ptr != NULL) {
            (void)strlcpy(iface_ptr->name, vr_script->set,
                    sizeof(iface_ptr->name));
            struct vrmr_list_node *znode = NULL;
            for (znode = vr_script->vctx.zones.list.top; znode;
                    znode = znode->next) {
                struct vrmr_zone *network_ptr = znode->data;
                struct vrmr_list_node *inode = NULL;
                if (network_ptr == NULL ||
                        network_ptr->type != VRMR_TYPE_NETWORK)
                    continue;
                for (inode = network_ptr->InterfaceList.top; inode;
                        inode = inode->next) {
                    if (inode->data != iface_ptr)
                        continue;
                    if (vrmr_zones_network_save_interfaces(&vr_script->vctx,
                                network_ptr) < 0) {
                        vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                                "saving interfaces of network '%s' failed",
                                network_ptr->name);
                        retval = VRS_ERR_COMMAND_FAILED;
                        goto out;
                    }
                    break;
                }
            }
        }

        logchange(vr_script, "interface '%s' renamed to '%s'.", vr_script->name,
                vr_script->set);
    } else if (vr_script->type == VRMR_TYPE_RULE) {
        if (vr_script->vctx.rf->rename(vr_script->vctx.rule_backend,
                    vr_script->name, vr_script->set, VRMR_TYPE_RULE) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "renaming ruleset '%s' failed", vr_script->name);
            retval = VRS_ERR_COMMAND_FAILED;
            goto out;
        }
        backend_renamed = 1;

        logchange(vr_script, "ruleset '%s' renamed to '%s'.", vr_script->name,
                vr_script->set);
    } else {
        vrmr_error(VRS_ERR_INTERNAL, VR_INTERR, "unknown type %d",
                vr_script->type);
        retval = VRS_ERR_INTERNAL;
        goto out;
    }

out:
    if (retval != 0) {
        int rchanged = 0;
        int r = 0;

        if (rules_touched) {
            switch (vr_script->type) {
                case VRMR_TYPE_ZONE:
                case VRMR_TYPE_NETWORK:
                case VRMR_TYPE_HOST:
                case VRMR_TYPE_GROUP:
                    r = script_refs_rewrite_zone_rules(vr_script,
                            vr_script->type, vr_script->set, vr_script->name,
                            &rchanged);
                    break;
                case VRMR_TYPE_SERVICE:
                    r = script_refs_rewrite_service_rules(vr_script,
                            vr_script->set, vr_script->name, &rchanged);
                    break;
                case VRMR_TYPE_INTERFACE:
                    r = script_refs_rewrite_interface_rules(vr_script,
                            vr_script->set, vr_script->name, &rchanged);
                    break;
                default:
                    break;
            }
            if (r == 0 && rchanged == 1 &&
                    vrmr_rules_save_list(&vr_script->vctx,
                            &vr_script->vctx.rules,
                            &vr_script->vctx.conf) < 0) {
                vrmr_error(-1, VR_ERR, "rolling back rules references failed");
            }
        }
        if (blocklist_touched) {
            rchanged = 0;
            if (script_refs_rewrite_blocklist(vr_script, vr_script->type,
                        vr_script->set, vr_script->name, &rchanged) == 0 &&
                    rchanged == 1 &&
                    vrmr_blocklist_save_list(&vr_script->vctx,
                            &vr_script->vctx.conf,
                            &vr_script->vctx.blocklist) < 0) {
                vrmr_error(-1, VR_ERR,
                        "rolling back blocklist references failed");
            }
        }
        if (via_snap_count > 0) {
            script_refs_rollback_via(
                    vr_script, via_snaps, via_snap_count);
            via_snaps = NULL;
            via_snap_count = 0;
        }
        if (backend_renamed)
            script_rename_rollback_backend(vr_script);
    }
    if (via_snap_count > 0)
        script_refs_via_snapshots_free(via_snaps, via_snap_count);
    if (refs_loaded)
        script_refs_free(vr_script, &refs);
    return (retval);
}
