/***************************************************************************
 *   Copyright (C) 2002-2019 by Victor Julien                              *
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

/* prototypes */
int reload_blocklist(struct vrmr_ctx *, struct vrmr_config *,
        struct vrmr_zones *, struct vrmr_blocklist *);
int reload_rules(struct vrmr_ctx *, struct vrmr_regex *);
int check_for_changed_networks(struct vrmr_zones *);

/* Every field a protect rule is parsed/analyzed/created from is relevant to
 * reload: dhcp-client and dhcp-server share empty danger/source and differ
 * only in service/action. */
static int protect_rule_differs(const struct vrmr_rule *org,
        const struct vrmr_rule *new_rule)
{
    if (org->action != new_rule->action || org->type != new_rule->type)
        return TRUE;
    if (strcmp(org->service, new_rule->service) != 0 ||
            strcmp(org->who, new_rule->who) != 0 ||
            strcmp(org->danger, new_rule->danger) != 0 ||
            strcmp(org->source, new_rule->source) != 0)
        return TRUE;
    return FALSE;
}

/*  apply changes

    This function checks all data in memory for changes and applies the changes
   to the rules in memory.

    Returncodes:
         0: succes, changes applied
        -1: error
*/
static int apply_changes_ruleset(struct vrmr_ctx *vctx, struct vrmr_regex *reg)
{
    int retval = 0, result = 0;
    struct vrmr_config old_conf = vctx->conf;

    vrmr_info("Info", "Reloading config...");

    /* close the current backends */
    result = vrmr_backends_unload(&vctx->conf, vctx);
    if (result < 0) {
        vrmr_error(-1, "Error", "unloading backends failed.");
        /* unload cleared every handle and the plugin list; reopen the current
           config so the daemon is not left without backends */
        if (vrmr_backends_load(&vctx->conf, vctx) < 0)
            vrmr_error(-1, "Error", "re-opening backends failed.");
        return (-1);
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 5);

    /* reload the config

       if it fails it's no big deal, we just keep using the old config.
    */
    if (vrmr_reload_config(&vctx->conf) < VRMR_CNF_OK) {
        vrmr_warning("Warning", "reloading config failed, using old config.");
    } else {
        vrmr_info("Info", "Reloading config completed successfully.");

        /* reapply the cmdline overrides. Fixes #67. */
        cmdline_override_config(&vctx->conf);
    }

    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 10);

    /* reopen the backends */
    result = vrmr_backends_load(&vctx->conf, vctx);
    if (result < 0) {
        vrmr_error(-1, "Error",
                "re-opening backends failed, restoring the previous "
                "configuration.");

        /* keep reload atomic: the old backends were closed before the new
           config could be validated, so restore the previous config and
           reopen its backends instead of leaving vctx without any. */
        vctx->conf = old_conf;
        if (vrmr_backends_load(&vctx->conf, vctx) < 0)
            vrmr_error(-1, "Error", "restoring backends failed.");
        return (-1);
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 15);

    /* reload the services, interfaces, zones and rules. */
    vrmr_info("Info", "Reloading services...");
    result = reload_services(vctx, &vctx->services, reg->servicename);
    if (result == 0) {
        vrmr_debug(LOW, "Services didn't change.");
    } else if (result == 1) {
        vrmr_info("Info", "Services changed.");
        retval = 0;
    } else {
        vrmr_error(-1, "Error", "Reloading services failed.");
        return (-1);
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 20);

    vrmr_info("Info", "Reloading interfaces...");
    result = reload_interfaces(vctx, &vctx->interfaces);
    if (result == 0) {
        vrmr_debug(LOW, "Interfaces didn't change.");
    } else if (result == 1) {
        vrmr_info("Info", "Interfaces changed.");
        retval = 0;
    } else {
        vrmr_error(-1, "Error", "Reloading interfaces failed.");
        return (-1);
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 25);

    vrmr_info("Info", "Reloading zones...");
    result = reload_zonedata(vctx, &vctx->zones, &vctx->interfaces, reg);
    if (result == 0) {
        vrmr_debug(LOW, "Zones didn't change.");
    } else if (result == 1) {
        vrmr_info("Info", "Zones changed.");
        retval = 0;
    } else {
        vrmr_error(-1, "Error", "Reloading zones failed.");
        return (-1);
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 30);

    /* changed networks (for antispoofing) */
    result = check_for_changed_networks(&vctx->zones);
    if (result == -1) {
        vrmr_error(-1, "Error", "checking for changed networks failed.");
        return (-1);
    } else if (result == 0) {
        vrmr_debug(LOW, "No changed networks.");
    } else {
        vrmr_info("Info", "Networks changed.");
    }

    /* reload the blocklist */
    result =
            reload_blocklist(vctx, &vctx->conf, &vctx->zones, &vctx->blocklist);
    if (result == -1) {
        vrmr_error(-1, "Error", "Reloading blocklist failed.");
        return (-1);
    } else if (result == 0) {
        vrmr_debug(LOW, "Blocklist didn't change.");
    } else {
        vrmr_info("Info", "Blocklist changed.");
    }

    /* reload the rules */
    result = reload_rules(vctx, reg);
    if (result == 0) {
        vrmr_debug(LOW, "No changed rules.");
    } else if (result == 1) {
    } else {
        vrmr_error(-1, "Error", "reloading rules failed.");
        /* keep the current ruleset instead of applying a partial/empty one */
        return (-1);
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 40);

    /* analyzing the rules */
    if (analyze_all_rules(vctx, &vctx->rules) != 0) {
        vrmr_error(-1, "Error", "analizing the rules failed.");
        retval = -1;
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 80);

    /* create the new ruleset */
    if (load_ruleset(vctx) < 0) {
        vrmr_error(-1, "Error", "creating rules failed.");
        retval = -1;
    }
    vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 90);

    if (retval == 0)
        vrmr_info("Info", "Reloading Vuurmuur completed successfully.");

    return (retval);
}

int apply_changes(struct vrmr_ctx *vctx, struct vrmr_regex *reg)
{
    int result = apply_changes_ruleset(vctx, reg);

    /* Only the SHM reload caller publishes the final 100 and waits for the
       ACK. SIGHUP and dynamic-IP reloads must not leave the 5..90 progress
       ladder behind for the next client to read as a reload in progress. */
    if (shm_table != NULL)
        vrmr_shm_update_progress(sem_id, &shm_table->reload_progress, 0);

    return (result);
}

/*  reload_services
 */
int reload_services(struct vrmr_ctx *vctx, struct vrmr_services *services,
        regex_t *servicename_regex)
{
    int retval = 0, result;
    struct vrmr_service *ser_ptr = NULL;
    char name[VRMR_MAX_SERVICE];
    int zonetype;
    struct vrmr_list_node *d_node = NULL;

    assert(services && servicename_regex);

    /* check if we have a backend */
    if (!vctx->sf) {
        vrmr_error(-1, "Internal Error", "backend not open");
        return (-1);
    }

    /* first reset all statusses */
    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        if (!(ser_ptr = d_node->data)) {
            vrmr_error(-1, "Error", "NULL pointer");
            return (-1);
        }

        ser_ptr->status = VRMR_ST_UNTOUCHED;
    }

    /* loop trough the services in the backend */
    errno = 0;
    while (vctx->sf->list(vctx->serv_backend, name, &zonetype,
                   VRMR_BT_SERVICES) != NULL) {
        if (vrmr_validate_servicename(name, servicename_regex) == 0) {
            ser_ptr = vrmr_search_service(services, name);
            if (ser_ptr == NULL) /* not found */
            {
                vrmr_info("Info", "Service '%s' is added.", name);
                retval = 1;

                /* new service */
                result = vrmr_insert_service(vctx, services, name);
                if (result != 0) {
                    vrmr_error(-1, "Internal Error",
                            "inserting data for '%s' into the list failed",
                            name);
                    return (-1);
                }

                ser_ptr = vrmr_search_service(services, name);
                if (ser_ptr == NULL) { /* not found */
                    vrmr_error(-1, "Internal Error", "service not found");
                    return (-1);
                }

                result = vrmr_services_check(ser_ptr);
                if (result != 1) {
                    vrmr_info("Info",
                            "Service '%s' has been deactivated because of "
                            "errors while checking it.",
                            ser_ptr->name);
                    ser_ptr->active = FALSE;
                }
            } else {
                /* check the content of the service for changes */
                result = reload_vrmr_services_check(vctx, ser_ptr);
                if (result == 1)
                    retval = 1;
                else if (result < 0)
                    return (-1);
            }
        }
        errno = 0;
    }

    if (errno != 0) {
        vrmr_error(-1, "Error", "listing services failed: %s",
                strerror(errno));
        return (-1);
    }

    /* the untouched services are to be removed */
    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        /* get the service */
        if (!(ser_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        /* if status is UNTOUCHED, mark REMOVED */
        if (ser_ptr->status == VRMR_ST_UNTOUCHED) {
            ser_ptr->status = VRMR_ST_REMOVED;
            /* a deleted object must stop generating rules/blocklist entries */
            ser_ptr->active = FALSE;
            vrmr_info("Info", "Service '%s' is removed.", ser_ptr->name);
            retval = 1;
        }
    }

    return (retval);
}

/*  reload_vrmr_services_check

    checks a service for changes

    Returncodes:
        1: changes
        0: no changes
        -1: error
*/
int reload_vrmr_services_check(
        struct vrmr_ctx *vctx, struct vrmr_service *ser_ptr)
{
    int retval = 0, result = 0, status = 0;
    int check_result = 0;
    struct vrmr_service *new_ser_ptr = NULL;
    /* these are for the comparisson between the portranges */
    struct vrmr_list_node *list_node = NULL, *temp_node = NULL;
    struct vrmr_portdata *list_port = NULL, *temp_port = NULL;

    assert(ser_ptr);

    /* alloc the temp mem */
    if (!(new_ser_ptr = vrmr_service_malloc())) {
        vrmr_error(-1, "Internal Error", "vrmr_service_malloc() failed: %s",
                strerror(errno));
        return (-1);
    }
    vrmr_list_setup(&new_ser_ptr->PortrangeList, free);

    /* read the service from the backend again */
    result = vrmr_read_service(vctx, ser_ptr->name, new_ser_ptr);
    if (result != 0) {
        vrmr_error(-1, "Error", "getting info for service '%s' failed",
                ser_ptr->name);
        vrmr_list_cleanup(&new_ser_ptr->PortrangeList);
        free(new_ser_ptr);
        return (-1);
    } else {
        vrmr_debug(LOW, "service: %12s.", ser_ptr->name);

        /* check the service */
        check_result = vrmr_services_check(new_ser_ptr);

        /* validation failure is authoritative even when the object's own
           fields did not change (e.g. only a parent changed): force the new
           state inactive before comparing active transitions */
        if (check_result != 1) {
            if (ser_ptr->active == TRUE && new_ser_ptr->active == TRUE) {
                vrmr_info("Info",
                        "Service '%s' has been deactivated because of errors "
                        "while checking it.",
                        ser_ptr->name);
            }
            new_ser_ptr->active = FALSE;
        }

        /* we asume that the service did not change, if so we change it below */
        status = VRMR_ST_KEEP;

        if (ser_ptr->active == new_ser_ptr->active) {
            if (ser_ptr->broadcast != new_ser_ptr->broadcast) {
                vrmr_info("Info", "Service '%s': broadcast has been %s.",
                        ser_ptr->name,
                        new_ser_ptr->broadcast ? "enabled" : "disabled");
                status = VRMR_ST_CHANGED;
            }
            /* compare the protocol helpers */
            if (strcmp(ser_ptr->helper, new_ser_ptr->helper) == 0) {
                if (ser_ptr->PortrangeList.len ==
                        new_ser_ptr->PortrangeList.len) {
                    list_node = ser_ptr->PortrangeList.top;
                    temp_node = new_ser_ptr->PortrangeList.top;

                    /* both no items in the list */
                    if (!list_node && !temp_node) {
                        /* no change */
                    }
                    /* if eitherone is NULL and the other not there must be a
                       change */
                    else if ((!list_node && temp_node) ||
                             (list_node && !temp_node)) {
                        /* change */
                        if (!list_node)
                            vrmr_info("Info",
                                    "Service '%s': the service now has (a) "
                                    "portrange(s).",
                                    ser_ptr->name);

                        if (!temp_node)
                            vrmr_info("Info",
                                    "Service '%s': the service no longer has "
                                    "portranges.",
                                    ser_ptr->name);

                        status = VRMR_ST_CHANGED;
                    } else {
                        for (; list_node && temp_node;
                                list_node = list_node->next,
                                temp_node = temp_node->next) {
                            list_port = list_node->data;
                            temp_port = temp_node->data;
                            if (list_port == NULL || temp_port == NULL)
                                continue;

                            if ((list_port->protocol == temp_port->protocol) &&
                                    (list_port->src_low ==
                                            temp_port->src_low) &&
                                    (list_port->src_high ==
                                            temp_port->src_high) &&
                                    (list_port->dst_low ==
                                            temp_port->dst_low) &&
                                    (list_port->dst_high ==
                                            temp_port->dst_high)) {
                                /* nothing changed */
                            } else {
                                vrmr_info("Info",
                                        "Service '%s': one of the portranges "
                                        "has been changed.",
                                        ser_ptr->name);
                                status = VRMR_ST_CHANGED;

                                break;
                            }
                        }
                    }
                } else {
                    vrmr_info("Info",
                            "Service '%s': the number of portranges has been "
                            "changed.",
                            ser_ptr->name);
                    status = VRMR_ST_CHANGED;
                }
            } else {
                vrmr_info("Info", "Service '%s': helper has been set to: '%s'.",
                        ser_ptr->name, new_ser_ptr->helper);
                status = VRMR_ST_CHANGED;
            }
        } else {
            if (new_ser_ptr->active == 1) {
                status = VRMR_ST_ACTIVATED;
                vrmr_info("Info", "Service '%s' has been activated.",
                        ser_ptr->name);
            } else {
                status = VRMR_ST_DEACTIVATED;
                vrmr_info("Info", "Service '%s' has been deactivated.",
                        ser_ptr->name);
            }
        }
    }

    /* */
    if (status == VRMR_ST_CHANGED || status == VRMR_ST_ACTIVATED ||
            status == VRMR_ST_DEACTIVATED) {
        vrmr_info("Info", "Service '%s' has been changed.", ser_ptr->name);

        /* delete the old portrange list */
        vrmr_list_cleanup(&ser_ptr->PortrangeList);

        /* copy the data */
        *ser_ptr = *new_ser_ptr;

        /* transfer the status */
        ser_ptr->status = status;

        /* set retval to changes */
        retval = 1;
    } else if (status == VRMR_ST_KEEP) {
        /* destroy the portrangelist of the temp service */
        vrmr_list_cleanup(&new_ser_ptr->PortrangeList);

        /* set the status */
        ser_ptr->status = status;
    }

    /* free the temp data */
    free(new_ser_ptr);
    new_ser_ptr = NULL;

    return (retval);
}

// reload_zonedata
int reload_zonedata(struct vrmr_ctx *vctx, struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, struct vrmr_regex *reg)
{
    int retval = 0, result = 0;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_zone *zone_ptr = NULL;
    char name[VRMR_MAX_HOST_NET_ZONE];
    int zonetype;

    assert(interfaces && zones);

    /* check if we have a backend */
    if (!vctx->zf) {
        vrmr_error(-1, "Internal Error", "backend not open");
        return (-1);
    }

    /* first reset all statusses */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        if (!(zone_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        zone_ptr->status = VRMR_ST_UNTOUCHED;
    }

    /* loop trough backend and check */
    errno = 0;
    while (vctx->zf->list(vctx->zone_backend, name, &zonetype, VRMR_BT_ZONES) !=
            NULL) {
        zone_ptr = vrmr_search_zonedata(zones, name);
        if (zone_ptr == NULL) {
            /* new zone */
            result = vrmr_insert_zonedata(
                    vctx, zones, interfaces, name, zonetype, reg);
            if (result != 0) {
                vrmr_error(-1, "Internal Error",
                        "inserting data for '%s' into the list failed", name);
                return (-1);
            }

            /* print that we have a new zone */
            if (zonetype == VRMR_TYPE_ZONE)
                vrmr_info("Info", "Zone '%s' was added.", name);
            else if (zonetype == VRMR_TYPE_NETWORK)
                vrmr_info("Info", "Network '%s' was added.", name);
            else if (zonetype == VRMR_TYPE_HOST)
                vrmr_info("Info", "Host '%s' was added.", name);
            else if (zonetype == VRMR_TYPE_GROUP)
                vrmr_info("Info", "Group '%s' was added.", name);

            zone_ptr = vrmr_search_zonedata(zones, name);
            if (zone_ptr == NULL) {
                vrmr_error(-1, "Internal Error", "zone not found");
                return (-1);
            }

            if (zone_ptr->type == VRMR_TYPE_HOST) {
                /* check */
                int check_result = vrmr_zones_check_host(zone_ptr);
                if (check_result != 1) {
                    vrmr_info("Info",
                            "Host '%s' has been deactivated because of errors "
                            "while checking it.",
                            zone_ptr->name);
                    zone_ptr->active = FALSE;
                }
            } else if (zone_ptr->type == VRMR_TYPE_NETWORK) {
                /* resolve VIA= before checking validity */
                (void)vrmr_zones_network_resolve_via(zones, zone_ptr);

                /* check */
                int check_result = vrmr_zones_check_network(zone_ptr);
                if (check_result != 1) {
                    vrmr_info("Info",
                            "Network '%s' has been deactivated because of "
                            "errors while checking it.",
                            zone_ptr->name);
                    zone_ptr->active = FALSE;
                }
            } else if (zone_ptr->type == VRMR_TYPE_GROUP) {
                /* check */
                int check_result = vrmr_zones_check_group(zone_ptr);
                if (check_result != 1) {
                    vrmr_info("Info",
                            "Group '%s' has been deactivated because of errors "
                            "while checking it.",
                            zone_ptr->name);
                    zone_ptr->active = FALSE;
                }
            }

            retval = 1;
        } else {
            result = reload_zonedata_check(
                    vctx, zones, interfaces, zone_ptr, reg);
            if (result < 0) {
                vrmr_debug(HIGH, "reload_zonedata: < 0");
                return (-1);
            } else if (result == 1)
                retval = 1;
        }
        errno = 0;
    }

    if (errno != 0) {
        vrmr_error(-1, "Error", "listing zones failed: %s",
                strerror(errno));
        return (-1);
    }

    /* untouched means to be removed */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        if (!(zone_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (zone_ptr->status == VRMR_ST_UNTOUCHED) {
            /* print that we have a zone to remove */
            if (zone_ptr->type == VRMR_TYPE_ZONE)
                vrmr_info("Info", "Zone '%s' was removed.", zone_ptr->name);
            else if (zone_ptr->type == VRMR_TYPE_NETWORK)
                vrmr_info("Info", "Network '%s' was removed.", zone_ptr->name);
            else if (zone_ptr->type == VRMR_TYPE_HOST)
                vrmr_info("Info", "Host '%s' was removed.", zone_ptr->name);
            else if (zone_ptr->type == VRMR_TYPE_GROUP)
                vrmr_info("Info", "Group '%s' was removed.", zone_ptr->name);

            zone_ptr->status = VRMR_ST_REMOVED;
            zone_ptr->active = FALSE;
            retval = 1;
        }
    }

    /* Recompute effective interfaces after any VIA / INTERFACE change and
     * revalidate every network against the final graph. A VIA-only network
     * checked earlier in backend order may have been deactivated while its
     * transit was still inactive, so reactivate it when its configured
     * ACTIVE=Yes and final interfaces now pass validation. */
    (void)vrmr_zones_resolve_via(zones);
    for (struct vrmr_list_node *node = zones->list.top; node;
            node = node->next) {
        struct vrmr_zone *net = node->data;
        int active_res = 0, active_cfg = 0, valid = 0, want_active = 0;

        if (net == NULL || net->type != VRMR_TYPE_NETWORK ||
                net->status == VRMR_ST_REMOVED)
            continue;

        active_res = vrmr_check_active(vctx, net->name, net->type);
        if (active_res < 0) {
            vrmr_error(-1, "Error", "getting info for network '%s' failed",
                    net->name);
            return (-1);
        }
        if (active_res == 1 &&
                (net->zone_parent == NULL || net->zone_parent->active == TRUE))
            active_cfg = 1;
        valid = (vrmr_zones_check_network(net) == 1);
        want_active = (active_cfg == 1 && valid);

        if (want_active && net->active != TRUE) {
            vrmr_info("Info", "Network '%s' has been activated.",
                    net->name);
            net->active = TRUE;
            net->status = VRMR_ST_ACTIVATED;
            retval = 1;
        } else if (!want_active && net->active == TRUE) {
            vrmr_info("Info",
                    "Network '%s' has been deactivated because of errors "
                    "while checking it.",
                    net->name);
            net->active = FALSE;
            net->status = VRMR_ST_DEACTIVATED;
            retval = 1;
        }
    }

    // vrmr_zonedata_print_list(&ZonedataList);
    return (retval);
}

/* vrmr_read_zonedata() bumps refcnt_group/refcnt_network on the live members
 * while filling a temporary zone. Drop those references before discarding a
 * temporary list, or before replacing the old live list. */
static void zonedata_release_member_refs(struct vrmr_zone *zone_ptr)
{
    struct vrmr_list_node *node = NULL;

    if (zone_ptr == NULL)
        return;

    if (zone_ptr->type == VRMR_TYPE_GROUP) {
        for (node = zone_ptr->GroupList.top; node; node = node->next) {
            struct vrmr_zone *member = node->data;

            if (member != NULL && member->refcnt_group > 0)
                member->refcnt_group--;
        }
    } else if (zone_ptr->type == VRMR_TYPE_NETWORK) {
        for (node = zone_ptr->InterfaceList.top; node; node = node->next) {
            struct vrmr_interface *iface = node->data;

            if (iface != NULL && iface->refcnt_network > 0)
                iface->refcnt_network--;
        }
    }
}

/* Drop member references held by a partially read temporary zone before
 * releasing its lists. */
static void zonedata_free_partial(struct vrmr_zone *zone_ptr)
{
    zonedata_release_member_refs(zone_ptr);
    vrmr_zone_free(zone_ptr);
}

/*  reload_zonedata_check

    Checks the content of an host, group, network or zone for changes.

    Returncodes:
         1: changes
         0: no changes
        -1: error
*/
int reload_zonedata_check(struct vrmr_ctx *vctx, struct vrmr_zones *zones,
        struct vrmr_interfaces *interfaces, struct vrmr_zone *zone_ptr,
        struct vrmr_regex *reg)
{
    int result = 0, retval = 0;
    int check_result = 0;
    struct vrmr_zone *host_ptr_new = NULL, *host_ptr_orig,
                     *vrmr_new_zone_ptr = NULL;
    struct vrmr_interface *iface_ptr_new, *iface_ptr_orig;
    struct vrmr_list_node *d_node_orig = NULL, *d_node_new = NULL;
    struct vrmr_list_node *protect_d_node_orig = NULL,
                          *protect_d_node_new = NULL;
    struct vrmr_rule *org_rule_ptr = NULL, *new_rule_ptr = NULL;
    int status = -1;

    assert(zones && zone_ptr && reg);

    vrmr_debug(MEDIUM, "zone: %s, type: %d", zone_ptr->name, zone_ptr->type);

    /* alloc mem for new zone */
    if (!(vrmr_new_zone_ptr = vrmr_zone_malloc())) {
        vrmr_error(
                -1, "Error", "allocating memory failed: %s.", strerror(errno));
        return (-1);
    }

    switch (zone_ptr->type) {
        case VRMR_TYPE_ZONE:

            /* set the zone up */
            result = vrmr_read_zonedata(vctx, zones, interfaces, zone_ptr->name,
                    VRMR_TYPE_ZONE, vrmr_new_zone_ptr, reg);
            if (result != 0) {
                vrmr_error(-1, "Error", "getting info for zone '%s' failed",
                        zone_ptr->name);
                zonedata_free_partial(vrmr_new_zone_ptr);
                return (-1);
            }

            /* now go check for differences */
            else {
                /* active */
                if (zone_ptr->active == vrmr_new_zone_ptr->active) {
                    status = VRMR_ST_KEEP;
                } else {
                    if (vrmr_new_zone_ptr->active == 1) {
                        status = VRMR_ST_ACTIVATED;
                        vrmr_info("Info", "Zone '%s' has been activated.",
                                zone_ptr->name);
                    } else {
                        status = VRMR_ST_DEACTIVATED;
                        vrmr_info("Info", "Zone '%s' has been deactivated.",
                                zone_ptr->name);
                    }
                }
            }
            break;

        case VRMR_TYPE_NETWORK:

            result = vrmr_read_zonedata(vctx, zones, interfaces, zone_ptr->name,
                    VRMR_TYPE_NETWORK, vrmr_new_zone_ptr, reg);
            if (result != 0) {
                vrmr_error(-1, "Error", "getting info for network '%s' failed",
                        zone_ptr->name);
                zonedata_free_partial(vrmr_new_zone_ptr);
                return (-1);
            } else {
                /* resolve VIA= before validating, so a VIA-only network is
                 * not deactivated for having no direct interface */
                if (vrmr_zones_network_resolve_via_overlay(zones,
                            vrmr_new_zone_ptr) < 0) {
                    zonedata_free_partial(vrmr_new_zone_ptr);
                    return (-1);
                }

                /* check */
                check_result = vrmr_zones_check_network(vrmr_new_zone_ptr);

                /* a failed validation forces the object inactive, even when
                   its own fields (and thus the KEEP comparison) did not
                   change: only the parent changed */
                if (check_result != 1) {
                    if (zone_ptr->active == TRUE &&
                            vrmr_new_zone_ptr->active == TRUE) {
                        vrmr_info("Info",
                                "Network '%s' has been deactivated because "
                                "of errors while checking it.",
                                zone_ptr->name);
                    }
                    vrmr_new_zone_ptr->active = FALSE;
                }

                /* we start at keep */
                status = VRMR_ST_KEEP;

                if (zone_ptr->active == vrmr_new_zone_ptr->active) {
                    /* network */
                    if (strcmp(zone_ptr->ipv4.network,
                                vrmr_new_zone_ptr->ipv4.network) == 0) {
                        /* netmask */
                        if (strcmp(zone_ptr->ipv4.netmask,
                                    vrmr_new_zone_ptr->ipv4.netmask) == 0) {
                            /* interfaces */
                            if (zone_ptr->InterfaceList.len !=
                                    vrmr_new_zone_ptr->InterfaceList.len) {
                                vrmr_info("Info",
                                        "Network '%s': the number of "
                                        "interfaces has been changed.",
                                        zone_ptr->name);
                                status = VRMR_ST_CHANGED;
                            }

                            /* now loop through the member to see if they have
                             * changes */
                            d_node_new = vrmr_new_zone_ptr->InterfaceList.top;
                            d_node_orig = zone_ptr->InterfaceList.top;

                            if (!d_node_new && !d_node_orig) {
                                /* no change */
                            }
                            /* if eitherone is NULL and the other not there must
                               be a change */
                            else if ((!d_node_new && d_node_orig) ||
                                     (d_node_new && !d_node_orig)) {
                                /* change */
                                if (!d_node_orig)
                                    vrmr_info("Info",
                                            "Network '%s': network now has "
                                            "(an) interface(s).",
                                            zone_ptr->name);
                                if (!d_node_new)
                                    vrmr_info("Info",
                                            "Network '%s': network now has "
                                            "(an) interface(s).",
                                            zone_ptr->name);
                                status = VRMR_ST_CHANGED;
                            } else {
                                for (; d_node_new && d_node_orig;
                                        d_node_new = d_node_new->next,
                                        d_node_orig = d_node_orig->next) {
                                    if (!(iface_ptr_new = d_node_new->data)) {
                                        vrmr_error(-1, "Internal Error",
                                                "NULL pointer");
                                        return (-1);
                                    }
                                    if (!(iface_ptr_orig = d_node_orig->data)) {
                                        vrmr_error(-1, "Internal Error",
                                                "NULL pointer");
                                        return (-1);
                                    }

                                    if (strcmp(iface_ptr_orig->name,
                                                iface_ptr_new->name) != 0) {
                                        vrmr_info("Info",
                                                "Network '%s': interfaces not "
                                                "in the same order.",
                                                zone_ptr->name);
                                        status = VRMR_ST_CHANGED;
                                    }

                                    if (iface_ptr_new->status != VRMR_ST_KEEP) {
                                        vrmr_info("Info",
                                                "Network '%s': interface '%s' "
                                                "has been changed.",
                                                zone_ptr->name,
                                                iface_ptr_new->name);
                                        status = VRMR_ST_CHANGED;
                                    }
                                }
                            }

                            /* VIA networks */
                            if (zone_ptr->ViaList.len !=
                                    vrmr_new_zone_ptr->ViaList.len) {
                                vrmr_info("Info",
                                        "Network '%s': the number of "
                                        "VIA networks has been changed.",
                                        zone_ptr->name);
                                status = VRMR_ST_CHANGED;
                            } else {
                                d_node_new = vrmr_new_zone_ptr->ViaList.top;
                                d_node_orig = zone_ptr->ViaList.top;
                                for (; d_node_new && d_node_orig;
                                        d_node_new = d_node_new->next,
                                        d_node_orig = d_node_orig->next) {
                                    if (d_node_new->data == NULL ||
                                            d_node_orig->data == NULL ||
                                            strcmp(d_node_new->data,
                                                       d_node_orig->data) !=
                                                    0) {
                                        vrmr_info("Info",
                                                "Network '%s': VIA networks "
                                                "have been changed.",
                                                zone_ptr->name);
                                        status = VRMR_ST_CHANGED;
                                        break;
                                    }
                                }
                            }

                            /* protect rules */
                            if (zone_ptr->ProtectList.len !=
                                    vrmr_new_zone_ptr->ProtectList.len) {
                                vrmr_info("Info",
                                        "Network '%s': the number of "
                                        "protectrules has been changed.",
                                        zone_ptr->name);
                                status = VRMR_ST_CHANGED;
                            }

                            /* now loop through the member to see if they have
                             * changes */
                            protect_d_node_new =
                                    vrmr_new_zone_ptr->ProtectList.top;
                            protect_d_node_orig = zone_ptr->ProtectList.top;

                            if (!protect_d_node_new && !protect_d_node_orig) {
                                /* no change */
                            }
                            /* if eitherone is NULL and the other not there must
                               be a change */
                            else if ((!protect_d_node_new &&
                                             protect_d_node_orig) ||
                                     (protect_d_node_new &&
                                             !protect_d_node_orig)) {
                                /* change */
                                if (!protect_d_node_orig)
                                    vrmr_info("Info",
                                            "Network '%s': network now has "
                                            "(an) protectrule(s).",
                                            zone_ptr->name);
                                if (!protect_d_node_new)
                                    vrmr_info("Info",
                                            "Network '%s': network now has "
                                            "(an) protectrule(s).",
                                            zone_ptr->name);
                                status = VRMR_ST_CHANGED;
                            } else {
                                for (; protect_d_node_new &&
                                        protect_d_node_orig;
                                        protect_d_node_new =
                                                protect_d_node_new->next,
                                        protect_d_node_orig =
                                                protect_d_node_orig->next) {
                                    if (!(new_rule_ptr = protect_d_node_new
                                                                 ->data)) {
                                        vrmr_error(-1, "Internal Error",
                                                "NULL pointer");
                                        return (-1);
                                    }
                                    if (!(org_rule_ptr = protect_d_node_orig
                                                                 ->data)) {
                                        vrmr_error(-1, "Internal Error",
                                                "NULL pointer");
                                        return (-1);
                                    }

                                    if (protect_rule_differs(
                                                org_rule_ptr, new_rule_ptr)) {
                                        vrmr_info("Info",
                                                "Network '%s': protectrules "
                                                "have been changed.",
                                                zone_ptr->name);
                                        status = VRMR_ST_CHANGED;
                                    }
                                }
                            }

                        } else {
                            vrmr_info("Info",
                                    "Network '%s': netmask changed to: '%s'.",
                                    zone_ptr->name,
                                    vrmr_new_zone_ptr->ipv4.netmask);
                            status = VRMR_ST_CHANGED;
                        }
                    } else {
                        vrmr_info("Info",
                                "Network '%s': network address changed to: "
                                "'%s'.",
                                zone_ptr->name,
                                vrmr_new_zone_ptr->ipv4.network);
                        status = VRMR_ST_CHANGED;
                    }
#ifdef IPV6_ENABLED
                    /* network address */
                    if (strcmp(zone_ptr->ipv6.net6,
                                vrmr_new_zone_ptr->ipv6.net6) != 0) {
                        vrmr_info("Info",
                                "Network '%s' has a new ipv6 network address: "
                                "'%s'.",
                                zone_ptr->name, vrmr_new_zone_ptr->ipv6.net6);
                        status = VRMR_ST_CHANGED;
                    }
                    if (zone_ptr->ipv6.cidr6 != vrmr_new_zone_ptr->ipv6.cidr6) {
                        vrmr_info("Info",
                                "Network '%s' has a new ipv6 CIDR: '%d'.",
                                zone_ptr->name, vrmr_new_zone_ptr->ipv6.cidr6);
                        status = VRMR_ST_CHANGED;
                    }
#endif
                } else {
                    if (vrmr_new_zone_ptr->active == 1) {
                        vrmr_info("Info", "Network '%s' has been activated.",
                                zone_ptr->name);
                        status = VRMR_ST_ACTIVATED;
                    } else {
                        vrmr_info("Info", "Network '%s' has been deactivated.",
                                zone_ptr->name);
                        status = VRMR_ST_DEACTIVATED;
                    }
                }
            }
            break;

        case VRMR_TYPE_HOST:

            result = vrmr_read_zonedata(vctx, zones, interfaces, zone_ptr->name,
                    VRMR_TYPE_HOST, vrmr_new_zone_ptr, reg);
            if (result != 0) {
                vrmr_error(-1, "Error", "getting info for host '%s' failed",
                        zone_ptr->name);
                zonedata_free_partial(vrmr_new_zone_ptr);
                return (-1);
            } else {
                /* check */
                check_result = vrmr_zones_check_host(vrmr_new_zone_ptr);

                if (check_result != 1) {
                    if (zone_ptr->active == TRUE &&
                            vrmr_new_zone_ptr->active == TRUE) {
                        vrmr_info("Info",
                                "Host '%s' has been deactivated because of "
                                "errors while checking it.",
                                zone_ptr->name);
                    }
                    vrmr_new_zone_ptr->active = FALSE;
                }

                if (zone_ptr->active == vrmr_new_zone_ptr->active) {
                    /* ipaddress */
                    if (strcmp(zone_ptr->ipv4.ipaddress,
                                vrmr_new_zone_ptr->ipv4.ipaddress) == 0) {
                        /* have mac */
                        if (zone_ptr->has_mac == vrmr_new_zone_ptr->has_mac) {
                            /* mac */
                            if (zone_ptr->has_mac == TRUE) {
                                if (strcmp(zone_ptr->mac,
                                            vrmr_new_zone_ptr->mac) == 0) {
                                    status = VRMR_ST_KEEP;
                                } else {
                                    vrmr_info("Info",
                                            "Host '%s' has a new mac-address: "
                                            "'%s'.",
                                            zone_ptr->name,
                                            vrmr_new_zone_ptr->mac);
                                    status = VRMR_ST_CHANGED;
                                }
                            } else {
                                status = VRMR_ST_KEEP;
                            }
                        } else {
                            if (zone_ptr->has_mac == FALSE) {
                                vrmr_info("Info",
                                        "Host '%s' now has a mac-address (%s).",
                                        zone_ptr->name, vrmr_new_zone_ptr->mac);
                            } else {
                                vrmr_info("Info",
                                        "Host '%s' no longer has a "
                                        "mac-address.",
                                        zone_ptr->name);
                            }
                            status = VRMR_ST_CHANGED;
                        }
                    } else {
                        vrmr_info("Info",
                                "Host '%s' has a new ipaddress: '%s'.",
                                zone_ptr->name,
                                vrmr_new_zone_ptr->ipv4.ipaddress);
                        status = VRMR_ST_CHANGED;
                    }

#ifdef IPV6_ENABLED
                    /* ipaddress */
                    if (strcmp(zone_ptr->ipv6.ip6,
                                vrmr_new_zone_ptr->ipv6.ip6) != 0) {
                        vrmr_info("Info",
                                "Host '%s' has a new ipv6 address: '%s'.",
                                zone_ptr->name, vrmr_new_zone_ptr->ipv6.ip6);
                        status = VRMR_ST_CHANGED;
                    }
#endif
                } else {
                    if (vrmr_new_zone_ptr->active == TRUE) {
                        vrmr_info("Info", "Host '%s' has been activated.",
                                zone_ptr->name);
                        status = VRMR_ST_ACTIVATED;
                    } else {
                        vrmr_info("Info", "Host '%s' has been deactivated.",
                                zone_ptr->name);
                        status = VRMR_ST_DEACTIVATED;
                    }
                }
            }
            break;

        case VRMR_TYPE_GROUP:

            result = vrmr_read_zonedata(vctx, zones, interfaces, zone_ptr->name,
                    VRMR_TYPE_GROUP, vrmr_new_zone_ptr, reg);
            if (result != 0) {
                vrmr_error(-1, "Error", "getting info for group '%s' failed",
                        zone_ptr->name);
                zonedata_free_partial(vrmr_new_zone_ptr);
                return (-1);
            } else {
                status = VRMR_ST_KEEP;

                /* check */
                check_result = vrmr_zones_check_group(vrmr_new_zone_ptr);

                if (check_result != 1) {
                    if (zone_ptr->active == TRUE &&
                            vrmr_new_zone_ptr->active == TRUE) {
                        vrmr_info("Info",
                                "Group '%s' has been deactivated because of "
                                "errors while checking it.",
                                zone_ptr->name);
                    }
                    vrmr_new_zone_ptr->active = FALSE;
                }

                if (zone_ptr->active == vrmr_new_zone_ptr->active) {
                    /* member count */
                    if (zone_ptr->group_member_count !=
                            vrmr_new_zone_ptr->group_member_count) {
                        vrmr_info("Info",
                                "Group '%s': the number of members changed.",
                                zone_ptr->name);
                        status = VRMR_ST_CHANGED;
                    }

                    /* now loop through the member to see if they have changes
                     */
                    d_node_new = vrmr_new_zone_ptr->GroupList.top;
                    d_node_orig = zone_ptr->GroupList.top;

                    if (!d_node_new && !d_node_orig) {
                        /* no change */
                    }
                    /* if eitherone is NULL and the other not there must be a
                       change */
                    else if ((!d_node_new && d_node_orig) ||
                             (d_node_new && !d_node_orig)) {
                        /* change */
                        status = VRMR_ST_CHANGED;

                        /* change */
                        if (!d_node_orig)
                            vrmr_info("Info",
                                    "Group '%s': group now has (a) member(s).",
                                    zone_ptr->name);

                        if (!d_node_new)
                            vrmr_info("Info",
                                    "Group '%s': group no longer has members.",
                                    zone_ptr->name);
                    } else {
                        for (; d_node_new && d_node_orig;
                                d_node_new = d_node_new->next,
                                d_node_orig = d_node_orig->next) {
                            host_ptr_new = d_node_new->data;
                            host_ptr_orig = d_node_orig->data;
                            if (host_ptr_new == NULL || host_ptr_orig == NULL)
                                continue;

                            if (strcmp(host_ptr_orig->name,
                                        host_ptr_new->name) != 0) {
                                vrmr_info("Info",
                                        "Group '%s': members not in the same "
                                        "order.",
                                        zone_ptr->name);
                                status = VRMR_ST_CHANGED;
                            }

                            if (host_ptr_new->status != VRMR_ST_KEEP) {
                                vrmr_info("Info",
                                        "Group '%s': member '%s' has been "
                                        "changed.",
                                        zone_ptr->name, host_ptr_new->name);
                                status = VRMR_ST_CHANGED;
                            }
                        }
                    }
                } else {
                    if (vrmr_new_zone_ptr->active == 1) {
                        vrmr_info("Info", "Group '%s' has been activated.",
                                zone_ptr->name);
                        status = VRMR_ST_ACTIVATED;
                    } else {
                        vrmr_info("Info", "Group '%s' has been deactivated.",
                                zone_ptr->name);
                        status = VRMR_ST_DEACTIVATED;
                    }
                }
            }
            break;

        default:

            vrmr_error(-1, "Error", "unknown zone type: %d for zone %s",
                    zone_ptr->type, zone_ptr->name);

            retval = -1;
            break;
    }

    /* update the data in memory */
    if (status == VRMR_ST_CHANGED || status == VRMR_ST_ACTIVATED ||
            status == VRMR_ST_DEACTIVATED) {
        /* update the data */

        /* first destroy the old lists, releasing their live references */
        if (zone_ptr->type == VRMR_TYPE_GROUP) {
            zonedata_release_member_refs(zone_ptr);
            vrmr_list_cleanup(&zone_ptr->GroupList);
        }
        if (zone_ptr->type == VRMR_TYPE_NETWORK) {
            zonedata_release_member_refs(zone_ptr);
            vrmr_list_cleanup(&zone_ptr->InterfaceList);
            vrmr_list_cleanup(&zone_ptr->ViaList);
            vrmr_list_cleanup(&zone_ptr->EffectiveInterfaceList);
            vrmr_list_cleanup(&zone_ptr->ProtectList);
        }

        /* copy the zone, keeping the reference counters that belong to the
           live object and are not recomputed by the temporary read */
        {
            unsigned int refcnt_group = zone_ptr->refcnt_group;
            unsigned int refcnt_rule = zone_ptr->refcnt_rule;
            unsigned int refcnt_blocklist = zone_ptr->refcnt_blocklist;

            *zone_ptr = *vrmr_new_zone_ptr;
            zone_ptr->refcnt_group = refcnt_group;
            zone_ptr->refcnt_rule = refcnt_rule;
            zone_ptr->refcnt_blocklist = refcnt_blocklist;
        }

        /* transfer the status */
        zone_ptr->status = status;

        /* tell the caller we have changes */
        retval = 1;
    } else if (status == VRMR_ST_KEEP) {
        /* first destroy the new lists, the struct will be free'd later */
        if (vrmr_new_zone_ptr->type == VRMR_TYPE_GROUP) {
            zonedata_release_member_refs(vrmr_new_zone_ptr);
            vrmr_list_cleanup(&vrmr_new_zone_ptr->GroupList);
        }
        if (vrmr_new_zone_ptr->type == VRMR_TYPE_NETWORK) {
            zonedata_release_member_refs(vrmr_new_zone_ptr);
            vrmr_list_cleanup(&vrmr_new_zone_ptr->InterfaceList);
            vrmr_list_cleanup(&vrmr_new_zone_ptr->ViaList);
            vrmr_list_cleanup(&vrmr_new_zone_ptr->EffectiveInterfaceList);
            vrmr_list_cleanup(&vrmr_new_zone_ptr->ProtectList);
        }

        /* status to keep */
        zone_ptr->status = status;
    }

    /* now free vrmr_new_zone_ptr */
    free(vrmr_new_zone_ptr);
    vrmr_new_zone_ptr = NULL;

    return (retval);
}

/*  reload_interfaces

    Returncodes:
         1: changes
         0: no changes
        -1: error
*/
int reload_interfaces(struct vrmr_ctx *vctx, struct vrmr_interfaces *interfaces)
{
    int retval = 0, result = 0;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char name[VRMR_MAX_INTERFACE] = "";
    int zonetype = 0;

    assert(interfaces);

    /* check if we have a backend */
    if (!vctx->af) {
        vrmr_error(-1, "Internal Error", "backend not open");
        return (-1);
    }

    /* first reset all statusses */
    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        if (!(iface_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        iface_ptr->status = VRMR_ST_UNTOUCHED;
    }

    /* reset the meta data */
    interfaces->dynamic_interfaces = 0;
    interfaces->active_interfaces = 0;

    /* now loop trough the interfaces and check them */
    errno = 0;
    while (vctx->af->list(vctx->ifac_backend, name, &zonetype,
                   VRMR_BT_INTERFACES) != NULL) {
        iface_ptr = vrmr_search_interface(interfaces, name);
        if (iface_ptr == NULL) {
            vrmr_info("Info", "Interface '%s' is added.", name);

            /* this is a new interface */
            result = vrmr_insert_interface(vctx, interfaces, name);
            if (result != 0) {
                vrmr_error(-1, "Internal Error", "insert_interface() failed");
                return (-1);
            }

            iface_ptr = vrmr_search_interface(interfaces, name);
            if (iface_ptr == NULL) {
                vrmr_error(-1, "Internal Error", "interface not found");
                return (-1);
            }

            result = vrmr_interfaces_check(iface_ptr);
            if (result != 1) {
                vrmr_info("Info",
                        "Interface '%s' has been deactivated because of errors "
                        "while checking it.",
                        iface_ptr->name);
                iface_ptr->active = FALSE;
            }

            retval = 1;
        } else {
            /* existing interface, so check it for changes */
            result = reload_vrmr_interfaces_check(vctx, iface_ptr);
            if (result == 1)
                retval = 1;
            else if (result < 0)
                return (-1);
        }

        /* update the meta data */
        if (iface_ptr != NULL) {
            if (iface_ptr->dynamic == TRUE)
                interfaces->dynamic_interfaces = TRUE;
            if (iface_ptr->active == TRUE)
                interfaces->active_interfaces = TRUE;
        }
        errno = 0;
    }

    if (errno != 0) {
        vrmr_error(-1, "Error", "listing interfaces failed: %s",
                strerror(errno));
        return (-1);
    }

    /* tag untouched interfaces as (to be) 'removed' */
    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        if (!(iface_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (iface_ptr->status == VRMR_ST_UNTOUCHED) {
            vrmr_info("Info", "Interface '%s' is removed.", iface_ptr->name);
            iface_ptr->status = VRMR_ST_REMOVED;
            iface_ptr->active = FALSE;
            retval = 1;
        }
    }

    return (retval);
}

/*  reload_vrmr_interfaces_check

    Checks an individual interface for changes.

    Returncodes:
         1: changes
         0: no changes
        -1: error
*/
int reload_vrmr_interfaces_check(
        struct vrmr_ctx *vctx, struct vrmr_interface *iface_ptr)
{
    int retval = 0;
    int check_result = 0;
    struct vrmr_interface *new_iface_ptr = NULL;
    int status = 0;
    struct vrmr_list_node *protect_d_node_orig = NULL,
                          *protect_d_node_new = NULL;
    struct vrmr_rule *org_rule_ptr = NULL, *new_rule_ptr = NULL;

    assert(iface_ptr);

    /* alloc mem for a temporary interface */
    if (!(new_iface_ptr = vrmr_interface_malloc())) {
        vrmr_error(-1, "Internal Error", "vrmr_interface_malloc() failed: %s",
                strerror(errno));
        return (-1);
    }

    /* set the name */
    (void)strlcpy(
            new_iface_ptr->name, iface_ptr->name, sizeof(new_iface_ptr->name));

    /* first we asume that the interface did not change, if so we change it
     * below */
    status = VRMR_ST_KEEP;

    /* get the info from the backend */
    if (vrmr_read_interface_info(vctx, new_iface_ptr) != 0) {
        vrmr_error(-1, "Error", "getting interface information for '%s' failed",
                iface_ptr->name);
        vrmr_list_cleanup(&new_iface_ptr->ProtectList);
        free(new_iface_ptr);
        return (-1);
    } else {
        /* check the interface */
        check_result = vrmr_interfaces_check(new_iface_ptr);

        if (check_result != 1) {
            if (iface_ptr->active == TRUE && new_iface_ptr->active == TRUE) {
                vrmr_info("Info",
                        "Interface '%s' has been deactivated because of "
                        "errors while checking it.",
                        iface_ptr->name);
            }
            new_iface_ptr->active = FALSE;
        }

        if (iface_ptr->active == new_iface_ptr->active) {
            if (iface_ptr->shape != new_iface_ptr->shape ||
                    iface_ptr->bw_in != new_iface_ptr->bw_in ||
                    iface_ptr->bw_out != new_iface_ptr->bw_out ||
                    strcmp(iface_ptr->bw_in_unit,
                            new_iface_ptr->bw_in_unit) != 0 ||
                    strcmp(iface_ptr->bw_out_unit,
                            new_iface_ptr->bw_out_unit) != 0 ||
                    iface_ptr->tcpmss_clamp != new_iface_ptr->tcpmss_clamp) {
                vrmr_info("Info",
                        "Interface '%s': shaping or tcpmss settings have been "
                        "changed.",
                        iface_ptr->name);
                status = VRMR_ST_CHANGED;
            }
            /* compare device */
            if (strcmp(iface_ptr->device, new_iface_ptr->device) == 0) {
                if (iface_ptr->dynamic == new_iface_ptr->dynamic) {
                    if (iface_ptr->device_virtual ==
                            new_iface_ptr->device_virtual) {
                        /* compare ipaddress */
                        if (strcmp(iface_ptr->ipv4.ipaddress,
                                    new_iface_ptr->ipv4.ipaddress) == 0) {
                            /* check 'up' */
                            if (iface_ptr->up == new_iface_ptr->up) {
                                /* protect rules */
                                if (iface_ptr->ProtectList.len !=
                                        new_iface_ptr->ProtectList.len) {
                                    vrmr_info("Info",
                                            "Interface '%s': the number of "
                                            "protectrules has been changed.",
                                            iface_ptr->name);
                                    status = VRMR_ST_CHANGED;
                                }

                                /* now loop through the member to see if they
                                 * have changes */
                                protect_d_node_new =
                                        new_iface_ptr->ProtectList.top;
                                protect_d_node_orig =
                                        iface_ptr->ProtectList.top;

                                if (!protect_d_node_new &&
                                        !protect_d_node_orig) {
                                    /* no change */
                                }
                                /* if eitherone is NULL and the other not there
                                   must be a change */
                                else if ((!protect_d_node_new &&
                                                 protect_d_node_orig) ||
                                         (protect_d_node_new &&
                                                 !protect_d_node_orig)) {
                                    /* change */
                                    if (!protect_d_node_orig)
                                        vrmr_info("Info",
                                                "Interface '%s': interface now "
                                                "has (an) protectrule(s).",
                                                iface_ptr->name);
                                    if (!protect_d_node_new)
                                        vrmr_info("Info",
                                                "Interface '%s': interface no "
                                                "longer has (an) "
                                                "protectrule(s).",
                                                iface_ptr->name);
                                    status = VRMR_ST_CHANGED;
                                } else {
                                    for (; protect_d_node_new &&
                                            protect_d_node_orig;
                                            protect_d_node_new =
                                                    protect_d_node_new->next,
                                            protect_d_node_orig =
                                                    protect_d_node_orig->next) {
                                        new_rule_ptr = protect_d_node_new->data;
                                        org_rule_ptr =
                                                protect_d_node_orig->data;
                                        if (new_rule_ptr == NULL ||
                                                org_rule_ptr == NULL)
                                            continue;

                                        if (protect_rule_differs(org_rule_ptr,
                                                    new_rule_ptr)) {
                                            vrmr_info("Info",
                                                    "Interface '%s': "
                                                    "protectrules have been "
                                                    "changed.",
                                                    iface_ptr->name);
                                            status = VRMR_ST_CHANGED;
                                            break;
                                        }
                                    }
                                }

                            } else {
                                vrmr_info("Info", "Interface '%s' is now: %s.",
                                        iface_ptr->name,
                                        new_iface_ptr->up ? "up" : "down");
                                status = VRMR_ST_CHANGED;
                            }
                        } else {
                            vrmr_info("Info",
                                    "Interface '%s' has a new ipaddress: '%s'.",
                                    iface_ptr->name,
                                    new_iface_ptr->ipv4.ipaddress);
                            status = VRMR_ST_CHANGED;
                        }

#ifdef IPV6_ENABLED
                        if (strcmp(iface_ptr->ipv6.ip6,
                                    new_iface_ptr->ipv6.ip6) != 0) {
                            vrmr_info("Info",
                                    "Interface '%s' has a new ipv6 ipaddress: "
                                    "'%s'.",
                                    iface_ptr->name, new_iface_ptr->ipv6.ip6);
                            status = VRMR_ST_CHANGED;
                        }
#endif
                    } else {
                        if (new_iface_ptr->dynamic == TRUE)
                            vrmr_info("Info",
                                    "Interface '%s' now has a dynamic "
                                    "ipaddress.",
                                    iface_ptr->name);
                        else
                            vrmr_info("Info",
                                    "Interface '%s' no longer has a dynamic "
                                    "ipaddress.",
                                    iface_ptr->name);

                        status = VRMR_ST_CHANGED;
                    }
                } else {
                    if (new_iface_ptr->device_virtual == TRUE)
                        vrmr_info("Info", "Interface '%s' is now 'virtual'.",
                                iface_ptr->name);
                    else
                        vrmr_info("Info",
                                "Interface '%s' is no longer 'virtual'.",
                                iface_ptr->name);

                    status = VRMR_ST_CHANGED;
                }
            } else {
                vrmr_info("Info",
                        "Interface '%s' has a new system device: '%s'.",
                        iface_ptr->name, new_iface_ptr->device);
                status = VRMR_ST_CHANGED;
            }
        } else {
            if (new_iface_ptr->active == TRUE) {
                vrmr_info("Info", "Interface '%s' has been activated.",
                        iface_ptr->name);
                status = VRMR_ST_ACTIVATED;
            } else {
                vrmr_info("Info", "Interface '%s' has been deactivated.",
                        iface_ptr->name);
                status = VRMR_ST_DEACTIVATED;
            }
        }
    }

    if (status == VRMR_ST_CHANGED || status == VRMR_ST_ACTIVATED ||
            status == VRMR_ST_DEACTIVATED) {
        vrmr_list_cleanup(&iface_ptr->ProtectList);

        /* copy the data, keeping the live reference counter */
        {
            unsigned int refcnt_network = iface_ptr->refcnt_network;

            *iface_ptr = *new_iface_ptr;
            iface_ptr->refcnt_network = refcnt_network;
        }

        /* inform the caller that there were changes */
        retval = 1;
    } else if (status == VRMR_ST_KEEP) {
        vrmr_list_cleanup(&new_iface_ptr->ProtectList);
    }

    /* free the temp data */
    free(new_iface_ptr);
    new_iface_ptr = NULL;

    /* transfer the status */
    iface_ptr->status = status;

    return (retval);
}

/* rebuild refcnt_blocklist from the names the temporary blocklist read
 * tracked, so added entries get counted and removed entries do not keep a
 * stale reference (including after a zone CHANGED copy). */
static void blocklist_rebuild_refcnts(
        struct vrmr_zones *zones, struct vrmr_list *referenced)
{
    struct vrmr_list_node *node = NULL;

    for (node = zones->list.top; node; node = node->next) {
        struct vrmr_zone *zone_ptr = node->data;

        if (zone_ptr != NULL && (zone_ptr->type == VRMR_TYPE_HOST ||
                                       zone_ptr->type == VRMR_TYPE_GROUP))
            zone_ptr->refcnt_blocklist = 0;
    }

    for (node = referenced->top; node; node = node->next) {
        const char *name = node->data;
        struct vrmr_zone *zone_ptr = NULL;

        if (name == NULL)
            continue;
        zone_ptr = vrmr_search_zonedata(zones, name);
        if (zone_ptr != NULL && (zone_ptr->type == VRMR_TYPE_HOST ||
                                       zone_ptr->type == VRMR_TYPE_GROUP))
            zone_ptr->refcnt_blocklist++;
    }
}

/*  reload_blocklist

    Reloads the blocklist.

    returncodes:
        -1: error
        0: no changes
        1: changes
*/
int reload_blocklist(struct vrmr_ctx *vctx, struct vrmr_config *cfg,
        struct vrmr_zones *zones, struct vrmr_blocklist *blocklist)
{
    struct vrmr_blocklist *new_blocklist = NULL;
    int status = 0;
    struct vrmr_list_node *new_node = NULL, *old_node = NULL;
    char *new_ip = NULL, *org_ip = NULL;
    struct vrmr_list referenced;

    assert(blocklist);

    vrmr_list_setup(&referenced, free);

    if (!(new_blocklist = malloc(sizeof(struct vrmr_blocklist)))) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        vrmr_list_cleanup(&referenced);
        return (-1);
    }

    /* read the list without touching the live referencers; the names of the
       active host/group entries are tracked so the refcounts can be rebuilt */
    if (vrmr_blocklist_init_list_refs(vctx, cfg, zones, new_blocklist,
                /*load_ips*/ TRUE, /*no_refcnt*/ TRUE, &referenced) < 0) {
        vrmr_error(-1, "Error", "reading the blocklist failed");
        vrmr_list_cleanup(&new_blocklist->list);
        vrmr_list_cleanup(&referenced);
        free(new_blocklist);
        return (-1);
    }

    /* run trough the lists and compare */
    if (blocklist->list.len != new_blocklist->list.len) {
        vrmr_info("Info",
                "BlockList: the number of blocklist items has been changed.");
        status = 1;
    }

    /* now loop through the member to see if they have changes */
    new_node = new_blocklist->list.top;
    old_node = blocklist->list.top;
    if (!new_node && !old_node) {
        /* no change */
    }
    /* if eitherone is NULL and the other not there must be a change */
    else if ((!new_node && old_node) || (new_node && !old_node)) {
        /* change */
        if (!old_node)
            vrmr_info("Info",
                    "BlockList: blocklist now has items (old: %u, new: %u).",
                    blocklist->list.len, new_blocklist->list.len);

        if (!new_node)
            vrmr_info("Info",
                    "BlockList: blocklist no longer has items (old: %u, new: "
                    "%u).",
                    blocklist->list.len, new_blocklist->list.len);

        status = 1;
    } else {
        for (; new_node && old_node;
                new_node = new_node->next, old_node = old_node->next) {
            new_ip = new_node->data;
            org_ip = old_node->data;
            if (new_ip == NULL || org_ip == NULL)
                continue;

            if (strcmp(org_ip, new_ip) != 0) {
                vrmr_info("Info",
                        "BlockList: blocklist items not in the same order.");
                status = 1;
            }
        }
    }

    blocklist_rebuild_refcnts(zones, &referenced);
    vrmr_list_cleanup(&referenced);

    /* see if we need to swap the lists */
    if (status == 1) {
        vrmr_list_cleanup(&blocklist->list);

        /* copy the new list to the old */
        *blocklist = *new_blocklist;
    } else {
        vrmr_list_cleanup(&new_blocklist->list);
    }
    free(new_blocklist);

    return (status);
}

/*

    Two stages:
        1. check the rules them selves for changes
        2. check if the zones, services etc are changed
*/
int reload_rules(struct vrmr_ctx *vctx, struct vrmr_regex *reg)
{
    struct vrmr_rules *new_rules = NULL;
    char status = 0;
    struct vrmr_list_node *new_node = NULL;
    struct vrmr_list_node *old_node = NULL;
    struct vrmr_rule *new_rule_ptr = NULL;
    struct vrmr_rule *org_rule_ptr = NULL;
    struct vrmr_zone *vrmr_new_zone_ptr = NULL;
    struct vrmr_service *new_serv_ptr = NULL;
    struct vrmr_rule_cache *rulecache = NULL;

    if (!(new_rules = malloc(sizeof(*new_rules)))) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (-1);
    }

    /* stage 1 starting... */

    /* re-initialize the rules_list */
    if (vrmr_rules_init_list(vctx, &vctx->conf, new_rules, reg) < 0) {
        vrmr_error(-1, "Error", "rules_init_list() failed.");
        free(new_rules);
        return (-1);
    }

    /* analyzing the new rules */
    if (analyze_all_rules(vctx, new_rules) != 0) {
        vrmr_error(-1, "Error", "analizing the new rules failed.");
        vrmr_rules_cleanup_list(new_rules);
        free(new_rules);
        return (-1);
    }

    /* the startup path refuses to run with zero rules unless --force-start
       was given, to prevent locking the operator out; reload must apply the
       same policy instead of silently installing the deny-all ruleset. */
    if (new_rules->list.len == 0 && cmdline.force_start == FALSE) {
        vrmr_error(-1, "Error",
                "no rules defined, Vuurmuur will not reload to prevent you "
                "from locking yourself out. Override by supplying "
                "--force-start on the commandline.");
        vrmr_rules_cleanup_list(new_rules);
        free(new_rules);
        return (-1);
    }

    /* run trough the lists and compare */
    if (vctx->rules.list.len != new_rules->list.len) {
        vrmr_info("Info", "Rules: the number of rules items has been changed.");
        status = 1;
    }

    /* now loop through the member to see if they have changes */
    new_node = new_rules->list.top;
    old_node = vctx->rules.list.top;
    if (!new_node && !old_node) {
        /* no change */
    }
    /* if eitherone is NULL and the other not there must be a change */
    else if ((!new_node && old_node) || (new_node && !old_node)) {
        /* change */
        if (!old_node)
            vrmr_info("Info",
                    "Rules: ruleslist now has items (old: %u, new: %u).",
                    vctx->rules.list.len, new_rules->list.len);

        if (!new_node)
            vrmr_info("Info",
                    "Rules: ruleslist no longer has items (old: %u, new: %u).",
                    vctx->rules.list.len, new_rules->list.len);

        status = 1;
    } else {
        for (; new_node && old_node;
                new_node = new_node->next, old_node = old_node->next) {
            new_rule_ptr = new_node->data;
            org_rule_ptr = old_node->data;
            if (new_rule_ptr == NULL || org_rule_ptr == NULL)
                continue;

            /* active */
            if (org_rule_ptr->active != new_rule_ptr->active) {
                vrmr_debug(LOW, "%u: active changed.", org_rule_ptr->number);
                status = 1;
            }

            /* action */
            if (org_rule_ptr->action != new_rule_ptr->action) {
                vrmr_debug(LOW, "%u: action changed.", org_rule_ptr->number);
                status = 1;
            }

            /* service */
            if (strcmp(org_rule_ptr->service, new_rule_ptr->service) != 0) {
                vrmr_debug(LOW, "%u: service changed.", org_rule_ptr->number);
                status = 1;
            }

            /* from */
            if (strcmp(org_rule_ptr->from, new_rule_ptr->from) != 0) {
                vrmr_debug(LOW, "%u: from changed.", org_rule_ptr->number);
                status = 1;
            }

            /* to */
            if (strcmp(org_rule_ptr->to, new_rule_ptr->to) != 0) {
                vrmr_debug(LOW, "%u: to changed.", org_rule_ptr->number);
                status = 1;
            }

            /* comparing the rule options */
            if (vrmr_rules_compare_options(org_rule_ptr->opt, new_rule_ptr->opt,
                        vrmr_rules_itoaction(new_rule_ptr->action)) != 0) {
                vrmr_debug(LOW, "%u: options changed.", org_rule_ptr->number);
                status = 1;
            }
        }
    }

    /* see if we are already done */
    if (status == 1) {
        vrmr_info("Info", "the rules themselves did change.");

        vrmr_rules_cleanup_list(&vctx->rules);

        /* copy the new list to the old */
        vctx->rules = *new_rules;

        free(new_rules);
        return (1);
    }

    /* stage 1 done... */

    vrmr_info("Info", "the rules themselves didn't change.");

    /* stage 2: okay, now do some deep inspection */

    /* loop through the member to see if they have changes */
    new_node = new_rules->list.top;
    if (!new_node) {
        /* no rules */
    } else {
        for (; new_node; new_node = new_node->next) {
            new_rule_ptr = new_node->data;
            if (new_rule_ptr == NULL)
                continue;

            rulecache = &new_rule_ptr->rulecache;

            /* from zone */
            if ((vrmr_new_zone_ptr = rulecache->from)) {
                if (vrmr_new_zone_ptr->status != VRMR_ST_KEEP)
                    status = 1;
            }
            /* to zone */
            if ((vrmr_new_zone_ptr = rulecache->to)) {
                if (vrmr_new_zone_ptr->status != VRMR_ST_KEEP)
                    status = 1;
            }
            /* service */
            if ((new_serv_ptr = rulecache->service)) {
                if (new_serv_ptr->status != VRMR_ST_KEEP)
                    status = 1;
            }

            /* once we know that there were changes, we don't need to keep
             * checking */
            if (status == 1)
                break;
        }
    }

    if (status == 1) {
        vrmr_info("Info", "the rules zones and/or services did change.");

        vrmr_rules_cleanup_list(&vctx->rules);

        /* copy the new list to the old */
        vctx->rules = *new_rules;
    } else {
        vrmr_info("Info", "the rules zones and services didn't change.");

        vrmr_rules_cleanup_list(new_rules);
    }
    free(new_rules);

    return (status);
}

/*  check_for_changed_networks

    Returncodes:
        -1: error
        0: no changes
        1: changes
*/
int check_for_changed_networks(struct vrmr_zones *zones)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_zone *zone_ptr = NULL;
    int status = 0;

    assert(zones);

    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        if (!(zone_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (zone_ptr->type == VRMR_TYPE_NETWORK) {
            if (zone_ptr->status != VRMR_ST_KEEP)
                status = 1;
        }

        if (status == 1)
            break;
    }

    return (status);
}

/*  check_for_changed_dynamic_ips

    Returncodes:
        -1: error
        0: no changes
        1: changes
*/
int check_for_changed_dynamic_ips(struct vrmr_interfaces *interfaces)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char ipaddress[16] = "";
    int result = 0, retval = 0;

    assert(interfaces);

    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        if (!(iface_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (iface_ptr->dynamic == 1 && strcmp(iface_ptr->device, "") != 0) {
            result = vrmr_get_dynamic_ip(
                    iface_ptr->device, ipaddress, sizeof(ipaddress));
            if (result == -1) {
                vrmr_error(-1, "Error", "getting the ipaddress failed");
                return (-1);
            } else if (result == 1) {
                /* we got a valid answer, this means the interface is 'up'.
                   So check if the last known state was 'down' */
                if (!iface_ptr->up) {
                    vrmr_info("Info", "dynamic interface '%s' is now up.",
                            iface_ptr->name);
                    retval = 1;
                }

                /* compare the result with the known ipaddress */
                if (strcmp(ipaddress, iface_ptr->ipv4.ipaddress) != 0) {
                    vrmr_info("Info",
                            "dynamic interface '%s' had ipaddress '%s' now it "
                            "has '%s'.",
                            iface_ptr->name, iface_ptr->ipv4.ipaddress,
                            ipaddress);
                    retval = 1;
                }
            } else if (result == 0) {
                vrmr_debug(HIGH, "dynamic interface '%s' is down.",
                        iface_ptr->name);

                /* see if the last known state was 'up'. */
                if (iface_ptr->up) {
                    vrmr_info("Info", "dynamic interface '%s' is now down.",
                            iface_ptr->name);
                    retval = 1;
                }
            } else {
                vrmr_error(-1, "Internal Error",
                        "unknown errorcode '%d' for vrmr_get_dynamic_ip()",
                        result);
                return (-1);
            }
        }
    }

    return (retval);
}
