/***************************************************************************
 *   Copyright (C) 2005-2026 by Victor Julien                              *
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

static int backend_has_ruleset(struct vuurmuur_script *vr_script,
        const char *wanted)
{
    char name[32] = "";
    int type = 0;
    int found = 0;

    /* drain the full listing: the backend keeps its directory handle open
     * until the list returns NULL */
    while (vr_script->vctx.rf->list(vr_script->vctx.rule_backend, name, &type,
                   VRMR_BT_RULES) != NULL) {
        if (strcmp(name, wanted) == 0)
            found = 1;
    }
    return found;
}

int script_refs_load(struct vuurmuur_script *vr_script,
        struct script_refs *refs, int need_zones, int need_services,
        int need_interfaces, int need_rules, int need_blocklist)
{
    struct vrmr_ctx *vctx = &vr_script->vctx;

    memset(refs, 0, sizeof(*refs));

    /* a zone load also resolves the interfaces attached to its networks */
    if (need_zones)
        need_interfaces = 1;

    if (need_interfaces) {
        if (vrmr_init_interfaces(vctx, &vctx->interfaces) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "loading interfaces failed");
            goto err;
        }
        refs->interfaces_loaded = 1;
    }
    if (need_services) {
        if (vrmr_init_services(vctx, &vctx->services, &vctx->reg) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "loading services failed");
            goto err;
        }
        refs->services_loaded = 1;
    }
    if (need_zones) {
        if (vrmr_init_zonedata(
                    vctx, &vctx->zones, &vctx->interfaces, &vctx->reg) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "loading zones failed");
            goto err;
        }
        refs->zones_loaded = 1;
    }
    if (need_rules && backend_has_ruleset(vr_script, "rules")) {
        if (vrmr_rules_init_list(vctx, &vctx->conf, &vctx->rules,
                    &vctx->reg) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "loading rules failed");
            goto err;
        }
        refs->rules_loaded = 1;
    }
    if (need_blocklist && backend_has_ruleset(vr_script, "blocklist")) {
        if (vrmr_blocklist_init_list(vctx, &vctx->conf, &vctx->zones,
                    &vctx->blocklist, FALSE, FALSE) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "loading the blocklist failed");
            goto err;
        }
        refs->blocklist_loaded = 1;
    }

    return (0);

err:
    script_refs_free(vr_script, refs);
    return (-1);
}

void script_refs_free(struct vuurmuur_script *vr_script,
        struct script_refs *refs)
{
    struct vrmr_ctx *vctx = &vr_script->vctx;

    if (refs->blocklist_loaded)
        (void)vrmr_list_cleanup(&vctx->blocklist.list);
    if (refs->rules_loaded)
        (void)vrmr_rules_cleanup_list(&vctx->rules);
    if (refs->services_loaded)
        vrmr_destroy_serviceslist(&vctx->services);
    if (refs->zones_loaded)
        vrmr_destroy_zonedatalist(&vctx->zones);
    if (refs->interfaces_loaded)
        vrmr_destroy_interfaceslist(&vctx->interfaces);

    memset(refs, 0, sizeof(*refs));
}

static int rule_field_is_pseudo(const char *name)
{
    return name[0] == '\0' || strcasecmp(name, "any") == 0 ||
           strcasecmp(name, "firewall") == 0 ||
           strcasecmp(name, "firewall(any)") == 0;
}

/* Rewrite one rule from/to field for a zone or network rename. */
static int rewrite_zone_field(struct vuurmuur_script *vr_script, int type,
        char *field, size_t field_size, const char *old_name,
        const char *new_name, int *changed)
{
    char old_host[VRMR_MAX_HOST] = "", old_net[VRMR_MAX_NETWORK] = "",
         old_zone[VRMR_MAX_ZONE] = "";
    char new_host[VRMR_MAX_HOST] = "", new_net[VRMR_MAX_NETWORK] = "",
         new_zone[VRMR_MAX_ZONE] = "";
    char cur_host[VRMR_MAX_HOST] = "", cur_net[VRMR_MAX_NETWORK] = "",
         cur_zone[VRMR_MAX_ZONE] = "";
    char out[VRMR_MAX_RULE_LENGTH] = "";
    const char *bcast = "";
    int n = 0;

    if (rule_field_is_pseudo(field))
        return (0);

    if (strstr(field, "(broadcast)") != NULL)
        bcast = "(broadcast)";

    if (type == VRMR_TYPE_HOST || type == VRMR_TYPE_GROUP) {
        if (strcmp(field, old_name) != 0)
            return (0);
        if (strlcpy(field, new_name, field_size) >= field_size)
            return (-1);
        *changed = 1;
        return (0);
    }

    if (vrmr_validate_zonename(old_name, 0, old_zone, old_net, old_host,
                vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
        return (0);
    if (vrmr_validate_zonename(new_name, 0, new_zone, new_net, new_host,
                vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
        return (0);

    if (vrmr_validate_zonename(field, 0, cur_zone, cur_net, cur_host,
                vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
        return (0);

    if (type == VRMR_TYPE_NETWORK) {
        if (strcmp(cur_net, old_net) != 0 || strcmp(cur_zone, old_zone) != 0)
            return (0);
        (void)strlcpy(cur_net, new_net, sizeof(cur_net));
        (void)strlcpy(cur_zone, new_zone, sizeof(cur_zone));
    } else if (type == VRMR_TYPE_ZONE) {
        if (strcmp(cur_zone, old_zone) != 0)
            return (0);
        (void)strlcpy(cur_zone, new_zone, sizeof(cur_zone));
    } else {
        return (0);
    }

    if (cur_host[0] != '\0') {
        n = snprintf(out, sizeof(out), "%s.%s.%s%s", cur_host, cur_net,
                cur_zone, bcast);
    } else if (cur_net[0] != '\0') {
        n = snprintf(out, sizeof(out), "%s.%s%s", cur_net, cur_zone, bcast);
    } else {
        n = snprintf(out, sizeof(out), "%s%s", cur_zone, bcast);
    }
    if (n < 0 || (size_t)n >= sizeof(out))
        return (-1);

    if (strlcpy(field, out, field_size) >= field_size)
        return (-1);
    *changed = 1;
    return (0);
}

int script_refs_rewrite_zone_rules(struct vuurmuur_script *vr_script, int type,
        const char *old_name, const char *new_name, int *changed)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    *changed = 0;
    if (old_name == NULL || new_name == NULL)
        return (-1);

    for (d_node = vr_script->vctx.rules.list.top; d_node;
            d_node = d_node->next) {
        rule_ptr = d_node->data;
        if (rule_ptr == NULL)
            return (-1);

        if (rewrite_zone_field(vr_script, type, rule_ptr->from,
                    sizeof(rule_ptr->from), old_name, new_name, changed) < 0)
            return (-1);
        if (rewrite_zone_field(vr_script, type, rule_ptr->to,
                    sizeof(rule_ptr->to), old_name, new_name, changed) < 0)
            return (-1);
    }
    return (0);
}

int script_refs_rewrite_service_rules(struct vuurmuur_script *vr_script,
        const char *old_name, const char *new_name, int *changed)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    *changed = 0;
    for (d_node = vr_script->vctx.rules.list.top; d_node;
            d_node = d_node->next) {
        rule_ptr = d_node->data;
        if (rule_ptr == NULL)
            return (-1);

        if (strcmp(rule_ptr->service, old_name) == 0) {
            if (strlcpy(rule_ptr->service, new_name,
                        sizeof(rule_ptr->service)) >=
                    sizeof(rule_ptr->service))
                return (-1);
            *changed = 1;
        }
    }
    return (0);
}

int script_refs_rewrite_interface_rules(struct vuurmuur_script *vr_script,
        const char *old_name, const char *new_name, int *changed)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    *changed = 0;
    for (d_node = vr_script->vctx.rules.list.top; d_node;
            d_node = d_node->next) {
        rule_ptr = d_node->data;
        if (rule_ptr == NULL)
            return (-1);
        if (rule_ptr->opt == NULL)
            continue;

        if (strcmp(rule_ptr->opt->in_int, old_name) == 0) {
            if (strlcpy(rule_ptr->opt->in_int, new_name,
                        sizeof(rule_ptr->opt->in_int)) >=
                    sizeof(rule_ptr->opt->in_int))
                return (-1);
            *changed = 1;
        }
        if (strcmp(rule_ptr->opt->out_int, old_name) == 0) {
            if (strlcpy(rule_ptr->opt->out_int, new_name,
                        sizeof(rule_ptr->opt->out_int)) >=
                    sizeof(rule_ptr->opt->out_int))
                return (-1);
            *changed = 1;
        }
        if (strcmp(rule_ptr->opt->via_int, old_name) == 0) {
            if (strlcpy(rule_ptr->opt->via_int, new_name,
                        sizeof(rule_ptr->opt->via_int)) >=
                    sizeof(rule_ptr->opt->via_int))
                return (-1);
            *changed = 1;
        }
    }
    return (0);
}

static int blocklist_is_address(const char *value)
{
    if (vrmr_check_ipv4address(NULL, NULL, value, 1) == 1)
        return 1;
    if (vrmr_check_ipv6address(NULL, NULL, value, 1) == 1)
        return 1;
    return 0;
}

int script_refs_rewrite_blocklist(struct vuurmuur_script *vr_script, int type,
        const char *old_name, const char *new_name, int *changed)
{
    struct vrmr_list_node *d_node = NULL;
    char old_host[VRMR_MAX_HOST] = "", old_net[VRMR_MAX_NETWORK] = "",
         old_zone[VRMR_MAX_ZONE] = "";
    char new_host[VRMR_MAX_HOST] = "", new_net[VRMR_MAX_NETWORK] = "",
         new_zone[VRMR_MAX_ZONE] = "";

    *changed = 0;
    if (type == VRMR_TYPE_NETWORK || type == VRMR_TYPE_ZONE) {
        if (vrmr_validate_zonename(old_name, 0, old_zone, old_net, old_host,
                    vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
            return (-1);
        if (vrmr_validate_zonename(new_name, 0, new_zone, new_net, new_host,
                    vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
            return (-1);
    }

    for (d_node = vr_script->vctx.blocklist.list.top; d_node;
            d_node = d_node->next) {
        char *item = d_node->data;
        const char *replacement = NULL;
        char out[VRMR_MAX_HOST_NET_ZONE] = "";

        if (item == NULL)
            return (-1);
        if (blocklist_is_address(item))
            continue;

        if (type == VRMR_TYPE_HOST || type == VRMR_TYPE_GROUP) {
            if (strcmp(item, old_name) == 0)
                replacement = new_name;
        } else if (type == VRMR_TYPE_NETWORK || type == VRMR_TYPE_ZONE) {
            char cur_host[VRMR_MAX_HOST] = "",
                 cur_net[VRMR_MAX_NETWORK] = "",
                 cur_zone[VRMR_MAX_ZONE] = "";
            const char *bcast = "";
            int n = 0;

            if (strstr(item, "(broadcast)") != NULL)
                bcast = "(broadcast)";
            if (vrmr_validate_zonename(item, 0, cur_zone, cur_net, cur_host,
                        vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
                continue;

            if (type == VRMR_TYPE_NETWORK) {
                if (strcmp(cur_net, old_net) != 0 ||
                        strcmp(cur_zone, old_zone) != 0)
                    continue;
                (void)strlcpy(cur_net, new_net, sizeof(cur_net));
                (void)strlcpy(cur_zone, new_zone, sizeof(cur_zone));
            } else {
                if (strcmp(cur_zone, old_zone) != 0)
                    continue;
                (void)strlcpy(cur_zone, new_zone, sizeof(cur_zone));
            }

            if (cur_host[0] != '\0')
                n = snprintf(out, sizeof(out), "%s.%s.%s%s", cur_host, cur_net,
                        cur_zone, bcast);
            else if (cur_net[0] != '\0')
                n = snprintf(out, sizeof(out), "%s.%s%s", cur_net, cur_zone,
                        bcast);
            else
                n = snprintf(out, sizeof(out), "%s%s", cur_zone, bcast);
            if (n < 0 || (size_t)n >= sizeof(out))
                return (-1);
            replacement = out;
        }

        if (replacement != NULL) {
            char *copy = strdup(replacement);
            if (copy == NULL)
                return (-1);
            free(item);
            d_node->data = copy;
            *changed = 1;
        }
    }
    return (0);
}

static int rule_field_matches_zone(struct vuurmuur_script *vr_script, int type,
        const char *field, const char *name)
{
    char target_host[VRMR_MAX_HOST] = "", target_net[VRMR_MAX_NETWORK] = "",
         target_zone[VRMR_MAX_ZONE] = "";
    char rule_host[VRMR_MAX_HOST] = "", rule_net[VRMR_MAX_NETWORK] = "",
         rule_zone[VRMR_MAX_ZONE] = "";

    if (rule_field_is_pseudo(field))
        return 0;

    if (type == VRMR_TYPE_HOST || type == VRMR_TYPE_GROUP)
        return strcmp(field, name) == 0;

    if (vrmr_validate_zonename(name, 0, target_zone, target_net, target_host,
                vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
        return 0;
    if (vrmr_validate_zonename(field, 0, rule_zone, rule_net, rule_host,
                vr_script->vctx.reg.zonename, VRMR_QUIET) != 0)
        return 0;

    if (type == VRMR_TYPE_NETWORK) {
        return strcmp(rule_net, target_net) == 0 &&
               strcmp(rule_zone, target_zone) == 0;
    }
    if (type == VRMR_TYPE_ZONE)
        return strcmp(rule_zone, target_zone) == 0;
    return 0;
}

int script_refs_rule_uses_zone(struct vuurmuur_script *vr_script,
        const char *name, int type)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    for (d_node = vr_script->vctx.rules.list.top; d_node;
            d_node = d_node->next) {
        rule_ptr = d_node->data;
        if (rule_ptr == NULL)
            continue;
        if (rule_field_matches_zone(vr_script, type, rule_ptr->from, name) ||
                rule_field_matches_zone(vr_script, type, rule_ptr->to, name))
            return 1;
    }
    return 0;
}

int script_refs_rule_uses_service(struct vuurmuur_script *vr_script,
        const char *name)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    for (d_node = vr_script->vctx.rules.list.top; d_node;
            d_node = d_node->next) {
        rule_ptr = d_node->data;
        if (rule_ptr != NULL && strcmp(rule_ptr->service, name) == 0)
            return 1;
    }
    return 0;
}

int script_refs_rule_uses_interface(struct vuurmuur_script *vr_script,
        const char *name)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    for (d_node = vr_script->vctx.rules.list.top; d_node;
            d_node = d_node->next) {
        rule_ptr = d_node->data;
        if (rule_ptr == NULL || rule_ptr->opt == NULL)
            continue;
        if (strcmp(rule_ptr->opt->in_int, name) == 0 ||
                strcmp(rule_ptr->opt->out_int, name) == 0 ||
                strcmp(rule_ptr->opt->via_int, name) == 0)
            return 1;
    }
    return 0;
}

int script_refs_blocklist_uses(struct vuurmuur_script *vr_script,
        const char *name)
{
    struct vrmr_list_node *d_node = NULL;

    for (d_node = vr_script->vctx.blocklist.list.top; d_node;
            d_node = d_node->next) {
        const char *item = d_node->data;
        if (item != NULL && strcmp(item, name) == 0)
            return 1;
    }
    return 0;
}

struct script_via_snapshot {
    struct vrmr_zone *net;
    char **values;
    size_t count;
};

static void script_via_snapshots_free(struct script_via_snapshot *snaps,
        size_t count)
{
    for (size_t i = 0; i < count; i++) {
        for (size_t j = 0; j < snaps[i].count; j++)
            free(snaps[i].values[j]);
        free(snaps[i].values);
    }
    free(snaps);
}

static void script_via_snapshots_restore(struct vuurmuur_script *vr_script,
        struct script_via_snapshot *snaps, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        (void)vrmr_list_cleanup(&snaps[i].net->ViaList);
        for (size_t j = 0; j < snaps[i].count; j++) {
            char *copy = NULL;

            if (snaps[i].values[j] == NULL)
                continue;
            copy = strdup(snaps[i].values[j]);
            if (copy != NULL &&
                    vrmr_list_append(&snaps[i].net->ViaList, copy) == NULL)
                free(copy);
        }
        (void)vrmr_zones_network_save_via(&vr_script->vctx, snaps[i].net);
    }
}

static int script_via_matches(const char *value, int type,
        const char *old_name)
{
    if (value == NULL)
        return (0);
    if (type == VRMR_TYPE_NETWORK)
        return (strcmp(value, old_name) == 0);
    if (type == VRMR_TYPE_ZONE) {
        const char *dot = strrchr(value, '.');

        return (dot != NULL && strcmp(dot + 1, old_name) == 0);
    }
    return (0);
}

/* Rewrite VIA= network references after a network or zone rename.
 * For a network rename the full 'network.zone' name is matched; for a zone
 * rename only the trailing zone part of each VIA value is matched.
 * On success *snaps holds the pre-rename values so the caller can roll back
 * if a later step of the rename fails. */
int script_refs_rewrite_via(struct vuurmuur_script *vr_script, int type,
        const char *old_name, const char *new_name,
        struct script_via_snapshot **snaps_out, size_t *snap_count_out)
{
    struct script_via_snapshot *snaps = NULL;
    size_t count = 0;
    struct vrmr_list_node *znode = NULL;

    assert(vr_script && old_name && new_name);
    *snaps_out = NULL;
    *snap_count_out = 0;

    for (znode = vr_script->vctx.zones.list.top; znode;
            znode = znode->next) {
        struct vrmr_zone *net = znode->data;
        struct vrmr_list_node *vnode = NULL;
        int net_changed = 0;
        struct script_via_snapshot *grown = NULL;

        if (net == NULL || net->type != VRMR_TYPE_NETWORK)
            continue;

        for (vnode = net->ViaList.top; vnode; vnode = vnode->next) {
            if (script_via_matches(vnode->data, type, old_name)) {
                net_changed = 1;
                break;
            }
        }
        if (!net_changed)
            continue;

        grown = realloc(snaps, (count + 1) * sizeof(*snaps));
        if (grown == NULL) {
            script_via_snapshots_free(snaps, count);
            return (-1);
        }
        snaps = grown;
        snaps[count].net = net;
        snaps[count].count = net->ViaList.len;
        snaps[count].values = calloc(snaps[count].count, sizeof(char *));
        if (snaps[count].values == NULL) {
            script_via_snapshots_free(snaps, count);
            return (-1);
        }
        size_t j = 0;
        for (vnode = net->ViaList.top; vnode; vnode = vnode->next, j++) {
            snaps[count].values[j] = strdup(vnode->data);
            if (snaps[count].values[j] == NULL) {
                snaps[count].count = j;
                script_via_snapshots_free(snaps, count + 1);
                return (-1);
            }
        }
        count++;

        for (vnode = net->ViaList.top; vnode; vnode = vnode->next) {
            char *value = vnode->data;
            char replacement[VRMR_MAX_HOST_NET_ZONE] = "";
            char *copy = NULL;

            if (!script_via_matches(value, type, old_name))
                continue;

            if (type == VRMR_TYPE_NETWORK) {
                if (strlcpy(replacement, new_name, sizeof(replacement)) >=
                        sizeof(replacement))
                    continue;
            } else {
                const char *dot = strrchr(value, '.');
                size_t prefix = 0;

                if (dot == NULL)
                    continue;
                prefix = (size_t)(dot - value) + 1;
                if (prefix + strlen(new_name) >= sizeof(replacement))
                    continue;
                memcpy(replacement, value, prefix);
                replacement[prefix] = '\0';
                (void)strlcpy(replacement + prefix, new_name,
                        sizeof(replacement) - prefix);
            }

            copy = strdup(replacement);
            if (copy == NULL) {
                script_via_snapshots_restore(vr_script, snaps, count);
                script_via_snapshots_free(snaps, count);
                vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                        "allocating memory failed");
                return (-1);
            }
            free(value);
            vnode->data = copy;
        }
    }

    for (size_t i = 0; i < count; i++) {
        if (vrmr_zones_network_save_via(&vr_script->vctx, snaps[i].net) < 0) {
            vrmr_error(VRS_ERR_COMMAND_FAILED, VR_ERR,
                    "updating VIA networks of network '%s' failed",
                    snaps[i].net->name);
            script_via_snapshots_restore(vr_script, snaps, count);
            script_via_snapshots_free(snaps, count);
            return (-1);
        }
    }

    *snaps_out = snaps;
    *snap_count_out = count;
    return (0);
}

void script_refs_rollback_via(struct vuurmuur_script *vr_script,
        struct script_via_snapshot *snaps, size_t count)
{
    script_via_snapshots_restore(vr_script, snaps, count);
    script_via_snapshots_free(snaps, count);
}

void script_refs_via_snapshots_free(
        struct script_via_snapshot *snaps, size_t count)
{
    script_via_snapshots_free(snaps, count);
}
