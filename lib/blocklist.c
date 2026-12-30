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
#include "config.h"
#include "vuurmuur.h"

/*  adds an ipaddress to the blocklist

    returns:
         0: ok
        -1: error
*/
static int blocklist_add_ip_to_list(
        struct vrmr_blocklist *blocklist, const char *ip)
{
    char *ipaddress = NULL;

    assert(blocklist && ip);

    /* get the length: IPv4 is 15, an IPv6 literal (including an
       IPv4-embedded form) is at most INET6_ADDRSTRLEN - 1 */
    size_t len = strlen(ip);
    if (len <= 0 || len > INET6_ADDRSTRLEN - 1) {
        vrmr_error(-1, "Internal Error", "weird ipaddress size %u",
                (unsigned int)len);
        return (-1);
    }

    /* alloc the mem */
    if (!(ipaddress = strdup(ip))) {
        vrmr_error(-1, "Error", "strdup failed: %s", strerror(errno));
        return (-1);
    }

    /* append to list */
    if (vrmr_list_append(&blocklist->list, ipaddress) == NULL) {
        vrmr_error(-1, "Internal Error", "appending into the list failed");
        free(ipaddress);
        return (-1);
    }

    return (0);
}

static int blocklist_add_string_to_list(
        struct vrmr_blocklist *blocklist, const char *str)
{
    char *string = NULL;

    assert(blocklist && str);

    if (str[0] == '\0') {
        vrmr_error(-1, "Internal Error", "refusing to add an empty string");
        return (-1);
    }

    if (!(string = strdup(str))) {
        vrmr_error(-1, "Error", "strdup failed: %s", strerror(errno));
        return (-1);
    }

    if (vrmr_list_append(&blocklist->list, string) == NULL) {
        vrmr_error(-1, "Internal Error", "appending into the list failed");
        free(string);
        return (-1);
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

/* inet_aton() accepts octal, hex and abbreviated IPv4 forms that iptables
 * then interprets as an address the operator did not type. */
static int blocklist_is_ambiguous_ipv4(const char *value)
{
    struct in_addr ip;

    return inet_aton(value, &ip) != 0 &&
           vrmr_check_ipv4address(NULL, NULL, value, 1) != 1;
}

/* Add the addresses of an active host (one host pointer) to the list. A
 * host can carry an IPv4 address, an IPv6 address, or both. */
static int blocklist_add_host_ips(struct vrmr_blocklist *blocklist,
        struct vrmr_zone *host_ptr)
{
    if (host_ptr->ipv4.ipaddress[0] != '\0' &&
            blocklist_is_address(host_ptr->ipv4.ipaddress)) {
        if (blocklist_add_ip_to_list(
                    blocklist, host_ptr->ipv4.ipaddress) < 0) {
            vrmr_error(-1, "Internal Error",
                    "adding ipaddress to blocklist failed");
            return (-1);
        }
    }
    if (host_ptr->ipv6.ip6[0] != '\0' &&
            blocklist_is_address(host_ptr->ipv6.ip6)) {
        if (blocklist_add_ip_to_list(blocklist, host_ptr->ipv6.ip6) < 0) {
            vrmr_error(-1, "Internal Error",
                    "adding ipv6 address to blocklist failed");
            return (-1);
        }
    }
    return (0);
}

/*  the no_refcnt flag is for disabling the 'added more than once' warning,
    and for preventing the updating of the refcnt. It is annoying when
    we reload in vuurmuur. When referenced is not NULL, the name of every
    active host/group counted in the blocklist is appended to it, so a reload
    can rebuild the refcounts after swapping the list.
*/
static int blocklist_add_one_refs(struct vrmr_zones *zones,
        struct vrmr_blocklist *blocklist, char load_ips, char no_refcnt,
        const char *line, struct vrmr_list *referenced)
{
    struct vrmr_zone *zone_ptr = NULL, *member_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(zones && blocklist && line);

    if (line[0] == '\0') {
        vrmr_warning("Warning", "not adding an empty item to the blocklist.");
        return (-1);
    }

    /* refuse a duplicate of an item already present in the list */
    for (d_node = blocklist->list.top; d_node != NULL;
            d_node = d_node->next) {
        const char *existing = d_node->data;
        if (existing != NULL && strcmp(existing, line) == 0)
            return (0);
    }

    if (blocklist_is_ambiguous_ipv4(line)) {
        vrmr_error(-1, "Error",
                "'%s' is not a canonical IPv4 address", line);
        return (-1);
    }

    /* valid IPv4 or IPv6 literal? check both with the quiet flag */
    if (!blocklist_is_address(line)) {
        /* search for the name in the zones list */
        if ((zone_ptr = vrmr_search_zonedata(zones, line))) {
            if (zone_ptr->type != VRMR_TYPE_HOST &&
                    zone_ptr->type != VRMR_TYPE_GROUP) {
                if (zone_ptr->type == VRMR_TYPE_NETWORK) {
                    vrmr_warning("Warning",
                            "you can only add an ipaddress, host or group to "
                            "the blocklist. '%s' is a network.",
                            zone_ptr->name);
                } else if (zone_ptr->type == VRMR_TYPE_ZONE) {
                    vrmr_warning("Warning",
                            "you can only add an ipaddress, host or group to "
                            "the blocklist. '%s' is a zone.",
                            zone_ptr->name);
                } else {
                    vrmr_warning("Warning",
                            "you can only add an ipaddress, host or group to "
                            "the blocklist. '%s' is not understood.",
                            zone_ptr->name);
                }
            } else {
                if (!zone_ptr->active) {
                    if (!load_ips) {
                        /* add the string */
                        if (blocklist_add_string_to_list(blocklist, line) < 0) {
                            vrmr_error(-1, "Internal Error",
                                    "adding string to blocklist failed");
                            return (-1);
                        }
                    } else {
                        vrmr_warning("Warning",
                                "host/group '%s' is not active, so not adding "
                                "to blocklist.",
                                zone_ptr->name);
                    }
                } else {
                    if (no_refcnt == FALSE) {
                        /* set refcnt */
                        if (zone_ptr->refcnt_blocklist > 0) {
                            vrmr_warning("Warning",
                                    "adding '%s' to the blocklist more than "
                                    "once.",
                                    zone_ptr->name);
                        }
                        zone_ptr->refcnt_blocklist++;
                    }

                    if (referenced != NULL) {
                        char *name = strdup(zone_ptr->name);

                        if (name == NULL ||
                                vrmr_list_append(referenced, name) == NULL) {
                            free(name);
                            vrmr_error(-1, "Internal Error",
                                    "tracking blocklist reference failed");
                            return (-1);
                        }
                    }

                    if (zone_ptr->type == VRMR_TYPE_HOST) {
                        if (!load_ips) {
                            /* add the string */
                            if (blocklist_add_string_to_list(blocklist, line) <
                                    0) {
                                vrmr_error(-1, "Internal Error",
                                        "adding string to blocklist failed");
                                return (-1);
                            }
                        } else {
                            /* add the host addresses */
                            if (blocklist_add_host_ips(blocklist, zone_ptr) <
                                    0) {
                                return (-1);
                            }
                        }
                    }

                    if (zone_ptr->type == VRMR_TYPE_GROUP) {
                        if (!load_ips) {
                            /* add the string */
                            if (blocklist_add_string_to_list(blocklist, line) <
                                    0) {
                                vrmr_error(-1, "Internal Error",
                                        "adding string to blocklist failed");
                                return (-1);
                            }
                        } else {
                            for (d_node = zone_ptr->GroupList.top; d_node;
                                    d_node = d_node->next) {
                                if (!(member_ptr = d_node->data)) {
                                    vrmr_error(-1, "Internal Error",
                                            "NULL pointer");
                                    return (-1);
                                }

                                if (!member_ptr->active) {
                                    vrmr_warning("Warning",
                                            "groupmember '%s' from group '%s' "
                                            "is not active, so not adding to "
                                            "blocklist.",
                                            member_ptr->name, zone_ptr->name);
                                } else {
                                    /* add the group member addresses */
                                    if (blocklist_add_host_ips(
                                                blocklist, member_ptr) < 0) {
                                        return (-1);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            if (!load_ips) {
                /* add the string */
                if (blocklist_add_string_to_list(blocklist, line) < 0) {
                    vrmr_error(-1, "Internal Error",
                            "adding string to blocklist failed");
                    return (-1);
                }
            } else {
                vrmr_warning("Warning",
                        "'%s' is neither a (valid) ipaddress, host or group. "
                        "Not adding to blocklist.",
                        line);
            }
        }
    } else {
        if (!load_ips) {
            /* add the string */
            if (blocklist_add_string_to_list(blocklist, line) < 0) {
                vrmr_error(-1, "Internal Error",
                        "adding string to blocklist failed");
                return (-1);
            }
        } else {
            /* valid ip, so add to the block list */
            if (blocklist_add_ip_to_list(blocklist, line) < 0) {
                vrmr_error(-1, "Internal Error",
                        "adding ipaddress to blocklist failed");
                return (-1);
            }
        }
    }

    return (0);
}

int vrmr_blocklist_add_one(struct vrmr_zones *zones,
        struct vrmr_blocklist *blocklist, char load_ips, char no_refcnt,
        const char *line)
{
    return blocklist_add_one_refs(
            zones, blocklist, load_ips, no_refcnt, line, NULL);
}

int vrmr_blocklist_rem_one(struct vrmr_zones *zones,
        struct vrmr_blocklist *blocklist, char *itemname)
{
    char *listitemname = NULL;
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_zone *zone_ptr = NULL;

    assert(zones && blocklist && itemname);

    for (d_node = blocklist->list.top; d_node; d_node = d_node->next) {
        if (!(listitemname = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (strcmp(listitemname, itemname) == 0) {
            /* only a valid address is not a zone name */
            if (!blocklist_is_address(itemname)) {
                /* search for the name in the zones list */
                if ((zone_ptr = vrmr_search_zonedata(zones, itemname))) {
                    /* decrease refcnt */
                    if (zone_ptr->refcnt_blocklist > 0)
                        zone_ptr->refcnt_blocklist--;
                    else {
                        vrmr_error(-1, "Internal Error",
                                "blocklist refcnt of '%s' already 0!",
                                zone_ptr->name);
                    }
                }
            }

            /* this one needs to be removed */
            if (vrmr_list_remove_node(&blocklist->list, d_node) < 0) {
                vrmr_error(
                        -1, "Internal Error", "removing item from list failed");
                return (-1);
            }

            listitemname = NULL;
            return (0);
        }
    }

    /* if we get here something went wrong */
    vrmr_error(-1, "Internal Error",
            "removing item '%s' from list failed: item not found", itemname);
    return (-1);
}

int vrmr_blocklist_init_list_refs(struct vrmr_ctx *vctx,
        struct vrmr_config *cfg ATTR_UNUSED, struct vrmr_zones *zones,
        struct vrmr_blocklist *blocklist, char load_ips, char no_refcnt,
        struct vrmr_list *referenced)
{
    char line[128] = "";
    size_t len = 0;
    char value[128] = "";
    char rule_name[32] = "";
    int type = 0;
    int consumed = 0;
    char blocklist_found = FALSE;

    assert(zones && blocklist);

    /* init */
    memset(blocklist, 0, sizeof(struct vrmr_blocklist));

    /* setup the blocklist */
    vrmr_list_setup(&blocklist->list, free);

    /* see if the blocklist already exists in the backend */
    while (vctx->rf->list(vctx->rule_backend, rule_name, &type,
                   VRMR_BT_RULES) != NULL) {
        vrmr_debug(MEDIUM, "loading rules: '%s', type: %d", rule_name, type);

        if (strcmp(rule_name, "blocklist") == 0)
            blocklist_found = TRUE;
    }

    if (blocklist_found == FALSE) {
        if (vctx->rf->add(vctx->rule_backend, "blocklist", VRMR_TYPE_RULE) <
                0) {
            vrmr_error(-1, "Internal Error", "rf->add() failed");
            blocklist->load_failed = TRUE;
            (void)vrmr_list_cleanup(&blocklist->list);
            return (-1);
        }
    }

    int r = 0;
    while ((r = vctx->rf->ask(vctx->rule_backend, "blocklist", "RULE", line,
                       sizeof(line), VRMR_TYPE_RULE, 1)) == 1) {
        len = strlen(line);
        if (len == 0 || line[0] == '#')
            continue;

        /* cut of the newline */
        if (line[len - 1] == '\n')
            line[len - 1] = '\0';

        if (strncmp(line, "block ", 6) != 0) {
            vrmr_warning("Warning",
                    "ignoring malformed blocklist rule '%s'.", line);
            continue;
        }

        value[0] = '\0';
        consumed = 0;
        if (sscanf(line, "block %120s%n", value, &consumed) != 1) {
            vrmr_warning("Warning",
                    "ignoring malformed blocklist rule '%s'.", line);
            continue;
        }

        const char *rest = line + consumed;
        while (*rest == ' ' || *rest == '\t')
            rest++;
        if (*rest != '\0') {
            vrmr_warning("Warning",
                    "ignoring blocklist rule with extra tokens '%s'.", line);
            continue;
        }

        if (blocklist_is_ambiguous_ipv4(value)) {
            vrmr_warning("Warning",
                    "ignoring blocklist rule with a non-canonical IPv4 "
                    "address '%s'.",
                    line);
            continue;
        }

        /* add it to the list */
        if (blocklist_add_one_refs(
                    zones, blocklist, load_ips, no_refcnt, value, referenced) <
                0) {
            vrmr_error(-1, "Error", "adding to the blocklist failed");
            blocklist->load_failed = TRUE;
            (void)vrmr_list_cleanup(&blocklist->list);
            return (-1);
        }
    }

    /* a failure part way through the file is not the end of it: the rules we
     * never read would simply stop being blocked */
    if (r < 0) {
        vrmr_error(-1, "Error", "reading the blocklist failed");
        blocklist->load_failed = TRUE;
        (void)vrmr_list_cleanup(&blocklist->list);
        return (-1);
    }

    return (0);
}

int vrmr_blocklist_init_list(struct vrmr_ctx *vctx,
        struct vrmr_config *cfg, struct vrmr_zones *zones,
        struct vrmr_blocklist *blocklist, char load_ips, char no_refcnt)
{
    return vrmr_blocklist_init_list_refs(
            vctx, cfg, zones, blocklist, load_ips, no_refcnt, NULL);
}

int vrmr_blocklist_save_list(struct vrmr_ctx *vctx,
        struct vrmr_config *cfg ATTR_UNUSED, struct vrmr_blocklist *blocklist)
{
    char *line = NULL;
    int overwrite = 0;
    struct vrmr_list_node *d_node = NULL;
    char rule_str[128] = "";
    size_t len = 0;

    assert(blocklist);

    if (blocklist->load_failed) {
        vrmr_error(-1, "Error",
                "refusing to overwrite a partially loaded blocklist");
        return (-1);
    }

    /* empty list, so clear all */
    if (blocklist->list.len == 0) {
        if (vctx->rf->tell(vctx->rule_backend, "blocklist", "RULE", "", 1,
                    VRMR_TYPE_RULE) < 0) {
            vrmr_error(-1, "Internal Error", "rf->tell() failed");
            return (-1);
        }
    } else {
        overwrite = 1;

        /* loop trough the list */
        for (d_node = blocklist->list.top; d_node; d_node = d_node->next) {
            if (!(line = d_node->data)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                return (-1);
            }

            len = strlen(line);
            if (len > 0 && line[len - 1] == '\n')
                line[len - 1] = '\0';

            snprintf(rule_str, sizeof(rule_str), "block %s", line);

            /* write to the backend */
            if (vctx->rf->tell(vctx->rule_backend, "blocklist", "RULE",
                        rule_str, overwrite, VRMR_TYPE_RULE) < 0) {
                vrmr_error(-1, "Internal Error", "rf->tell() failed");
                return (-1);
            }

            overwrite = 0;
        }
    }

    return (0);
}
