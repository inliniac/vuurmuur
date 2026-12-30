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

/***************************************************************************
 * Load, parse, analyze and save the rules.                                *
 ***************************************************************************/
#include "config.h"
#include "vuurmuur.h"
#include "vrmr_exec_priv.h"
#include <ctype.h>

/* Longest user log prefix accepted from rules.conf; the warning below
 * documents the same limit and must stay in step with it. */
#define VRMR_RULES_LOGPREFIX_MAXLEN 14

/* Only the literal pseudo-zone names refer to the firewall itself. Any other
 * name, such as firewall2.home.lan, is an ordinary object. */
static int is_firewall_pseudo_zone(const char *name)
{
    return strcasecmp(name, "firewall") == 0 ||
           strcasecmp(name, "firewall(any)") == 0;
}

/*  vrmr_validate_chainname

    A custom chain name is written verbatim into --new <name> and -j <name>.
    Keep it within iptables' 28-character chain-name limit, restrict it to the
    safe name characters, and refuse builtin verdicts, iptables builtin chains
    and Vuurmuur's own internal chains: those would collide with an already
    defined chain or change the rule's target.

    Returncodes:
         0: valid
        -1: invalid
*/
int vrmr_validate_chainname(const char *name)
{
    static const char *const reserved[] = {"ACCEPT", "DROP", "REJECT",
            "RETURN", "LOG", "NFLOG", "NFQUEUE", "QUEUE", "MASQUERADE", "SNAT",
            "DNAT", "REDIRECT", "MARK", "CONNMARK", "CT", "TPROXY", "INPUT",
            "FORWARD", "OUTPUT", "PREROUTING", "POSTROUTING", "ANTISPOOF",
            "BLOCKLIST", "BLOCK", "NEWACCEPT", "NEWQUEUE", "ESTRELNFQUEUE",
            "NEWNFQUEUE", "ESTRELNFLOG", "NEWNFLOG", "SYNLIMIT", "UDPLIMIT",
            "TCPRESET", "SHAPEIN", "SHAPEOUT", "SHAPEFW", NULL};
    size_t i = 0;

    if (name == NULL || name[0] == '\0')
        return (-1);

    if (strlen(name) > 28)
        return (-1);

    for (i = 0; name[i] != '\0'; i++) {
        unsigned char c = (unsigned char)name[i];

        if (!isalnum(c) && c != '_' && c != '-')
            return (-1);
    }

    if (strncasecmp(name, "PRE-VRMR-", 9) == 0)
        return (-1);

    for (i = 0; reserved[i] != NULL; i++) {
        if (strcasecmp(name, reserved[i]) == 0)
            return (-1);
    }

    return (0);
}

/* - determine_action -
 * In this function we translate the 'accept' or 'drop' from the 'rules.conf'
 * file to the values that iptables understands, like 'ACCEPT, DROP, REJECT'.
 *
 * The function is called with the action from the rulesfile 'query' and returns
 * the iptables action trough 'action'.
 *
 * Returncodes:
 *      0: ok, found
 *     -1: invalid query
 */
static int determine_action(struct vrmr_config *cfg, char *query, char *action,
        size_t size, struct vrmr_rule_options *option, int broadcast)
{
    assert(query && action && option && cfg);

    int action_type = vrmr_rules_actiontoi(query);
    if (action_type <= VRMR_AT_ERROR || action_type >= VRMR_AT_TOO_BIG) {
        vrmr_error(-1, "Error", "unknown action '%s'", query);
        return (-1);
    }

    if (action_type == VRMR_AT_ACCEPT) {
        (void)strlcpy(action, "NEWACCEPT", size);
        if (broadcast)
            (void)strlcpy(action, "ACCEPT", size);
    } else if (action_type == VRMR_AT_DROP) {
        (void)strlcpy(action, "DROP", size);
    } else if (action_type == VRMR_AT_REJECT) {
        (void)strlcpy(action, "REJECT", size);
        if (option->reject_option == 1) {
            vrmr_debug(MEDIUM,
                    "reject option: "
                    "'%s'.",
                    option->reject_type);

            if (strcmp(option->reject_type, "tcp-reset") == 0) {
                (void)strlcpy(action, "TCPRESET", size);
            } else {
                snprintf(action, size,
                        "REJECT --reject-with "
                        "%s",
                        option->reject_type);
            }
        }
    } else if (action_type == VRMR_AT_CHAIN) {
        (void)strlcpy(action, option->chain, size);
    } else if (action_type == VRMR_AT_REDIRECT) {
        (void)strlcpy(action, "REDIRECT", size);
        if (option->redirectport > 0) {
            vrmr_debug(MEDIUM,
                    "redirect "
                    "option: '%d'.",
                    option->redirectport);

            snprintf(action, size,
                    "REDIRECT --to-ports "
                    "%d",
                    option->redirectport);
        } else {
            vrmr_error(-1, "Error",
                    "target REDIRECT "
                    "requires option 'redirectport'.");
            return (-1);
        }
    } else if (action_type == VRMR_AT_LOG) {
        (void)snprintf(action, size, "NFLOG --nflog-group %u", cfg->nfgrp);

        /* when action is LOG, the log option must not be set */
        option->rule_log = FALSE;

        vrmr_debug(MEDIUM, "set option->rule_log "
                           "to FALSE because action is (NF)LOG.");
    } else if (action_type == VRMR_AT_NFLOG) {
        (void)strlcpy(action, "NEWNFLOG", size);
    } else if (action_type == VRMR_AT_MASQ) {
        (void)strlcpy(action, "MASQUERADE", size);
    } else if (action_type == VRMR_AT_SNAT) {
        (void)strlcpy(action, "SNAT", size);
    } else if (action_type == VRMR_AT_PORTFW || action_type == VRMR_AT_DNAT ||
               action_type == VRMR_AT_BOUNCE) {
        (void)strlcpy(action, "DNAT", size);
    } else if (action_type == VRMR_AT_NFQUEUE) {
        (void)strlcpy(action, "NEWNFQUEUE", size);
        if (broadcast)
            (void)strlcpy(action, "NFQUEUE", size);
    } else {
        vrmr_error(-1, "Error", "unknown action '%s'", query);
        return (-1);
    }

    return (0);
}

/*  service_supports_port_rewrite

    True when every portrange of the service carries ports the iptables port
    matches can express (TCP, UDP, DCCP, SCTP, UDP-Lite).
*/
static int service_supports_port_rewrite(const struct vrmr_service *service)
{
    struct vrmr_list_node *node = NULL;

    if (service == NULL || service->PortrangeList.top == NULL)
        return (0);

    for (node = service->PortrangeList.top; node != NULL; node = node->next) {
        const struct vrmr_portdata *portrange = node->data;

        if (portrange == NULL ||
                !vrmr_protocol_has_ports(portrange->protocol))
            return (0);
    }
    return (1);
}

/*  service_supports_redirect

    REDIRECT --to-ports rewrites TCP, UDP, DCCP or SCTP ports; ICMP type/code
    and the other portless protocols cannot be redirected this way.
*/
static int service_supports_redirect(const struct vrmr_service *service)
{
    struct vrmr_list_node *node = NULL;

    if (service == NULL || service->PortrangeList.top == NULL)
        return (0);

    for (node = service->PortrangeList.top; node != NULL; node = node->next) {
        const struct vrmr_portdata *portrange = node->data;

        if (portrange == NULL ||
                !vrmr_protocol_supports_redirect(portrange->protocol))
            return (0);
    }
    return (1);
}

static const char *port_option_name(const struct vrmr_rule_options *opt)
{
    if (opt->listenport == 1 && opt->remoteport == 1)
        return "listenport/remoteport";
    if (opt->listenport == 1)
        return "listenport";
    return "remoteport";
}

/* Only a true trailing "(broadcast)" suffix selects the broadcast target. */
static int is_broadcast_target(const char *target)
{
    size_t len = strlen(target);

    return (len > 11 && strcmp(target + len - 11, "(broadcast)") == 0);
}

/*  rules_analyse_rule

    Function for gathering the info for creation of the rule
    and for sanity checking the rule.

    Returncodes:
         0: ok
        -1: error
 */
int vrmr_rules_analyze_rule(struct vrmr_rule *rule_ptr,
        struct vrmr_rule_cache *create, struct vrmr_services *services,
        struct vrmr_zones *zones, struct vrmr_interfaces *interfaces,
        struct vrmr_config *cnf)
{
    int result = 0;
    char network[VRMR_MAX_NET_ZONE] = "";

    assert(rule_ptr && create && services && zones && interfaces);

    /* first the protect rule */
    if (rule_ptr->action == VRMR_AT_PROTECT) {
        vrmr_debug(LOW, "action: %s, who: %s, danger: %s, source: %s",
                vrmr_rules_itoaction(rule_ptr->action), rule_ptr->who,
                rule_ptr->danger, rule_ptr->source);

        /* get who */
        if (strcmp(rule_ptr->who, "") != 0) {
            if (rule_ptr->type == VRMR_PROT_IPTABLES) {
                create->who_int = NULL;

                if (!(create->who = vrmr_search_zonedata(
                              zones, rule_ptr->who))) {
                    vrmr_error(
                            -1, "Error", "zone '%s' not found", rule_ptr->who);
                    return (-1);
                }
            } else if (rule_ptr->type == VRMR_PROT_PROC_INT) {
                create->who = NULL;
                create->who_int = NULL;

                if (!(create->who_int = vrmr_search_interface(
                              interfaces, rule_ptr->who))) {
                    vrmr_error(-1, "Error", "interface '%s' not found",
                            rule_ptr->who);
                    return (-1);
                }
            } else {
                create->who = NULL;
                vrmr_error(-1, "Error",
                        "don't know what to do with '%s' for rule type '%d'",
                        rule_ptr->who, rule_ptr->type);
                return (-1);
            }
        }

        vrmr_debug(HIGH, "calling vrmr_get_danger_info() for danger...");

        result = vrmr_get_danger_info(
                rule_ptr->danger, rule_ptr->source, &create->danger);
        if (result == 0) {
            vrmr_debug(HIGH, "vrmr_get_danger_info successfull.");
        } else {
            vrmr_error(-1, "Error", "getting danger '%s' failed",
                    rule_ptr->danger);
            return (-1);
        }

        /* set the action */
        strlcpy(create->action, "protect", sizeof(create->action));
    }
    /* network accept rule */
    else if (rule_ptr->type == VRMR_PROT_IPTABLES &&
             (rule_ptr->action == VRMR_AT_ACCEPT)) {
        create->danger.solution = VRMR_PROT_IPTABLES;

        /* get who */
        if (strcmp(rule_ptr->who, "") != 0) {
            if (rule_ptr->type == VRMR_PROT_IPTABLES) {
                create->who_int = NULL;

                if (!(create->who = vrmr_search_zonedata(
                              zones, rule_ptr->who))) {
                    vrmr_error(
                            -1, "Error", "zone '%s' not found", rule_ptr->who);
                    return (-1);
                }
            }
        }

        if (strcasecmp(rule_ptr->service, "dhcp-client") == 0 ||
                strcasecmp(rule_ptr->service, "dhcp-server") == 0) {
            /* not much here */
            vrmr_debug(MEDIUM, "network rule service '%s'", rule_ptr->service);
        } else {
            vrmr_error(-1, "Error", "unknown service '%s' in network rule",
                    rule_ptr->service);
            return (-1);
        }
    }
    /* separator */
    else if (rule_ptr->action == VRMR_AT_SEPARATOR) {
        /* not much here */
        vrmr_debug(MEDIUM, "rule is a separator");
    }
    /* normal rule */
    else {
        /* this is the rule */
        vrmr_debug(LOW, "action: %s, service: %s, from: %s, to: %s",
                vrmr_rules_itoaction(rule_ptr->action), rule_ptr->service,
                rule_ptr->from, rule_ptr->to);

        /*
            GATHERING INFO FOR CREATING THE RULE
        */
        create->active = rule_ptr->active;

        create->from = NULL;
        create->to = NULL;

        /*
            get 'from' if not firewall
        */
        if (is_firewall_pseudo_zone(rule_ptr->from)) {
            /* we get the data later */
            create->from_firewall = TRUE;

            if (strcasecmp(rule_ptr->from, "firewall(any)") == 0)
                create->from_firewall_any = TRUE;
        } else if (strcasecmp(rule_ptr->from, "any") == 0) {
            /* we get the data later */
            create->from_any = TRUE;
        } else {
            /* get the pointer to the zonedata in the ZonedataList */
            if (!(create->from = vrmr_search_zonedata(zones, rule_ptr->from))) {
                vrmr_error(-1, "Error", "'from' zone '%s' not found",
                        rule_ptr->from);
                return (-1);
            }
        }

        /* normal network */
        if (is_firewall_pseudo_zone(rule_ptr->to)) {
            /* first check if we don't have two firewalls */
            if (create->from_firewall == TRUE) {
                vrmr_error(-1, "Error",
                        "'from' and 'to' are both set to firewall (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            /* if 'from' is 'any' we cannot get the interfaces for it */
            if (create->from_any == FALSE &&
                    create->from->type != VRMR_TYPE_ZONE) {
                /* assemble the network name */
                snprintf(network, sizeof(network), "%s.%s",
                        create->from->network_name, create->from->zone_name);

                if (!(create->to = vrmr_search_zonedata(zones, network))) {
                    vrmr_error(
                            -1, "Error", "'to' zone '%s' not found", network);
                    return (-1);
                }
            }

            create->to_firewall = TRUE;

            if (strcasecmp(rule_ptr->to, "firewall(any)") == 0)
                create->to_firewall_any = TRUE;
        } else if (strcasecmp(rule_ptr->to, "any") == 0) {
            /* we get the data later */
            create->to_any = TRUE;
        } else if (is_broadcast_target(rule_ptr->to)) {
            char network_name[VRMR_MAX_HOST_NET_ZONE];
            size_t name_len = strlen(rule_ptr->to) - 11;

            /* get the pointer to the zonedata in the ZonedataList */
            if (name_len >= sizeof(network_name)) {
                vrmr_error(-1, "Error", "'to' zone '%s' is too long",
                        rule_ptr->to);
                return (-1);
            }
            memcpy(network_name, rule_ptr->to, name_len);
            network_name[name_len] = '\0';

            if (!(create->to = vrmr_search_zonedata(zones, network_name))) {
                vrmr_error(
                        -1, "Error", "'to' zone '%s' not found", rule_ptr->to);
                return (-1);
            }

            /* the broadcast address is only defined per network */
            if (create->to->type != VRMR_TYPE_NETWORK) {
                vrmr_error(-1, "Error",
                        "broadcast target '%s' is not a network",
                        rule_ptr->to);
                return (-1);
            }

            create->to_broadcast = TRUE;
        } else {
            /* get the pointer to the zonedata in the ZonedataList */
            if (!(create->to = vrmr_search_zonedata(zones, rule_ptr->to))) {
                vrmr_error(
                        -1, "Error", "'to' zone '%s' not found", rule_ptr->to);
                return (-1);
            }
        }

        /* now get the data for the from-firewall */
        if (create->from_firewall == TRUE) {
            /* first check if we don't have two firewalls */
            if (create->to_firewall == TRUE) {
                vrmr_error(-1, "Error",
                        "'from' and 'to' are both set to firewall (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            /* if to is any we cannot get the interfaces from it */
            if (create->to_any == FALSE && create->to->type != VRMR_TYPE_ZONE) {
                /* get the pointer to the zonedata in the ZonedataList */
                snprintf(network, sizeof(network), "%s.%s",
                        create->to->network_name, create->to->zone_name);

                if (!(create->from = vrmr_search_zonedata(zones, network))) {
                    vrmr_error(
                            -1, "Error", "'from' zone '%s' not found", network);
                    return (-1);
                }
            }
        }

        /* get the pointer to the services in the ServicesList */
        if (strcasecmp(rule_ptr->service, "any") == 0 ||
                strcasecmp(rule_ptr->service, "all") == 0) {
            create->service_any = TRUE;
        } else {
            if (!(create->service = vrmr_search_service(
                          services, rule_ptr->service))) {
                vrmr_error(-1, "Error", "service '%s' not found",
                        rule_ptr->service);
                return (-1);
            }
        }

        /* get the rule options */
        if (rule_ptr->opt != NULL) {
            create->option = *rule_ptr->opt;

            if (create->option.in_int[0] != '\0' &&
                    vrmr_search_interface(
                            interfaces, create->option.in_int) == NULL) {
                vrmr_error(-1, "Error", "in_int interface '%s' not found",
                        create->option.in_int);
                return (-1);
            }
            if (create->option.out_int[0] != '\0' &&
                    vrmr_search_interface(
                            interfaces, create->option.out_int) == NULL) {
                vrmr_error(-1, "Error", "out_int interface '%s' not found",
                        create->option.out_int);
                return (-1);
            }
            if (create->option.via_int[0] != '\0' &&
                    vrmr_search_interface(
                            interfaces, create->option.via_int) == NULL) {
                vrmr_error(-1, "Error", "via_int interface '%s' not found",
                        create->option.via_int);
                return (-1);
            }
        }

        /* determine which action to take (ACCEPT, DROP, REJECT etc.). */
        if (determine_action(cnf, vrmr_rules_itoaction(rule_ptr->action),
                    create->action, sizeof(create->action), &create->option,
                    create->to_broadcast) == 0) {
            vrmr_debug(HIGH, "determine_action succes, create->action = %s",
                    create->action);
        } else {
            vrmr_error(-1, "Error", "could not determine action");
            return (-1);
        }

        /* determine which ruletype to use. */
        vrmr_debug(HIGH, "calling vrmr_rules_determine_ruletype()...");

        create->ruletype = vrmr_rules_determine_ruletype(rule_ptr);
        if (create->ruletype == VRMR_RT_ERROR) {
            vrmr_error(-1, "Error", "could not determine ruletype");
            return (-1);
        }

        /* listenport and remoteport map positionally onto the service port
         * ranges; a list of another length would reuse an entry for a
         * different service port or leave one unmapped. */
        if ((create->ruletype == VRMR_RT_PORTFW ||
                    create->ruletype == VRMR_RT_DNAT ||
                    create->ruletype == VRMR_RT_BOUNCE) &&
                create->service_any == FALSE && create->service != NULL) {
            if (create->option.listenport == TRUE &&
                    create->option.ListenportList.len !=
                            create->service->PortrangeList.len) {
                vrmr_error(-1, "Error",
                        "service '%s' has %u port ranges, but 'listenport' has "
                        "%u entries.",
                        create->service->name,
                        create->service->PortrangeList.len,
                        create->option.ListenportList.len);
                return (-1);
            }
            if (create->option.remoteport == TRUE &&
                    create->option.RemoteportList.len !=
                            create->service->PortrangeList.len) {
                vrmr_error(-1, "Error",
                        "service '%s' has %u port ranges, but 'remoteport' has "
                        "%u entries.",
                        create->service->name,
                        create->service->PortrangeList.len,
                        create->option.RemoteportList.len);
                return (-1);
            }
        }

        if (rule_ptr->action == VRMR_AT_CHAIN) {
            if (rule_ptr->opt == NULL || rule_ptr->opt->chain[0] == '\0') {
                vrmr_error(-1, "Error",
                        "the CHAIN target needs option 'chain' to be set");
                return (-1);
            }
            if (vrmr_validate_chainname(rule_ptr->opt->chain) < 0) {
                vrmr_error(-1, "Error", "invalid chain name '%s'",
                        rule_ptr->opt->chain);
                return (-1);
            }
        }

        /* make sure we only porfw to a host */
        if (create->ruletype == VRMR_RT_PORTFW) {
            if (create->from_firewall == TRUE) {
                vrmr_error(-1, "Error",
                        "portforwarding is not allowed from the firewall (%s "
                        "service %s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            if (create->to == NULL || create->to->type != VRMR_TYPE_HOST) {
                vrmr_error(-1, "Error",
                        "portforwarding is only allowed to a host (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
        }

        /* make sure we dont redirect from the firewall */
        if (create->ruletype == VRMR_RT_REDIRECT) {
            if (create->from_firewall == TRUE) {
                vrmr_error(-1, "Error",
                        "redirecting is not allowed from the firewall (%s "
                        "service %s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            if (!service_supports_redirect(create->service)) {
                vrmr_error(-1, "Error",
                        "redirect requires a TCP or UDP service (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
        }

        /* don't snat to 'Any' */
        if (create->ruletype == VRMR_RT_SNAT) {
            if (create->to_any == TRUE) {
                vrmr_error(-1, "Error",
                        "snat is not possible to 'Any' (%s service %s from %s "
                        "to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
        }

        /* don't masq to 'Any' */
        if (create->ruletype == VRMR_RT_MASQ) {
            if (create->to_any == TRUE) {
                vrmr_error(-1, "Error",
                        "masq is not possible to 'Any' (%s service %s from %s "
                        "to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
        }

        /* make sure we only dnat to a host */
        if (create->ruletype == VRMR_RT_DNAT) {
            if (create->from_firewall == TRUE) {
                vrmr_error(-1, "Error",
                        "dnat is not "
                        "allowed from the firewall (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            if (create->to == NULL || create->to->type != VRMR_TYPE_HOST) {
                vrmr_error(-1, "Error",
                        "dnat "
                        "is only allowed to a host (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
        }

        /* make sure we only bounce to a host */
        if (create->ruletype == VRMR_RT_BOUNCE) {
            if (rule_ptr->opt == NULL || rule_ptr->opt->via_int[0] == '\0') {
                vrmr_error(-1, "Error",
                        "bounce "
                        "requires the 'via' option to be set "
                        "(%s service %s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            create->via_int =
                    vrmr_search_interface(interfaces, rule_ptr->opt->via_int);
            if (create->via_int == NULL) {
                vrmr_error(-1, "Error",
                        "bounce "
                        "'via' interface '%s' not found "
                        "(%s service %s from %s to %s).",
                        rule_ptr->opt->via_int,
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            if (create->via_int->ipv4.ipaddress[0] == '\0') {
                vrmr_error(-1, "Error",
                        "bounce "
                        "'via' interface '%s' does not have "
                        "an ipaddress set "
                        "(%s service %s from %s to %s).",
                        rule_ptr->opt->via_int,
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            if (create->from_firewall == TRUE) {
                vrmr_error(-1, "Error",
                        "bounce is not "
                        "allowed from the firewall (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }

            if (create->to == NULL || create->to->type != VRMR_TYPE_HOST) {
                vrmr_error(-1, "Error",
                        "bounce "
                        "is only allowed to a host (%s service "
                        "%s from %s to %s).",
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
        }

        /* listenport/remoteport rewrite ports, so they need a service with
         * TCP/UDP-style ports; service any has no protocol to match with */
        if (rule_ptr->opt != NULL &&
                (rule_ptr->opt->listenport == 1 ||
                        rule_ptr->opt->remoteport == 1) &&
                (create->ruletype == VRMR_RT_PORTFW ||
                        create->ruletype == VRMR_RT_DNAT ||
                        create->ruletype == VRMR_RT_BOUNCE)) {
            if (create->service_any == TRUE || create->service == NULL) {
                vrmr_error(-1, "Error",
                        "option '%s' requires a TCP or UDP service, not "
                        "service 'any' (%s service %s from %s to %s).",
                        port_option_name(rule_ptr->opt),
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
            if (!service_supports_port_rewrite(create->service)) {
                vrmr_error(-1, "Error",
                        "option '%s' requires a service with TCP or UDP "
                        "ports (%s service %s from %s to %s).",
                        port_option_name(rule_ptr->opt),
                        vrmr_rules_itoaction(rule_ptr->action),
                        rule_ptr->service, rule_ptr->from, rule_ptr->to);
                return (-1);
            }
        }
    } /* end else-protect */

    /* if were on bash mode, alloc mem for the description */
    if (cnf->bash_out == TRUE) {
        if (!(create->description = malloc(VRMR_MAX_BASH_DESC))) {
            vrmr_error(-1, "Error", "malloc failed: %s ", strerror(errno));
            return (-1);
        }
    } else {
        create->description = NULL;
    }

    if (rule_ptr->action == VRMR_AT_PROTECT) {
        /* description */
        if (cnf->bash_out && create->description != NULL) {
            snprintf(create->description, VRMR_MAX_BASH_DESC,
                    "rule: action: %s, who: %s, danger: %s, source: %s",
                    vrmr_rules_itoaction(rule_ptr->action), rule_ptr->who,
                    rule_ptr->danger, rule_ptr->source);
        }
    } else if (rule_ptr->type == VRMR_PROT_IPTABLES &&
               (rule_ptr->action == VRMR_AT_ACCEPT)) {
        /* description */
        if (cnf->bash_out && create->description != NULL) {
            snprintf(create->description, VRMR_MAX_BASH_DESC,
                    "rule: action: %s, service: %s",
                    vrmr_rules_itoaction(rule_ptr->action), rule_ptr->service);
        }
    }
    /* separator */
    else if (cnf->bash_out == TRUE && rule_ptr->action == VRMR_AT_SEPARATOR) {
        char *str = NULL;

        /* see if we have a comment as well */
        if (rule_ptr->opt != NULL && rule_ptr->opt->comment[0] != '\0') {
            str = rule_ptr->opt->comment;
        }

        snprintf(create->description, VRMR_MAX_BASH_DESC,
                "rule %u: separator%s %s", rule_ptr->number, str ? ":" : "",
                str ? str : "");
    }
    /* normal rule */
    else {
        /* description */
        if (cnf->bash_out == TRUE && create->description != NULL) {
            const char *action_ptr = vrmr_rules_itoaction(rule_ptr->action);
            if (action_ptr == NULL)
                return (-1);

            char *option_ptr = vrmr_rules_assemble_options_string(
                    rule_ptr->opt, action_ptr);
            /* can return NULL if no options */

            snprintf(create->description, VRMR_MAX_BASH_DESC,
                    "rule %u: %s service %s from %s to %s %s", rule_ptr->number,
                    action_ptr, rule_ptr->service, rule_ptr->from, rule_ptr->to,
                    option_ptr ? option_ptr : "");
            if (option_ptr != NULL)
                free(option_ptr);
        }
    }

    return (0);
}

/*  rules_init_list

    loads the rules from the backend

    Returncodes:
         0: ok
        -1: error
*/
int vrmr_rules_init_list(struct vrmr_ctx *vctx,
        struct vrmr_config *cfg ATTR_UNUSED, struct vrmr_rules *rules,
        struct vrmr_regex *reg)
{
    int retval = 0;
    int ask_result = 0;
    char line[VRMR_MAX_RULE_LENGTH] = "";
    struct vrmr_rule *rule_ptr = NULL;
    char protect_warning_shown = FALSE;
    char rule_name[32] = "";
    char rules_found = FALSE;
    int type = 0;
    unsigned int count = 1;

    assert(rules && reg);

    /* init */
    memset(rules, 0, sizeof(*rules));

    /*  setup the list: the cleanup function is set to NULL
        so it's the users responsibility to free memory. */
    vrmr_list_setup(&rules->list, NULL);
    /* helpers list */
    vrmr_list_setup(&rules->helpers, free);

    /* see if the rulesfile already exists in the backend */
    while (vctx->rf->list(vctx->rule_backend, rule_name, &type,
                   VRMR_BT_RULES) != NULL) {
        vrmr_debug(MEDIUM, "loading rules: '%s', type: %d", rule_name, type);

        if (strcmp(rule_name, "rules") == 0)
            rules_found = TRUE;
    }

    if (rules_found == FALSE) {
        if (vctx->rf->add(vctx->rule_backend, "rules", VRMR_TYPE_RULE) < 0) {
            vrmr_error(-1, "Internal Error", "rf->add() failed");
            (void)vrmr_rules_cleanup_list(rules);
            return (-1);
        }
    }

    while ((ask_result = vctx->rf->ask(vctx->rule_backend, "rules", "RULE",
                    line, sizeof(line), VRMR_TYPE_RULE, 1)) == 1) {
        /* check if the line is a comment */
        // TODO what? what? what?
        if ((strlen(line) <= 1) || (line[0] == '#')) {
            vrmr_debug(MEDIUM,
                    "skipping line because its a comment or its empty.");
        }
        /* no comment */
        else {
            /* alloc memory for the rule */
            if (!(rule_ptr = vrmr_rule_malloc())) {
                vrmr_error(-1, "Internal Error",
                        "vrmr_rule_malloc() failed: %s", strerror(errno));
                (void)vrmr_rules_cleanup_list(rules);
                return (-1);
            }

            /* parse the line. We don't really care if it fails, we just
             * ignore it. */
            if (vrmr_rules_parse_line(line, rule_ptr, reg) < 0) {
                vrmr_debug(NONE, "parsing rule failed: %s", line);
                free(rule_ptr);
                rule_ptr = NULL;
            } else {
                /* protect rules are no longer supported in the main rules
                 * list */
                if (rule_ptr->action == VRMR_AT_PROTECT) {
                    if (protect_warning_shown == FALSE) {
                        vrmr_warning("Warning",
                                "please note that the protect rules (e.g. "
                                "anti-spoof) have been changed. Please "
                                "recheck your networks and interfaces.");
                        protect_warning_shown = TRUE;
                    }

                    vrmr_rules_free_options(rule_ptr->opt);
                    free(rule_ptr);
                    rule_ptr = NULL;
                } else {
                    /* append to the rules list */
                    if (!(vrmr_list_append(&rules->list, rule_ptr))) {
                        vrmr_error(-1, "Internal Error",
                                "vrmr_list_append() failed");
                        vrmr_rules_free_options(rule_ptr->opt);
                        free(rule_ptr);
                        rule_ptr = NULL;
                        (void)vrmr_rules_cleanup_list(rules);
                        return (-1);
                    }

                    /* set the rule number */
                    rule_ptr->number = count;
                    count++;
                }
            }
        }

        vrmr_info("Info", "%u rules loaded.", count - 1);
    }

    /* a failure part way through the file is not the end of it: the rules we
     * never read would silently stop being enforced */
    if (ask_result < 0) {
        vrmr_error(-1, "Error", "reading the rules failed");
        (void)vrmr_rules_cleanup_list(rules);
        return (-1);
    }

    return (retval);
}

/*
    The token copy loops stop at sizeof(buffer) and then write their terminator
    at var_pos, which for an over-long token is one past the end. Clamp first so
    the token is truncated and rejected by the checks that already follow; every
    in-bounds token is unaffected.
*/
static void vrmr_term_token(char *buffer, size_t size, size_t *pos)
{
    if (*pos >= size) {
        *pos = size - 1;
    }

    buffer[*pos] = '\0';
}

/*
    A token starts one past the separator that ended the previous token. When
    the line ends there, there is no next token: return the end of the string
    so the token loop (which checks line_pos < line_len first) copies nothing
    instead of stepping over the NUL into stale bytes of a reused buffer.
*/
static size_t rule_next_token_start(
        const char *line, size_t line_len, size_t pos)
{
    if (pos >= line_len || line[pos] == '\0' || line[pos] == '\n')
        return (line_len);
    return (pos + 1);
}

/*  vrmr_rules_parse_line

    Returncodes:
        0: ok
        -1: error
*/
int vrmr_rules_parse_line(
        char *line, struct vrmr_rule *rule_ptr, struct vrmr_regex *reg)
{
    size_t line_pos = 0, // position in line
            var_pos = 0, // position in varible
            line_len = 0;
    char options[VRMR_MAX_OPTIONS_LENGTH] = "";
    char action_str[32] = "";

    assert(line && rule_ptr && reg);

    /* the line has to fit the buffer it came from before anything is copied */
    if (strlen(line) >= VRMR_MAX_RULE_LENGTH) {
        vrmr_error(-1, "Internal Error", "rule is too long");
        return (-1);
    }

    /* decode the line */
    if (vrmr_rules_decode_rule(line, VRMR_MAX_RULE_LENGTH) < 0) {
        vrmr_error(-1, "Internal Error", "decode rule failed");
        return (-1);
    }

    /* strip the newline, if there is one: an empty line has no last byte */
    if (line[0] != '\0' && line[strlen(line) - 1] == '\n') {
        line[strlen(line) - 1] = '\0';
    }
    line_len = strlen(line);

    memset(options, 0, sizeof(options));

    vrmr_debug(LOW, "rule: '%s'.", line);

    /* see if the rule is active */
    if (line[0] == ';') {
        vrmr_debug(LOW, "rule is in-active.");
        rule_ptr->active = FALSE;
        line_pos = 1;
    } else {
        vrmr_debug(LOW, "rule is active.");
        rule_ptr->active = TRUE;
    }

    /* get the action */
    for (var_pos = 0;
            line_pos < line_len && line_pos < sizeof(action_str) - 1 &&
            line[line_pos] != ' ' && line[line_pos] != '\0' &&
            line[line_pos] != '\n';
            line_pos++, var_pos++) {
        action_str[var_pos] = line[line_pos];
    }
    vrmr_term_token(action_str, sizeof(action_str), &var_pos);

    rule_ptr->action = vrmr_rules_actiontoi(action_str);
    if (rule_ptr->action <= VRMR_AT_ERROR ||
            rule_ptr->action >= VRMR_AT_TOO_BIG)
        return (-1);

    /*
        now we analyze the action
    */
    if (rule_ptr->action == VRMR_AT_PROTECT) {
        /*
            get the who, or 'against'
        */
        line_pos = rule_next_token_start(line, line_len, line_pos);
        for (var_pos = 0;
                line_pos < line_len && var_pos < sizeof(rule_ptr->who) &&
                line[line_pos] != ' ' && line[line_pos] != '\0' &&
                line[line_pos] != '\n';
                line_pos++, var_pos++) {
            rule_ptr->who[var_pos] = line[line_pos];
        }
        vrmr_term_token(rule_ptr->who, sizeof(rule_ptr->who), &var_pos);

        vrmr_debug(HIGH, "protect: who: '%s'", rule_ptr->who);

        /*
            now check what kind of rule we have
        */
        if (strcasecmp(rule_ptr->who, "against") == 0) {
            /*
                clear who, because we don't use it
            */
            strcpy(rule_ptr->who, "");

            vrmr_debug(HIGH, "rule is a VRMR_PROT_PROC_SYS");

            /*
                okay, now lets see what kind of danger we are talking about
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->danger) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->danger[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->danger, sizeof(rule_ptr->danger), &var_pos);

            vrmr_debug(HIGH, "protect: danger: '%s'", rule_ptr->danger);
            if (rule_ptr->danger[0] == '\0') {
                vrmr_error(
                        -1, "Error", "bad rule syntax, danger is missing: %s",
                        line);
                return (-1);
            }
        } else {
            vrmr_debug(HIGH,
                    "now we know who (%s), let get the danger (but first check "
                    "who).",
                    rule_ptr->who);

            /*
                validate the who-zone
            */
            if (vrmr_validate_zonename(rule_ptr->who, 1, NULL, NULL, NULL,
                        reg->zonename, VRMR_VERBOSE) != 0) {
                vrmr_error(
                        -1, "Error", "invalid zonename: '%s'", rule_ptr->who);
                return (-1);
            }

            /*
                get the keyword 'against'
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < strlen("against") &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->danger[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->danger, sizeof(rule_ptr->danger), &var_pos);

            vrmr_debug(
                    HIGH, "protect: keyword against: '%s'", rule_ptr->danger);

            /*
                if 'against' is missing, the rule is malformed, so we bail out
               screaming & kicking
            */
            if (strcasecmp(rule_ptr->danger, "against") != 0) {
                vrmr_error(-1, "Error",
                        "bad rule syntax, keyword 'against' is missing: %s",
                        line);
                return (-1);
            }

            /*
                okay, now lets see what kind of danger we are talking about
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->danger) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->danger[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->danger, sizeof(rule_ptr->danger), &var_pos);

            vrmr_debug(HIGH, "protect: danger: '%s'", rule_ptr->danger);
            if (rule_ptr->danger[0] == '\0') {
                vrmr_error(
                        -1, "Error", "bad rule syntax, danger is missing: %s",
                        line);
                return (-1);
            }

            /*
                now determine if the danger is 'spoofing'
            */
            if (strcasecmp(rule_ptr->danger, "spoofing") == 0) {
                /*
                    get the 'from'
                */
                line_pos = rule_next_token_start(line, line_len, line_pos);
                for (var_pos = 0;
                        line_pos < line_len && var_pos < strlen("from") &&
                        line[line_pos] != ' ' && line[line_pos] != '\0' &&
                        line[line_pos] != '\n';
                        line_pos++, var_pos++) {
                    rule_ptr->source[var_pos] = line[line_pos];
                }
                vrmr_term_token(rule_ptr->source, sizeof(rule_ptr->source), &var_pos);

                vrmr_debug(
                        HIGH, "protect: keyword from: '%s'", rule_ptr->source);

                /*
                    if 'from' is missing, the rule is malformed, so we bail out
                   screaming & kicking
                */
                if (strcasecmp(rule_ptr->source, "from") != 0) {
                    vrmr_error(-1, "Error",
                            "bad rule syntax, keyword 'from' is missing");
                    return (-1);
                }

                /*
                    get the source
                */
                line_pos = rule_next_token_start(line, line_len, line_pos);
                for (var_pos = 0;
                        line_pos < line_len &&
                        var_pos < sizeof(rule_ptr->source) &&
                        line[line_pos] != ' ' && line[line_pos] != '\0' &&
                        line[line_pos] != '\n';
                        line_pos++, var_pos++) {
                    rule_ptr->source[var_pos] = line[line_pos];
                }
                vrmr_term_token(rule_ptr->source, sizeof(rule_ptr->source), &var_pos);

                vrmr_debug(HIGH, "protect: source: '%s'", rule_ptr->source);
                if (rule_ptr->source[0] == '\0') {
                    vrmr_error(-1, "Error",
                            "bad rule syntax, source is missing: %s", line);
                    return (-1);
                }
            }

            /*
                if don't use rule_ptr->source, clear it (just to be sure).
            */
            else {
                strcpy(rule_ptr->source, "");
            }
        }
    } else {
        if (rule_ptr->action != VRMR_AT_SEPARATOR) {
            /*
                first check for the keyword 'service'
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->service) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->service[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->service, sizeof(rule_ptr->service), &var_pos);

            vrmr_debug(HIGH, "keyword service: '%s'.", rule_ptr->service);

            if (strcasecmp(rule_ptr->service, "service") != 0) {
                vrmr_error(-1, "Error",
                        "bad rule syntax, keyword 'service' is missing: %s",
                        line);
                return (-1);
            }

            /*
                get the service itself
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->service) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->service[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->service, sizeof(rule_ptr->service), &var_pos);

            vrmr_debug(HIGH, "service: '%s'.", rule_ptr->service);

            if (strcmp(rule_ptr->service, "from") == 0) {
                vrmr_error(-1, "Error",
                        "bad rule syntax, keyword 'service' found, but has no "
                        "value: %s",
                        line);
                return (-1);
            }

            /*
                validate the service name
            */
            if (vrmr_validate_servicename(
                        rule_ptr->service, reg->servicename) != 0) {
                vrmr_error(-1, "Error", "invalid servicename: '%s'",
                        rule_ptr->service);
                return (-1);
            }

            /*
                first check for the keyword 'from'
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->from) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->from[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->from, sizeof(rule_ptr->from), &var_pos);

            vrmr_debug(HIGH, "keyword from: '%s'.", rule_ptr->from);

            if (strcasecmp(rule_ptr->from, "from") != 0) {
                vrmr_error(-1, "Error",
                        "bad rule syntax, keyword 'from' is missing: %s", line);
                return (-1);
            }

            /*
                get the from itself
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->from) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->from[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->from, sizeof(rule_ptr->from), &var_pos);

            vrmr_debug(HIGH, "from: '%s'.", rule_ptr->from);

            /*
                see if the from is actually the to keyword
            */
            if (strcmp(rule_ptr->from, "to") == 0) {
                vrmr_error(-1, "Error",
                        "bad rule syntax, keyword 'from' found, but has no "
                        "value: %s",
                        line);
                return (-1);
            }

            if (!is_firewall_pseudo_zone(rule_ptr->from)) {
                /*
                    now validate the from-zone
                */
                if (vrmr_validate_zonename(rule_ptr->from, 1, NULL, NULL, NULL,
                            reg->zonename, VRMR_VERBOSE) != 0) {
                    vrmr_error(-1, "Error", "invalid from-zonename: '%s'",
                            rule_ptr->from);
                    return (-1);
                }
            }

            /*
                first check for the keyword 'to'
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->to) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->to[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->to, sizeof(rule_ptr->to), &var_pos);

            vrmr_debug(HIGH, "keyword to: '%s'.", rule_ptr->to);

            if (strcasecmp(rule_ptr->to, "to") != 0) {
                vrmr_error(-1, "Error",
                        "bad rule syntax, keyword 'to' is missing: %s", line);
                return (-1);
            }

            /*
                get to
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(rule_ptr->to) &&
                    line[line_pos] != ' ' && line[line_pos] != '\0' &&
                    line[line_pos] != '\n';
                    line_pos++, var_pos++) {
                rule_ptr->to[var_pos] = line[line_pos];
            }
            vrmr_term_token(rule_ptr->to, sizeof(rule_ptr->to), &var_pos);

            vrmr_debug(HIGH, "to: '%s'.", rule_ptr->to);

            /*
                see that to is not the keyword options
            */
            if (strcmp(rule_ptr->to, "options") == 0) {
                vrmr_error(-1, "Error",
                        "bad rule syntax, keyword 'to' found, but has no "
                        "value: %s",
                        line);
                return (-1);
            }

            if (!is_firewall_pseudo_zone(rule_ptr->to)) {
                /*
                    now validate the to-zone
                */
                if (vrmr_validate_zonename(rule_ptr->to, 1, NULL, NULL, NULL,
                            reg->zonename, VRMR_VERBOSE) != 0) {
                    vrmr_error(-1, "Error", "invalid zonename: '%s'",
                            rule_ptr->to);
                    return (-1);
                }
            }
        }

        /*
            first check for the keyword 'options'
        */
        line_pos = rule_next_token_start(line, line_len, line_pos);
        for (var_pos = 0;
                line_pos < line_len && var_pos < sizeof(options) &&
                line[line_pos] != ' ' && line[line_pos] != '\0' &&
                line[line_pos] != '\n';
                line_pos++, var_pos++) {
            options[var_pos] = line[line_pos];
        }
        vrmr_term_token(options, sizeof(options), &var_pos);

        vrmr_debug(MEDIUM, "keyword options: '%s'.", options);

        if (strcasecmp(options, "options") != 0 &&
                strncasecmp(options, "options", 7) == 0) {
            /* 'options=x,y' is one token, so it never reaches the branch below
             * and the rule installs with no options at all: one character off,
             * and a rate-limited logged drop becomes an unlimited drop */
            vrmr_warning("Warning",
                    "'%s' is not a keyword. Options are introduced by 'options ' "
                    "with a space; this rule gets none.", options);
        }

        /*
            if this keyword exists we have options
        */
        if (strcasecmp(options, "options") == 0) {
            /*
                get options: whitespace around the keyword and the values is
                fine, but not after a ',' - each item is matched against the
                keyword from its first character
            */
            line_pos = rule_next_token_start(line, line_len, line_pos);
            for (var_pos = 0;
                    line_pos < line_len && var_pos < sizeof(options) &&
                    line[line_pos] != '\0' && line[line_pos] != '\n' &&
                    line_pos < VRMR_MAX_RULE_LENGTH;
                    line_pos++, var_pos++) {
                options[var_pos] = line[line_pos];
            }
            vrmr_term_token(options, sizeof(options), &var_pos);

            vrmr_debug(MEDIUM, "options: '%s'.", options);

            /* alloc options struct */
            if (!(rule_ptr->opt = vrmr_rule_option_malloc())) {
                vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
                return (-1);
            }

            /*
                now split them up
            */
            if (vrmr_rules_read_options(options, rule_ptr->opt) < 0) {
                vrmr_error(-1, "Error",
                        "parsing rule options failed for: '%s'.", line);

                vrmr_rules_free_options(rule_ptr->opt);
                rule_ptr->opt = NULL;

                return (-1);
            }

            /* chain= is only meaningful on a CHAIN rule; ignore it elsewhere
             * instead of creating an unreferenced chain and dropping the
             * option silently on the next save. */
            if (rule_ptr->action != VRMR_AT_CHAIN &&
                    rule_ptr->opt->chain[0] != '\0') {
                vrmr_warning("Warning",
                        "option 'chain=%s' is only valid with the chain "
                        "action; ignoring it.",
                        rule_ptr->opt->chain);
                rule_ptr->opt->chain[0] = '\0';
            }
        }
        /* no options */
        else {
            vrmr_debug(HIGH, "rule has no options.");
            strcpy(options, "");
            rule_ptr->opt = NULL;
        }
    }

    return (0);
}

/*
 * Growable string for the canonical option and rule serialization. The
 * parser accepts up to VRMR_MAX_OPTIONS_LENGTH bytes, but canonical output
 * adds quotes and separators, so a fixed buffer of that size truncates valid
 * options. Growth is bounded only by the fields' own limits.
 */
struct opt_buf {
    char *data;
    size_t len;
    size_t cap;
};

static void opt_buf_free(struct opt_buf *buf)
{
    free(buf->data);
    buf->data = NULL;
    buf->len = 0;
    buf->cap = 0;
}

static int opt_buf_reserve(struct opt_buf *buf, size_t need)
{
    size_t cap = 0;
    char *data = NULL;

    if (buf->data != NULL && need <= buf->cap)
        return (0);

    cap = buf->cap != 0 ? buf->cap : 128;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            vrmr_error(-1, "Error", "buffer size overflow");
            return (-1);
        }
        cap *= 2;
    }

    data = realloc(buf->data, cap);
    if (data == NULL) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (-1);
    }

    buf->data = data;
    buf->cap = cap;
    return (0);
}

static int opt_buf_append(struct opt_buf *buf, const char *str)
{
    size_t len = strlen(str);

    if (buf->len == SIZE_MAX || len > SIZE_MAX - buf->len - 1)
        return (-1);

    if (opt_buf_reserve(buf, buf->len + len + 1) < 0)
        return (-1);
    if (buf->data == NULL)
        return (-1);

    memcpy(buf->data + buf->len, str, len + 1);
    buf->len += len;
    return (0);
}

static int opt_buf_appendf(struct opt_buf *buf, const char *fmt, ...)
        ATTR_FMT_PRINTF(2, 3);
static int opt_buf_appendf(struct opt_buf *buf, const char *fmt, ...)
{
    va_list ap, ap_copy;
    int len = 0;
    size_t ulen = 0;

    // coverity[uninit:FALSE] false positive: va_start initializes ap
    va_start(ap, fmt);
    va_copy(ap_copy, ap);
    len = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (len < 0) {
        va_end(ap_copy);
        return (-1);
    }

    ulen = (size_t)len;
    if (buf->len == SIZE_MAX || ulen > SIZE_MAX - buf->len - 1) {
        va_end(ap_copy);
        return (-1);
    }

    if (opt_buf_reserve(buf, buf->len + ulen + 1) < 0) {
        va_end(ap_copy);
        return (-1);
    }
    if (buf->data == NULL) {
        va_end(ap_copy);
        return (-1);
    }

    (void)vsnprintf(buf->data + buf->len, buf->cap - buf->len, fmt, ap_copy);
    va_end(ap_copy);
    buf->len += ulen;
    return (0);
}

static int assemble_options_string(struct vrmr_rule_options *opt,
        const char *action, char **out);

/*
    returns a pointer to the assembled line
*/
char *vrmr_rules_assemble_rule(struct vrmr_rule *rule_ptr)
{
    struct opt_buf buf = {0};
    char *line = NULL, *option_ptr = NULL;
    const char *action = NULL;

    assert(rule_ptr);

    action = vrmr_rules_itoaction(rule_ptr->action);

    /* assemble the line */
    if (rule_ptr->action == VRMR_AT_SEPARATOR) {
        if (opt_buf_append(&buf, "separator") < 0)
            goto fail;
    } else {
        if (rule_ptr->active == TRUE) {
            if (opt_buf_appendf(&buf, "%s service %s from %s to %s", action,
                        rule_ptr->service, rule_ptr->from, rule_ptr->to) < 0)
                goto fail;
        } else {
            if (opt_buf_appendf(&buf, ";%s service %s from %s to %s", action,
                        rule_ptr->service, rule_ptr->from, rule_ptr->to) < 0)
                goto fail;
        }
    }

    if (assemble_options_string(rule_ptr->opt, action, &option_ptr) < 0)
        goto fail;
    if (option_ptr != NULL) {
        if (opt_buf_append(&buf, " ") < 0 || opt_buf_append(&buf, option_ptr) < 0)
            goto fail;
        free(option_ptr);
        option_ptr = NULL;
    }

    if (opt_buf_append(&buf, "\n") < 0)
        goto fail;

    /* assembling done */
    line = buf.data;
    buf.data = NULL;
    opt_buf_free(&buf);
    return (line);

fail:
    free(option_ptr);
    opt_buf_free(&buf);
    return (NULL);
}

int vrmr_rules_save_list(struct vrmr_ctx *vctx, struct vrmr_rules *rules,
        struct vrmr_config *cnf)
{
    char *line = NULL, eline[1024] = "";
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    char overwrite = FALSE;

    assert(cnf && rules);

    /* empty list, so clear all */
    if (rules->list.len == 0) {
        if (vctx->rf->tell(vctx->rule_backend, "rules", "RULE", "", 1,
                    VRMR_TYPE_RULE) < 0) {
            vrmr_error(-1, "Internal Error", "rf->tell() failed");
            return (-1);
        }
    } else {
        overwrite = TRUE;

        /* loop trough the list */
        for (d_node = rules->list.top; d_node; d_node = d_node->next) {
            if (!(rule_ptr = d_node->data)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                return (-1);
            }

            if (!(line = vrmr_rules_assemble_rule(rule_ptr))) {
                vrmr_error(-1, "Internal Error",
                        "vrmr_rules_assemble_rule() failed");
                return (-1);
            }

            if (line[strlen(line) - 1] == '\n')
                line[strlen(line) - 1] = '\0';

            strlcpy(eline, line, sizeof(eline));

            free(line);
            line = NULL;

            /* encode */
            if (vrmr_rules_encode_rule(eline, sizeof(eline)) < 0) {
                vrmr_error(-1, "Internal Error", "encode rule failed");
                return (-1);
            }

            /* write to the backend */
            if (vctx->rf->tell(vctx->rule_backend, "rules", "RULE", eline,
                        overwrite, VRMR_TYPE_RULE) < 0) {
                vrmr_error(-1, "Internal Error", "rf->tell() failed");
                return (-1);
            }

            overwrite = FALSE;
        }
    }

    return (0);
}

/*  cleanup_ruleslist

    O(n) function: with n is the number of rules

    Returncodes:
         0: ok
        -1: error
*/
int vrmr_rules_cleanup_list(struct vrmr_rules *rules)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    assert(rules);

    /*
        loop trough the list to remove the options
    */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(rule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        /*  free the options. If there are none the
            'free_options' functions will take care
            of that.
        */
        vrmr_rules_free_options(rule_ptr->opt);
        rule_ptr->opt = NULL;

        free(rule_ptr);
        rule_ptr = NULL;
    }

    /* cleanup lists */
    if (vrmr_list_cleanup(&rules->list) < 0)
        return (-1);

    if (vrmr_list_cleanup(&rules->helpers) < 0)
        return (-1);

    if (vrmr_list_cleanup(&rules->custom_chain_list) < 0)
        return (-1);

    if (vrmr_list_cleanup(&rules->system_chain_filter) < 0)
        return (-1);

    if (vrmr_list_cleanup(&rules->system_chain_mangle) < 0)
        return (-1);

    if (vrmr_list_cleanup(&rules->system_chain_nat) < 0)
        return (-1);

    if (vrmr_list_cleanup(&rules->system_chain_raw) < 0)
        return (-1);

    return (0);
}

/*  vrmr_rules_insert_list

    inserts a rule into the ruleslist at position 'place'.

    Returncodes:
         0: ok
        -1: error
*/
int vrmr_rules_insert_list(struct vrmr_rules *rules, unsigned int place,
        struct vrmr_rule *rule_ptr)
{
    struct vrmr_rule *listrule_ptr = NULL;
    int retval = 0;
    struct vrmr_list_node *d_node = NULL;

    assert(rules && rule_ptr);

    vrmr_debug(HIGH,
            "insert at: %u. (list len is %u), number: %u, action: %s, service: "
            "%s, from: %s, to: %s, danger: %s, who: %s, source: %s.",
            place, rules->list.len, rule_ptr->number,
            vrmr_rules_itoaction(rule_ptr->action), rule_ptr->service,
            rule_ptr->from, rule_ptr->to, rule_ptr->danger, rule_ptr->who,
            rule_ptr->source);

    /* if we insert into empty list, we always insert at the top */
    if (rules->list.len == 0) {
        vrmr_debug(HIGH,
                "inserting into an empty list. Setting place to 1 (place was: "
                "%u).",
                place);
        place = 1;
    }

    /* handle inserting at the bottom of the list */
    if (place > rules->list.len) {
        vrmr_debug(HIGH,
                "place > rules_list->len (%u, %u). Setting place to %u.", place,
                rules->list.len, rules->list.len + 1);
        place = rules->list.len + 1;
    }

    /* handle insertion at the top of the list */
    if (place == 1) {
        vrmr_debug(HIGH, "place to insert: top");

        if (!(vrmr_list_prepend(&rules->list, rule_ptr))) {
            vrmr_error(-1, "Internal Error",
                    "inserting the data to the top of list failed");
            return (-1);
        }

        vrmr_debug(HIGH,
                "vrmr_list_prepend succes, now update numbers (place: %u)",
                place);

        vrmr_rules_update_numbers(rules, place, 1);

        /* set number to 1 */
        rule_ptr->number = 1;

        /* we're done */
        return (0);
    }

    /*  now loop trough the list

        count: counts the number of rules we already processed
    */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(listrule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }
        vrmr_debug(HIGH, "entry: %s %s %s %s %s",
                vrmr_rules_itoaction(listrule_ptr->action),
                listrule_ptr->service, listrule_ptr->danger, listrule_ptr->who,
                listrule_ptr->source);

        if (listrule_ptr->number == place - 1) {
            vrmr_debug(HIGH, "place to insert: place: %u, %s %s %s %s %s",
                    place, vrmr_rules_itoaction(listrule_ptr->action),
                    listrule_ptr->service, listrule_ptr->danger,
                    listrule_ptr->who, listrule_ptr->source);

            if (!(vrmr_list_insert_after(&rules->list, d_node, rule_ptr))) {
                vrmr_error(-1, "Internal Error",
                        "inserting the data into the list failed.");
                return (-1);
            }

            /* update numbers after count */
            vrmr_debug(HIGH,
                    "vrmr_list_insert_after succes, now update numbers (place: "
                    "%u)",
                    place);

            vrmr_rules_update_numbers(rules, place - 1, 1);

            /* set the number */
            vrmr_debug(HIGH,
                    "vrmr_list_insert_after succes, now set rule_ptr->number "
                    "to place: %u.",
                    place);

            rule_ptr->number = place;

            /* we're done now */
            return (0);
        }
        /* we're not just there yet */
        else {
            vrmr_debug(HIGH, "not the right place: %u, %s %s %s %s %s", place,
                    vrmr_rules_itoaction(listrule_ptr->action),
                    listrule_ptr->service, listrule_ptr->danger,
                    listrule_ptr->who, listrule_ptr->source);
        }
    }

    return (retval);
}

#define OPT_APPEND(str)                                                        \
    do {                                                                       \
        if (opt_buf_append(&buf, (str)) < 0)                                   \
            goto fail;                                                         \
    } while (0)

/*
 * Returncodes:
 *      0: ok; *out is the option string, or NULL when there are no options
 *     -1: error
 */
static int assemble_options_string(struct vrmr_rule_options *opt,
        const char *action, char **out)
{
    struct opt_buf buf = {0};
    char *ports_ptr = NULL;
    int action_type = 0;

    *out = NULL;

    /* safety - this is not an error! */
    if (opt == NULL || action == NULL)
        return (0);

    vrmr_debug(LOW, "action: '%s'.", action);

    action_type = vrmr_rules_actiontoi(action);
    if (action_type <= VRMR_AT_ERROR || action_type >= VRMR_AT_TOO_BIG) {
        vrmr_error(-1, "Error", "unknown action '%s'", action);
        return (-1);
    }

    if (opt->chain[0] != '\0' && vrmr_validate_chainname(opt->chain) < 0) {
        vrmr_error(-1, "Error", "invalid chain name '%s'", opt->chain);
        return (-1);
    }

    OPT_APPEND("options ");

    /* this one comes first so it's clearly visible in vuurmuur_conf */
    if (opt->via_int[0] != '\0') {
        if (opt_buf_appendf(&buf, "via_int=\"%s\",", opt->via_int) < 0)
            goto fail;
    }

    if (opt->in_int[0] != '\0') {
        if (opt_buf_appendf(&buf, "in_int=\"%s\",", opt->in_int) < 0)
            goto fail;
    }
    /* this one comes first so it's clearly visible in vuurmuur_conf */
    if (opt->out_int[0] != '\0') {
        if (opt_buf_appendf(&buf, "out_int=\"%s\",", opt->out_int) < 0)
            goto fail;
    }

    /* the options are emitted whenever they are set, whatever the rule's
     * action is: action-mismatched options are kept on a save/reload round
     * trip instead of silently disappearing, and only gate on the value being
     * present so an unset queue/group number is not invented */
    if (opt->nfqueue_num > 0) {
        if (opt_buf_appendf(&buf, "nfqueuenum=\"%u\",", opt->nfqueue_num) < 0)
            goto fail;
    }

    if (opt->nflog_num > 0) {
        if (opt_buf_appendf(&buf, "nflognum=\"%u\",", opt->nflog_num) < 0)
            goto fail;
    }

    if (opt->chain[0] != '\0') {
        if (opt_buf_appendf(&buf, "chain=\"%s\",", opt->chain) < 0)
            goto fail;
    }

    /* log option is only valid when action is not LOG */
    if (opt->rule_log == TRUE && action_type != VRMR_AT_LOG &&
            action_type != VRMR_AT_SEPARATOR) {
        OPT_APPEND("log,");
    }

    /* loglimit */
    if (opt->loglimit > 0) {
        if (opt_buf_appendf(&buf, "loglimit=\"%u\",", opt->loglimit) < 0)
            goto fail;
    }

    /* log prefix */
    if (opt->rule_logprefix == 1 && strcmp(opt->logprefix, "") != 0) {
        if (opt_buf_appendf(&buf, "logprefix=\"%s\",", opt->logprefix) < 0)
            goto fail;
    }

    /* listenport and remoteport */
    if (opt->listenport == 1) {
        ports_ptr = vrmr_list_to_portopts(&opt->ListenportList, "listenport");
        if (ports_ptr != NULL) {
            if (opt_buf_append(&buf, ports_ptr) < 0)
                goto fail;
            free(ports_ptr);
            ports_ptr = NULL;

            OPT_APPEND(",");
        }
    }
    if (opt->remoteport == 1) {
        ports_ptr = vrmr_list_to_portopts(&opt->RemoteportList, "remoteport");
        if (ports_ptr != NULL) {
            if (opt_buf_append(&buf, ports_ptr) < 0)
                goto fail;
            free(ports_ptr);
            ports_ptr = NULL;

            OPT_APPEND(",");
        }
    }

    if (opt->reject_option == 1) {
        if (opt_buf_appendf(&buf, "rejecttype=\"%s\",", opt->reject_type) < 0)
            goto fail;
    }

    if (opt->redirectport > 0 && opt->redirectport <= 65535) {
        if (opt_buf_appendf(&buf, "redirectport=\"%d\",",
                    opt->redirectport) < 0)
            goto fail;
    }

    if (opt->nfmark > 0) {
        if (opt_buf_appendf(&buf, "nfmark=\"%" PRIu32 "\",", opt->nfmark) < 0)
            goto fail;
    }

    /* limit */
    if (opt->limit > 0) {
        const char *unit = opt->limit_unit[0] ? opt->limit_unit : "sec";

        if (opt_buf_appendf(&buf, "limit=\"%u/%s\",", opt->limit, unit) < 0)
            goto fail;

        if (opt->burst > 0) {
            if (opt_buf_appendf(&buf, "burst=\"%u\",", opt->burst) < 0)
                goto fail;
        }
    }

    if (opt->bw_in_max > 0 && strcmp(opt->bw_in_max_unit, "") != 0) {
        if (opt_buf_appendf(&buf, "in_max=\"%u%s\",", opt->bw_in_max,
                    opt->bw_in_max_unit) < 0)
            goto fail;
    }
    if (opt->bw_out_max > 0 && strcmp(opt->bw_out_max_unit, "") != 0) {
        if (opt_buf_appendf(&buf, "out_max=\"%u%s\",", opt->bw_out_max,
                    opt->bw_out_max_unit) < 0)
            goto fail;
    }
    if (opt->bw_in_min > 0 && strcmp(opt->bw_in_min_unit, "") != 0) {
        if (opt_buf_appendf(&buf, "in_min=\"%u%s\",", opt->bw_in_min,
                    opt->bw_in_min_unit) < 0)
            goto fail;
    }
    if (opt->bw_out_min > 0 && strcmp(opt->bw_out_min_unit, "") != 0) {
        if (opt_buf_appendf(&buf, "out_min=\"%u%s\",", opt->bw_out_min,
                    opt->bw_out_min_unit) < 0)
            goto fail;
    }
    if (opt->prio > 0) {
        if (opt_buf_appendf(&buf, "prio=\"%u\",", opt->prio) < 0)
            goto fail;
    }

    if (opt->random == TRUE) {
        OPT_APPEND("random,");
    }

    /* comment */
    if (opt->rule_comment == 1 && strcmp(opt->comment, "") != 0) {
        if (opt_buf_appendf(&buf, "comment=\"%s\",", opt->comment) < 0)
            goto fail;
    }

    if (buf.data == NULL)
        goto fail;

    /* terminate the string */
    if (buf.len > 0)
        buf.data[--buf.len] = '\0';

    /* check if we did anything */
    if (strcmp(buf.data, "options") != 0) {
        *out = buf.data;
        buf.data = NULL;
    }

    opt_buf_free(&buf);
    vrmr_debug(MEDIUM, "option_ptr: '%s'.", *out);
    return (0);
#undef OPT_APPEND

fail:
    free(ports_ptr);
    opt_buf_free(&buf);
    return (-1);
}

char *vrmr_rules_assemble_options_string(
        struct vrmr_rule_options *opt, const char *action)
{
    char *option_ptr = NULL;

    if (assemble_options_string(opt, action, &option_ptr) < 0) {
        free(option_ptr);
        return (NULL);
    }
    return (option_ptr);
}

/*
    Returncodes:
        -1: error
         0: no change
         1: change
*/
int vrmr_rules_compare_options(struct vrmr_rule_options *old_opt,
        struct vrmr_rule_options *new_opt, char *action)
{
    char *old_str = NULL, *new_str = NULL;
    int retval = 0;

    /* both NULL: no change */
    if (!old_opt && !new_opt) {
        vrmr_debug(HIGH, "options not changed (both NULL)");
        return (0);
    }

    /* if they are not the same: change */
    if ((!old_opt && new_opt) || (old_opt && !new_opt)) {
        vrmr_debug(HIGH, "options changed! (one NULL, other not)");
        return (1);
    }

    /* from here on, we are sure we have two options */
    if (assemble_options_string(old_opt, action, &old_str) < 0 || old_str == NULL)
        return (-1);

    if (assemble_options_string(new_opt, action, &new_str) < 0 ||
            new_str == NULL) {
        free(old_str);
        free(new_str);
        return (-1);
    }

    if (strcmp(old_str, new_str) == 0)
        retval = 0;
    else {
        vrmr_debug(HIGH, "options changed! (str compare)");
        retval = 1;
    }

    /* free the mem */
    free(old_str);
    free(new_str);
    return (retval);
}

/*
    TODO: compare active
*/
void *vrmr_search_rule(
        struct vrmr_rules *rules, struct vrmr_rule *searchrule_ptr)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *listrule_ptr = NULL;

    assert(rules && searchrule_ptr);

    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(listrule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (NULL);
        }

        if (listrule_ptr->action == searchrule_ptr->action) {
            /* protect rule */
            if (searchrule_ptr->action == VRMR_AT_PROTECT) {
                /* compare who */
                if (strcmp(listrule_ptr->who, searchrule_ptr->who) == 0) {
                    /* compare source */
                    if (strcmp(listrule_ptr->source, searchrule_ptr->source) ==
                            0) {
                        /* compare the danger */
                        if (strcmp(listrule_ptr->danger,
                                    searchrule_ptr->danger) == 0) {
                            return (listrule_ptr);
                        }
                    }
                }
            }

            /* normal rule */
            else {
                /* first compare the service-names */
                if (strcmp(listrule_ptr->service, searchrule_ptr->service) ==
                        0) {
                    /* comparing the 'from'-name */
                    if (strcmp(listrule_ptr->from, searchrule_ptr->from) == 0) {
                        /* comparing the 'to'-name */
                        if (strcmp(listrule_ptr->to, searchrule_ptr->to) == 0) {
                            /* comparing the rule options */
                            if (vrmr_rules_compare_options(listrule_ptr->opt,
                                        searchrule_ptr->opt,
                                        vrmr_rules_itoaction(
                                                listrule_ptr->action)) == 0) {
                                return (listrule_ptr);
                            }
                        }
                    }
                }
            }
        }
    }

    return (NULL);
}

/*
    Copy the value of an exact `name=value` or `name="value"` option token.
    Anything before the '=' other than the exact keyword, an unclosed quote,
    an embedded quote or trailing text after the closing quote is rejected.
    The value must fit in dst_size.
*/
static int copy_exact_option_value(const char *curopt, const char *name,
        char *dst, size_t dst_size)
{
    const size_t name_len = strlen(name);
    const size_t curopt_len = strlen(curopt);
    size_t start = name_len + 1;
    size_t end = curopt_len;
    size_t len = 0;

    if (strncmp(curopt, name, name_len) != 0 || curopt_len <= name_len ||
            curopt[name_len] != '=')
        return (-1);

    if (start < end && curopt[start] == '\"') {
        start++;
        if (end <= start || curopt[end - 1] != '\"')
            return (-1);
        end--;
        if (memchr(curopt + start, '\"', end - start) != NULL)
            return (-1);
    } else if (memchr(curopt + start, '\"', end - start) != NULL) {
        return (-1);
    }

    len = end - start;
    if (len >= dst_size)
        return (-1);

    memcpy(dst, curopt + start, len);
    dst[len] = '\0';
    return (0);
}

static int parse_unsigned_option_value(
        const char *curopt, const char *name, unsigned long max,
        unsigned long *out)
{
    char value[512] = "";
    char *end = NULL;
    unsigned long parsed = 0;

    if (copy_exact_option_value(curopt, name, value, sizeof(value)) < 0 ||
            value[0] == '\0' || !isdigit((unsigned char)value[0]))
        return (-1);

    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed > max)
        return (-1);

    *out = parsed;
    return (0);
}

/* Parse a shaping rate such as `in_max="10mbit"`. The numeric part must fit
 * the uint32_t option fields and the unit must be one of the four known ones;
 * anything else is rejected instead of being wrapped or truncated. */
static int parse_shaping_option_value(
        const char *curopt, const char *name, uint32_t *rate, char *unit,
        size_t unit_size)
{
    char value[512] = "";
    char *end = NULL;
    unsigned long parsed = 0;

    if (copy_exact_option_value(curopt, name, value, sizeof(value)) < 0) {
        vrmr_error(-1, "Error", "invalid %s option.", name);
        return (-1);
    }

    if (value[0] == '\0' || !isdigit((unsigned char)value[0])) {
        vrmr_error(-1, "Error", "%s is not a valid rate for shaping.",
                value);
        return (-1);
    }

    errno = 0;
    parsed = strtoul(value, &end, 10);
    if (errno != 0 || end == value || parsed > UINT32_MAX) {
        vrmr_error(-1, "Error", "%s is not a valid rate for shaping.",
                value);
        return (-1);
    }

    if (strlen(end) >= unit_size ||
            (strcmp(end, "kbit") != 0 && strcmp(end, "mbit") != 0 &&
                    strcmp(end, "kbps") != 0 && strcmp(end, "mbps") != 0)) {
        vrmr_error(-1, "Error", "%.32s is not a valid unit for shaping.",
                end);
        return (-1);
    }

    *rate = (uint32_t)parsed;
    (void)strlcpy(unit, end, unit_size);
    return (0);
}

/*
    Copy the value of an exact `name=value` or `name="value"` string option.
    Quotes inside the value are kept only in balanced pairs: everything is
    written back inside double quotes, so an odd count produces an unbalanced
    option on the next load. Backslashes are refused because they make the
    rules-file quote escaping ambiguous.
*/
static int copy_option_string_value(const char *curopt, const char *name,
        char *dst, size_t dst_size, size_t max_len)
{
    const size_t name_len = strlen(name);
    const size_t curopt_len = strlen(curopt);
    size_t start = name_len + 1; /* skip the keyword and '=' */
    size_t end = curopt_len;
    size_t len = 0, i = 0;
    int quotes = 0;

    if (strncmp(curopt, name, name_len) != 0 || curopt_len <= name_len ||
            curopt[name_len] != '=')
        return (-1);

    if (start < end && curopt[start] == '\"') {
        start++;
        if (end <= start || curopt[end - 1] != '\"')
            return (-1);
        end--;
    }

    if (end > start)
        len = end - start;

    if (len > dst_size - 1)
        len = dst_size - 1;
    if (len > max_len)
        len = max_len;

    for (i = 0; i < len; i++) {
        if (curopt[start + i] == '\\')
            return (-1);
        if (curopt[start + i] == '\"')
            quotes++;
    }
    if (quotes % 2 != 0)
        return (-1);

    if (len > 0)
        memcpy(dst, curopt + start, len);
    dst[len] = '\0';
    return (0);
}

static int parse_option(const char *curopt, struct vrmr_rule_options *op)
{
    const size_t curopt_len = strlen(curopt);
    char portstring[512];

    /* log - log the rule? */
    if (strcmp(curopt, "log") == 0) {
        vrmr_debug(MEDIUM, "logging enabled.");
        op->rule_log = 1;
    }
    /* random */
    else if (strcmp(curopt, "random") == 0) {
        vrmr_debug(MEDIUM, "random enabled.");
        op->random = 1;
    }
    /* loglimit */
    else if (strncmp(curopt, "loglimit=", strlen("loglimit=")) == 0) {
        unsigned long value = 0;

        if (parse_unsigned_option_value(
                    curopt, "loglimit", UINT_MAX, &value) < 0) {
            vrmr_error(-1, "Error", "loglimit must be a number of at most %u.",
                    (unsigned int)UINT_MAX);
            return (-1);
        }
        if (value == 0) {
            vrmr_error(-1, "Error", "loglimit must be greater than 0.");
            return (-1);
        }

        op->loglimit = (unsigned int)value;
        op->logburst = op->loglimit * 2;

        vrmr_debug(MEDIUM, "loglimit: %u, logburst %u.", op->loglimit,
                op->logburst);
    }
    /* limit */
    else if (strncmp(curopt, "limit=", strlen("limit=")) == 0) {
        char value[512] = "";
        char *slash = NULL, *end = NULL;
        unsigned long parsed = 0;

        if (copy_exact_option_value(curopt, "limit", value, sizeof(value)) < 0) {
            vrmr_error(-1, "Error", "invalid limit option.");
            return (-1);
        }

        slash = strchr(value, '/');
        if (slash == NULL) {
            /* a duplicate limit without a unit keeps the unit already set */
            if (op->limit_unit[0] == '\0')
                strlcpy(op->limit_unit, "sec", sizeof(op->limit_unit));
        } else {
            *slash = '\0';
            if (strcasecmp(slash + 1, "sec") != 0 &&
                    strcasecmp(slash + 1, "min") != 0 &&
                    strcasecmp(slash + 1, "hour") != 0 &&
                    strcasecmp(slash + 1, "day") != 0) {
                vrmr_error(-1, "Error",
                        "parsing limit option timeunit failed. Please check "
                        "the syntax of the rule.");
                op->limit_unit[0] = '\0';
                return (-1);
            }
            strlcpy(op->limit_unit, slash + 1, sizeof(op->limit_unit));
        }

        if (value[0] == '\0' || !isdigit((unsigned char)value[0])) {
            vrmr_error(-1, "Error", "limit must be a number.");
            return (-1);
        }
        errno = 0;
        parsed = strtoul(value, &end, 10);
        if (errno != 0 || end == value || *end != '\0' ||
                parsed > UINT_MAX) {
            vrmr_error(-1, "Error", "limit must be a number of at most %u.",
                    (unsigned int)UINT_MAX);
            return (-1);
        }
        if (parsed == 0) {
            vrmr_error(-1, "Error", "limit must be greater than 0.");
            return (-1);
        }

        op->limit = (unsigned int)parsed;

        vrmr_debug(MEDIUM, "limit: %u / %s.", op->limit, op->limit_unit);
    }
    /* burst */
    else if (strncmp(curopt, "burst=", strlen("burst=")) == 0) {
        unsigned long value = 0;

        if (parse_unsigned_option_value(curopt, "burst", UINT_MAX, &value) <
                0) {
            vrmr_error(-1, "Error", "burst must be a number of at most %u.",
                    (unsigned int)UINT_MAX);
            return (-1);
        }
        if (value == 0) {
            vrmr_error(-1, "Error", "burst must be greater than 0.");
            return (-1);
        }

        op->burst = (unsigned int)value;

        vrmr_debug(MEDIUM, "burst: %u.", op->burst);
    }
    /* obsolete: mark the iptablesstate? */
    else if (strcmp(curopt, "markiptstate") == 0) {
        vrmr_debug(MEDIUM, "obsolete option 'markiptstate'.");
    } else if (strcmp(curopt, "queue") == 0) {
        vrmr_warning("Warning",
                "'queue' is no longer supported, use nfqueue instead");
    }
    /* int */
    else if (strncmp(curopt, "int=", strlen("int=")) == 0) {
        vrmr_debug(MEDIUM, "int (old for in_int) option.");

        if (copy_option_string_value(curopt, "int", op->in_int,
                    sizeof(op->in_int), sizeof(op->in_int) - 1) < 0) {
            vrmr_error(-1, "Error", "invalid int option.");
            return (-1);
        }

        vrmr_debug(MEDIUM, "in_int: '%s'.", op->in_int);
    }
    /* in_int */
    else if (strncmp(curopt, "in_int=", strlen("in_int=")) == 0) {
        vrmr_debug(MEDIUM, "in_int option.");

        if (copy_option_string_value(curopt, "in_int", op->in_int,
                    sizeof(op->in_int), sizeof(op->in_int) - 1) < 0) {
            vrmr_error(-1, "Error", "invalid in_int option.");
            return (-1);
        }

        vrmr_debug(MEDIUM, "in_int: '%s'.", op->in_int);
    }
    /* out_int */
    else if (strncmp(curopt, "out_int=", strlen("out_int=")) == 0) {
        vrmr_debug(MEDIUM, "out_int option.");

        if (copy_option_string_value(curopt, "out_int", op->out_int,
                    sizeof(op->out_int), sizeof(op->out_int) - 1) < 0) {
            vrmr_error(-1, "Error", "invalid out_int option.");
            return (-1);
        }

        vrmr_debug(MEDIUM, "out_int: '%s'.", op->out_int);
    }
    /* via_int */
    else if (strncmp(curopt, "via_int=", strlen("via_int=")) == 0) {
        vrmr_debug(MEDIUM, "via_int option.");

        if (copy_option_string_value(curopt, "via_int", op->via_int,
                    sizeof(op->via_int), sizeof(op->via_int) - 1) < 0) {
            vrmr_error(-1, "Error", "invalid via_int option.");
            return (-1);
        }

        vrmr_debug(MEDIUM, "via_int: '%s'.", op->via_int);
    }
    /* remoteport - for portforwarding */
    else if (strncmp(curopt, "remoteport", strlen("remoteport")) == 0) {
        const size_t prefix_len = strlen("remoteport=");

        vrmr_debug(MEDIUM, "remoteport specified.");

        if (curopt_len <= prefix_len ||
                strncmp(curopt, "remoteport=", prefix_len) != 0) {
            vrmr_error(-1, "Error",
                    "remoteport option requires a value, e.g. "
                    "remoteport=80.");
            return (-1);
        }

        const char *valuestart = curopt + prefix_len;
        strlcpy(portstring, valuestart, sizeof(portstring));

        vrmr_debug(MEDIUM, "remoteport string: '%s'.", portstring);

        if (vrmr_portopts_to_list(portstring, &op->RemoteportList) < 0 ||
                op->RemoteportList.len == 0) {
            vrmr_error(-1, "Error",
                    "parsing remoteport option failed. Please check the syntax "
                    "of the rule.");
            return (-1);
        }

        op->remoteport = 1;
    }
    /* listenport - for portforwarding */
    else if (strncmp(curopt, "listenport", strlen("listenport")) == 0) {
        const size_t prefix_len = strlen("listenport=");

        vrmr_debug(MEDIUM, "listenport specified.");

        if (curopt_len <= prefix_len ||
                strncmp(curopt, "listenport=", prefix_len) != 0) {
            vrmr_error(-1, "Error",
                    "listenport option requires a value, e.g. "
                    "listenport=80.");
            return (-1);
        }

        const char *valuestart = curopt + prefix_len;
        strlcpy(portstring, valuestart, sizeof(portstring));

        vrmr_debug(MEDIUM, "listenport string: '%s'.", portstring);

        if (vrmr_portopts_to_list(portstring, &op->ListenportList) < 0 ||
                op->ListenportList.len == 0) {
            vrmr_error(-1, "Error",
                    "parsing listenport option failed. Please check the syntax "
                    "of the rule.");
            return (-1);
        }

        op->listenport = 1;
    }
    /* rule comment */
    else if (strncmp(curopt, "comment=", strlen("comment=")) == 0) {
        vrmr_debug(MEDIUM, "comment.");

        if (copy_option_string_value(curopt, "comment", op->comment,
                    sizeof(op->comment), sizeof(op->comment) - 1) < 0) {
            vrmr_error(-1, "Error", "invalid comment option.");
            return (-1);
        }
        op->rule_comment = 1;
    }
    /* logprefix, bounded by the accepted limit below */
    else if (strncmp(curopt, "logprefix=", strlen("logprefix=")) == 0) {
        vrmr_debug(MEDIUM, "logprefix.");

        if (copy_option_string_value(curopt, "logprefix", op->logprefix,
                    sizeof(op->logprefix), sizeof(op->logprefix) - 1) < 0) {
            vrmr_error(-1, "Error", "invalid logprefix option.");
            return (-1);
        }

        if (strlen(op->logprefix) > VRMR_RULES_LOGPREFIX_MAXLEN) {
            vrmr_warning("Warning",
                    "logprefix is too long. Maximum length is %d characters.",
                    VRMR_RULES_LOGPREFIX_MAXLEN);
            op->rule_logprefix = 0;
            op->logprefix[0] = '\0';
        } else {
            op->rule_logprefix = 1;
        }
    }
    /* redirectport */
    else if (strncmp(curopt, "redirectport=", strlen("redirectport=")) == 0) {
        unsigned long value = 0;

        if (parse_unsigned_option_value(
                    curopt, "redirectport", 65535, &value) < 0 || value < 1) {
            vrmr_error(-1, "Error", "redirectport must be 1-65535.");
            op->redirectport = 0;
            return (-1);
        }

        op->redirectport = (int)value;

        vrmr_debug(MEDIUM, "redirectport: %d", op->redirectport);
    }
    /* nfmark */
    else if (strncmp(curopt, "nfmark=", strlen("nfmark=")) == 0) {
        unsigned long value = 0;

        if (parse_unsigned_option_value(
                    curopt, "nfmark", UINT32_MAX, &value) < 0) {
            vrmr_error(-1, "Error", "nfmark must be 0-%" PRIu32 ".",
                    UINT32_MAX);
            return (-1);
        }

        op->nfmark = (uint32_t)value;

        vrmr_debug(MEDIUM, "nfmark: %" PRIu32, op->nfmark);
    }
    /* reject type */
    else if (strncmp(curopt, "rejecttype=", strlen("rejecttype=")) == 0) {
        char value[sizeof(op->reject_type)] = "";

        vrmr_debug(MEDIUM, "rejecttype.");

        if (copy_exact_option_value(
                    curopt, "rejecttype", value, sizeof(value)) < 0) {
            vrmr_error(-1, "Error", "invalid rejecttype value.");
            op->reject_option = 0;
            return (-1);
        }
        strlcpy(op->reject_type, value, sizeof(op->reject_type));

        /* check if the option is valid. */
        if (strcmp(op->reject_type, "icmp-net-unreachable") == 0 ||
                strcmp(op->reject_type, "icmp-host-unreachable") == 0 ||
                strcmp(op->reject_type, "icmp-proto-unreachable") == 0 ||
                strcmp(op->reject_type, "icmp-port-unreachable") == 0 ||
                strcmp(op->reject_type, "icmp-net-prohibited") == 0 ||
                strcmp(op->reject_type, "icmp-host-prohibited") == 0 ||
                strcmp(op->reject_type, "tcp-reset") == 0) {
            op->reject_option = 1;
            vrmr_debug(HIGH, "valid reject type %s", op->reject_type);
        } else {
            vrmr_error(-1, "Error", "%s is not a valid reject-type.",
                    op->reject_type);

            op->reject_option = 0;
            return (-1);
        }
    }
    /* chain */
    else if (strncmp(curopt, "chain=", strlen("chain=")) == 0) {
        vrmr_debug(HIGH, "chain.");

        if (copy_option_string_value(curopt, "chain", op->chain,
                    sizeof(op->chain), sizeof(op->chain) - 1) < 0) {
            vrmr_error(-1, "Error", "invalid chain option.");
            return (-1);
        }

        if (vrmr_validate_chainname(op->chain) < 0) {
            vrmr_error(-1, "Error", "invalid chain name '%s'", op->chain);
            return (-1);
        }
    }
    /* nfqueuenum */
    else if (strncmp(curopt, "nfqueuenum=", strlen("nfqueuenum=")) == 0) {
        unsigned long value = 0;

        if (parse_unsigned_option_value(
                    curopt, "nfqueuenum", 65535, &value) < 0) {
            vrmr_error(-1, "Error", "nfqueuenum must be 0-65535.");
            return (-1);
        }

        op->nfqueue_num = (uint16_t)value;

        vrmr_debug(MEDIUM, "nfqueuenum: %u", op->nfqueue_num);
    }
    /* nflognum */
    else if (strncmp(curopt, "nflognum=", strlen("nflognum=")) == 0) {
        unsigned long value = 0;

        if (parse_unsigned_option_value(
                    curopt, "nflognum", 65535, &value) < 0) {
            vrmr_error(-1, "Error", "nflognum must be 0-65535.");
            return (-1);
        }

        op->nflog_num = (uint16_t)value;

        vrmr_debug(MEDIUM, "nflognum: %u", op->nflog_num);
    }
    /* prio */
    else if (strncmp(curopt, "prio=", strlen("prio=")) == 0) {
        unsigned long value = 0;

        if (parse_unsigned_option_value(curopt, "prio", 255, &value) < 0) {
            vrmr_error(-1, "Error", "prio must be 0-255.");
            return (-1);
        }

        op->prio = (uint8_t)value;

        vrmr_debug(MEDIUM, "prio: %u", op->prio);
    }
    /* in_max */
    else if (strncmp(curopt, "in_max=", 7) == 0) {
        if (parse_shaping_option_value(curopt, "in_max", &op->bw_in_max,
                    op->bw_in_max_unit, sizeof(op->bw_in_max_unit)) < 0)
            return (-1);

        vrmr_debug(MEDIUM, "bw_in_max: %" PRIu32 "%s.", op->bw_in_max,
                op->bw_in_max_unit);
    }
    /* in_min */
    else if (strncmp(curopt, "in_min=", 7) == 0) {
        if (parse_shaping_option_value(curopt, "in_min", &op->bw_in_min,
                    op->bw_in_min_unit, sizeof(op->bw_in_min_unit)) < 0)
            return (-1);

        vrmr_debug(MEDIUM, "bw_in_min: %" PRIu32 "%s.", op->bw_in_min,
                op->bw_in_min_unit);
    }
    /* out_max */
    else if (strncmp(curopt, "out_max=", 8) == 0) {
        if (parse_shaping_option_value(curopt, "out_max", &op->bw_out_max,
                    op->bw_out_max_unit, sizeof(op->bw_out_max_unit)) < 0)
            return (-1);

        vrmr_debug(MEDIUM, "bw_out_max: %" PRIu32 "%s.", op->bw_out_max,
                op->bw_out_max_unit);
    }
    /* out_min */
    else if (strncmp(curopt, "out_min=", 8) == 0) {
        if (parse_shaping_option_value(curopt, "out_min", &op->bw_out_min,
                    op->bw_out_min_unit, sizeof(op->bw_out_min_unit)) < 0)
            return (-1);

        vrmr_debug(MEDIUM, "bw_out_min: %" PRIu32 "%s.", op->bw_out_min,
                op->bw_out_min_unit);
    }
    /* unknown option */
    else {
        vrmr_warning("Warning", "unknown rule option '%s'.", curopt);
        // return(-1);
    }
    return (0);
}

/* vrmr_rules_read_options

    Call with the string with options and ouputs the option structure.
*/
int vrmr_rules_read_options(const char *optstr, struct vrmr_rule_options *op)
{
    int retval = 0, trema = 0;
    char curopt[512];
    size_t x = 0, cur_pos = 0;

    assert(optstr && op);

    vrmr_debug(HIGH, "options: '%s', strlen(optstr): %d", optstr,
            (int)strlen(optstr));

    /* check if we even got a string to disassemble */
    const size_t optstr_len = strlen(optstr);
    if (optstr_len == 0) {
        vrmr_debug(MEDIUM, "no options.");
        return (0);
    }

    while (x <= optstr_len) {
        if (cur_pos >= sizeof(curopt)) {
            vrmr_error(-1, "Error", "option is too long");
            return (-1);
        }
        curopt[cur_pos] = optstr[x];
        cur_pos++;

        /* Between the trema's (") don't use the comma as a separator. Only a
         * quote that opens an option value (immediately after '=') starts a
         * quoted run: a stray quote in an unquoted token must not swallow the
         * comma and the options that follow it. */
        if ((optstr[x] == '"') && (trema == 1)) {
            trema = 2;
        } else if ((optstr[x] == '"') && (trema == 0) && cur_pos >= 2 &&
                curopt[cur_pos - 2] == '=') {
            trema = 1;
        }

        if (((optstr[x] == ',') && ((trema == 0)))) {
            curopt[cur_pos - 1] = '\0';
            cur_pos = 0;
        } else if (((optstr[x] == ',') && (trema == 2))) {
            curopt[cur_pos - 1] = '\0';
            cur_pos = 0;
        } else if ((optstr[x] == '\0')) {
            curopt[cur_pos - 1] = '\0';
            cur_pos = 0;
        }
        x++;

        /* reset trema, so we can have more trema pairs. */
        if (trema == 2)
            trema = 0;

        /* we are done */
        if (cur_pos == 0 && strlen(curopt) > 0) {
            vrmr_debug(LOW, "curopt: '%s'.", curopt);

            /* error message for a missing trema */
            if (trema == 1) {
                vrmr_error(-1, "Error", "unbalanced \" in rule");
                return (-1);
            }

            /*
                start parsing the options
            */
            retval = parse_option(curopt, op);
            if (retval != 0)
                break;
        }
    }

    /* an orphan burst is dropped by the assembler and lost on save */
    if (retval == 0 && op->burst > 0 && op->limit == 0) {
        op->burst = 0;
        vrmr_error(-1, "Error", "burst requires a limit.");
        retval = -1;
    }

    vrmr_debug(HIGH, "** end **, return = %d", retval);
    return (retval);
}

/*
    VRMR_AT_ERROR = -1,
    VRMR_AT_ACCEPT,
    VRMR_AT_DROP,
    VRMR_AT_REJECT,
    VRMR_AT_LOG,
    VRMR_AT_PORTFW,
    VRMR_AT_REDIRECT,
    VRMR_AT_SNAT,
    VRMR_AT_MASQ,
    VRMR_AT_QUEUE,
    VRMR_AT_CHAIN,

    VRMR_AT_SEPARATOR,
*/

char *actions[] = {
        "Accept",
        "Drop",
        "Reject",
        "Log",
        "Portfw",
        "Redirect",
        "Snat",
        "Masq",
        "Chain",
        "Dnat",
        "Bounce",
        "NFQueue",
        "NFLog",
        "Protect",
        "Separator",
        "ERROR",
};

char *vrmr_rules_itoaction(int i)
{
    if (i < 0)
        return (NULL);
    if (i >= ((int)sizeof(actions) / (int)sizeof(actions[0])) - 1)
        return (NULL);

    return (actions[i]);
}

char *actions_cap[] = {
        "ACCEPT",
        "DROP",
        "REJECT",
        "LOG",
        "PORTFW",
        "REDIRECT",
        "SNAT",
        "MASQ",
        "CHAIN",
        "DNAT",
        "BOUNCE",
        "NFQUEUE",
        "NFLOG",
        "PROTECT",
        "SEPARATOR",
        "ERROR",
};

char *vrmr_rules_itoaction_cap(int i)
{
    if (i < 0)
        return (NULL);
    if (i >= ((int)sizeof(actions_cap) / (int)sizeof(actions_cap[0])) - 1)
        return (NULL);

    return (actions_cap[i]);
}

/*  vrmr_rules_actiontoi

    Converts the action into an int as defined by enum action_types.
*/
int vrmr_rules_actiontoi(const char *action)
{
    assert(action);

    if (strcasecmp(action, "accept") == 0)
        return (VRMR_AT_ACCEPT);
    else if (strcasecmp(action, "drop") == 0)
        return (VRMR_AT_DROP);
    else if (strcasecmp(action, "reject") == 0)
        return (VRMR_AT_REJECT);
    else if (strcasecmp(action, "log") == 0)
        return (VRMR_AT_LOG);
    else if (strcasecmp(action, "portfw") == 0)
        return (VRMR_AT_PORTFW);
    else if (strcasecmp(action, "redirect") == 0)
        return (VRMR_AT_REDIRECT);
    else if (strcasecmp(action, "snat") == 0)
        return (VRMR_AT_SNAT);
    else if (strcasecmp(action, "masq") == 0)
        return (VRMR_AT_MASQ);
    else if (strcasecmp(action, "queue") == 0) {
        vrmr_error(VRMR_AT_ERROR, "Error",
                "'queue' is no longer supported, use nfqueue instead");
        return (VRMR_AT_ERROR);
    } else if (strcasecmp(action, "chain") == 0)
        return (VRMR_AT_CHAIN);
    else if (strcasecmp(action, "dnat") == 0)
        return (VRMR_AT_DNAT);
    else if (strcasecmp(action, "bounce") == 0)
        return (VRMR_AT_BOUNCE);
    else if (strcasecmp(action, "nfqueue") == 0)
        return (VRMR_AT_NFQUEUE);
    else if (strcasecmp(action, "nflog") == 0 ||
             strcasecmp(action, "newnflog") == 0)
        return (VRMR_AT_NFLOG);
    else if (strcasecmp(action, "sepparator") == 0 ||
             strcasecmp(action, "separator") == 0)
        return (VRMR_AT_SEPARATOR);
    else if (strcasecmp(action, "protect") == 0)
        return (VRMR_AT_PROTECT);
    else {
        vrmr_error(-1, "Error", "unknown action '%s'", action);
        return (VRMR_AT_ERROR);
    }
}

struct vrmr_rule *rules_create_protect_rule(char *action, /*@null@*/ char *who,
        char *danger, /*@null@*/ char *source)
{
    struct vrmr_rule *rule_ptr = NULL;

    assert(danger && action);

    /* get mem (vrmr_rule_malloc will report error) */
    if (!(rule_ptr = vrmr_rule_malloc()))
        return (NULL);

    rule_ptr->action = vrmr_rules_actiontoi(action);
    if (rule_ptr->action <= VRMR_AT_ERROR ||
            rule_ptr->action >= VRMR_AT_TOO_BIG) {
        free(rule_ptr);
        return (NULL);
    }

    if (rule_ptr->action == VRMR_AT_ACCEPT) {
        /* who do we protect */
        strlcpy(rule_ptr->service, danger, sizeof(rule_ptr->service));
    } else {
        /* who do we protect */
        strlcpy(rule_ptr->who, who, sizeof(rule_ptr->who));

        /* and against what? */
        strlcpy(rule_ptr->danger, danger, sizeof(rule_ptr->danger));

        if (source != NULL) {
            /* from which source */
            strlcpy(rule_ptr->source, source, sizeof(rule_ptr->source));
        }
    }

    return (rule_ptr);
}

/*  vrmr_rules_chain_in_list

    returns:
         1: if chain is in the list
         0: if not
        -1: error
*/
int vrmr_rules_chain_in_list(struct vrmr_list *list, const char *chain)
{
    const char *str = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(list && chain);

    for (d_node = list->top; d_node; d_node = d_node->next) {
        if (!(str = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (strcmp(str, chain) == 0) {
            return (1);
        }
    }

    return (0);
}

/*  vrmr_rules_get_custom_chains

    Looks at all rules a puts all custom chain names
    as strings in a list.

    returncodes:
         0: ok
        -1: error
*/
int vrmr_rules_get_custom_chains(struct vrmr_rules *rules)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(rules);

    /* free what a previous call left behind before resetting the header */
    (void)vrmr_list_cleanup(&rules->custom_chain_list);
    vrmr_list_setup(&rules->custom_chain_list, free);

    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(rule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            (void)vrmr_list_cleanup(&rules->custom_chain_list);
            return (-1);
        }

        if (rule_ptr->opt != NULL && rule_ptr->action == VRMR_AT_CHAIN) {
            if (rule_ptr->opt->chain[0] != '\0') {
                if (vrmr_validate_chainname(rule_ptr->opt->chain) < 0) {
                    vrmr_error(-1, "Error", "invalid chain name '%s'",
                            rule_ptr->opt->chain);
                    (void)vrmr_list_cleanup(&rules->custom_chain_list);
                    return (-1);
                }
                /* see if the chain is already in our list */
                if (vrmr_rules_chain_in_list(
                            &rules->custom_chain_list, rule_ptr->opt->chain)) {
                    continue;
                }
                char *str = strdup(rule_ptr->opt->chain);
                if (str == NULL) {
                    vrmr_error(
                            -1, "Error", "strdup failed: %s", strerror(errno));
                    (void)vrmr_list_cleanup(&rules->custom_chain_list);
                    return (-1);
                }

                if (vrmr_list_append(&rules->custom_chain_list, str) == NULL) {
                    vrmr_error(
                            -1, "Internal Error", "vrmr_list_append() failed");
                    free(str);
                    (void)vrmr_list_cleanup(&rules->custom_chain_list);
                    return (-1);
                }
            }
        }
    }

    return (0);
}

/* get the actual chains for the table */
static int vrmr_rules_get_system_chains_per_table(char *tablename,
        struct vrmr_list *list, struct vrmr_config *cnf, int ipv)
{
    char line[128] = "", cmd[256] = "";
    char chainname[33] = "";
    struct vrmr_cmdout co;

    assert(list && tablename && cnf);

    /* commandline */
    if (ipv == VRMR_IPV4) {
        snprintf(cmd, sizeof(cmd), "%s -t %s -nL", cnf->iptables_location,
                tablename);
    } else {
        snprintf(cmd, sizeof(cmd), "%s -t %s -nL", cnf->ip6tables_location,
                tablename);
    }

    if (vrmr_cmdout_open(&co, cnf, cmd) != 0) {
        /* "could not read" is not "no chains": the caller would skip the flush
         * of chains that are very much there */
        vrmr_error(-1, "Error", "reading the chains of table '%s' failed",
                tablename);
        return (-1);
    }

    /* loop through the result */
    while (vrmr_cmdout_nextline(&co, line, sizeof(line)) != NULL) {
        if (strncmp("Chain", line, 5) != 0)
            continue;

        sscanf(line, "Chain %32s", chainname);

        char *name = strdup(chainname);
        if (name == NULL) {
            vrmr_error(-1, "Error", "strdup failed: %s", strerror(errno));
            (void)vrmr_cmdout_close(&co);
            return (-1);
        }

        if (vrmr_list_append(list, name) == NULL) {
            vrmr_error(-1, "Internal Error", "vrmr_list_append() failed");
            free(name);
            (void)vrmr_cmdout_close(&co);
            return (-1);
        }
    }

    if (vrmr_cmdout_close(&co) != 0) {
        vrmr_error(-1, "Error", "'%s' did not run to the end", cmd);
        return (-1);
    }

    return (0);
}

/* whether a table has to be queried: with capability checking on, an optional
 * table the kernel reported as absent is omitted from the generated ruleset,
 * so listing it must be skipped instead of aborting the whole load */
static bool iptcap_table_enabled(struct vrmr_config *cnf,
        const struct vrmr_iptcaps *iptcaps, bool present)
{
    if (cnf->vrmr_check_iptcaps == FALSE || iptcaps == NULL)
        return true;

    return present;
}

/*  vrmr_rules_get_system_chains_caps

    Gets all chains currently in the system's tables. The filter table is
    required; optional tables are only queried when the capability set says
    they exist (or capability checking is off).

    Returncodes:
        -1: error
         0: ok
*/
int vrmr_rules_get_system_chains_caps(struct vrmr_rules *rules,
        struct vrmr_config *cnf, int ipv, const struct vrmr_iptcaps *iptcaps)
{
    int retval = 0;

    assert(cnf && rules);

    /* free what a previous call left behind before resetting the headers */
    (void)vrmr_list_cleanup(&rules->system_chain_filter);
    (void)vrmr_list_cleanup(&rules->system_chain_mangle);
    (void)vrmr_list_cleanup(&rules->system_chain_nat);
    (void)vrmr_list_cleanup(&rules->system_chain_raw);

    /* initialize the lists; every list owns its strdup'd chain names */
    vrmr_list_setup(&rules->system_chain_filter, free);
    vrmr_list_setup(&rules->system_chain_mangle, free);
    vrmr_list_setup(&rules->system_chain_nat, free);
    vrmr_list_setup(&rules->system_chain_raw, free);

    if (cnf->iptables_location[0] == '\0') {
        vrmr_error(-1, "Internal Error", "cnf->iptables_location is empty");
        retval = -1;
        goto cleanup;
    }

    if (vrmr_rules_get_system_chains_per_table(
                "filter", &rules->system_chain_filter, cnf, ipv) < 0) {
        retval = -1;
        goto cleanup;
    }

    if (iptcap_table_enabled(cnf, iptcaps,
                iptcaps != NULL &&
                        (ipv == VRMR_IPV6 ? iptcaps->table_ip6_mangle
                                          : iptcaps->table_mangle))) {
        if (vrmr_rules_get_system_chains_per_table(
                    "mangle", &rules->system_chain_mangle, cnf, ipv) < 0) {
            retval = -1;
            goto cleanup;
        }
    }

    if (ipv == VRMR_IPV4 &&
            iptcap_table_enabled(cnf, iptcaps,
                    iptcaps != NULL && iptcaps->table_nat)) {
        if (vrmr_rules_get_system_chains_per_table(
                    "nat", &rules->system_chain_nat, cnf, ipv) < 0) {
            retval = -1;
            goto cleanup;
        }
    }

    /* a disabled raw table leaves the list empty: the ruleset generator
       skips its section, so there is nothing to flush or create there */
    if (iptcap_table_enabled(cnf, iptcaps,
                iptcaps != NULL &&
                        (ipv == VRMR_IPV6 ? iptcaps->table_ip6_raw
                                          : iptcaps->table_raw))) {
        if (vrmr_rules_get_system_chains_per_table(
                    "raw", &rules->system_chain_raw, cnf, ipv) < 0) {
            retval = -1;
            goto cleanup;
        }
    }

    return (0);

cleanup:
    (void)vrmr_list_cleanup(&rules->system_chain_filter);
    (void)vrmr_list_cleanup(&rules->system_chain_mangle);
    (void)vrmr_list_cleanup(&rules->system_chain_nat);
    (void)vrmr_list_cleanup(&rules->system_chain_raw);
    return (retval);
}

int vrmr_rules_get_system_chains(
        struct vrmr_rules *rules, struct vrmr_config *cnf, int ipv)
{
    return vrmr_rules_get_system_chains_caps(rules, cnf, ipv, NULL);
}

/*  vrmr_rules_encode_rule

    convert all " to \"

    Return
        -1: error
         0: ok
*/
int vrmr_rules_encode_rule(char *rulestr, size_t size)
{
    char line[1024] = "";
    size_t i = 0, x = 0, len = 0;
    size_t limit = size < sizeof(line) ? size : sizeof(line);

    assert(rulestr);

    if (limit == 0)
        return (-1);

    len = strlen(rulestr);
    for (i = 0, x = 0; i < len; i++) {
        size_t need = 1;

        if (rulestr[i] == '\"' &&
                (i == 0 || rulestr[i - 1] !=
                                   '\\')) /* check for not double encoding */
            need = 2;

        /* leave room for the terminator in both the local and caller buffer */
        if (x + need >= limit) {
            vrmr_error(-1, "Error", "rule is too long to encode");
            return (-1);
        }
        if (need == 2)
            line[x++] = '\\';
        line[x++] = rulestr[i];
    }
    line[x] = '\0';

    strlcpy(rulestr, line, size);
    return (0);
}

int vrmr_rules_decode_rule(char *rulestr, size_t size)
{
    char line[1024] = "";
    size_t i = 0, x = 0, len = 0;
    size_t limit = size < sizeof(line) ? size : sizeof(line);

    assert(rulestr);

    if (limit == 0)
        return (-1);

    len = strlen(rulestr);
    for (i = 0, x = 0; i < len; i++) {
        if (rulestr[i] == '\\' && rulestr[i + 1] == '\"') {
            /* nothing */
        } else {
            if (x + 1 >= limit) {
                vrmr_error(-1, "Error", "rule is too long to decode");
                return (-1);
            }
            line[x] = rulestr[i];
            x++;
        }
    }
    line[x] = '\0';

    strlcpy(rulestr, line, size);
    return (0);
}

/*  determine_ruletype

    Returncodes:
         -1: error
         else the ruletype
*/
int vrmr_rules_determine_ruletype(struct vrmr_rule *rule_ptr)
{
    int ruletype = VRMR_RT_NOTSET;

    assert(rule_ptr);

    /* output: when source is firewall */
    if (is_firewall_pseudo_zone(rule_ptr->from)) {
        ruletype = VRMR_RT_OUTPUT;
    }
    /* input: when dest is firewall, or when dest is broadcast
     * When src is firewall and dest broadcast it's output. */
    else if (is_firewall_pseudo_zone(rule_ptr->to)) {
        ruletype = VRMR_RT_INPUT;
    }
    /* forward */
    else if (!is_firewall_pseudo_zone(rule_ptr->to) &&
             !is_firewall_pseudo_zone(rule_ptr->from)) {
        ruletype = VRMR_RT_FORWARD;
    } else {
        vrmr_error(
                VRMR_RT_ERROR, "Internal Error", "could not determine chain");
        return (VRMR_RT_ERROR);
    }

    /* for some actions, we have special chains */
    if (rule_ptr->action == VRMR_AT_MASQ) {
        ruletype = VRMR_RT_MASQ;
    } else if (rule_ptr->action == VRMR_AT_SNAT) {
        ruletype = VRMR_RT_SNAT;
    }
    /* prerouting chain for portfw/dnat */
    else if (rule_ptr->action == VRMR_AT_PORTFW) {
        ruletype = VRMR_RT_PORTFW;
    }
    /* prerouting for redirect */
    else if (rule_ptr->action == VRMR_AT_REDIRECT) {
        ruletype = VRMR_RT_REDIRECT;
    } else if (rule_ptr->action == VRMR_AT_DNAT) {
        ruletype = VRMR_RT_DNAT;
    } else if (rule_ptr->action == VRMR_AT_BOUNCE) {
        ruletype = VRMR_RT_BOUNCE;
    }

    return (ruletype);
}

/* remove_list

    Remove a rule from the list.
*/
struct vrmr_rule *vrmr_rules_remove_rule_from_list(
        struct vrmr_rules *rules, unsigned int place, int updatenumbers)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(rules);

    vrmr_debug(LOW, "start: place: %u, updatenumbers: %d, listsize: %u", place,
            updatenumbers, rules->list.len);

    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(rule_ptr = d_node->data))
            continue;

        vrmr_debug(HIGH, "rule_ptr->number: %u, place: %u", rule_ptr->number,
                place);

        if (rule_ptr->number != place)
            continue;

        vrmr_debug(HIGH,
                "now we have to remove (query_ptr->number: %u, place: %u)",
                rule_ptr->number, place);

        if (vrmr_list_node_is_bot(d_node)) {
            vrmr_debug(HIGH, "removing last entry");

            if (vrmr_list_remove_bot(&rules->list) < 0) {
                vrmr_error(
                        -1, "Internal Error", "vrmr_list_remove_bot() failed");
                return (NULL);
            }
        } else {
            vrmr_debug(HIGH, "removing normal entry");

            if (vrmr_list_remove_node(&rules->list, d_node) < 0) {
                vrmr_error(
                        -1, "Internal Error", "vrmr_list_remove_node() failed");
                return (NULL);
            }

            if (updatenumbers == 1) {
                vrmr_debug(HIGH, "updatenumbers: %u, %d", place, 0);
                vrmr_rules_update_numbers(rules, place, 0);
            }
        }

        /* we only remove one rule at a time */
        return (rule_ptr);
    }

    return (NULL);
}

/*  query_update_numbers

    action:
        0: decrease
        1: increase
*/
void vrmr_rules_update_numbers(
        struct vrmr_rules *rules, unsigned int place, int action)
{
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;
    unsigned int i = 0;

    assert(rules);

    vrmr_debug(HIGH,
            "Update higher (or equal) than: %u, action = %d. (list len is %u)",
            place, action, rules->list.len);

    for (d_node = rules->list.top, i = 1; d_node; d_node = d_node->next, i++) {
        rule_ptr = d_node->data;

        if (i > place) {
            if (action == 1)
                rule_ptr->number++;
        }

        if (i >= place) {
            if (action == 0 && rule_ptr->number != 0)
                rule_ptr->number--;
        }
    }

    return;
}

/*- vrmr_rules_print_list - */
void vrmr_rules_print_list(const struct vrmr_rules *rules)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    assert(rules);

    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        rule_ptr = d_node->data;

        vrmr_debug(LOW, "%3u, %-8s, %s, %s, %s, %s, %s, %s, status: %d",
                rule_ptr->number, vrmr_rules_itoaction(rule_ptr->action),
                rule_ptr->service, rule_ptr->from, rule_ptr->to, rule_ptr->who,
                rule_ptr->source, rule_ptr->danger, rule_ptr->status);
    }

    return;
}

void vrmr_rules_free_options(struct vrmr_rule_options *opt)
{
    struct vrmr_list_node *d_node = NULL;
    struct portdata *port_ptr = NULL;

    if (!opt)
        return;

    if (opt->RemoteportList.len > 0) {
        /*
            free all portranges
        */
        for (d_node = opt->RemoteportList.top; d_node; d_node = d_node->next) {
            port_ptr = d_node->data;
            free(port_ptr);
        }

        vrmr_list_cleanup(&opt->RemoteportList);
    }

    if (opt->ListenportList.len > 0) {
        /*
            free all portranges
        */
        for (d_node = opt->ListenportList.top; d_node; d_node = d_node->next) {
            port_ptr = d_node->data;
            free(port_ptr);
        }

        vrmr_list_cleanup(&opt->ListenportList);
    }

    free(opt);
}
