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

/* Setup TC rules: IPTABLES rules are created elsewhere */

#include "main.h"

/* convert a configured rate to kbit without wrapping uint32_t. A rate that
 * does not fit is rejected instead of producing a 0 or tiny tc rate. */
static int shaping_convert_rate(
        uint32_t rate, const char *unit, uint32_t *kbit_rate)
{
    uint64_t converted = 0;

    assert(kbit_rate);
    *kbit_rate = 0;

    vrmr_debug(NONE, "rate %u, unit %s", rate, unit);

    if (strcasecmp(unit, "kbit") == 0) {
        converted = rate;
    } else if (strcasecmp(unit, "mbit") == 0) {
        converted = (uint64_t) rate * 1024;
    } else if (strcasecmp(unit, "kbps") == 0) {
        converted = (uint64_t) rate * 8;
    } else if (strcasecmp(unit, "mbps") == 0) {
        converted = (uint64_t) rate * 1024 * 8;
    } else {
        vrmr_debug(LOW, "unknown rate unit '%s', using 0kbit.", unit);
        return (0);
    }

    if (converted > UINT32_MAX) {
        vrmr_error(-1, "Error",
                "rate %u %s is too large: maximum is %u kbit.", rate, unit,
                UINT32_MAX);
        return (-1);
    }

    *kbit_rate = (uint32_t) converted;

    return (0);
}

/* structure for storing an iptables rule in the queue.
 *
 * These are the 'same':
 * /sbin/tc class add dev eth2 parent 4:2 classid 4:12 htb rate 8192kbit ceil
 * 9216kbit prio 1 /sbin/tc class add dev eth2 parent 4:3 classid 4:12 htb rate
 * 8192kbit ceil 9216kbit prio 1
 */
struct shape_rule {
    uint16_t handle;
    uint16_t class;
    char cmd[VRMR_MAX_PIPE_COMMAND];
    char device[16];
};

/*  compare two shaping rules and return 1 if they match, 0 otherwise */
static int shaping_rulecmp(struct shape_rule *r1, struct shape_rule *r2)
{
    assert(r1 && r2);

    if (r1->handle == r2->handle && r1->class == r2->class &&
            strcmp(r1->device, r2->device) == 0) {
        return (1);
    }

    return (0);
}

/*  insert a new shape rule into the list, but first check if it is not
    a duplicate. If it is a dup, just drop it. */
static int shaping_ruleinsert(
        struct rule_scratch *rule, struct shape_rule *shape_rule)
{
    struct vrmr_list_node *d_node = NULL;
    struct shape_rule *listrule = NULL;

    assert(shape_rule && rule);

    for (d_node = rule->shaperulelist.top; d_node; d_node = d_node->next) {
        listrule = d_node->data;

        if (shaping_rulecmp(listrule, shape_rule) == 1) {
            free(shape_rule);
            return (0);
        }
    }

    if (vrmr_list_append(&rule->shaperulelist, shape_rule) == NULL) {
        vrmr_error(-1, "Internal Error", "vrmr_list_append() failed");
        return (-1);
    }

    return (0);
}

/*  queue the rule into the list, so we can inspect the rules for
    duplicates. We do this to prevent creating lots of duplicates
    especially for setups with lots of virtual interfaces.

    This function must _only_ be called from the normal rule creation
    function: shaping_shape_create_rule
    */
static int shaping_queue_rule(struct rule_scratch *rule, uint16_t handle,
        uint16_t class, char *device, char *cmd)
{
    assert(cmd && rule);

    struct shape_rule *shape_rule = malloc(sizeof(struct shape_rule));
    if (shape_rule == NULL) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (-1);
    }

    shape_rule->handle = handle;
    shape_rule->class = class;
    strlcpy(shape_rule->cmd, cmd, sizeof(shape_rule->cmd));
    strlcpy(shape_rule->device, device, sizeof(shape_rule->device));

    if (shaping_ruleinsert(rule, shape_rule) < 0)
        return (-1);

    return (0);
}
static int shaping_process_rule(
        struct vrmr_config *cnf, /*@null@*/ struct rule_set *ruleset, char *cmd)
{
    assert(cmd);

    if (ruleset != NULL) {
        char *buf = strdup(cmd);
        if (buf == NULL) {
            vrmr_error(-1, "Error", "strdup failed: %s", strerror(errno));
            return (-1);
        }

        if (vrmr_list_append(&ruleset->tc_rules, buf) == NULL) {
            vrmr_error(-1, "Internal Error", "appending rule to list failed");
            free(buf);
            return (-1);
        }
    } else {
        if (vrmr_pipe_command(cnf, cmd, VRMR_PIPE_VERBOSE) < 0)
            return (-1);
    }

    return (0);
}

/*  at the end of processing one vuurmuur rule, we should have a queue
    filled with tc rules, none of which are duplicate. This function
    passes them to process_rule */
int shaping_process_queued_rules(struct vrmr_config *cnf,
        /*@null@*/ struct rule_set *ruleset, struct rule_scratch *rule)
{
    struct vrmr_list_node *d_node = NULL;

    assert(rule);

    for (d_node = rule->shaperulelist.top; d_node; d_node = d_node->next) {
        struct shape_rule *r = d_node->data;

        if (shaping_process_rule(cnf, ruleset, r->cmd) < 0) {
            return (-1);
        }
    }

    return (0);
}

/*
 * Remove the root qdisc (and thus all classes) from the interfaces
 * where vuurmuur installed one
 *
 * Returns 0: ok -1: error
 */
int shaping_clear_interfaces(struct vrmr_config *cnf,
        struct vrmr_interfaces *interfaces, /*@null@*/ struct rule_set *ruleset)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /* if have no tc, no shaping is possible */
    if (strcmp(cnf->tc_location, "") == 0)
        return (0);

    for (d_node = interfaces->list.top; d_node != NULL; d_node = d_node->next) {
        iface_ptr = d_node->data;

        /* remove the root qdisc only when it is an htb, the type the
         * shape script installs: the per-interface handle is not
         * stable (assigned in list order per shaped interface, and
         * unique across interfaces for the cross-interface class
         * references), so the type, not the handle, identifies
         * vuurmuur's own root. Third-party qdiscs of other types
         * (noqueue, fq, qfq, ...) are kept; a third-party htb root
         * is the one documented residual. A stale root (shaping
         * just disabled, or down-then-up) is removed so the next
         * 'qdisc add ... root' cannot fail on it */
        if (strcmp(iface_ptr->device, "") != 0 &&
                iface_ptr->device_virtual == FALSE) {
            snprintf(cmd, sizeof(cmd),
                    "if %s qdisc show dev %s root 2> /dev/null | "
                    "grep -q '^qdisc htb'; then "
                    "%s qdisc del dev %s root 2> /dev/null > /dev/null; fi",
                    cnf->tc_location, iface_ptr->device,
                    cnf->tc_location, iface_ptr->device);

            vrmr_debug(NONE, "cmd \"%s\"", cmd);

            if (shaping_process_rule(cnf, ruleset, cmd) < 0)
                return (-1);
        }
    }

    /* special case: in ruleset mode, if we have no shaping configs
     * the config removal command will make the shape script return
     * an error code. So we add the 'true' command so it won't fail.
     */
    if (ruleset) {
        if (shaping_process_rule(cnf, ruleset, "true") < 0)
            return (-1);
    }

    return (0);
}

static int shaping_setup_interface_classes(struct vrmr_config *cnf,
        struct vrmr_interfaces *interfaces, struct vrmr_interface *iface_ptr,
        /*@null@*/ struct rule_set *ruleset)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *inner_iface_ptr = NULL;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    uint32_t rate = 0;
    uint32_t iface_rate = 0;

    /* create this interface's class */

    if (shaping_convert_rate(iface_ptr->bw_out, iface_ptr->bw_out_unit,
                &iface_rate) < 0)
        return (-1);
    if (iface_rate == 0) {
        vrmr_error(-1, "Error",
                "interface '%s' has an invalid out bandwidth configured.",
                iface_ptr->name);
        return (-1);
    }

    /* tc class add dev ppp0 parent 1: classid 1:1 htb rate 512kbit */
    snprintf(cmd, sizeof(cmd),
            "%s class add dev %s parent %u: classid %u:1 htb rate %ukbit",
            cnf->tc_location, iface_ptr->device, iface_ptr->shape_handle,
            iface_ptr->shape_handle, iface_rate);

    vrmr_debug(NONE, "cmd \"%s\"", cmd);

    if (shaping_process_rule(cnf, ruleset, cmd) < 0)
        return (-1);

    /* create classes for the other interfaces */
    for (d_node = interfaces->list.top; d_node != NULL; d_node = d_node->next) {
        inner_iface_ptr = d_node->data;

        if (iface_ptr != inner_iface_ptr && /* don't add a class for yourself */
                vrmr_is_shape_interface(inner_iface_ptr) == 1) {
            if (shaping_convert_rate(inner_iface_ptr->bw_in,
                        inner_iface_ptr->bw_in_unit, &rate) < 0)
                return (-1);
            if (rate == 0) {
                vrmr_error(-1, "Error",
                        "interface '%s' has an invalid in bandwidth "
                        "configured.",
                        inner_iface_ptr->name);
                return (-1);
            }
            if (iface_rate < rate)
                rate = iface_rate;

            /* tc class add dev ppp0 parent 1: classid 1:1 htb rate 512kbit */
            snprintf(cmd, sizeof(cmd),
                    "%s class add dev %s parent %u: classid %u:%u htb rate "
                    "%ukbit",
                    cnf->tc_location, iface_ptr->device,
                    iface_ptr->shape_handle, iface_ptr->shape_handle,
                    inner_iface_ptr->shape_handle, rate);

            vrmr_debug(NONE, "cmd \"%s\"", cmd);

            if (shaping_process_rule(cnf, ruleset, cmd) < 0)
                return (-1);
        }
    }

    return (0);
}

int shaping_setup_roots(struct vrmr_config *cnf,
        struct vrmr_interfaces *interfaces, /*@null@*/ struct rule_set *ruleset)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    uint16_t handle = 2; /* start at 2 so the parents can be parent:current */
    uint32_t bw_in = 0, bw_out = 0;

    /* if have no tc, no shaping is possible */
    if (strcmp(cnf->tc_location, "") == 0)
        return (0);

    /* assign handle id's */
    for (d_node = interfaces->list.top; d_node != NULL; d_node = d_node->next) {
        iface_ptr = d_node->data;
        vrmr_debug(NONE, "interface %s", iface_ptr->name);

        if (vrmr_is_shape_interface(iface_ptr) == 1) {
            /* htb classes need a positive rate; without a configured
             * bandwidth or a unit that converts it, the tc script would fail
             * with rate 0kbit and the whole ruleset apply would fail */
            if (shaping_convert_rate(
                        iface_ptr->bw_in, iface_ptr->bw_in_unit, &bw_in) < 0 ||
                    shaping_convert_rate(iface_ptr->bw_out,
                            iface_ptr->bw_out_unit, &bw_out) < 0)
                return (-1);
            if (bw_in == 0 || bw_out == 0) {
                vrmr_error(-1, "Error",
                        "interface '%s' is shaped but has an invalid "
                        "in/out bandwidth configured.",
                        iface_ptr->name);
                return (-1);
            }

            iface_ptr->shape_handle = handle;
            handle++;
        }
    }
    interfaces->shape_handle = handle;

    /* setup the roots and interface classes */
    for (d_node = interfaces->list.top; d_node != NULL; d_node = d_node->next) {
        iface_ptr = d_node->data;
        vrmr_debug(NONE, "interface %s", iface_ptr->name);

        if (vrmr_is_shape_interface(iface_ptr) == 1) {
            snprintf(cmd, sizeof(cmd),
                    "%s qdisc add dev %s root handle %u: htb default %u",
                    cnf->tc_location, iface_ptr->device,
                    iface_ptr->shape_handle, handle);

            vrmr_debug(NONE, "cmd \"%s\"", cmd);

            if (shaping_process_rule(cnf, ruleset, cmd) < 0)
                return (-1);

            handle++;

            if (shaping_setup_interface_classes(
                        cnf, interfaces, iface_ptr, ruleset) < 0)
                return (-1);
        }
    }

    return (0);
}

/* add a rate to the iface. If the rate is 0 use the default rate */
static int shaping_add_rate_to_iface(
        struct vrmr_interface *iface_ptr, uint32_t rate, char *unit)
{
    uint32_t kbit_rate = 0;

    vrmr_debug(NONE, "rate %u, unit %s", rate, unit);

    if (shaping_convert_rate(rate, unit, &kbit_rate) < 0)
        return (-1);

    vrmr_debug(NONE, "kbit rate %u", kbit_rate);

    if (kbit_rate > 0) {
        iface_ptr->total_shape_rate += kbit_rate;
        iface_ptr->total_shape_rules++;
    } else {
        iface_ptr->total_default_shape_rules++;
    }

    return (0);
}

static int shaping_add_rate_to_list(
        struct vrmr_list *list, uint32_t rate, char *unit)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;

    for (d_node = list->top; d_node != NULL; d_node = d_node->next) {
        iface_ptr = d_node->data;

        if (shaping_add_rate_to_iface(iface_ptr, rate, unit) < 0)
            return (-1);
    }

    return (0);
}

/* Resolve a rule endpoint to interfaces the same way rule creation does:
 * networks carry effective interfaces (direct + VIA), zones expand to their
 * child networks, and hosts/groups use the parent network's interfaces. */
static int shaping_add_rate_to_zone(struct vrmr_zone *zone,
        struct vrmr_zones *zones, uint32_t rate, char *unit)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_list *ifaces = NULL;

    if (zone == NULL)
        return (0);

    if (zone->type == VRMR_TYPE_NETWORK || zone->type == VRMR_TYPE_HOST ||
            zone->type == VRMR_TYPE_GROUP) {
        ifaces = vrmr_zones_effective_interface_list(zone);
        return (ifaces != NULL ? shaping_add_rate_to_list(ifaces, rate, unit)
                               : 0);
    }

    if (zone->type == VRMR_TYPE_ZONE) {
        for (d_node = zones->list.top; d_node != NULL;
                d_node = d_node->next) {
            struct vrmr_zone *net_ptr = d_node->data;

            if (net_ptr != NULL && net_ptr->type == VRMR_TYPE_NETWORK &&
                    strcmp(net_ptr->zone_name, zone->name) == 0) {
                ifaces = vrmr_zones_effective_interface_list(net_ptr);
                if (ifaces != NULL &&
                        shaping_add_rate_to_list(ifaces, rate, unit) < 0)
                    return (-1);
            }
        }
        return (0);
    }

    return (0);
}

/* Find out per interface what the minimal default rate of shaping
 * rules should be. This is used for the default rule and for rules
 * that don't define a rate (in_min or out_min options).
 *
 * We do this by looking at what part of the available bw is already
 * commited explicitly in the rules and equally dividing what is left
 * to the remaining shape rules. In case the bw is over committed,
 * we use a default rate of the max bw devided by the total number
 * of shape rules.
 *

 * call after analyzing the rules */
int shaping_determine_minimal_default_rates(
        struct vrmr_interfaces *interfaces, struct vrmr_zones *zones,
        struct vrmr_rules *rules)
{
    struct vrmr_list_node *d_node = NULL, *d_node_iface = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    uint32_t rate = 0;

    assert(interfaces && zones && rules);

    for (d_node_iface = interfaces->list.top; d_node_iface != NULL;
            d_node_iface = d_node_iface->next) {
        iface_ptr = d_node_iface->data;

        iface_ptr->total_shape_rate = 0;
        iface_ptr->total_shape_rules = 0;
        iface_ptr->total_default_shape_rules = 0;
    }

    for (d_node = rules->list.top; d_node != NULL; d_node = d_node->next) {
        rule_ptr = d_node->data;

        /* a rule that drops or rejects the traffic cannot shape it, so its
         * committed rate must not reduce the budget of the passing rules */
        if (rule_ptr->active == TRUE && rule_ptr->action != VRMR_AT_DROP &&
                rule_ptr->action != VRMR_AT_REJECT) {
            /* look at src */
            if (rule_ptr->opt != NULL && (rule_ptr->opt->bw_in_min > 0 ||
                                                 rule_ptr->opt->bw_in_max > 0 ||
                                                 rule_ptr->opt->prio > 0)) {
                if (rule_ptr->rulecache.from != NULL) {
                    if (shaping_add_rate_to_zone(rule_ptr->rulecache.from,
                                zones, rule_ptr->opt->bw_in_min,
                                rule_ptr->opt->bw_in_min_unit) < 0)
                        return (-1);
                } else if (rule_ptr->rulecache.from_any == TRUE) {
                    if (shaping_add_rate_to_list(&interfaces->list,
                                rule_ptr->opt->bw_in_min,
                                rule_ptr->opt->bw_in_min_unit) < 0)
                        return (-1);
                }
            }

            /* look at dst */
            if (rule_ptr->opt != NULL &&
                    (rule_ptr->opt->bw_out_min > 0 ||
                            rule_ptr->opt->bw_out_max > 0 ||
                            rule_ptr->opt->prio > 0)) {
                if (rule_ptr->rulecache.to != NULL) {
                    if (shaping_add_rate_to_zone(rule_ptr->rulecache.to, zones,
                                rule_ptr->opt->bw_out_min,
                                rule_ptr->opt->bw_out_min_unit) < 0)
                        return (-1);
                } else if (rule_ptr->rulecache.to_any == TRUE) {
                    if (shaping_add_rate_to_list(&interfaces->list,
                                rule_ptr->opt->bw_out_min,
                                rule_ptr->opt->bw_out_min_unit) < 0)
                        return (-1);
                }
            }
        }
    }

    /* calculate the default rate per interface */
    for (d_node_iface = interfaces->list.top; d_node_iface != NULL;
            d_node_iface = d_node_iface->next) {
        iface_ptr = d_node_iface->data;

        if (vrmr_is_shape_interface(iface_ptr) == 1) {
            if (shaping_convert_rate(
                        iface_ptr->bw_out, iface_ptr->bw_out_unit, &rate) < 0)
                return (-1);
            if (rate == 0) {
                vrmr_error(-1, "Error",
                        "interface '%s' is shaped but has an invalid out "
                        "bandwidth configured.",
                        iface_ptr->name);
                return (-1);
            }

            vrmr_debug(NONE,
                    "total rate %u, total rules %u, rules using default rate "
                    "%u",
                    iface_ptr->total_shape_rate, iface_ptr->total_shape_rules,
                    iface_ptr->total_default_shape_rules);

            /* over commit */
            if (iface_ptr->total_shape_rate > rate) {
                vrmr_warning(VR_WARN,
                        "bandwidth over committed on interface %s: %ukbit > "
                        "%ukbit.",
                        iface_ptr->name, iface_ptr->total_shape_rate, rate);

                /* the default rate will be the max interface rate / number of
                 * total rules */
                iface_ptr->shape_default_rate =
                        iface_ptr->total_shape_rules > 0
                                ? rate / iface_ptr->total_shape_rules
                                : 0;
            }
            /* no shaping rules at all: use a simple default */
            else if (iface_ptr->total_default_shape_rules == 0) {
                iface_ptr->shape_default_rate = rate / 10;
            } else {
                /* the default rate is max interface rate minus already
                 * explictly commited rate
                 * devided by the number of rules using the default rate */
                iface_ptr->shape_default_rate =
                        (rate - iface_ptr->total_shape_rate) /
                        iface_ptr->total_default_shape_rules;
            }

            /* tc rejects an htb class with rate 0kbit, and a class without an
             * explicit rate uses this value: never let the division round
             * down to a rate that cannot be installed */
            if (iface_ptr->shape_default_rate == 0) {
                vrmr_warning(VR_WARN,
                        "default shaping rate for interface %s would be 0kbit, "
                        "using 1kbit.",
                        iface_ptr->name);
                iface_ptr->shape_default_rate = 1;
            }

            vrmr_debug(NONE, "default rate on %s is %ukbit", iface_ptr->name,
                    iface_ptr->shape_default_rate);
        }
    }

    return (0);
}

/* create the default rule per interface. This rule will be used when
 * no class is picked. */
int shaping_create_default_rules(struct vrmr_config *cnf,
        struct vrmr_interfaces *interfaces, /*@null@*/ struct rule_set *ruleset)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    uint16_t handle = 0;
    uint32_t rate = 0;

    handle = interfaces->shape_handle;

    for (d_node = interfaces->list.top; d_node != NULL; d_node = d_node->next) {
        iface_ptr = d_node->data;

        if (vrmr_is_shape_interface(iface_ptr) == 1) {
            if (shaping_convert_rate(
                        iface_ptr->bw_out, iface_ptr->bw_out_unit, &rate) < 0)
                return (-1);
            if (rate == 0) {
                vrmr_error(-1, "Error",
                        "interface '%s' is shaped but has an invalid out "
                        "bandwidth configured.",
                        iface_ptr->name);
                return (-1);
            }

            /* tc class add dev ppp0 parent 1:1 classid 1:100 htb rate 15kbit
             * ceil 512kbit prio 3 tc qdisc add dev ppp0 parent 1:100 handle
             * 100: sfq perturb 10 */
            snprintf(cmd, sizeof(cmd),
                    "%s class add dev %s parent %u:1 classid %u:%u htb rate "
                    "%ukbit ceil %ukbit prio 3", /* TODO prio should
                                                    configurable */
                    cnf->tc_location, iface_ptr->device,
                    iface_ptr->shape_handle, iface_ptr->shape_handle, handle,
                    iface_ptr->shape_default_rate, rate);

            vrmr_debug(NONE, "cmd \"%s\"", cmd);

            if (shaping_process_rule(cnf, ruleset, cmd) < 0)
                return (-1);

            snprintf(cmd, sizeof(cmd),
                    "%s qdisc add dev %s parent %u:%u handle %u: sfq perturb "
                    "10",
                    cnf->tc_location, iface_ptr->device,
                    iface_ptr->shape_handle, handle, handle);

            vrmr_debug(NONE, "cmd \"%s\"", cmd);

            if (shaping_process_rule(cnf, ruleset, cmd) < 0)
                return (-1);

            handle++;
        }
    }

    interfaces->shape_handle = handle;

    return (0);
}

int shaping_shape_create_rule(struct vrmr_config *cnf,
        struct rule_scratch *rule, struct vrmr_interface *shape_iface_ptr,
        struct vrmr_interface *class_iface_ptr, uint16_t class, uint32_t rate,
        char *rate_unit, uint32_t ceil, char *ceil_unit, uint8_t prio)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    uint16_t class_handle = 1;

    if (strcmp(cnf->tc_location, "") == 0)
        return (0);

    if (vrmr_is_shape_interface(shape_iface_ptr) == 0)
        return (0);

    vrmr_debug(NONE, "shape on interface %s (handle %u)", shape_iface_ptr->name,
            shape_iface_ptr->shape_handle);

    if (vrmr_is_shape_interface(class_iface_ptr) == 1) {
        class_handle = class_iface_ptr->shape_handle;

        vrmr_debug(NONE, "class of interface %s (handle %u)",
                class_iface_ptr->name, class_iface_ptr->shape_handle);
    }

    /* convert rates to kbit */
    if (shaping_convert_rate(rate, rate_unit, &rate) < 0 ||
            shaping_convert_rate(ceil, ceil_unit, &ceil) < 0)
        return (-1);
    vrmr_debug(NONE, "rate %u, ceil %u", rate, ceil);

    /* use defaults for unused settings */
    if (prio == 0)
        prio = 3;
    if (rate == 0)
        rate = shape_iface_ptr->shape_default_rate;
    if (ceil == 0) {
        if (shaping_convert_rate(shape_iface_ptr->bw_out,
                    shape_iface_ptr->bw_out_unit, &ceil) < 0)
            return (-1);
    }

    /* in some cases class_iface_ptr and shape_iface_ptr are the same
     * in that case use :1 */
    if (class_handle == shape_iface_ptr->shape_handle)
        class_handle = 1;

    /* tc class add dev eth0 parent 3:3 classid 3:160 htb rate 5mbit ceil 10mbit
     * prio 1 tc qdisc add dev eth0 parent 3:160 handle 127: sfq perturb 10
     */
    snprintf(cmd, sizeof(cmd),
            "%s class add dev %s parent %u:%u classid %u:%u htb rate %ukbit "
            "ceil %ukbit prio %u",
            cnf->tc_location, shape_iface_ptr->device,
            shape_iface_ptr->shape_handle, class_handle,
            shape_iface_ptr->shape_handle, class, rate, ceil, prio);

    vrmr_debug(NONE, "cmd %s", cmd);

    if (shaping_queue_rule(rule, shape_iface_ptr->shape_handle, class,
                shape_iface_ptr->device, cmd) < 0)
        return (-1);

    snprintf(cmd, sizeof(cmd),
            "%s qdisc add dev %s parent %u:%u handle %u: sfq perturb 10",
            cnf->tc_location, shape_iface_ptr->device,
            shape_iface_ptr->shape_handle, class, class);

    vrmr_debug(NONE, "cmd %s", cmd);

    if (shaping_queue_rule(rule, class, 0, shape_iface_ptr->device, cmd) < 0)
        return (-1);

    return (0);
}
