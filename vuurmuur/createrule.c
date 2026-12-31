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

/* iptables tables */
#define TB_FILTER "-t filter"
#define TB_MANGLE "-t mangle"
#define TB_NAT "-t nat"
#define TB_RAW "-t raw"

/* iptables chains */
#define CH_PREROUTING "-A PREROUTING"
#define CH_INPUT "-A INPUT"
#define CH_FORWARD "-A FORWARD"
#define CH_OUTPUT "-A OUTPUT"
#define CH_POSTROUTING "-A POSTROUTING"
#define CH_BLOCKLIST "-A BLOCKLIST"
#define CH_BLOCKTARGET "-A BLOCK"
#define CH_ANTISPOOF "-A ANTISPOOF"
#define CH_BADTCP "-A BADTCP"
#define CH_SYNLIMITTARGET "-A SYNLIMIT"
#define CH_UDPLIMITTARGET "-A UDPLIMIT"
#define CH_TCPRESETTARGET "-A TCPRESET"
#define CH_NEWACCEPT "-A NEWACCEPT"
#define CH_NEWQUEUE "-A NEWQUEUE"
#define CH_NEWNFQUEUE "-A NEWNFQUEUE"
#define CH_ESTRELNFQUEUE "-A ESTRELNFQUEUE"
#define CH_NEWNFLOG "-A NEWNFLOG"
#define CH_ESTRELNFLOG "-A ESTRELNFLOG"

/* use -I for classify rules so the rules get in
 * reverse order */
#define CH_SHAPE_IN "-I SHAPEIN"
#define CH_SHAPE_OUT "-I SHAPEOUT"
#define CH_SHAPE_FW "-I SHAPEFW"

#define SRCDST_SOURCE (char)0
#define SRCDST_DESTINATION (char)1

/*  structure for storing an iptables rule in the queue. */
struct iptables_rule {
    int ipv; /**< VRMR_IPV4 or VRMR_IPV6 */
    char *table;
    char *chain;
    char cmd[VRMR_MAX_PIPE_COMMAND];
    uint64_t packets;
    uint64_t bytes;
};

static char *create_state_string(
        struct vrmr_config *conf, int ipv, struct vrmr_iptcaps *iptcap)
{
    if (ipv == VRMR_IPV4) {
        if (conf->vrmr_check_iptcaps == FALSE ||
                iptcap->match_conntrack == TRUE)
            return "-m conntrack --ctstate";
        else
            return "-m state --state";
    } else {
        if (conf->vrmr_check_iptcaps == FALSE
#ifdef IPV6_ENABLED
                || iptcap->match_ip6_conntrack == TRUE
#endif
        )
            return "-m conntrack --ctstate";
        else
            return "-m state --state";
    }
}

/* Whether the state match create_state_string() emits is available for this
 * address family: conntrack is preferred, state is the fallback. */
static bool state_match_usable(struct vrmr_config *conf,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    if (conf->vrmr_check_iptcaps == FALSE)
        return true;
    if (VR_CAP(ipv, iptcap->match_conntrack, iptcap->match_ip6_conntrack) ==
            TRUE)
        return true;
    return VR_CAP(ipv, iptcap->match_state, iptcap->match_ip6_state) == TRUE;
}

/* Whether the connmark state scheme can work for this address family:
 * setting mark 1 needs the mangle table and the CONNMARK target, while
 * matching it needs the connmark match. Emitting mark-guarded rules without
 * a setter makes every accepted/ESTABLISHED packet fall through to DROP. */
static bool connmark_usable(struct vrmr_config *conf,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    if (conf->vrmr_check_iptcaps == FALSE)
        return true;
    if (VR_CAP(ipv, iptcap->table_mangle, iptcap->table_ip6_mangle) == FALSE)
        return false;
    if (VR_CAP(ipv, iptcap->match_connmark, iptcap->match_ip6_connmark) == FALSE)
        return false;
    if (VR_CAP(ipv, iptcap->target_connmark, iptcap->target_ip6_connmark) ==
            FALSE)
        return false;
    return true;
}

/*
    this function empties the string if either ipaddress and/or netmask are
   empty.
 */
static void create_srcdst_string(char mode, const char *ipaddress,
        const char *netmask, char *resultstr, size_t size)
{
    int result = 0;

    assert(resultstr && ipaddress && netmask);

    /* clear */
    memset(resultstr, 0, size);

    /* handle here that ipaddress or netmask */
    if (ipaddress[0] != '\0' && netmask[0] != '\0') {
        /* create the string */
        if (mode == SRCDST_SOURCE)
            result = snprintf(resultstr, size, "-s %s/%s", ipaddress, netmask);
        else
            result = snprintf(resultstr, size, "-d %s/%s", ipaddress, netmask);

        if (result >= (int)size) {
            vrmr_error(-1, "Error", "buffer overrun");
            return;
        }
    }
}

/* ICMP and ICMPv6 match type/code instead of ports, so the reverse rule
 * cannot swap --sport/--dport: mirror the type match and map the echo
 * request to the echo reply. */
static int rule_proto_is_icmp(const struct rule_scratch *rule)
{
    assert(rule);

    return strcmp(rule->proto, "-p icmp -m icmp") == 0 ||
           strcmp(rule->proto, "-p icmpv6 -m icmpv6") == 0;
}

/* The service protocol carries TCP/UDP-style ports (not ICMP type/code). */
static bool rule_has_port_protocol(const struct rule_scratch *rule)
{
    assert(rule);

    return rule->portrange_ptr != NULL &&
           vrmr_protocol_has_ports(rule->portrange_ptr->protocol);
}

static void create_icmp_reverse_type(
        const struct rule_scratch *rule, char *dst, size_t size)
{
    assert(rule && dst);

    if (strcmp(rule->proto, "-p icmp -m icmp") == 0 &&
            strcmp(rule->temp_dst_port, "--icmp-type 8/0") == 0) {
        (void)strlcpy(dst, "--icmp-type 0/0", size);
    } else if (strcmp(rule->proto, "-p icmp -m icmp") == 0 &&
            strcmp(rule->temp_dst_port, "--icmp-type 8") == 0) {
        (void)strlcpy(dst, "--icmp-type 0", size);
    } else if (strcmp(rule->proto, "-p icmpv6 -m icmpv6") == 0 &&
            strcmp(rule->temp_dst_port, "--icmpv6-type 128/0") == 0) {
        (void)strlcpy(dst, "--icmpv6-type 129/0", size);
    } else if (strcmp(rule->proto, "-p icmpv6 -m icmpv6") == 0 &&
            strcmp(rule->temp_dst_port, "--icmpv6-type 128") == 0) {
        (void)strlcpy(dst, "--icmpv6-type 129", size);
    } else {
        (void)strlcpy(dst, rule->temp_dst_port, size);
    }
}

static int pipe_iptables_command(
        struct vrmr_config *conf, char *table, char *chain, char *cmd)
{
    char str[VRMR_MAX_PIPE_COMMAND] = "";

    assert(cmd && table && chain);

    /* assemble the command string */
    if (snprintf(str, sizeof(str), "%s %s %s %s", conf->iptables_location,
                table, chain, cmd) >= (int)sizeof(str)) {
        vrmr_error(-1, "Error", "iptables command creation overflow");
        return (-1);
    }

    /* create the rule */
    if (vrmr_pipe_command(conf, str, VRMR_PIPE_VERBOSE) < 0) {
        vrmr_error(-1, "Error", "creating rule failed");
        return (-1);
    }

    return (0);
}

#ifdef IPV6_ENABLED
static int pipe_ip6tables_command(
        struct vrmr_config *conf, char *table, char *chain, char *cmd)
{
    char str[VRMR_MAX_PIPE_COMMAND] = "";

    assert(cmd && table && chain);

    /* assemble the command string */
    if (snprintf(str, sizeof(str), "%s %s %s %s", conf->ip6tables_location,
                table, chain, cmd) >= (int)sizeof(str)) {
        vrmr_error(-1, "Error", "iptables command creation overflow");
        return (-1);
    }

    /* create the rule */
    if (vrmr_pipe_command(conf, str, VRMR_PIPE_VERBOSE) < 0) {
        vrmr_error(-1, "Error", "creating rule failed");
        return (-1);
    }

    return (0);
}
#endif /* IPV6_ENABLED */

/*  compare two struct iptables_rule structs and return 1 if they match, 0
 * otherwise */
static int iptrulecmp(struct iptables_rule *r1, struct iptables_rule *r2)
{
    assert(r1 && r2);

    if (r1->ipv == r2->ipv && r1->table == r2->table &&
            r1->chain == r2->chain && strcmp(r1->cmd, r2->cmd) == 0 &&
            r1->packets == r2->packets && r1->bytes == r2->bytes) {
        return (1);
    }

    return (0);
}

/*  insert a new struct iptables_rule struct into the list, but first check if
   it is not a duplicate. If it is a dup, just drop it. */
static int iptrule_insert(
        struct rule_scratch *rule, struct iptables_rule *iptrule)
{
    struct vrmr_list_node *d_node = NULL;
    struct iptables_rule *listrule = NULL;

    assert(iptrule && rule);

    for (d_node = rule->iptrulelist.top; d_node; d_node = d_node->next) {
        listrule = d_node->data;

        if (iptrulecmp(listrule, iptrule) == 1) {
            free(iptrule);
            return (0);
        }
    }

    if (vrmr_list_append(&rule->iptrulelist, iptrule) == NULL) {
        vrmr_error(-1, "Internal Error", "vrmr_list_append() failed");
        return (-1);
    }

    return (0);
}

/*  queue the rule into the list, so we can inspect the rules for
    duplicates. We do this to prevent creating lots of duplicates
    especially for setups with lots of virtual interfaces.

    This function must _only_ be called from the normal rule creation
    functions, not from pre-rules, post-rules, etc.
    */
static int queue_rule(struct rule_scratch *rule, char *table, char *chain,
        char *cmd, uint64_t packets, uint64_t bytes)
{
    assert(cmd && table && chain && rule);

    if (strncmp(chain, "-A ACC-", 7) == 0) {
        vrmr_error(-1, "Internal Error",
                "parameter problem: "
                "cannot use this function for custom chains");
        return (-1);
    }

    struct iptables_rule *iptrule = malloc(sizeof(struct iptables_rule));
    if (iptrule == NULL) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (-1);
    }

    iptrule->ipv = rule->ipv;
    iptrule->table = table;
    iptrule->chain = chain;
    strlcpy(iptrule->cmd, cmd, sizeof(iptrule->cmd));
    iptrule->packets = packets;
    iptrule->bytes = bytes;

    if (iptrule_insert(rule, iptrule) < 0)
        return (-1);

    return (0);
}

/**
 *  \brief pass the rule to either the ruleset or to pipe-command
 *
 *  \param ipv VRMR_IPV4 or VRMR_IPV6
 */
static int process_rule(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, int ipv, char *table, char *chain,
        char *cmd, uint64_t packets, uint64_t bytes)
{
    assert(cmd && table && chain);

    if (ruleset == NULL) {
        /* not in ruleset mode */
        if (ipv == VRMR_IPV4) {
            return (pipe_iptables_command(conf, table, chain, cmd));
#ifdef IPV6_ENABLED
        } else {
            return (pipe_ip6tables_command(conf, table, chain, cmd));
#endif
        }
    } else if (ruleset->ipv != ipv) {
        return 0;
    }

    vrmr_debug(
            HIGH, "packets: %" PRIu64 ", bytes: %" PRIu64 ".", packets, bytes);

    if (strcmp(table, TB_FILTER) == 0) {
        if (strcmp(chain, CH_INPUT) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_input, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_FORWARD) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_forward, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_OUTPUT) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_output, chain, cmd, packets, bytes));

        else if (strcmp(chain, CH_BLOCKTARGET) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_blocktarget, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_BLOCKLIST) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_blocklist, chain, cmd, packets, bytes));

        else if (strcmp(chain, CH_BADTCP) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_badtcp, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_ANTISPOOF) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_antispoof, chain, cmd, packets, bytes));

        else if (strcmp(chain, CH_SYNLIMITTARGET) == 0)
            return (ruleset_add_rule_to_set(&ruleset->filter_synlimittarget,
                    chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_UDPLIMITTARGET) == 0)
            return (ruleset_add_rule_to_set(&ruleset->filter_udplimittarget,
                    chain, cmd, packets, bytes));

        else if (strcmp(chain, CH_NEWACCEPT) == 0)
            return (ruleset_add_rule_to_set(&ruleset->filter_newaccepttarget,
                    chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_NEWNFQUEUE) == 0)
            return (ruleset_add_rule_to_set(&ruleset->filter_newnfqueuetarget,
                    chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_ESTRELNFQUEUE) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_estrelnfqueuetarget, chain, cmd, packets,
                    bytes));
        else if (strcmp(chain, CH_NEWNFLOG) == 0)
            return (ruleset_add_rule_to_set(&ruleset->filter_newnflogtarget,
                    chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_ESTRELNFLOG) == 0)
            return (ruleset_add_rule_to_set(&ruleset->filter_estrelnflogtarget,
                    chain, cmd, packets, bytes));

        else if (strcmp(chain, CH_TCPRESETTARGET) == 0)
            return (ruleset_add_rule_to_set(&ruleset->filter_tcpresettarget,
                    chain, cmd, packets, bytes));

        /* accounting have dynamic chain names */
        else if (strncmp(chain, "-A ACC-", 7) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->filter_accounting, chain, cmd, packets, bytes));
    } else if (strcmp(table, TB_MANGLE) == 0) {
        if (strcmp(chain, CH_PREROUTING) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->mangle_preroute, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_INPUT) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->mangle_input, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_FORWARD) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->mangle_forward, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_OUTPUT) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->mangle_output, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_POSTROUTING) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->mangle_postroute, chain, cmd, packets, bytes));
        if (ipv == VRMR_IPV4) {
            if (strcmp(chain, CH_SHAPE_IN) == 0)
                return (ruleset_add_rule_to_set(
                        &ruleset->mangle_shape_in, chain, cmd, packets, bytes));
            else if (strcmp(chain, CH_SHAPE_OUT) == 0)
                return (ruleset_add_rule_to_set(&ruleset->mangle_shape_out,
                        chain, cmd, packets, bytes));
            else if (strcmp(chain, CH_SHAPE_FW) == 0)
                return (ruleset_add_rule_to_set(
                        &ruleset->mangle_shape_fw, chain, cmd, packets, bytes));
        }
    } else if (strcmp(table, TB_NAT) == 0) {
        if (strcmp(chain, CH_PREROUTING) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->nat_preroute, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_OUTPUT) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->nat_output, chain, cmd, packets, bytes));
        else if (strcmp(chain, CH_POSTROUTING) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->nat_postroute, chain, cmd, packets, bytes));
    } else if (strcmp(table, TB_RAW) == 0) {
        if (strcmp(chain, CH_PREROUTING) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->raw_preroute, chain, cmd, packets, bytes));
        if (strcmp(chain, CH_OUTPUT) == 0)
            return (ruleset_add_rule_to_set(
                    &ruleset->raw_output, chain, cmd, packets, bytes));
    }

    /* default case, should never happen */
    return (-1);
}

/*  at the end of processing one vuurmuur rule, we should have a queue
    filled with iptables rules, none of which are duplicate. This function
    passes them to process_rule */
int process_queued_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct rule_scratch *rule)
{
    struct vrmr_list_node *d_node = NULL;

    assert(rule);

    for (d_node = rule->iptrulelist.top; d_node; d_node = d_node->next) {
        struct iptables_rule *r = d_node->data;

        if (process_rule(conf, ruleset, r->ipv, r->table, r->chain, r->cmd,
                    r->packets, r->bytes) < 0) {
            return (-1);
        }
    }

    return (0);
}

/*  create_rule_input

    Creates a rule in the input chain.

    Returncodes:
        -1: error
         0: ok
*/

/* conntrack helpers without an IPv6 counterpart (kernel helpers
 * registered for AF_INET only) */
static bool vr_helper_ipv4_only(int ipv, const char *helper)
{
    if (ipv != VRMR_IPV6)
        return (false);

    return (strcmp(helper, "irc") == 0 || strcmp(helper, "pptp") == 0);
}

/* conntrack helpers are registered for one L4 protocol in the kernel:
 * xt_CT/xt_helper reject e.g. -p udp --helper ftp. Unknown helper names are
 * left to the kernel instead of guessing their protocol. */
bool vr_helper_proto_compatible(const char *helper, int protocol)
{
    /* TCP-only helpers */
    if (strcmp(helper, "ftp") == 0 || strcmp(helper, "irc") == 0 ||
            strcmp(helper, "pptp") == 0)
        return (protocol == 6);

    /* UDP-only helpers */
    if (strcmp(helper, "tftp") == 0 || strcmp(helper, "amanda") == 0 ||
            strcmp(helper, "netbios-ns") == 0 || strcmp(helper, "snmp") == 0)
        return (protocol == 17);

    return (true);
}

static bool vr_helper_applicable(const struct rule_scratch *rule)
{
    if (rule->helper[0] == '\0')
        return (false);

    if (vr_helper_ipv4_only(rule->ipv, rule->helper))
        return (false);

    if (rule->portrange_ptr != NULL &&
            !vr_helper_proto_compatible(
                    rule->helper, rule->portrange_ptr->protocol))
        return (false);

    return (true);
}

int create_rule_input(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "",
         stripped_proto[sizeof(rule->proto)] = ""; /* stripped of --syn */
    char temp_src_port[sizeof(rule->temp_src_port)] = "",
         temp_dst_port[sizeof(rule->temp_dst_port)] = "";
    char input_device[sizeof(rule->from_int) + 3] = "";
    char reverse_input_device[sizeof(rule->from_int) + 3] = "";
    unsigned long nfmark = 0;

    assert(rule && create && iptcap);

    /* check caps */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (VR_CAP(rule->ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == FALSE &&
                vrmr_action_is_nfqueue(rule->action)) {
            vrmr_warning("Warning", "input rule not "
                                    "created: NFQUEUE not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE &&
                   vrmr_action_is_nflog(rule->action)) {
            vrmr_warning("Warning", "input rule not "
                                    "created: NFLOG not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_reject, iptcap->target_ip6_reject) == FALSE &&
                   vrmr_action_is_reject(rule->action)) {
            vrmr_warning("Warning", "input rule not "
                                    "created: REJECT not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        }
    }

    /* handle empty device (virtual) */
    if (rule->from_int[0] != '\0')
        snprintf(input_device, sizeof(input_device), "-i %s", rule->from_int);

    /* create source and destination strings */
    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
            rule->temp_dst, sizeof(rule->temp_dst));

    /* create the rule */
    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s %s NEW -j %s",
            input_device, rule->proto, rule->temp_src, rule->temp_src_port,
            rule->temp_dst, rule->temp_dst_port, rule->from_mac, rule->limit,
            create_state_string(conf, rule->ipv, iptcap), rule->action);

    /* add it to the list */
    if (queue_rule(rule, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        return (-1);

    create->iptcount.input++;

    /* if CT and raw are available, create a CT rule */
    if (vr_helper_applicable(rule) &&
            (!conf->vrmr_check_iptcaps ||
                    (VR_CAP(rule->ipv, iptcap->table_raw, iptcap->table_ip6_raw) == TRUE &&
                    VR_CAP(rule->ipv, iptcap->target_ct, iptcap->target_ip6_ct) == TRUE &&
                    VR_CAP(rule->ipv, iptcap->match_connmark, iptcap->match_ip6_connmark) == TRUE))) {
        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s -m connmark --mark 0 -j CT --helper \"%s\"",
                input_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->from_mac,
                rule->helper);

        if (queue_rule(rule, TB_RAW, CH_PREROUTING, cmd, 0, 0) < 0)
            return (-1);
    }

    if (strcasecmp(rule->action, "NEWNFQUEUE") == 0 ||
            strcasecmp(rule->action, "NEWQUEUE") == 0 ||
            strcasecmp(rule->action, "NEWACCEPT") == 0 ||
            strcasecmp(rule->action, "NEWNFLOG") == 0) {
        uint32_t connmark = 0;
        if (strcasecmp(rule->action, "NEWNFQUEUE") == 0) {
            vrmr_debug(MEDIUM, "nfqueue_num '%u'.", create->option.nfqueue_num);

            connmark = create->option.nfqueue_num + NFQ_MARK_BASE;
        } else if (strcasecmp(rule->action, "NEWNFLOG") == 0) {
            vrmr_debug(MEDIUM, "nflog_num '%u'.", create->option.nflog_num);

            connmark = create->option.nflog_num + NFLOG_MARK_BASE;
        } else if (strcasecmp(rule->action, "NEWQUEUE") == 0)
            connmark = 2;
        else if (strcasecmp(rule->action, "NEWACCEPT") == 0)
            connmark = 1;

        /* check cap */
        if (!connmark_usable(conf, iptcap, rule->ipv)) {
            vrmr_warning("Warning", "connmark rules not created: CONNMARK "
                                    "not supported by this system.");
            return (0); /* this is not an error */
        }

        /* swap devices, check if non empty device first */
        if (input_device[0] != '\0') {
            (void)strlcpy(reverse_input_device, input_device,
                    sizeof(reverse_input_device));
            reverse_input_device[1] = 'o';
        }

        /* create mangle rules for NFQUEUE using CONNMARK */

        /* new, related */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s %s NEW,RELATED -m connmark --mark 0 -j "
                "CONNMARK --set-mark %u",
                input_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->from_mac,
                create_state_string(conf, rule->ipv, iptcap), connmark);

        if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
            return (-1);

        if (!rule_proto_is_icmp(rule)) {
            /* related, established */
            /* swap the ports for the opposite direction */
            (void)strlcpy(temp_src_port, rule->temp_src_port,
                    sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(temp_dst_port, rule->temp_dst_port,
                    sizeof(temp_dst_port));
            temp_dst_port[2] = 's';

            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s %s RELATED -m connmark --mark 0 -j "
                    "CONNMARK --set-mark %u",
                    reverse_input_device, rule->proto, rule->temp_src,
                    temp_dst_port, rule->temp_dst, temp_src_port,
                    create_state_string(conf, rule->ipv, iptcap), connmark);

            if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
                return (-1);
        }

        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "mark rules not created: helper-match "
                            "not supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s -m helper --helper \"%s\" %s RELATED -m "
                    "connmark --mark 0 -j CONNMARK --set-mark %u",
                    input_device, rule->proto, rule->temp_src, rule->temp_dst,
                    rule->from_mac, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), connmark);

            if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
                return (-1);

            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s -m helper --helper \"%s\" %s RELATED -m "
                    "connmark --mark 0 -j CONNMARK --set-mark %u",
                    reverse_input_device, rule->proto, rule->temp_src,
                    rule->temp_dst, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), connmark);

            if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
                return (-1);
        }
    }

    /*  if the target is NEWQUEUE we mark the traffic

        if nfmark is set as well, unless we handle the LOG rule

        if the protocol is ICMP, we dont create mark rules
    */
    if ((create->option.nfmark > 0 &&
                !vrmr_action_is_logging(rule->action)) &&
            (rule->portrange_ptr == NULL ||
                    rule->portrange_ptr->protocol != 1)) {
        nfmark = create->option.nfmark;
        vrmr_debug(MEDIUM, "nfmark '%lu'.", nfmark);

        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_mark, iptcap->target_ip6_mark) == FALSE) {
                vrmr_warning("Warning", "mark rules not created: MARK not "
                                        "supported by this system.");
                return (0); /* this is not an error */
            }
        }

        /* swap source ports and dest ports for the rules in the opposite
         * direction */
        if (rule_proto_is_icmp(rule)) {
            create_icmp_reverse_type(
                    rule, temp_dst_port, sizeof(temp_dst_port));
        } else {
            (void)strlcpy(
                    temp_src_port, rule->temp_src_port, sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(
                    temp_dst_port, rule->temp_dst_port, sizeof(temp_dst_port));
            temp_dst_port[2] = 's';
        }

        /* swap devices, check if non empty device first */
        if (input_device[0] != '\0') {
            (void)strlcpy(reverse_input_device, input_device,
                    sizeof(reverse_input_device));
            reverse_input_device[1] = 'o';
        }

        /* create mangle rules for 'normal' QUEUE, or just set nfmark */

        /* we dont want '--syn' in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        /* new, related, established */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s %s NEW,RELATED,ESTABLISHED -j MARK "
                "--set-mark %lu",
                input_device, stripped_proto, rule->temp_src,
                rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                rule->from_mac, create_state_string(conf, rule->ipv, iptcap),
                nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
            return (-1);

        /* related, established */
        create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s RELATED,ESTABLISHED -j MARK --set-mark "
                "%lu",
                reverse_input_device, stripped_proto, rule->temp_src,
                temp_dst_port, rule->temp_dst, temp_src_port,
                create_state_string(conf, rule->ipv, iptcap), nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
            return (-1);

        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "mark rules not created: helper-match "
                            "not supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s -m helper --helper \"%s\" %s "
                    "ESTABLISHED,RELATED -j MARK --set-mark %lu",
                    input_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->from_mac, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), nfmark);

            if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
                return (-1);

            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s -m helper --helper \"%s\" %s "
                    "ESTABLISHED,RELATED -j MARK --set-mark %lu",
                    reverse_input_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), nfmark);

            if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
                return (-1);
        }
    }

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        return (retval);
    }
#endif

    /*  setup iptables shaping rules */
    if (vrmr_is_shape_rule(&create->option) == 1 &&
            vrmr_action_passes(create->action) == 1) {
        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_classify, iptcap->target_ip6_classify) == FALSE) {
                vrmr_warning("Warning", "shaping rules not created: CLASSIFY "
                                        "not supported by this system.");
                return (0); /* this is not an error */
            }
        }
        /* swap source ports and dest ports for the rules in the opposite
         * direction */
        if (rule_proto_is_icmp(rule)) {
            create_icmp_reverse_type(
                    rule, temp_dst_port, sizeof(temp_dst_port));
        } else {
            (void)strlcpy(
                    temp_src_port, rule->temp_src_port, sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(
                    temp_dst_port, rule->temp_dst_port, sizeof(temp_dst_port));
            temp_dst_port[2] = 's';
        }

        /* swap devices, check if non empty device first */
        if (input_device[0] != '\0') {
            (void)strlcpy(reverse_input_device, input_device,
                    sizeof(reverse_input_device));
            reverse_input_device[1] = 'o';
        }

        /* we dont want '--syn' in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

#if 0
        if (vrmr_is_shape_interface(rule->to_if_ptr) == 1)
        {
        if (rule->to_if_ptr != NULL) {
            /* new, related, established */
            create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s NEW,RELATED,ESTABLISHED -j CLASSIFY --set-class %u:%u",
                input_device, stripped_proto, rule->temp_src,
                rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                rule->from_mac, create_state_string(conf, rule->ipv, iptcap), rule->to_if_ptr->shape_handle, rule->shape_class_out);

            if(queue_rule(rule, ruleset, TB_MANGLE, CH_SHAPE_IN, cmd, 0, 0) < 0)
                return(-1);
        }
#endif

        if (vrmr_is_shape_incoming_rule(&create->option) == 1 &&
                vrmr_is_shape_interface(rule->from_if_ptr) == 1) {
            /* related, established */
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s %s RELATED,ESTABLISHED -j CLASSIFY "
                    "--set-class %u:%u",
                    reverse_input_device, stripped_proto, rule->temp_src,
                    temp_dst_port, rule->temp_dst, temp_src_port,
                    create_state_string(conf, rule->ipv, iptcap),
                    rule->from_if_ptr->shape_handle, rule->shape_class_in);

            if (queue_rule(rule, TB_MANGLE, CH_SHAPE_OUT, cmd, 0, 0) < 0)
                return (-1);
        }

        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "shaping rules not created: helper-match not "
                            "supported by this system.");
                    return (0); /* this is not an error */
                }
            }

#if 0
            if (vrmr_is_shape_interface(rule->to_if_ptr) == 1)
            {
                create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
                create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

                snprintf(cmd, sizeof(cmd), "%s %s %s %s %s -m helper --helper \"%s\" %s ESTABLISHED,RELATED -j CLASSIFY --set-class %u:%u",
                    input_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->from_mac, rule->helper, create_state_string(conf, rule->ipv, iptcap),
                    rule->to_if_ptr->shape_handle, rule->shape_class_in);

                if(queue_rule(rule, ruleset, TB_MANGLE, CH_SHAPE_IN, cmd, 0, 0) < 0)
                    return(-1);
            }
#endif

            if (vrmr_is_shape_incoming_rule(&create->option) == 1 &&
                    vrmr_is_shape_interface(rule->from_if_ptr) == 1) {
                create_srcdst_string(SRCDST_SOURCE, rule->to_ip,
                        rule->to_netmask, rule->temp_src,
                        sizeof(rule->temp_src));
                create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                        rule->from_netmask, rule->temp_dst,
                        sizeof(rule->temp_dst));

                snprintf(cmd, sizeof(cmd),
                        "%s %s %s %s -m helper --helper \"%s\" %s "
                        "ESTABLISHED,RELATED -j CLASSIFY --set-class %u:%u",
                        reverse_input_device, stripped_proto, rule->temp_src,
                        rule->temp_dst, rule->helper,
                        create_state_string(conf, rule->ipv, iptcap),
                        rule->from_if_ptr->shape_handle, rule->shape_class_in);

                if (queue_rule(rule, TB_MANGLE, CH_SHAPE_OUT, cmd, 0, 0) < 0)
                    return (-1);
            }
        }
    }
    return (retval);
}

/*  create_rule_output

    Creates a rule in the output chain.

    Returncodes:
        -1: error
         0: ok
*/
int create_rule_output(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "",
         stripped_proto[sizeof(rule->proto)] = ""; /* stripped of --syn */
    char temp_src_port[sizeof(rule->temp_src_port)] = "",
         temp_dst_port[sizeof(rule->temp_dst_port)] = "";
    char output_device[sizeof(rule->to_int) + 3] = "";
    char reverse_output_device[sizeof(rule->to_int) + 3] = "";
    unsigned long nfmark = 0;

    assert(rule && create && iptcap);

    /* check caps */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (VR_CAP(rule->ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == FALSE &&
                vrmr_action_is_nfqueue(rule->action)) {
            vrmr_warning("Warning", "output rule not "
                                    "created: NFQUEUE not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE &&
                   vrmr_action_is_nflog(rule->action)) {
            vrmr_warning("Warning", "output rule not "
                                    "created: NFLOG not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_reject, iptcap->target_ip6_reject) == FALSE &&
                   vrmr_action_is_reject(rule->action)) {
            vrmr_warning("Warning", "output rule not "
                                    "created: REJECT not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        }
    }

    /* handle empty device (virtual) */
    if (rule->to_int[0] != '\0')
        snprintf(output_device, sizeof(output_device), "-o %s", rule->to_int);

    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
            rule->temp_dst, sizeof(rule->temp_dst));

    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s NEW -j %s",
            output_device, rule->proto, rule->temp_src, rule->temp_src_port,
            rule->temp_dst, rule->temp_dst_port, rule->limit, /* log limit */
            create_state_string(conf, rule->ipv, iptcap), rule->action);

    if (queue_rule(rule, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        return (-1);

    /* update rule counter */
    create->iptcount.output++;

    /* if CT and raw are available, create a CT rule */
    if (vr_helper_applicable(rule) &&
            (!conf->vrmr_check_iptcaps ||
                    (VR_CAP(rule->ipv, iptcap->table_raw, iptcap->table_ip6_raw) == TRUE &&
                    VR_CAP(rule->ipv, iptcap->target_ct, iptcap->target_ip6_ct) == TRUE &&
                    VR_CAP(rule->ipv, iptcap->match_connmark, iptcap->match_ip6_connmark) == TRUE))) {
        snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s -j CT --helper \"%s\"",
                output_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->helper);

        if (queue_rule(rule, TB_RAW, CH_OUTPUT, cmd, 0, 0) < 0)
            return (-1);
    }

    if (strcasecmp(rule->action, "NEWNFQUEUE") == 0 ||
            strcasecmp(rule->action, "NEWQUEUE") == 0 ||
            strcasecmp(rule->action, "NEWACCEPT") == 0 ||
            strcasecmp(rule->action, "NEWNFLOG") == 0) {
        uint32_t connmark = 0;
        if (strcasecmp(rule->action, "NEWNFQUEUE") == 0) {
            vrmr_debug(MEDIUM, "nfqueue_num '%u'.", create->option.nfqueue_num);
            connmark = create->option.nfqueue_num + NFQ_MARK_BASE;
        } else if (strcasecmp(rule->action, "NEWNFLOG") == 0) {
            vrmr_debug(MEDIUM, "nflog_num '%u'.", create->option.nflog_num);
            connmark = create->option.nflog_num + NFLOG_MARK_BASE;
        } else if (strcasecmp(rule->action, "NEWQUEUE") == 0)
            connmark = 2;
        else if (strcasecmp(rule->action, "NEWACCEPT") == 0)
            connmark = 1;

        /* check cap */
        if (!connmark_usable(conf, iptcap, rule->ipv)) {
            vrmr_warning("Warning", "connmark rules not created: CONNMARK "
                                    "not supported by this system.");
            return (0); /* this is not an error */
        }

        /* swap devices, check if non empty device first */
        if (output_device[0] != '\0') {
            (void)strlcpy(reverse_output_device, output_device,
                    sizeof(reverse_output_device));
            reverse_output_device[1] = 'i';
        }

        /* create mangle rules for NFQUEUE using CONNMARK */

        /* new, related, established */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s NEW,RELATED -m connmark --mark 0 -j "
                "CONNMARK --set-mark %u",
                output_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port,
                create_state_string(conf, rule->ipv, iptcap), connmark);

        if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
            return (-1);

        /* REVERSE! related */
        if (!rule_proto_is_icmp(rule)) {
            /* swap the ports for the opposite direction */
            (void)strlcpy(temp_src_port, rule->temp_src_port,
                    sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(temp_dst_port, rule->temp_dst_port,
                    sizeof(temp_dst_port));
            temp_dst_port[2] = 's';

            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s %s RELATED -m connmark --mark 0 -j "
                    "CONNMARK --set-mark %u",
                    reverse_output_device, rule->proto, rule->temp_src,
                    temp_dst_port, rule->temp_dst, temp_src_port,
                    create_state_string(conf, rule->ipv, iptcap), connmark);

            if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
                return (-1);
        }

        /* helperrrr */
        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "mark rules not created: helper-match "
                            "not supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            /* RELATED */
            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s -m helper --helper \"%s\" %s RELATED -m "
                    "connmark --mark 0 -j CONNMARK --set-mark %u",
                    output_device, rule->proto, rule->temp_src, rule->temp_dst,
                    rule->helper, create_state_string(conf, rule->ipv, iptcap),
                    connmark);

            if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
                return (-1);

            /* REVERSE! */
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s -m helper --helper \"%s\" %s RELATED -m "
                    "connmark --mark 0 -j CONNMARK --set-mark %u",
                    reverse_output_device, rule->proto, rule->temp_src,
                    rule->temp_dst, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), connmark);

            if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
                return (-1);
        }
    }

    /*  if the target is QUEUE we mark the traffic

        if nfmark is set as well, unless we handle the LOG rule
    */
    if ((create->option.nfmark > 0 &&
                !vrmr_action_is_logging(rule->action)) &&
            (rule->portrange_ptr == NULL ||
                    rule->portrange_ptr->protocol != 1)) {
        nfmark = create->option.nfmark;
        vrmr_debug(MEDIUM, "nfmark '%lu'.", nfmark);

        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_mark, iptcap->target_ip6_mark) == FALSE) {
                vrmr_warning("Warning", "mark rules not created: MARK not "
                                        "supported by this system.");
                return (0); /* this is not an error */
            }
        }

        /* swap source ports and dest ports for the rules in the opposite
         * direction */
        if (rule_proto_is_icmp(rule)) {
            create_icmp_reverse_type(
                    rule, temp_dst_port, sizeof(temp_dst_port));
        } else {
            (void)strlcpy(
                    temp_src_port, rule->temp_src_port, sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(
                    temp_dst_port, rule->temp_dst_port, sizeof(temp_dst_port));
            temp_dst_port[2] = 's';
        }

        /* swap devices, check if non empty device first */
        if (output_device[0] != '\0') {
            (void)strlcpy(reverse_output_device, output_device,
                    sizeof(reverse_output_device));
            reverse_output_device[1] = 'i';
        }

        /* create mangle rules for 'normal' QUEUE, or for setting nfmark */

        /* we dont want --syn in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        /* new, related, established */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s NEW,RELATED,ESTABLISHED -j MARK "
                "--set-mark %lu",
                output_device, stripped_proto, rule->temp_src,
                rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                create_state_string(conf, rule->ipv, iptcap), nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
            return (-1);

        /* REVERSE! related, established */
        create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s RELATED,ESTABLISHED -j MARK --set-mark "
                "%lu",
                reverse_output_device, stripped_proto, rule->temp_src,
                temp_dst_port, rule->temp_dst, temp_src_port,
                create_state_string(conf, rule->ipv, iptcap), nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
            return (-1);

        /* helperrrr */
        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "mark rules not created: helper-match "
                            "not supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            /* RELATED,ESTABLISHED */
            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s -m helper --helper \"%s\" %s "
                    "ESTABLISHED,RELATED -j MARK --set-mark %lu",
                    output_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), nfmark);

            if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
                return (-1);

            /* REVERSE! */
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s -m helper --helper \"%s\" %s "
                    "ESTABLISHED,RELATED -j MARK --set-mark %lu",
                    reverse_output_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), nfmark);

            if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
                return (-1);
        }
    }

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        return (retval);
    }
#endif

    /*  setup iptables shaping rules */
    if (vrmr_is_shape_rule(&create->option) == 1 &&
            vrmr_action_passes(create->action) == 1) {
        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_classify, iptcap->target_ip6_classify) == FALSE) {
                vrmr_warning("Warning", "shaping rules not created: CLASSIFY "
                                        "not supported by this system.");
                return (0); /* this is not an error */
            }
        }
        /* swap source ports and dest ports for the rules in the opposite
         * direction */
        if (rule_proto_is_icmp(rule)) {
            create_icmp_reverse_type(
                    rule, temp_dst_port, sizeof(temp_dst_port));
        } else {
            (void)strlcpy(
                    temp_src_port, rule->temp_src_port, sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(
                    temp_dst_port, rule->temp_dst_port, sizeof(temp_dst_port));
            temp_dst_port[2] = 's';
        }

        /* swap devices, check if non empty device first */
        if (output_device[0] != '\0') {
            (void)strlcpy(reverse_output_device, output_device,
                    sizeof(reverse_output_device));
            reverse_output_device[1] = 'i';
        }

        /* we dont want --syn in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        if (vrmr_is_shape_outgoing_rule(&create->option) == 1 &&
                vrmr_is_shape_interface(rule->to_if_ptr) == 1) {
            /* new, related, established */
            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s %s NEW,RELATED,ESTABLISHED -j CLASSIFY "
                    "--set-class %u:%u",
                    output_device, stripped_proto, rule->temp_src,
                    rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                    create_state_string(conf, rule->ipv, iptcap),
                    rule->to_if_ptr->shape_handle, rule->shape_class_out);

            if (queue_rule(rule, TB_MANGLE, CH_SHAPE_OUT, cmd, 0, 0) < 0)
                return (-1);
        }

/* maybe we can do real ingress shaping later */
#if 0
        if (vrmr_is_shape_interface(rule->from_if_ptr) == 1)
        {
            /* REVERSE! related, established */
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip, rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s RELATED,ESTABLISHED -j CLASSIFY --set-class %u:%u",
                reverse_output_device, stripped_proto, rule->temp_src,
                temp_dst_port, rule->temp_dst, temp_src_port, create_state_string(conf, rule->ipv, iptcap),
                rule->from_if_ptr->shape_handle, rule->shape_class_in);

            if(queue_rule(rule, TB_MANGLE, CH_SHAPE_IN, cmd, 0, 0) < 0)
                return(-1);
        }
#endif

        /* helperrrr */
        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "shaping rules not created: helper-match not "
                            "supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            if (vrmr_is_shape_outgoing_rule(&create->option) == 1 &&
                    vrmr_is_shape_interface(rule->to_if_ptr) == 1) {
                /* RELATED,ESTABLISHED */
                create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                        rule->from_netmask, rule->temp_src,
                        sizeof(rule->temp_src));
                create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                        rule->to_netmask, rule->temp_dst,
                        sizeof(rule->temp_dst));

                snprintf(cmd, sizeof(cmd),
                        "%s %s %s %s -m helper --helper \"%s\" %s "
                        "ESTABLISHED,RELATED -j CLASSIFY --set-class %u:%u",
                        output_device, stripped_proto, rule->temp_src,
                        rule->temp_dst, rule->helper,
                        create_state_string(conf, rule->ipv, iptcap),
                        rule->to_if_ptr->shape_handle, rule->shape_class_out);

                if (queue_rule(rule, TB_MANGLE, CH_SHAPE_OUT, cmd, 0, 0) < 0)
                    return (-1);
            }

/* maybe we can do real ingress shaping later */
#if 0
            if (vrmr_is_shape_interface(rule->from_if_ptr) == 1)
            {
                /* REVERSE! */
                create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask, rule->temp_src, sizeof(rule->temp_src));
                create_srcdst_string(SRCDST_DESTINATION, rule->from_ip, rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

                snprintf(cmd, sizeof(cmd), "%s %s %s %s -m helper --helper \"%s\" %s ESTABLISHED,RELATED -j CLASSIFY --set-class %u:%u",
                    reverse_output_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->helper, create_state_string(conf, rule->ipv, iptcap),
                    rule->from_if_ptr->shape_handle, rule->shape_class_in);

                if(queue_rule(rule, TB_MANGLE, CH_SHAPE_IN, cmd, 0, 0) < 0)
                    return(-1);
            }
#endif
        }
    }

    return (retval);
}

int create_rule_forward(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "",
         stripped_proto[sizeof(rule->proto)] = ""; /* stripped of --syn */
    char temp_src_port[sizeof(rule->temp_src_port)] = "",
         temp_dst_port[sizeof(rule->temp_dst_port)] = "";
    char input_device[sizeof(rule->from_int) +
                      3] = "",
                      output_device[sizeof(rule->to_int) + 3] = "";
    char reverse_input_device[sizeof(rule->from_int) +
                              3] = "",
                              reverse_output_device[sizeof(rule->to_int) + 3] =
                                      "";
    unsigned long nfmark = 0;

    assert(rule && create && iptcap);

    /* check caps */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (VR_CAP(rule->ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == FALSE &&
                vrmr_action_is_nfqueue(rule->action)) {
            vrmr_warning("Warning", "forward rule not "
                                    "created: NFQUEUE not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE &&
                   vrmr_action_is_nflog(rule->action)) {
            vrmr_warning("Warning", "forward rule not "
                                    "created: NFLOG not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_reject, iptcap->target_ip6_reject) == FALSE &&
                   vrmr_action_is_reject(rule->action)) {
            vrmr_warning("Warning", "forward rule not "
                                    "created: REJECT not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        }
    }

    /* handle empty device (virtual) */
    if (rule->from_int[0] != '\0')
        snprintf(input_device, sizeof(input_device), "-i %s", rule->from_int);
    if (rule->to_int[0] != '\0')
        snprintf(output_device, sizeof(output_device), "-o %s", rule->to_int);

    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
            rule->temp_dst, sizeof(rule->temp_dst));

    /* create the rule */
    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s %s %s NEW -j %s",
            input_device, output_device, rule->proto, rule->temp_src,
            rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
            rule->from_mac, rule->limit,
            create_state_string(conf, rule->ipv, iptcap), rule->action);

    if (queue_rule(rule, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        return (-1);

    create->iptcount.forward++;

    /* if CT and raw are available, create a CT rule */
    if (vr_helper_applicable(rule) &&
            (!conf->vrmr_check_iptcaps ||
                    (VR_CAP(rule->ipv, iptcap->table_raw, iptcap->table_ip6_raw) == TRUE &&
                    VR_CAP(rule->ipv, iptcap->target_ct, iptcap->target_ip6_ct) == TRUE &&
                    VR_CAP(rule->ipv, iptcap->match_connmark, iptcap->match_ip6_connmark) == TRUE))) {
        snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s -j CT --helper \"%s\"",
                input_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->from_mac,
                rule->helper);

        if (queue_rule(rule, TB_RAW, CH_PREROUTING, cmd, 0, 0) < 0)
            return (-1);
    }

    if (strcasecmp(rule->action, "NEWNFQUEUE") == 0 ||
            strcasecmp(rule->action, "NEWQUEUE") == 0 ||
            strcasecmp(rule->action, "NEWACCEPT") == 0 ||
            strcasecmp(rule->action, "NEWNFLOG") == 0) {
        uint32_t connmark = 0;
        if (strcasecmp(rule->action, "NEWNFQUEUE") == 0) {
            vrmr_debug(MEDIUM, "nfqueue_num '%u'.", create->option.nfqueue_num);
            connmark = create->option.nfqueue_num + NFQ_MARK_BASE;
        } else if (strcasecmp(rule->action, "NEWNFLOG") == 0) {
            vrmr_debug(MEDIUM, "nflog_num '%u'.", create->option.nflog_num);
            connmark = create->option.nflog_num + NFLOG_MARK_BASE;
        } else if (strcasecmp(rule->action, "NEWQUEUE") == 0)
            connmark = 2;
        else if (strcasecmp(rule->action, "NEWACCEPT") == 0)
            connmark = 1;

        /* check cap */
        if (!connmark_usable(conf, iptcap, rule->ipv)) {
            vrmr_warning("Warning", "connmark rules not created: CONNMARK "
                                    "not supported by this system.");
            return (0); /* this is not an error */
        }

        /* swap source ports and dest ports for the rules in the opposite
         * direction */
        if (rule_proto_is_icmp(rule)) {
            create_icmp_reverse_type(
                    rule, temp_dst_port, sizeof(temp_dst_port));
        } else {
            (void)strlcpy(
                    temp_src_port, rule->temp_src_port, sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(
                    temp_dst_port, rule->temp_dst_port, sizeof(temp_dst_port));
            temp_dst_port[2] = 's';
        }

        /* swap devices, check if non empty device first */
        if (input_device[0] != '\0') {
            /* swap devices */
            (void)strlcpy(reverse_input_device, input_device,
                    sizeof(reverse_input_device));
            reverse_input_device[1] = 'o';
        }
        if (output_device[0] != '\0') {
            (void)strlcpy(reverse_output_device, output_device,
                    sizeof(reverse_output_device));
            reverse_output_device[1] = 'i';
        }

        /* we dont want --syn in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        /* create mangle rules for NFQUEUE using CONNMARK */

        /* new,related */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s %s %s NEW,RELATED -m connmark --mark 0 "
                "-j CONNMARK --set-mark %u",
                input_device, output_device, rule->proto, rule->temp_src,
                rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                rule->from_mac, create_state_string(conf, rule->ipv, iptcap),
                connmark);

        if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
            return (-1);

        /* REVERSE! related */
        if (!rule_proto_is_icmp(rule)) {
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s %s %s RELATED -m connmark --mark 0 -j "
                    "CONNMARK --set-mark %u",
                    reverse_output_device, reverse_input_device, rule->proto,
                    rule->temp_src, temp_dst_port, rule->temp_dst,
                    temp_src_port, create_state_string(conf, rule->ipv, iptcap),
                    connmark);

            if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
                return (-1);
        }

        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "mark rules not created: helper-match "
                            "not supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            /* RELATED */
            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s -m helper --helper \"%s\" %s RELATED -m "
                    "connmark --mark 0 -j CONNMARK --set-mark %u",
                    input_device, output_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->from_mac, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), connmark);

            if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
                return (-1);

            /* REVERSE! */
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s -m helper --helper \"%s\" %s RELATED -m "
                    "connmark --mark 0 -j CONNMARK --set-mark %u",
                    reverse_output_device, reverse_input_device, stripped_proto,
                    rule->temp_src, rule->temp_dst, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), connmark);

            if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
                return (-1);
        }
    }

    /*  if the target is QUEUE we mark the traffic

        if nfmark is set as well, unless we handle the LOG rule
    */
    if ((create->option.nfmark > 0 &&
                !vrmr_action_is_logging(rule->action)) &&
            (rule->portrange_ptr == NULL ||
                    rule->portrange_ptr->protocol != 1)) {
        nfmark = create->option.nfmark;
        vrmr_debug(MEDIUM, "nfmark '%lu'.", nfmark);

        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_mark, iptcap->target_ip6_mark) == FALSE) {
                vrmr_warning("Warning", "mark rules not created: MARK not "
                                        "supported by this system.");
                return (0); /* this is not an error */
            }
        }

        /* swap source ports and dest ports for the rules in the opposite
         * direction */
        if (rule_proto_is_icmp(rule)) {
            create_icmp_reverse_type(
                    rule, temp_dst_port, sizeof(temp_dst_port));
        } else {
            (void)strlcpy(
                    temp_src_port, rule->temp_src_port, sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(
                    temp_dst_port, rule->temp_dst_port, sizeof(temp_dst_port));
            temp_dst_port[2] = 's';
        }

        /* swap devices, check if non empty device first */
        if (input_device[0] != '\0') {
            /* swap devices */
            (void)strlcpy(reverse_input_device, input_device,
                    sizeof(reverse_input_device));
            reverse_input_device[1] = 'o';
        }
        if (output_device[0] != '\0') {
            (void)strlcpy(reverse_output_device, output_device,
                    sizeof(reverse_output_device));
            reverse_output_device[1] = 'i';
        }

        /* create mangle rules for 'normal' QUEUE */

        /* we dont want --syn in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        /* new,related,established */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s %s %s NEW,RELATED,ESTABLISHED -j MARK "
                "--set-mark %lu",
                input_device, output_device, stripped_proto, rule->temp_src,
                rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                rule->from_mac, create_state_string(conf, rule->ipv, iptcap),
                nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
            return (-1);

        /* REVERSE! related,established */
        create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s %s RELATED,ESTABLISHED -j MARK "
                "--set-mark %lu",
                reverse_output_device, reverse_input_device, stripped_proto,
                rule->temp_src, temp_dst_port, rule->temp_dst, temp_src_port,
                create_state_string(conf, rule->ipv, iptcap), nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
            return (-1);

        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "mark rules not created: helper-match "
                            "not supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            /* RELATED & ESTABLISHED */
            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s -m helper --helper \"%s\" %s "
                    "ESTABLISHED,RELATED -j MARK --set-mark %lu",
                    input_device, output_device, stripped_proto, rule->temp_src,
                    rule->temp_dst, rule->from_mac, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), nfmark);

            if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
                return (-1);

            /* REVERSE! */
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s -m helper --helper \"%s\" %s "
                    "ESTABLISHED,RELATED -j MARK --set-mark %lu",
                    reverse_output_device, reverse_input_device, stripped_proto,
                    rule->temp_src, rule->temp_dst, rule->helper,
                    create_state_string(conf, rule->ipv, iptcap), nfmark);

            if (queue_rule(rule, TB_MANGLE, CH_FORWARD, cmd, 0, 0) < 0)
                return (-1);
        }
    }

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        return (retval);
    }
#endif

    /*  setup iptables shaping rules */
    if (vrmr_is_shape_rule(&create->option) == 1 &&
            vrmr_action_passes(create->action) == 1) {
        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_classify, iptcap->target_ip6_classify) == FALSE) {
                vrmr_warning("Warning", "shaping rules not created: CLASSIFY "
                                        "not supported by this system.");
                return (0); /* this is not an error */
            }
        }

        /* swap source ports and dest ports for the rules in the opposite
         * direction */
        if (rule_proto_is_icmp(rule)) {
            create_icmp_reverse_type(
                    rule, temp_dst_port, sizeof(temp_dst_port));
        } else {
            (void)strlcpy(
                    temp_src_port, rule->temp_src_port, sizeof(temp_src_port));
            temp_src_port[2] = 'd';
            (void)strlcpy(
                    temp_dst_port, rule->temp_dst_port, sizeof(temp_dst_port));
            temp_dst_port[2] = 's';
        }

        /* swap devices, check if non empty device first */
        if (input_device[0] != '\0') {
            /* swap devices */
            (void)strlcpy(reverse_input_device, input_device,
                    sizeof(reverse_input_device));
            reverse_input_device[1] = 'o';
        }
        if (output_device[0] != '\0') {
            (void)strlcpy(reverse_output_device, output_device,
                    sizeof(reverse_output_device));
            reverse_output_device[1] = 'i';
        }

        /* we dont want --syn in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        if (vrmr_is_shape_outgoing_rule(&create->option) == 1 &&
                vrmr_is_shape_interface(rule->to_if_ptr) == 1) {
            /* new,related,established */
            create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                    rule->from_netmask, rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                    rule->to_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s %s %s %s NEW,RELATED,ESTABLISHED -j "
                    "CLASSIFY --set-class %u:%u",
                    input_device, output_device, stripped_proto, rule->temp_src,
                    rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                    rule->from_mac,
                    create_state_string(conf, rule->ipv, iptcap),
                    rule->to_if_ptr->shape_handle, rule->shape_class_out);

            if (queue_rule(rule, TB_MANGLE, CH_SHAPE_FW, cmd, 0, 0) < 0)
                return (-1);
        }

        if (vrmr_is_shape_incoming_rule(&create->option) == 1 &&
                vrmr_is_shape_interface(rule->from_if_ptr) == 1) {
            /* REVERSE! related,established */
            create_srcdst_string(SRCDST_SOURCE, rule->to_ip, rule->to_netmask,
                    rule->temp_src, sizeof(rule->temp_src));
            create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                    rule->from_netmask, rule->temp_dst, sizeof(rule->temp_dst));

            snprintf(cmd, sizeof(cmd),
                    "%s %s %s %s %s %s %s %s RELATED,ESTABLISHED -j CLASSIFY "
                    "--set-class %u:%u",
                    reverse_output_device, reverse_input_device, stripped_proto,
                    rule->temp_src, temp_dst_port, rule->temp_dst,
                    temp_src_port, create_state_string(conf, rule->ipv, iptcap),
                    rule->from_if_ptr->shape_handle, rule->shape_class_in);

            if (queue_rule(rule, TB_MANGLE, CH_SHAPE_FW, cmd, 0, 0) < 0)
                return (-1);
        }

        if (vr_helper_applicable(rule)) {
            /* check cap */
            if (conf->vrmr_check_iptcaps == TRUE) {
                if (VR_CAP(rule->ipv, iptcap->match_helper, iptcap->match_ip6_helper) == FALSE) {
                    vrmr_warning("Warning",
                            "shaping rules not created: helper-match not "
                            "supported by this system.");
                    return (0); /* this is not an error */
                }
            }

            if (vrmr_is_shape_outgoing_rule(&create->option) == 1 &&
                    vrmr_is_shape_interface(rule->to_if_ptr) == 1) {
                /* RELATED & ESTABLISHED */
                create_srcdst_string(SRCDST_SOURCE, rule->from_ip,
                        rule->from_netmask, rule->temp_src,
                        sizeof(rule->temp_src));
                create_srcdst_string(SRCDST_DESTINATION, rule->to_ip,
                        rule->to_netmask, rule->temp_dst,
                        sizeof(rule->temp_dst));

                snprintf(cmd, sizeof(cmd),
                        "%s %s %s %s %s %s -m helper --helper \"%s\" %s "
                        "ESTABLISHED,RELATED -j CLASSIFY --set-class %u:%u",
                        input_device, output_device, stripped_proto,
                        rule->temp_src, rule->temp_dst, rule->from_mac,
                        rule->helper,
                        create_state_string(conf, rule->ipv, iptcap),
                        rule->to_if_ptr->shape_handle, rule->shape_class_out);

                if (queue_rule(rule, TB_MANGLE, CH_SHAPE_FW, cmd, 0, 0) < 0)
                    return (-1);
            }

            if (vrmr_is_shape_incoming_rule(&create->option) == 1 &&
                    vrmr_is_shape_interface(rule->from_if_ptr) == 1) {
                /* REVERSE! */
                create_srcdst_string(SRCDST_SOURCE, rule->to_ip,
                        rule->to_netmask, rule->temp_src,
                        sizeof(rule->temp_src));
                create_srcdst_string(SRCDST_DESTINATION, rule->from_ip,
                        rule->from_netmask, rule->temp_dst,
                        sizeof(rule->temp_dst));

                snprintf(cmd, sizeof(cmd),
                        "%s %s %s %s %s -m helper --helper \"%s\" %s "
                        "ESTABLISHED,RELATED -j CLASSIFY --set-class %u:%u",
                        reverse_output_device, reverse_input_device,
                        stripped_proto, rule->temp_src, rule->temp_dst,
                        rule->helper,
                        create_state_string(conf, rule->ipv, iptcap),
                        rule->from_if_ptr->shape_handle, rule->shape_class_in);

                if (queue_rule(rule, TB_MANGLE, CH_SHAPE_FW, cmd, 0, 0) < 0)
                    return (-1);
            }
        }
    }
    return (retval);
}

int create_rule_masq(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char output_device[sizeof(rule->to_int) + 3] = "";

    assert(rule && create && iptcap);

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        /* there is no nat table for IPv6 */
        vrmr_warning("Warning", "masquerade rules are not supported for IPv6, no rules created.");
        return (0);
    }
#endif

    /* check cap */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (iptcap->target_masquerade == FALSE) {
            vrmr_warning("Warning",
                    "masquerade rules not created: MASQUERADE-target not "
                    "supported by this system");
            return (0); /* this is not an error */
        }
    }

    /* handle empty device (virtual) */
    if (rule->to_int[0] != '\0')
        snprintf(output_device, sizeof(output_device), "-o %s", rule->to_int);

    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
            rule->temp_dst, sizeof(rule->temp_dst));

    /* assemble the string: --random belongs to the MASQUERADE target, not to
     * the NFLOG rule created for the log pass of the same rule */
    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s -j %s %s", output_device,
            rule->proto, rule->temp_src, rule->temp_src_port, rule->temp_dst,
            rule->temp_dst_port, rule->limit, rule->action,
            vrmr_action_is_target(rule->action, "MASQUERADE") ? rule->random
                                                               : "");

    if (queue_rule(rule, TB_NAT, CH_POSTROUTING, cmd, 0, 0) < 0)
        return (-1);

    /* update the chain counter */
    create->iptcount.postroute++;

    return (0);
}

/*
    TODO: maybe we want an option to use only one interface.
*/
int create_rule_snat(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    char cmd[VRMR_MAX_PIPE_COMMAND];
    char output_device[sizeof(rule->to_int) + 3] = "";

    assert(rule && create && iptcap);

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        /* there is no nat table for IPv6 */
        vrmr_warning("Warning", "snat rules are not supported for IPv6, no rules created.");
        return (0);
    }
#endif

    /* check cap */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (iptcap->target_snat == FALSE) {
            vrmr_warning("Warning",
                    "snat rules not created: SNAT-target not supported by this "
                    "system");
            return (0); /* this is not an error */
        }
    }

    /* handle empty device (virtual) */
    if (rule->to_int[0] != '\0')
        snprintf(output_device, sizeof(output_device), "-o %s", rule->to_int);

    /* assemble SNAT string - we do this here because LOG can't handle
     * --to-source */
    if (strcmp(rule->action, "SNAT") == 0) {
        if (rule->serverip[0] == '\0') {
            /* to=any has no interface IP to SNAT to; MASQUERADE is
             * the correct target for an any interface */
            if (conf->vrmr_check_iptcaps == TRUE &&
                    iptcap->target_masquerade == FALSE) {
                vrmr_warning("Warning",
                        "snat rule not created: MASQUERADE-target not "
                        "supported by this system.");
                return (0); /* this is not an error */
            }
            snprintf(rule->action, sizeof(rule->action), "MASQUERADE %s",
                    rule->random);
        } else {
            snprintf(rule->action, sizeof(rule->action),
                    "SNAT --to-source %s %s", rule->serverip, rule->random);
        }
    }

    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
            rule->temp_dst, sizeof(rule->temp_dst));

    /* assemble the string */
    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s -j %s", output_device,
            rule->proto, rule->temp_src, rule->temp_src_port, rule->temp_dst,
            rule->temp_dst_port, rule->limit, rule->action);

    if (queue_rule(rule, TB_NAT, CH_POSTROUTING, cmd, 0, 0) < 0)
        return (-1);

    /* update the counter */
    create->iptcount.postroute++;

    return (0);
}

/*  create_rule_portfw

    Here we create the iptablesrules for portfw. They concist of a PREROUTING
   rule and a FORWARD rule. Both are created for PORTFW.

    For PORTFW we handle both listenport and remoteport options.
*/
int create_rule_portfw(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char input_device[sizeof(rule->from_int) + 3] = "";
    char tmp_dst_prt[32] = "";

    assert(rule && create && iptcap);

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        /* there is no nat table for IPv6 */
        vrmr_warning("Warning", "portforward rules are not supported for IPv6, no rules created.");
        return (0);
    }
#endif

    /* check cap */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (iptcap->target_dnat == FALSE) {
            vrmr_warning("Warning",
                    "portfw rules not created: DNAT-target not supported by "
                    "this system");
            return (0); /* this is not an error */
        }
    }

    /* see pp 278 linux firewall 2nd edition for portforwarding && 274-275 for
     * redirect */

    /* assembeling rule->action, we start with rule->remoteip */

    /* for remote port use, thats easy we want to use the given remoteport as
     * --to-destination ports */
    if (rule_has_port_protocol(rule) && create->option.remoteport == 1 &&
            rule->remoteport_ptr != NULL) {
        if (rule->remoteport_ptr->dst_high == -1)
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d",
                    create->to->ipv4.ipaddress, rule->remoteport_ptr->dst_low);
        else
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d-%d",
                    create->to->ipv4.ipaddress, rule->remoteport_ptr->dst_low,
                    rule->remoteport_ptr->dst_high);
    }
    /* if we use listenport, we want --to-destination to be the original port(s)
       of the service. */
    else if (rule_has_port_protocol(rule) && create->option.listenport == 1 &&
            rule->portrange_ptr != NULL) {
        if (rule->portrange_ptr->dst_high <= 0)
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d",
                    create->to->ipv4.ipaddress, rule->portrange_ptr->dst_low);
        else
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d-%d",
                    create->to->ipv4.ipaddress, rule->portrange_ptr->dst_low,
                    rule->portrange_ptr->dst_high);
    }
    /* if no listenport or remoteport --to-destination is just the ip. */
    else {
        snprintf(rule->remoteip, sizeof(rule->remoteip), "%s",
                create->to->ipv4.ipaddress);
    }

    /* we set this here because we need remoteip */
    if (vrmr_action_is_target(rule->action, "DNAT")) {
        snprintf(rule->action, sizeof(rule->action),
                "DNAT --to-destination %s %s", rule->remoteip, rule->random);
    }

    /* set --dport here, but only if we need to change it. */
    if (rule_has_port_protocol(rule) && create->option.listenport == 1 &&
            rule->listenport_ptr != NULL) {
        if (rule->listenport_ptr->dst_high == -1)
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d", rule->listenport_ptr->dst_low);
        else
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d:%d", rule->listenport_ptr->dst_low,
                    rule->listenport_ptr->dst_high);
    }

    /* handle empty device (virtual) */
    if (rule->from_int[0] != '\0')
        snprintf(input_device, sizeof(input_device), "-i %s", rule->from_int);

    /* here we pipe the rule, but only if its not a log rule, because we only
     * log the forward rule for portfw */
    if (!vrmr_action_is_logging(rule->action)) {
        if (rule->serverip[0] == '\0') {
            /* from=any has no interface IP; without a -d match the
             * PREROUTING DNAT would rewrite all incoming traffic of
             * that protocol, including transit traffic. The DNAT half
             * is skipped, so the matching FORWARD accept must be too:
             * it would accept the target host/port from any ingress
             * without a preceding DNAT. */
            vrmr_warning("Warning",
                    "PREROUTING rule not created: from=any has no "
                    "interface IP to match.");
            return (retval);
        } else {
        /* src & dst */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->serverip,
                "255.255.255.255", rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s %s NEW -j %s",
                input_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->from_mac,
                rule->limit, create_state_string(conf, rule->ipv, iptcap),
                rule->action);

        if (queue_rule(rule, TB_NAT, CH_PREROUTING, cmd, 0, 0) < 0)
            return (-1);

        create->iptcount.preroute++;
        }
    }

    /* the forward rule */

    /* store temp_dst_port */
    (void)strlcpy(tmp_dst_prt, rule->temp_dst_port, sizeof(tmp_dst_prt));

    /* if we use remoteport, it will be our destination */
    if (rule_has_port_protocol(rule) && create->option.remoteport == 1 &&
            rule->remoteport_ptr != NULL) {
        if (rule->remoteport_ptr->dst_high <= 0)
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d", rule->remoteport_ptr->dst_low);
        else
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d:%d", rule->remoteport_ptr->dst_low,
                    rule->remoteport_ptr->dst_high);
    }

    /*  if we have a listenport option temp_dst_port for the DNAT rule is
       different from the FORWARD rule, so we fix that here we only do this if
       remoteport == 0, otherwise we use the remoteport
    */
    if (rule_has_port_protocol(rule) && create->option.listenport == 1 &&
            create->option.remoteport == 0 && rule->portrange_ptr != NULL) {
        if (rule->portrange_ptr->dst_high <= 0)
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d", rule->portrange_ptr->dst_low);
        else
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d:%d", rule->portrange_ptr->dst_low,
                    rule->portrange_ptr->dst_high);
    }

    /* set the action */
    if (vrmr_action_is_target(rule->action, "DNAT")) {
        snprintf(rule->action, sizeof(rule->action), "NEWACCEPT");
    }

    if (create_rule_forward(conf, rule, create, iptcap) < 0) {
        vrmr_error(-1, "Error", "creating forward rule for portfw failed");
        retval = -1;
    }

    /* restore temp_dst_port */
    (void)strlcpy(
            rule->temp_dst_port, tmp_dst_prt, sizeof(rule->temp_dst_port));

    return (retval);
}

/*  create_rule_redirect

    see pp 278 linux firewall 2nd edition 274-275 for redirect
*/
int create_rule_redirect(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char tmp_port[sizeof(rule->temp_dst_port)] = "",
         tmp_action[sizeof(rule->action)] = "", tmp_ipaddress[16] = "",
         tmp_netmask[16] = "";
    char input_device[sizeof(rule->from_int) + 3] = "";

    assert(rule && create && iptcap);

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        /* there is no nat table for IPv6 */
        vrmr_warning("Warning", "redirect rules are not supported for IPv6, no rules created.");
        return (0);
    }
#endif

    /* check cap */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (iptcap->target_redirect == FALSE) {
            vrmr_warning("Warning",
                    "redirect rules not created: REDIRECT-target not supported "
                    "by this system");
            return (0); /* this is not an error */
        }
    }

    /* REDIRECT --to-ports rewrites TCP, UDP, DCCP or SCTP ports: overwriting
     * the service match with --dport/--sport on any other protocol would
     * produce an invalid rule (and lose the ICMP type match) */
    if (rule->portrange_ptr == NULL ||
            !vrmr_protocol_supports_redirect(
                    rule->portrange_ptr->protocol)) {
        vrmr_warning("Warning",
                "redirect rule not created: requires a TCP, UDP, DCCP or SCTP "
                "service.");
        return (0);
    }

    /* handle empty device (virtual) */
    if (rule->from_int[0] != '\0')
        snprintf(input_device, sizeof(input_device), "-i %s", rule->from_int);

    if (rule->to_ip[0] == '\0' && rule->from_int[0] == '\0') {
        /* from=any with no destination or interface scope would turn into
         * an unscoped PREROUTING REDIRECT that hijacks transit traffic */
        vrmr_warning("Warning",
                "redirect rule not created: from=any has no destination or "
                "interface to match.");
        return (0);
    }

    /* here we pipe the rule, but only if its not a log rule, because we only
     * log the forward rule for portfw */
    if (!vrmr_action_is_logging(rule->action)) {
        /* src & dst */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s %s NEW -j %s",
                input_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->from_mac,
                rule->limit, create_state_string(conf, rule->ipv, iptcap),
                rule->action);

        if (queue_rule(rule, TB_NAT, CH_PREROUTING, cmd, 0, 0) < 0)
            return (-1);

        create->iptcount.preroute++;
    }

    /*
        create the corresponding input rule
    */

    if (create->to_firewall == FALSE) {
        /* not to the firewall, but the input rule needs that, so get the
         ipaddress from the fw

         but first store the current ipaddress and netmask */
        (void)strlcpy(tmp_ipaddress, rule->to_ip, sizeof(tmp_ipaddress));
        (void)strlcpy(tmp_netmask, rule->to_netmask, sizeof(tmp_netmask));
    }

    /* temp store the realports */
    (void)strlcpy(tmp_port, rule->temp_dst_port, sizeof(tmp_port));
    /* temp store the action */
    if (!vrmr_action_is_logging(rule->action))
        (void)strlcpy(tmp_action, rule->action, sizeof(tmp_action));

    /* set the redirectport to rule->temp_dst_port */
    snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port), "--dport %d",
            create->option.redirectport);
    /* set the action */
    if (!vrmr_action_is_logging(rule->action)) {
        snprintf(rule->action, sizeof(rule->action), "NEWACCEPT");
    }
    if (create->to_firewall == FALSE && create->from_any == FALSE) {
        (void)strlcpy(rule->to_ip, rule->from_if_ptr->ipv4.ipaddress,
                sizeof(rule->to_ip));
        (void)strlcpy(
                rule->to_netmask, "255.255.255.255", sizeof(rule->to_netmask));
    } else if (create->to_firewall == FALSE && create->from_any == TRUE) {
        (void)strlcpy(rule->to_ip, "", sizeof(rule->to_ip));
        (void)strlcpy(rule->to_netmask, "", sizeof(rule->to_netmask));
    }

    /* now create the input rule */
    if (create_rule_input(conf, rule, create, iptcap) < 0) {
        vrmr_error(-1, "Error", "creating input rule for redirect failed");
        return (-1);
    }

    /* restore the realports */
    (void)strlcpy(rule->temp_dst_port, tmp_port, sizeof(rule->temp_dst_port));
    /* restore the chain */
    //    (void)strlcpy(create->chain, tmp_chain, sizeof(create->chain));
    /* restore the action */
    if (!vrmr_action_is_logging(rule->action))
        (void)strlcpy(rule->action, tmp_action, sizeof(rule->action));
    if (create->to_firewall == FALSE) {
        (void)strlcpy(rule->to_ip, tmp_ipaddress, sizeof(rule->to_ip));
        (void)strlcpy(rule->to_netmask, tmp_netmask, sizeof(rule->to_netmask));
    }

    return (0);
}

/*  create_rule_dnat


*/
int create_rule_dnat(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char input_device[sizeof(rule->from_int) + 3] = "";
    //    char    tmp_dst_prt[32] = "";

    assert(rule && create && iptcap);

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        /* there is no nat table for IPv6 */
        vrmr_warning("Warning", "dnat rules are not supported for IPv6, no rules created.");
        return (0);
    }
#endif

    /* check cap */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (iptcap->target_dnat == FALSE) {
            vrmr_warning("Warning",
                    "dnat rules not "
                    "created: DNAT-target not supported by this "
                    "system");
            return (0); /* this is not an error */
        }
    }

    /* see pp 278 linux firewall 2nd edition for portforwarding  */

    /* assembeling rule->action, we start with rule->remoteip */

    /* for remote port use, thats easy we want to use the given remoteport as
     * --to-destination ports */
    if (rule_has_port_protocol(rule) && create->option.remoteport == 1 &&
            rule->remoteport_ptr != NULL) {
        if (rule->remoteport_ptr->dst_high == -1)
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d",
                    create->to->ipv4.ipaddress, rule->remoteport_ptr->dst_low);
        else
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d-%d",
                    create->to->ipv4.ipaddress, rule->remoteport_ptr->dst_low,
                    rule->remoteport_ptr->dst_high);
    }
    /* if we use listenport, we want --to-destination to be the original port(s)
       of the service. */
    else if (rule_has_port_protocol(rule) && create->option.listenport == 1 &&
            rule->portrange_ptr != NULL) {
        if (rule->portrange_ptr->dst_high <= 0)
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d",
                    create->to->ipv4.ipaddress, rule->portrange_ptr->dst_low);
        else
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d-%d",
                    create->to->ipv4.ipaddress, rule->portrange_ptr->dst_low,
                    rule->portrange_ptr->dst_high);
    }
    /* if no listenport or remoteport --to-destination is just the ip. */
    else {
        snprintf(rule->remoteip, sizeof(rule->remoteip), "%s",
                create->to->ipv4.ipaddress);
    }

    /* we set this here because we need remoteip */
    if (vrmr_action_is_target(rule->action, "DNAT")) {
        snprintf(rule->action, sizeof(rule->action),
                "DNAT --to-destination %s %s", rule->remoteip, rule->random);
    }

    /* set --dport here, but only if we need to change it. */
    if (rule_has_port_protocol(rule) && create->option.listenport == 1 &&
            rule->listenport_ptr != NULL) {
        if (rule->listenport_ptr->dst_high == -1)
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d", rule->listenport_ptr->dst_low);
        else
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d:%d", rule->listenport_ptr->dst_low,
                    rule->listenport_ptr->dst_high);
    }

    /* handle empty device (virtual) */
    if (rule->from_int[0] != '\0')
        snprintf(input_device, sizeof(input_device), "-i %s", rule->from_int);

    if (rule->serverip[0] == '\0') {
        /* from=any has no interface IP; without a -d match the
         * PREROUTING DNAT would rewrite all incoming traffic of
         * that protocol, including transit traffic */
        vrmr_warning("Warning",
                "PREROUTING rule not created: from=any has no "
                "interface IP to match.");
    } else {
    /* src & dst */
    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->serverip, "255.255.255.255",
            rule->temp_dst, sizeof(rule->temp_dst));

    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s %s NEW -j %s",
            input_device, rule->proto, rule->temp_src, rule->temp_src_port,
            rule->temp_dst, rule->temp_dst_port, rule->from_mac, rule->limit,
            create_state_string(conf, rule->ipv, iptcap), rule->action);

    if (queue_rule(rule, TB_NAT, CH_PREROUTING, cmd, 0, 0) < 0)
        return (-1);

    create->iptcount.preroute++;
    }

    return (retval);
}

/*  create_rule_bounce

*/
int create_rule_bounce(struct vrmr_config *conf, struct rule_scratch *rule,
        struct vrmr_rule_cache *create, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char input_device[sizeof(rule->from_int) + 3] = "";
    char output_device[sizeof(rule->to_int) + 3] = "";
    char tmp_dst_prt[sizeof(rule->temp_dst_port)] = "";
    bool has_ports = rule_has_port_protocol(rule);

    assert(rule && create && iptcap);

#ifdef IPV6_ENABLED
    if (rule->ipv == VRMR_IPV6) {
        /* there is no nat table for IPv6 */
        vrmr_warning("Warning", "bounce rules are not supported for IPv6, no rules created.");
        return (0);
    }
#endif

    /* check cap */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (iptcap->target_dnat == FALSE) {
            vrmr_warning("Warning",
                    "bounce rules not "
                    "created: DNAT-target not supported by this "
                    "system");
            return (0); /* this is not an error */
        }
        if (iptcap->target_snat == FALSE) {
            vrmr_warning("Warning",
                    "bounce rules not "
                    "created: SNAT-target not supported by this "
                    "system");
            return (0); /* this is not an error */
        }
    }

    /* remember the incoming service port match for the caller */
    (void)strlcpy(tmp_dst_prt, rule->temp_dst_port, sizeof(tmp_dst_prt));

    /* set --dport for the PREROUTING match: listenport when given, else the
     * service port already in temp_dst_port */
    if (has_ports && create->option.listenport == 1 &&
            rule->listenport_ptr != NULL) {
        if (rule->listenport_ptr->dst_high == -1)
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d", rule->listenport_ptr->dst_low);
        else
            snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                    "--dport %d:%d", rule->listenport_ptr->dst_low,
                    rule->listenport_ptr->dst_high);
    }

    /* handle empty device (virtual) */
    if (rule->from_int[0] != '\0')
        snprintf(input_device, sizeof(input_device), "-i %s", rule->from_int);

    /* here we pipe the rule, but only if its not a log rule, because we only
     * log the forward rule for portfw */
    if (!vrmr_action_is_logging(rule->action)) {
        /* assemble the DNAT target: remoteport when set, listenport translates
         * back to the service port, otherwise just the address */
        if (has_ports && create->option.remoteport == 1 &&
                rule->remoteport_ptr != NULL) {
            if (rule->remoteport_ptr->dst_high == -1)
                snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d",
                        create->to->ipv4.ipaddress,
                        rule->remoteport_ptr->dst_low);
            else
                snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d-%d",
                        create->to->ipv4.ipaddress,
                        rule->remoteport_ptr->dst_low,
                        rule->remoteport_ptr->dst_high);
        } else if (has_ports && create->option.listenport == 1 &&
                rule->portrange_ptr != NULL) {
            if (rule->portrange_ptr->dst_high <= 0)
                snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d",
                        create->to->ipv4.ipaddress,
                        rule->portrange_ptr->dst_low);
            else
                snprintf(rule->remoteip, sizeof(rule->remoteip), "%s:%d-%d",
                        create->to->ipv4.ipaddress,
                        rule->portrange_ptr->dst_low,
                        rule->portrange_ptr->dst_high);
        } else {
            snprintf(rule->remoteip, sizeof(rule->remoteip), "%s",
                    create->to->ipv4.ipaddress);
        }

        /* we set this here because we need remoteip */
        if (vrmr_action_is_target(rule->action, "DNAT")) {
            snprintf(rule->action, sizeof(rule->action),
                    "DNAT --to-destination %s %s", rule->remoteip,
                    rule->random);
        }

        /* src & dst */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION,
                create->via_int->ipv4.ipaddress, "255.255.255.255",
                rule->temp_dst, sizeof(rule->temp_dst));

        snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s %s NEW -j %s",
                input_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->from_mac,
                rule->limit, create_state_string(conf, rule->ipv, iptcap),
                rule->action);

        if (queue_rule(rule, TB_NAT, CH_PREROUTING, cmd, 0, 0) < 0)
            return (-1);

        create->iptcount.preroute++;

        /* post-NAT destination port: remoteport when set, else the service
         * port that listenport translated back to */
        if (has_ports && create->option.remoteport == 1 &&
                rule->remoteport_ptr != NULL) {
            if (rule->remoteport_ptr->dst_high <= 0)
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d", rule->remoteport_ptr->dst_low);
            else
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d:%d", rule->remoteport_ptr->dst_low,
                        rule->remoteport_ptr->dst_high);
        } else if (has_ports && create->option.listenport == 1 &&
                create->option.remoteport == 0 && rule->portrange_ptr != NULL) {
            if (rule->portrange_ptr->dst_high <= 0)
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d", rule->portrange_ptr->dst_low);
            else
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d:%d", rule->portrange_ptr->dst_low,
                        rule->portrange_ptr->dst_high);
        }

        /* see pp 278 linux firewall 2nd edition for portforwarding */
        snprintf(rule->action, sizeof(rule->action), "SNAT --to-source %s",
                create->via_int->ipv4.ipaddress);

        /* src & dst */
        create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
                rule->temp_src, sizeof(rule->temp_src));
        create_srcdst_string(SRCDST_DESTINATION, create->to->ipv4.ipaddress,
                "255.255.255.255", rule->temp_dst, sizeof(rule->temp_dst));

        /* handle empty device (virtual) */
        if (rule->to_int[0] != '\0')
            snprintf(output_device, sizeof(output_device), "-o %s",
                    rule->to_int);

        snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s NEW -j %s",
                output_device, rule->proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->limit,
                create_state_string(conf, rule->ipv, iptcap), rule->action);

        if (queue_rule(rule, TB_NAT, CH_POSTROUTING, cmd, 0, 0) < 0)
            return (-1);

        create->iptcount.postroute++;
    } else {
        /* log pass: the forward log rule uses the post-NAT port */
        if (has_ports && create->option.remoteport == 1 &&
                rule->remoteport_ptr != NULL) {
            if (rule->remoteport_ptr->dst_high <= 0)
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d", rule->remoteport_ptr->dst_low);
            else
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d:%d", rule->remoteport_ptr->dst_low,
                        rule->remoteport_ptr->dst_high);
        } else if (has_ports && create->option.listenport == 1 &&
                create->option.remoteport == 0 && rule->portrange_ptr != NULL) {
            if (rule->portrange_ptr->dst_high <= 0)
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d", rule->portrange_ptr->dst_low);
            else
                snprintf(rule->temp_dst_port, sizeof(rule->temp_dst_port),
                        "--dport %d:%d", rule->portrange_ptr->dst_low,
                        rule->portrange_ptr->dst_high);
        }
    }

    /* the forward rule */

    /* set the action */
    if (vrmr_action_is_target(rule->action, "DNAT") ||
            vrmr_action_is_target(rule->action, "SNAT")) {
        snprintf(rule->action, sizeof(rule->action), "NEWACCEPT");
    }

    if (create_rule_forward(conf, rule, create, iptcap) < 0) {
        vrmr_error(-1, "Error", "creating forward rule for bounce failed");
        retval = -1;
    }

    /* restore temp_dst_port */
    (void)strlcpy(
            rule->temp_dst_port, tmp_dst_prt, sizeof(rule->temp_dst_port));

    return (retval);
}

/*  create_rule_input_broadcast

    Creates a rule in the input chain.

    Returncodes:
        -1: error
         0: ok
*/
int create_rule_input_broadcast(struct vrmr_config *conf,
        struct rule_scratch *rule, struct vrmr_rule_cache *create,
        struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "",
         stripped_proto[sizeof(rule->proto)] = ""; /* stripped of --syn */
    char input_device[sizeof(rule->from_int) + 3] = "";
    unsigned long nfmark = 0;

    assert(rule && create && iptcap);

    /* check caps */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (VR_CAP(rule->ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == FALSE &&
                vrmr_action_is_nfqueue(rule->action)) {
            vrmr_warning("Warning", "input rule not "
                                    "created: NFQUEUE not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE &&
                   vrmr_action_is_nflog(rule->action)) {
            vrmr_warning("Warning", "input rule not "
                                    "created: NFLOG not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_reject, iptcap->target_ip6_reject) == FALSE &&
                   vrmr_action_is_reject(rule->action)) {
            vrmr_warning("Warning", "input rule not "
                                    "created: REJECT not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        }
    }

    /* handle empty device (virtual) */
    if (rule->from_int[0] != '\0')
        snprintf(input_device, sizeof(input_device), "-i %s", rule->from_int);

    /* create source and destination strings */
    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
            rule->temp_dst, sizeof(rule->temp_dst));

    /* create the rule */
    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s %s -j %s", input_device,
            rule->proto, rule->temp_src, rule->temp_src_port, rule->temp_dst,
            rule->temp_dst_port, rule->from_mac, rule->limit, rule->action);

    /* add it to the list */
    if (queue_rule(rule, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        return (-1);

    create->iptcount.input++;

    /*  if the target is NEWQUEUE we mark the traffic

        if nfmark is set as well, unless we handle the LOG rule

        if the protocol is ICMP, we dont create mark rules
    */
    if ((create->option.nfmark > 0 &&
                !vrmr_action_is_logging(rule->action)) &&
            (rule->portrange_ptr == NULL ||
                    rule->portrange_ptr->protocol != 1)) {
        nfmark = create->option.nfmark;
        vrmr_debug(MEDIUM, "nfmark '%lu'.", nfmark);

        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_mark, iptcap->target_ip6_mark) == FALSE) {
                vrmr_warning("Warning", "mark rules not created: MARK not "
                                        "supported by this system.");
                return (0); /* this is not an error */
            }
        }

        /* create mangle rules for 'normal' QUEUE, or just set nfmark */

        /* we dont want '--syn' in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        snprintf(cmd, sizeof(cmd),
                "%s %s %s %s %s %s %s -j MARK --set-mark %lu", input_device,
                stripped_proto, rule->temp_src, rule->temp_src_port,
                rule->temp_dst, rule->temp_dst_port, rule->from_mac, nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_INPUT, cmd, 0, 0) < 0)
            return (-1);
    }
    return (retval);
}

/*  create_rule_output_broadcast

    Creates a broadcast rule in the output chain.

    Returncodes:
        -1: error
         0: ok
*/
int create_rule_output_broadcast(struct vrmr_config *conf,
        struct rule_scratch *rule, struct vrmr_rule_cache *create,
        struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "",
         stripped_proto[sizeof(rule->proto)] = ""; /* stripped of --syn */
    char output_device[sizeof(rule->to_int) + 3] = "";
    unsigned long nfmark = 0;

    assert(rule && create && iptcap);

    /* check caps */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (VR_CAP(rule->ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == FALSE &&
                vrmr_action_is_nfqueue(rule->action)) {
            vrmr_warning("Warning", "output rule not "
                                    "created: NFQUEUE not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE &&
                   vrmr_action_is_nflog(rule->action)) {
            vrmr_warning("Warning", "output rule not "
                                    "created: NFLOG not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        } else if (VR_CAP(rule->ipv, iptcap->target_reject, iptcap->target_ip6_reject) == FALSE &&
                   vrmr_action_is_reject(rule->action)) {
            vrmr_warning("Warning", "output rule not "
                                    "created: REJECT not supported by "
                                    "this system.");
            return (0); /* this is not an error */
        }
    }

    /* handle empty device (virtual) */
    if (rule->to_int[0] != '\0')
        snprintf(output_device, sizeof(output_device), "-o %s", rule->to_int);

    create_srcdst_string(SRCDST_SOURCE, rule->from_ip, rule->from_netmask,
            rule->temp_src, sizeof(rule->temp_src));
    create_srcdst_string(SRCDST_DESTINATION, rule->to_ip, rule->to_netmask,
            rule->temp_dst, sizeof(rule->temp_dst));

    snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s %s -j %s", output_device,
            rule->proto, rule->temp_src, rule->temp_src_port, rule->temp_dst,
            rule->temp_dst_port, rule->limit, /* log limit */
            rule->action);

    if (queue_rule(rule, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        return (-1);

    /* update rule counter */
    create->iptcount.output++;

    /*  if the target is QUEUE we mark the traffic

        if nfmark is set as well, unless we handle the LOG rule
    */
    if ((create->option.nfmark > 0 &&
                !vrmr_action_is_logging(rule->action)) &&
            (rule->portrange_ptr == NULL ||
                    rule->portrange_ptr->protocol != 1)) {
        nfmark = create->option.nfmark;
        vrmr_debug(MEDIUM, "nfmark '%lu'.", nfmark);

        /* check cap */
        if (conf->vrmr_check_iptcaps == TRUE) {
            if (VR_CAP(rule->ipv, iptcap->target_mark, iptcap->target_ip6_mark) == FALSE) {
                vrmr_warning("Warning", "mark rules not created: MARK not "
                                        "supported by this system.");
                return (0); /* this is not an error */
            }
        }

        /* create mangle rules for 'normal' QUEUE, or for setting nfmark */

        /* we dont want --syn in the next rules */
        if (strcmp(rule->proto, "-p tcp -m tcp --syn") == 0)
            (void)strlcpy(
                    stripped_proto, "-p tcp -m tcp", sizeof(stripped_proto));
        else
            (void)strlcpy(stripped_proto, rule->proto, sizeof(stripped_proto));

        snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s -j MARK --set-mark %lu",
                output_device, stripped_proto, rule->temp_src,
                rule->temp_src_port, rule->temp_dst, rule->temp_dst_port,
                nfmark);

        if (queue_rule(rule, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) < 0)
            return (-1);
    }

    return (retval);
}

static int create_interface_tcpmss_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_interfaces *interfaces,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    assert(interfaces && iptcap);

    if (ipv == VRMR_IPV4) {
        if (conf->vrmr_check_iptcaps == TRUE &&
                iptcap->target_tcpmss == FALSE) {
            if (conf->bash_out)
                fprintf(stdout, "# No support for IPv4 TCPMSS target.\n");
            return (0);
        }
    }
#ifdef IPV6_ENABLED
    else {
        if (conf->vrmr_check_iptcaps == TRUE &&
                iptcap->target_ip6_tcpmss == FALSE) {
            if (conf->bash_out)
                fprintf(stdout, "# No support for IPv6 TCPMSS target.\n");
            return (0);
        }
    }
#endif

    if (conf->bash_out)
        fprintf(stdout, "\n# TCPMSS rules\n");

    /* loop through the interfaces */
    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        if (!(iface_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (iface_ptr->tcpmss_clamp == TRUE &&
                iface_ptr->device_virtual == FALSE) {
#ifdef IPV6_ENABLED
            if (ipv == VRMR_IPV6 && !vrmr_interface_ipv6_enabled(iface_ptr))
                continue;
#endif

            snprintf(cmd, sizeof(cmd),
                    "-o %s -p tcp --tcp-flags SYN,RST SYN "
                    "-j TCPMSS --clamp-mss-to-pmtu",
                    iface_ptr->device);

            if (conf->bash_out)
                fprintf(stdout,
                        "# Enabling TCPMSS pmtu clamping for "
                        "interface %s (device %s).\n",
                        iface_ptr->name, iface_ptr->device);

            if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0,
                        0) < 0)
                return (-1);
        }
    }

    return (0);
}

/* "file-global" because pre_rules might clear it on no
 * capabilities */
static char limit[] = "-m limit --limit 1/s --limit-burst 2";

/* Limit-match for the protect log rules.
 * pre_rules() can clear the file-global `limit` above, but the protect
 * rules carry their own string, so check the capability here; empty when
 * unsupported so the rule is still valid without the match. */
static const char *log_limit_match(struct vrmr_config *conf,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (ipv == VRMR_IPV4 && iptcap->match_limit == FALSE)
            return ("");
        if (ipv == VRMR_IPV6 && iptcap->match_ip6_limit == FALSE)
            return ("");
    }

    return ("-m limit --limit 1/s --limit-burst 5");
}

static int pre_rules_flush_builtin(struct vrmr_config *conf,
        const char *location, const char *table, const char *chain)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    if (table != NULL && table[0] != '\0')
        snprintf(cmd, sizeof(cmd), "%s -t %s --flush %s", location, table,
                chain);
    else
        snprintf(cmd, sizeof(cmd), "%s --flush %s", location, chain);

    if (vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE) < 0)
        return (-1);
    return (0);
}

/* Vuurmuur-owned chains can be absent on the first run; the flush is
 * best-effort like the existing chain creation commands. */
static void pre_rules_flush_internal(struct vrmr_config *conf,
        const char *location, const char *table, const char *chain)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    if (table != NULL && table[0] != '\0')
        snprintf(cmd, sizeof(cmd), "%s -t %s --flush %s 2>/dev/null",
                location, table, chain);
    else
        snprintf(cmd, sizeof(cmd), "%s --flush %s 2>/dev/null", location,
                chain);

    (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
}

static int pre_rules_flush_builtins(struct vrmr_config *conf,
        const char *location, const char *table,
        const char *const *chains)
{
    int retval = 0;
    size_t i;

    for (i = 0; chains[i] != NULL; i++) {
        if (pre_rules_flush_builtin(
                    conf, location, table, chains[i]) < 0)
            retval = -1;
    }
    return (retval);
}

static void pre_rules_flush_internals(struct vrmr_config *conf,
        const char *location, const char *table,
        const char *const *chains)
{
    size_t i;

    for (i = 0; chains[i] != NULL; i++)
        pre_rules_flush_internal(conf, location, table, chains[i]);
}

/**
 *  \brief Flush chains (bash output mode)
 *
 *  The restore path only flushes the built-in hook chains and its own
 *  internal chains, leaving PRE-VRMR-* and unrelated user chains alone.
 *  The legacy command stream must do the same: a table-wide --flush would
 *  empty operator chains and then have the subsequent -N fail silently.
 */
static int pre_rules_flush_chains(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        struct vrmr_interfaces *interfaces)
{
    static const char *const filter_builtins[] = {"INPUT", "FORWARD",
            "OUTPUT", NULL};
    static const char *const nat_builtins[] = {"PREROUTING", "OUTPUT",
            "POSTROUTING", NULL};
    static const char *const mangle_builtins[] = {"PREROUTING", "INPUT",
            "FORWARD", "OUTPUT", "POSTROUTING", NULL};
    static const char *const raw_builtins[] = {"PREROUTING", "OUTPUT", NULL};
    static const char *const filter_internal[] = {"ANTISPOOF", "BLOCKLIST",
            "BLOCK", "NEWACCEPT", "NEWQUEUE", "ESTRELNFQUEUE", "NEWNFQUEUE",
            "ESTRELNFLOG", "NEWNFLOG", "SYNLIMIT", "UDPLIMIT", "TCPRESET",
            NULL};
    static const char *const mangle_internal_ipv4[] = {"SHAPEIN", "SHAPEOUT",
            "SHAPEFW", NULL};

    if (ruleset == NULL) {
        struct vrmr_list_node *d_node = NULL;
        struct vrmr_interface *iface_ptr = NULL;

        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "\n# Flushing built-in and Vuurmuur chains, keeping "
                    "PRE-VRMR and user chains...\n");
        vrmr_debug(LOW, "Flushing chains...");

        if (pre_rules_flush_builtins(conf, conf->iptables_location, NULL,
                    filter_builtins) < 0)
            return (-1);
        if (pre_rules_flush_builtins(conf, conf->iptables_location, "nat",
                    nat_builtins) < 0)
            return (-1);
        if (pre_rules_flush_builtins(conf, conf->iptables_location, "mangle",
                    mangle_builtins) < 0)
            return (-1);
        if (conf->vrmr_check_iptcaps == FALSE || iptcap->table_raw) {
            if (pre_rules_flush_builtins(conf, conf->iptables_location, "raw",
                        raw_builtins) < 0)
                return (-1);
        }

        pre_rules_flush_internals(
                conf, conf->iptables_location, NULL, filter_internal);
        pre_rules_flush_internals(conf, conf->iptables_location, "mangle",
                mangle_internal_ipv4);

        /* accounting chains are named after the device */
        for (d_node = interfaces != NULL ? interfaces->list.top : NULL;
                d_node; d_node = d_node->next) {
            char chain[32] = "";

            if (!(iface_ptr = d_node->data))
                continue;
            if (iface_ptr->device[0] == '\0' ||
                    iface_ptr->device_virtual)
                continue;
            snprintf(chain, sizeof(chain), "ACC-%s", iface_ptr->device);
            pre_rules_flush_internal(
                    conf, conf->iptables_location, NULL, chain);
        }

#ifdef IPV6_ENABLED
        if (pre_rules_flush_builtins(conf, conf->ip6tables_location, NULL,
                    filter_builtins) < 0)
            return (-1);
        if (pre_rules_flush_builtins(conf, conf->ip6tables_location, "mangle",
                    mangle_builtins) < 0)
            return (-1);
        if (conf->vrmr_check_iptcaps == FALSE || iptcap->table_ip6_raw) {
            if (pre_rules_flush_builtins(conf, conf->ip6tables_location, "raw",
                        raw_builtins) < 0)
                return (-1);
        }
        pre_rules_flush_internals(
                conf, conf->ip6tables_location, NULL, filter_internal);
#endif
    }
    return (0);
}

static int pre_rules_conntrack(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        set up connectiontracking including mark target range

         mark 0x0/0xff000000 means:
         start mark:    0
         end mark:      16777216
    */

    if (connmark_usable(conf, iptcap, ipv)) {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting up connection-tracking...\n");
        vrmr_debug(LOW, "Setting up connection-tracking...");

        snprintf(cmd, sizeof(cmd),
                "-m connmark --mark 1 %s ESTABLISHED -j ACCEPT",
                create_state_string(conf, ipv, iptcap));
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;

        snprintf(cmd, sizeof(cmd),
                "-m connmark --mark 1 %s RELATED -j NEWACCEPT",
                create_state_string(conf, ipv, iptcap));
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    } else {
        /* just in case we don't support mark match */
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting up connection-tracking...\n");
        vrmr_debug(LOW, "Setting up connection-tracking...");

        snprintf(cmd, sizeof(cmd), "%s ESTABLISHED -j ACCEPT",
                create_state_string(conf, ipv, iptcap));
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;

        snprintf(cmd, sizeof(cmd), "%s RELATED -j NEWACCEPT",
                create_state_string(conf, ipv, iptcap));
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    return (retval);
}

static int pre_rules_pre_vrmr(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        BEGIN -- PRE-VUURMUUR-CHAINS feature.
        Allow to make some specials rules before the Vuurmuur rules kick in.
    */

    /* mangle table uses {PREROUTING,INPUT,FORWARD,POSTROUTING,OUTPUT} hooks */

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Making special PRE-VRMR-{PREROUTING,INPUT,FORWARD,"
                        "POSTROUTING,OUTPUT} CHAINS in mangle table...\n");
    vrmr_debug(LOW,
            "Making special PRE-VRMR-{PREROUTING,"
            "INPUT,FORWARD,POSTROUTING,OUTPUT} CHAINS in mangle table...");

    if (conf->vrmr_check_iptcaps == FALSE || VR_CAP(ipv, iptcap->table_mangle, iptcap->table_ip6_mangle) == TRUE) {
        if (ruleset == NULL) {
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-PREROUTING 2>/dev/null",
                        conf->iptables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-PREROUTING 2>/dev/null",
                        conf->ip6tables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
            }
        }

        snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-PREROUTING");
        if (process_rule(conf, ruleset, ipv, TB_MANGLE, CH_PREROUTING, cmd, 0,
                    0) < 0)
            retval = -1;

        if (ruleset == NULL) {
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-INPUT 2>/dev/null",
                        conf->iptables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-INPUT 2>/dev/null",
                        conf->ip6tables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
            }
        }

        snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-INPUT");
        if (process_rule(conf, ruleset, ipv, TB_MANGLE, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;

        if (ruleset == NULL) {
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-FORWARD 2>/dev/null",
                        conf->iptables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-FORWARD 2>/dev/null",
                        conf->ip6tables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
            }
        }

        snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-FORWARD");
        if (process_rule(conf, ruleset, ipv, TB_MANGLE, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;

        if (ruleset == NULL) {
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-POSTROUTING 2>/dev/null",
                        conf->iptables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-POSTROUTING 2>/dev/null",
                        conf->ip6tables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
            }
        }

        snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-POSTROUTING");
        if (process_rule(conf, ruleset, ipv, TB_MANGLE, CH_POSTROUTING, cmd, 0,
                    0) < 0)
            retval = -1;

        if (ruleset == NULL) {
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-OUTPUT 2>/dev/null",
                        conf->iptables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-OUTPUT 2>/dev/null",
                        conf->ip6tables_location, TB_MANGLE);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
            }
        }

        snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-OUTPUT");
        if (process_rule(conf, ruleset, ipv, TB_MANGLE, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
    }

    /* filter table uses {INPUT,FORWARD,OUTPUT} hooks */

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Making special PRE-VRMR-{INPUT,FORWARD,OUTPUT} "
                        "CHAINS in filter table...\n");
    vrmr_debug(LOW, "Making special PRE-VRMR-{INPUT,"
                    "FORWARD,OUTPUT} CHAINS in filter table...");

    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            snprintf(cmd, sizeof(cmd), "%s %s -N PRE-VRMR-INPUT 2>/dev/null",
                    conf->iptables_location, TB_FILTER);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, sizeof(cmd), "%s %s -N PRE-VRMR-INPUT 2>/dev/null",
                    conf->ip6tables_location, TB_FILTER);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
        }
    }

    snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-INPUT");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;

    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            snprintf(cmd, sizeof(cmd), "%s %s -N PRE-VRMR-FORWARD 2>/dev/null",
                    conf->iptables_location, TB_FILTER);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, sizeof(cmd), "%s %s -N PRE-VRMR-FORWARD 2>/dev/null",
                    conf->ip6tables_location, TB_FILTER);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
        }
    }

    snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-FORWARD");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            snprintf(cmd, sizeof(cmd), "%s %s -N PRE-VRMR-OUTPUT 2>/dev/null",
                    conf->iptables_location, TB_FILTER);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, sizeof(cmd), "%s %s -N PRE-VRMR-OUTPUT 2>/dev/null",
                    conf->ip6tables_location, TB_FILTER);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif /* IPV6_ENABLED */
        }
    }

    snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-OUTPUT");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;

    /* nat table uses {PREROUTING,POSTROUTING,OUTPUT} hooks */

    if (ipv == VRMR_IPV4) {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "\n# Making special PRE-VRMR-{PREROUTING,POSTROUTING,"
                    "OUTPUT} CHAINS in nat table...\n");
        vrmr_debug(LOW, "Making special PRE-VRMR-{PREROUTING,"
                        "POSTROUTING,OUTPUT} CHAINS in nat table...");

        if (conf->vrmr_check_iptcaps == FALSE || iptcap->table_nat == TRUE) {
            if (ruleset == NULL) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-PREROUTING 2>/dev/null",
                        conf->iptables_location, TB_NAT);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            }

            snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-PREROUTING");
            if (process_rule(conf, ruleset, ipv, TB_NAT, CH_PREROUTING, cmd, 0,
                        0) < 0)
                retval = -1;

            if (ruleset == NULL) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-POSTROUTING 2>/dev/null",
                        conf->iptables_location, TB_NAT);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            }

            snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-POSTROUTING");
            if (process_rule(conf, ruleset, ipv, TB_NAT, CH_POSTROUTING, cmd, 0,
                        0) < 0)
                retval = -1;

            if (ruleset == NULL) {
                snprintf(cmd, sizeof(cmd),
                        "%s %s -N PRE-VRMR-OUTPUT 2>/dev/null",
                        conf->iptables_location, TB_NAT);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            }

            snprintf(cmd, sizeof(cmd), "-j PRE-VRMR-OUTPUT");
            if (process_rule(conf, ruleset, ipv, TB_NAT, CH_OUTPUT, cmd, 0, 0) <
                    0)
                retval = -1;
        }
    }

    return retval;
}

static int pre_rules_shape(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    if (ipv == VRMR_IPV6) {
        return 0;
    }

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Creating shaping chains in the mangle table...\n");
    vrmr_debug(LOW, "Creating shaping chains in the mangle table...");

    if (conf->vrmr_check_iptcaps == FALSE || iptcap->table_mangle == TRUE) {
        if (ruleset == NULL) {
            snprintf(cmd, sizeof(cmd), "%s %s -N SHAPEIN 2>/dev/null",
                    conf->iptables_location, TB_MANGLE);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        }

        snprintf(cmd, sizeof(cmd), "-j SHAPEIN");
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_MANGLE, CH_INPUT, cmd, 0,
                    0) < 0)
            retval = -1;

        if (ruleset == NULL) {
            snprintf(cmd, sizeof(cmd), "%s %s -N SHAPEOUT 2>/dev/null",
                    conf->iptables_location, TB_MANGLE);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        }

        snprintf(cmd, sizeof(cmd), "-j SHAPEOUT");
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_MANGLE, CH_OUTPUT, cmd, 0,
                    0) < 0)
            retval = -1;

        if (ruleset == NULL) {
            snprintf(cmd, sizeof(cmd), "%s %s -N SHAPEFW 2>/dev/null",
                    conf->iptables_location, TB_MANGLE);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        }

        snprintf(cmd, sizeof(cmd), "-j SHAPEFW");
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_MANGLE, CH_FORWARD, cmd,
                    0, 0) < 0)
            retval = -1;
    }

    return (retval);
}

static int pre_rules_loopback(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        allow local loopback
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Allowing local loopback...\n");
    vrmr_debug(LOW, "Allowing local loopback...");

    snprintf(cmd, sizeof(cmd), "-i lo -j ACCEPT");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;

    snprintf(cmd, sizeof(cmd), "-o lo -j ACCEPT");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;

    return (retval);
}

static int pre_rules_interface_counters_ipv4(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_interfaces *interfaces)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    char acc_chain_name[32 + 3] = ""; /* chain name 32 + '-A ' = 3 */

    /*
        create an accounting rule in INPUT, OUTPUT and FORWARD.
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Creating interface counters...\n");
    vrmr_debug(LOW, "Creating interface counters...");

    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        if (!(iface_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        /* if the interface active? */
        if (iface_ptr->active == FALSE)
            continue;

        /* does the interface have an ipaddress? */
        if (strcmp(iface_ptr->ipv4.ipaddress, "") == 0)
            continue;

        /* Check for empty device string and virtual device. */
        if (strcmp(iface_ptr->device, "") != 0 && !iface_ptr->device_virtual) {
            /* accounting chain name used without -A */
            snprintf(acc_chain_name, sizeof(acc_chain_name), "ACC-%s",
                    iface_ptr->device);

            /* create the chain itself if not in ruleset mode */
            if (!ruleset) {
                snprintf(cmd, sizeof(cmd), "%s -N %s 2>/dev/null",
                        conf->iptables_location, acc_chain_name);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            }

            /* accounting chain name used with -A */
            snprintf(acc_chain_name, sizeof(acc_chain_name), "-A ACC-%s",
                    iface_ptr->device);

            /* create the outgoing rule first (accounting reader expects
             * that order) */
            snprintf(cmd, sizeof(cmd), "-o %s -j RETURN", iface_ptr->device);
            (void)process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER,
                    acc_chain_name, cmd,
                    iface_ptr->cnt ? iface_ptr->cnt->acc_out_packets : 0,
                    iface_ptr->cnt ? iface_ptr->cnt->acc_out_bytes : 0);

            /* create the incoming rule second */
            snprintf(cmd, sizeof(cmd), "-i %s -j RETURN", iface_ptr->device);
            (void)process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER,
                    acc_chain_name, cmd,
                    iface_ptr->cnt ? iface_ptr->cnt->acc_in_packets : 0,
                    iface_ptr->cnt ? iface_ptr->cnt->acc_in_bytes : 0);

            /* create a chain name for use with IP Traffic Volume Logger
               WITHOUT -A !!! */
            snprintf(acc_chain_name, sizeof(acc_chain_name), "ACC-%s",
                    iface_ptr->device);

            /*
               first in the input chain
             */
            snprintf(cmd, sizeof(cmd), "-i %s -j %s", iface_ptr->device,
                    acc_chain_name);
            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd,
                        iface_ptr->cnt ? iface_ptr->cnt->input_packets : 0,
                        iface_ptr->cnt ? iface_ptr->cnt->input_bytes : 0) < 0)
                retval = -1;

            /*
               then in the output chain
             */
            snprintf(cmd, sizeof(cmd), "-o %s -j %s", iface_ptr->device,
                    acc_chain_name);
            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT,
                        cmd,
                        iface_ptr->cnt ? iface_ptr->cnt->output_packets : 0,
                        iface_ptr->cnt ? iface_ptr->cnt->output_bytes : 0) < 0)
                retval = -1;

            /*
               then in the forward chain, in
             */
            snprintf(cmd, sizeof(cmd), "-i %s -j %s", iface_ptr->device,
                    acc_chain_name);
            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_FORWARD,
                        cmd,
                        iface_ptr->cnt ? iface_ptr->cnt->forwardin_packets : 0,
                        iface_ptr->cnt ? iface_ptr->cnt->forwardin_bytes : 0) <
                    0)
                retval = -1;

            /*
               then in the forward chain, out
             */
            snprintf(cmd, sizeof(cmd), "-o %s -j %s", iface_ptr->device,
                    acc_chain_name);
            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_FORWARD,
                        cmd,
                        iface_ptr->cnt ? iface_ptr->cnt->forwardout_packets : 0,
                        iface_ptr->cnt ? iface_ptr->cnt->forwardout_bytes : 0) <
                    0)
                retval = -1;
        }
    }

    return (retval);
}

static int pre_rules_set_policy(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, int ipv)
{
    int retval = 0, result = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    if (ruleset == NULL) {
        /*
            set default policies to DROP
        */
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting default policies...\n");
        vrmr_debug(LOW, "Setting default policies...");

        if (ipv == VRMR_IPV4) {
            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --policy INPUT DROP",
                    conf->iptables_location);

            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;

            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --policy OUTPUT DROP",
                    conf->iptables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;

            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --policy FORWARD DROP",
                    conf->iptables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --policy INPUT DROP",
                    conf->ip6tables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;

            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --policy OUTPUT DROP",
                    conf->ip6tables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;

            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --policy FORWARD DROP",
                    conf->ip6tables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;
#endif
        }

    } else {
        ruleset->filter_input_policy = 1;   /* drop */
        ruleset->filter_output_policy = 1;  /* drop */
        ruleset->filter_forward_policy = 1; /* drop */
    }

    return (retval);
}

static int pre_rules_bad_packets(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char logprefix[64] = "";
    /* the v6 family must not use the limit match unless it has it */
    const char *lim = (ipv == VRMR_IPV6 &&
                    conf->vrmr_check_iptcaps == TRUE &&
                    iptcap->match_ip6_limit == FALSE)
            ? "" : limit;

    /*
        stealthscan protection
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up stealth scan protection...\n");
    vrmr_debug(LOW, "Setting up stealth scan protection...");

    /* ALL NONE */
    if (conf->log_probes == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "probe ALL");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp --tcp-flags ALL NONE %s -j NFLOG %s "
                "--nflog-group %u",
                lim, logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "-p tcp -m tcp --tcp-flags ALL NONE -j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /* SYN - FIN */
    if (conf->log_probes == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "probe SYN-FIN");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp --tcp-flags SYN,FIN SYN,FIN %s -j NFLOG %s "
                "--nflog-group %u",
                lim, logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd),
            "-p tcp -m tcp --tcp-flags SYN,FIN SYN,FIN -j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /* SYN - RST */
    if (conf->log_probes == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "probe SYN-RST");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp --tcp-flags SYN,RST SYN,RST %s -j NFLOG %s "
                "--nflog-group %u",
                lim, logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd),
            "-p tcp -m tcp --tcp-flags SYN,RST SYN,RST -j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /* FIN - RST */
    if (conf->log_probes == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "probe FIN-RST");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp --tcp-flags FIN,RST FIN,RST %s -j NFLOG %s "
                "--nflog-group %u",
                lim, logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd),
            "-p tcp -m tcp --tcp-flags FIN,RST FIN,RST -j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /* ACK - FIN */
    if (conf->log_probes == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "probe FIN");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp --tcp-flags ACK,FIN FIN %s -j NFLOG %s "
                "--nflog-group %u",
                lim, logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "-p tcp -m tcp --tcp-flags ACK,FIN FIN -j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /* ACK - PSH */
    if (conf->log_probes == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "probe PSH");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp --tcp-flags ACK,PSH PSH %s -j NFLOG %s "
                "--nflog-group %u",
                lim, logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "-p tcp -m tcp --tcp-flags ACK,PSH PSH -j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /* ACK - URG */
    if (conf->log_probes == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "probe URG");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp --tcp-flags ACK,URG URG %s -j NFLOG %s "
                "--nflog-group %u",
                lim, logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "-p tcp -m tcp --tcp-flags ACK,URG URG -j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /* New tcp but no SYN */
    if (conf->log_no_syn == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                            VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_NOTSET, "DROP", "no SYN");

        snprintf(cmd, sizeof(cmd),
                "-p tcp -m tcp ! --syn %s NEW %s -j NFLOG %s "
                "--nflog-group %u",
                create_state_string(conf, ipv, iptcap), lim, logprefix,
                conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "-p tcp -m tcp ! --syn %s NEW -j DROP",
            create_state_string(conf, ipv, iptcap));
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    /*
        Fragmented packets
    */
    if (ipv == VRMR_IPV4) {
        if (conf->log_frag == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                              VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_NOTSET, "DROP", "FRAG");

            snprintf(cmd, sizeof(cmd), "-f %s -j NFLOG %s --nflog-group %u",
                    lim, logprefix, conf->nfgrp);

            if (process_rule(
                        conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
                retval = -1;
            if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0,
                        0) < 0)
                retval = -1;
            if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0,
                        0) < 0)
                retval = -1;
        }

        snprintf(cmd, sizeof(cmd), "-f -j DROP");
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    return (retval);
}

static int pre_rules_conntrack_invalid(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char logprefix[64] = "";
    /* the v6 family must not use the limit match unless it has it */
    const char *lim = (ipv == VRMR_IPV6 &&
                    conf->vrmr_check_iptcaps == TRUE &&
                    iptcap->match_ip6_limit == FALSE)
            ? "" : limit;

    if (!conf->conntrack_invalid_drop) {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dropping of INVALID packets disabled in config...\n");
        return (0);
    }

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Drop (and log) packets with state INVALID...\n");

    /* create invalid drop rules if config says so */
    vrmr_debug(LOW, "Drop (and log) packets with state INVALID...");

    /*
       invalid input
     */
    if (conf->log_invalid == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                             VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_INPUT, "DROP", "in INVALID");

        snprintf(cmd, sizeof(cmd), "%s INVALID %s -j NFLOG %s --nflog-group %u",
                create_state_string(conf, ipv, iptcap), lim, logprefix,
                conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "%s INVALID -j DROP",
            create_state_string(conf, ipv, iptcap));
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
        retval = -1;

    /*
       invalid output
     */
    if (conf->log_invalid == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                             VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_OUTPUT, "DROP", "out INVALID");

        snprintf(cmd, sizeof(cmd), "%s INVALID %s -j NFLOG %s --nflog-group %u",
                create_state_string(conf, ipv, iptcap), lim, logprefix,
                conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "%s INVALID -j DROP",
            create_state_string(conf, ipv, iptcap));
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;

    /*
       invalid forward
     */
    if (conf->log_invalid == TRUE && (conf->vrmr_check_iptcaps == FALSE ||
                                             VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_FORWARD, "DROP", "fw INVALID");

        snprintf(cmd, sizeof(cmd), "%s INVALID %s -j NFLOG %s --nflog-group %u",
                create_state_string(conf, ipv, iptcap), lim, logprefix,
                conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "%s INVALID -j DROP",
            create_state_string(conf, ipv, iptcap));
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    return (retval);
}

static int pre_rules_blocklist_ipv4(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char logprefix[64] = "";

    /*
        Setup Block lists
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up blocklist...\n");
    vrmr_debug(LOW, "Setting up blocklist...");

    if (ruleset == NULL) {
        /* create the chain and insert it into input, output and forward.

            NOTE: we ignore the returncode and want no output (although we get
            some in the errorlog) because if we start vuurmuur when a ruleset
            is already in place, the chain will exist and iptables will
           complain.
        */
        snprintf(cmd, sizeof(cmd), "%s -N BLOCKLIST 2>/dev/null",
                conf->iptables_location);
        (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
    }

    snprintf(cmd, sizeof(cmd), "-j BLOCKLIST");
    if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0, 0) <
            0)
        retval = -1;

    if (process_rule(
                conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;

    if (process_rule(
                conf, ruleset, VRMR_IPV4, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    if (ruleset == NULL) {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting up BLOCK target...\n");
        vrmr_debug(LOW, "Setting up BLOCK target...");

        /* create the BLOCK action

           NOTE: see BLOCKLIST creation. */
        snprintf(cmd, sizeof(cmd), "%s -N BLOCK 2>/dev/null",
                conf->iptables_location);
        (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
    }

    if (conf->log_blocklist && (conf->vrmr_check_iptcaps == FALSE ||
                                       iptcap->target_nflog == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_INPUT, "DROP", "BLOCKED");

        snprintf(cmd, sizeof(cmd), "%s -j NFLOG %s --nflog-group %u", limit,
                logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_BLOCKTARGET,
                    cmd, 0, 0) < 0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "-j DROP");
    if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_BLOCKTARGET, cmd,
                0, 0) < 0)
        retval = -1;

    return (retval);
}

#ifdef IPV6_ENABLED
static int pre_rules_blocklist_ipv6(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char logprefix[64] = "";

    /* BLOCKLIST/BLOCK land in the IPv6 filter table; without it the
       ip6tables commands would fail and take the whole update with them */
    if (conf->vrmr_check_iptcaps == TRUE &&
            iptcap->table_ip6_filter == FALSE) {
        vrmr_warning("Warning", "blocklist IPv6 rules not created: "
                                "ip6tables filter table not available.");
        return (0); /* this is not an error */
    }

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up blocklist (IPv6)...\n");
    vrmr_debug(LOW, "Setting up blocklist (IPv6)...");

    if (ruleset == NULL) {
        snprintf(cmd, sizeof(cmd), "%s -N BLOCKLIST 2>/dev/null",
                conf->ip6tables_location);
        (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
    }

    snprintf(cmd, sizeof(cmd), "-j BLOCKLIST");
    if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER, CH_INPUT, cmd, 0, 0) <
            0)
        retval = -1;
    if (process_rule(
                conf, ruleset, VRMR_IPV6, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(
                conf, ruleset, VRMR_IPV6, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    if (ruleset == NULL) {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting up BLOCK target (IPv6)...\n");
        vrmr_debug(LOW, "Setting up BLOCK target (IPv6)...");

        snprintf(cmd, sizeof(cmd), "%s -N BLOCK 2>/dev/null",
                conf->ip6tables_location);
        (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
    }

    if (conf->log_blocklist && (conf->vrmr_check_iptcaps == FALSE ||
                                       iptcap->target_ip6_nflog == TRUE)) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_INPUT, "DROP", "BLOCKED");

        snprintf(cmd, sizeof(cmd), "%s -j NFLOG %s --nflog-group %u", limit,
                logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER, CH_BLOCKTARGET,
                    cmd, 0, 0) < 0)
            retval = -1;
    }

    snprintf(cmd, sizeof(cmd), "-j DROP");
    if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER, CH_BLOCKTARGET, cmd,
                0, 0) < 0)
        retval = -1;

    return (retval);
}
#endif

static int pre_rules_synlimit(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        syn-flooding protection
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up SYN-limit...\n");
    vrmr_debug(LOW, "Setting up SYN-limit...");

    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            snprintf(cmd, sizeof(cmd), "%s -N SYNLIMIT 2>/dev/null",
                    conf->iptables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, sizeof(cmd), "%s -N SYNLIMIT 2>/dev/null",
                    conf->ip6tables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
        }
    }

    /* create the rules */
    if (update_synlimit_rules(conf, ruleset, iptcap, ipv) < 0)
        retval = -1;

    return (retval);
}

static int pre_rules_udplimit(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        udp-flooding protection
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up UDP-limit...\n");
    vrmr_debug(LOW, "Setting up UDP-limit...");

    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            snprintf(cmd, sizeof(cmd), "%s -N UDPLIMIT 2>/dev/null",
                    conf->iptables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, sizeof(cmd), "%s -N UDPLIMIT 2>/dev/null",
                    conf->ip6tables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
        }
    }

    /* create the rules */
    if (update_udplimit_rules(conf, ruleset, iptcap, ipv) < 0)
        retval = -1;

    return (retval);
}

static int pre_rules_newaccept(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        create the NEWACCEPT target
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up NEWACCEPT target...\n");
    vrmr_debug(LOW, "Setting up NEWACCEPT target...");

    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            snprintf(cmd, sizeof(cmd), "%s -N NEWACCEPT 2>/dev/null",
                    conf->iptables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, sizeof(cmd), "%s -N NEWACCEPT 2>/dev/null",
                    conf->ip6tables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
        }
    }
    char connmark[] = "-m connmark --mark 1";

    if (!connmark_usable(conf, iptcap, ipv))
        memset(connmark, 0, sizeof(connmark));

    snprintf(cmd, sizeof(cmd), "%s -p tcp -m tcp --syn -j SYNLIMIT", connmark);
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWACCEPT, cmd, 0, 0) <
            0)
        retval = -1;

    snprintf(cmd, sizeof(cmd), "%s -p udp %s NEW -j UDPLIMIT", connmark,
            create_state_string(conf, ipv, iptcap));
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWACCEPT, cmd, 0, 0) <
            0)
        retval = -1;

    snprintf(cmd, sizeof(cmd), "%s -j ACCEPT", connmark);
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWACCEPT, cmd, 0, 0) <
            0)
        retval = -1;

    return (retval);
}

static int pre_rules_nfqueue(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        create the NEWNFQUEUE target: the content of the chain
        is handled by create_newnfqueue_rules()
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up NEWNFQUEUE target...\n");
    vrmr_debug(LOW, "Setting up NEWNFQUEUE target...");

    if (conf->vrmr_check_iptcaps == FALSE || VR_CAP(ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == TRUE) {
        if (ruleset == NULL) {
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd), "%s -N NEWNFQUEUE 2>/dev/null",
                        conf->iptables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd), "%s -N NEWNFQUEUE 2>/dev/null",
                        conf->ip6tables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
            }
        }
    } else {
        vrmr_info("Info", "NEWNFQUEUE target not setup. "
                          "NFQUEUE-target not supported by system.");
    }

    /*
        Setup NFQUEUE connection tracking

        All connmarked traffic with state ESTABLISHED and RELATED is
        send to a special chain to handle it: ESTRELNFQUEUE
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout,
                "\n# Setting up connection-tracking for NFQUEUE targets...\n");
    vrmr_debug(LOW, "Setting up connection-tracking for NFQUEUE targets...");

    if (conf->vrmr_check_iptcaps == FALSE ||
            (VR_CAP(ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == TRUE &&
                    connmark_usable(conf, iptcap, ipv))) {
        if (ruleset == NULL) {
            /* create the chain and insert it into input, output and forward.
             *
             * NOTE: we ignore the returncode and want no output (although we
             * get some in the errorlog) because if we start vuurmuur when a
             * ruleset is already in place, the chain will exist and iptables
             * will complain.
             */
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd), "%s -N ESTRELNFQUEUE 2>/dev/null",
                        conf->iptables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd), "%s -N ESTRELNFQUEUE 2>/dev/null",
                        conf->ip6tables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
            }
        }

        snprintf(cmd, sizeof(cmd),
                "%s ESTABLISHED,RELATED "
                "-m connmark ! --mark 0 -j ESTRELNFQUEUE",
                create_state_string(conf, ipv, iptcap));
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    return (retval);
}

static int pre_rules_nflog(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        create the NEWNFLOG target: the content of the chain
        is handled by create_newnflog_rules()
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up NEWNFLOG target...\n");
    vrmr_debug(LOW, "Setting up NEWNFLOG target...");

    if (conf->vrmr_check_iptcaps == FALSE || VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE) {
        if (ruleset == NULL) {
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd), "%s -N NEWNFLOG 2>/dev/null",
                        conf->iptables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd), "%s -N NEWNFLOG 2>/dev/null",
                        conf->ip6tables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
            }
        }
    } else {
        vrmr_info("Info", "NEWNFLOG target not setup. "
                          "NFLOG-target not supported by system.");
    }

    /*
        Setup NFLOG connection tracking

        All connmarked traffic with state ESTABLISHED and RELATED is
        send to a special chain to handle it: ESTRELNFLOG
    */
    if (conf->bash_out == TRUE)
        fprintf(stdout,
                "\n# Setting up connection-tracking for NFLOG targets...\n");
    vrmr_debug(LOW, "Setting up connection-tracking for NFLOG targets...");

    if (conf->vrmr_check_iptcaps == FALSE ||
            (VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE &&
                    connmark_usable(conf, iptcap, ipv))) {
        if (ruleset == NULL) {
            /* create the chain and insert it into input, output and forward.
             *
             * NOTE: we ignore the returncode and want no output (although we
             * get some in the errorlog) because if we start vuurmuur when a
             * ruleset is already in place, the chain will exist and iptables
             * will complain.
             */
            if (ipv == VRMR_IPV4) {
                snprintf(cmd, sizeof(cmd), "%s -N ESTRELNFLOG 2>/dev/null",
                        conf->iptables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
            } else {
#ifdef IPV6_ENABLED
                snprintf(cmd, sizeof(cmd), "%s -N ESTRELNFLOG 2>/dev/null",
                        conf->ip6tables_location);
                (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
            }
        }

        snprintf(cmd, sizeof(cmd),
                "%s ESTABLISHED,RELATED "
                "-m connmark ! --mark 0 -j ESTRELNFLOG",
                create_state_string(conf, ipv, iptcap));
        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) <
                0)
            retval = -1;

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0, 0) <
                0)
            retval = -1;

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0, 0) <
                0)
            retval = -1;
    }

    return (retval);
}

static int pre_rules_tcpreset(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /* the TCPRESET chain is built from the REJECT target, so it can only
     * exist where the filter table and REJECT are available */
    if (conf->vrmr_check_iptcaps == TRUE &&
            (VR_CAP(ipv, iptcap->table_filter, iptcap->table_ip6_filter) ==
                            FALSE ||
                    VR_CAP(ipv, iptcap->target_reject,
                            iptcap->target_ip6_reject) == FALSE)) {
        vrmr_warning("Warning", "TCPRESET target not setup. "
                                "REJECT-target or filter table not supported "
                                "by system.");
        return (0);
    }

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Creating TCPRESET target...\n");
    vrmr_debug(LOW, "Creating TCPRESET target...");

    /*
        safe TCP-RESET REJECT target
    */
    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            snprintf(cmd, sizeof(cmd), "%s -N TCPRESET 2>/dev/null",
                    conf->iptables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, sizeof(cmd), "%s -N TCPRESET 2>/dev/null",
                    conf->ip6tables_location);
            (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
#endif
        }
    }

    /* for tcp we use tcp-reset like requested */
    snprintf(cmd, sizeof(cmd),
            "-p tcp -m tcp -j REJECT --reject-with tcp-reset");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_TCPRESETTARGET, cmd, 0,
                0) < 0)
        retval = -1;

    /* for the rest we use normal REJECT, which means icmp-port-unreachable */
    snprintf(cmd, sizeof(cmd), "-j REJECT");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_TCPRESETTARGET, cmd, 0,
                0) < 0)
        retval = -1;

    return (retval);
}

static int pre_rules_antispoof_ipv4(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        anti spoof rules
    */
    if (ruleset == NULL) {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting up anti-spoofing rules...\n");

        /*  create the chain and insert it into input, output and
            forward.

            NOTE: we ignore the returncode and want no output
            (although we get some in the errorlog) because if we
            start vuurmuur when a ruleset is already in
            place, the chain will exist and iptables will
            complain. */
        snprintf(cmd, sizeof(cmd), "%s -N ANTISPOOF 2>/dev/null",
                conf->iptables_location);
        (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
    }

    snprintf(cmd, sizeof(cmd), "-j ANTISPOOF");
    if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0, 0) <
            0)
        retval = -1;
    if (process_rule(
                conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(
                conf, ruleset, VRMR_IPV4, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    return (retval);
}

#ifdef IPV6_ENABLED
static int pre_rules_antispoof_ipv6(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*
        anti spoof rules (IPv6)
    */
    /* the chain and its jumps land in the v6 filter table; without it
     * the ip6tables commands would fail and take the whole update with
     * them, so skip the emission like the sibling gates do */
    if (conf->vrmr_check_iptcaps == TRUE &&
            iptcap->table_ip6_filter == FALSE) {
        vrmr_warning("Warning", "antispoof IPv6 rules not created: "
                                "ip6tables filter table not available.");
        return (0); /* this is not an error */
    }

    if (ruleset == NULL) {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting up anti-spoofing rules (IPv6)...\n");

        /* same as IPv4: the chain may already exist, ignore errors */
        snprintf(cmd, sizeof(cmd), "%s -N ANTISPOOF 2>/dev/null",
                conf->ip6tables_location);
        (void)vrmr_pipe_command(conf, cmd, VRMR_PIPE_QUIET);
    }

    snprintf(cmd, sizeof(cmd), "-j ANTISPOOF");
    if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER, CH_INPUT, cmd, 0, 0) <
            0)
        retval = -1;
    if (process_rule(
                conf, ruleset, VRMR_IPV6, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;
    if (process_rule(
                conf, ruleset, VRMR_IPV6, TB_FILTER, CH_FORWARD, cmd, 0, 0) < 0)
        retval = -1;

    return (retval);
}
#endif

#ifdef IPV6_ENABLED
static int pre_rules_icmpv6_accept(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, char *chain, int type)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    snprintf(cmd, sizeof(cmd),
            "-p icmpv6 -m icmpv6 --icmpv6-type %d -j ACCEPT", type);
    return process_rule(
            conf, ruleset, VRMR_IPV6, TB_FILTER, chain, cmd, 0, 0);
}

static int pre_rules_icmp_ipv6(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset)
{
    int retval = 0;
    /* Neighbor Discovery (RS, RA, NS, NA) and Packet Too Big are required
     * for IPv6 to operate; every other ICMPv6 type stays under operator
     * control instead of being accepted before the user rules. NDP is
     * link-local and is not forwarded, so only PTB is allowed in FORWARD. */
    static const int local_types[] = {2, 133, 134, 135, 136};
    static const int forward_types[] = {2};
    size_t i;

    if (ruleset == NULL) {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Setting up ICMPv6 rules...\n");
    }

    for (i = 0; i < sizeof(local_types) / sizeof(local_types[0]); i++) {
        if (pre_rules_icmpv6_accept(
                    conf, ruleset, CH_INPUT, local_types[i]) < 0)
            retval = -1;
        if (pre_rules_icmpv6_accept(
                    conf, ruleset, CH_OUTPUT, local_types[i]) < 0)
            retval = -1;
    }
    for (i = 0; i < sizeof(forward_types) / sizeof(forward_types[0]); i++) {
        if (pre_rules_icmpv6_accept(
                    conf, ruleset, CH_FORWARD, forward_types[i]) < 0)
            retval = -1;
    }

    return (retval);
}
#endif

/* pre_rules

    Cleanup
        chains
    Sets up
        default policies
        connection tracking
        portscan detection
*/
int pre_rules(struct vrmr_config *conf, /*@null@*/ struct rule_set *ruleset,
        struct vrmr_interfaces *interfaces, struct vrmr_iptcaps *iptcap)
{
    int retval = 0;

    assert(interfaces && iptcap);

    /* check cap */
    if (conf->vrmr_check_iptcaps == TRUE) {
        if (iptcap->target_nflog == FALSE) {
            vrmr_warning("Warning", "not creating logrules. "
                                    "NFLOG-target not supported by system.");
        } else {
            if (iptcap->match_limit == FALSE) {
                vrmr_warning("Warning",
                        "not setting limits on "
                        "logrules. Limit-match not supported by system.");
                memset(limit, 0, sizeof(limit));
            }
        }
    }

    /* first flush the chains */
    if (pre_rules_flush_chains(conf, ruleset, iptcap, interfaces) < 0) {
        return (-1);
    }

    /* pre vuurmuur rules */
    pre_rules_pre_vrmr(conf, ruleset, iptcap, VRMR_IPV4);
#ifdef IPV6_ENABLED
    pre_rules_pre_vrmr(conf, ruleset, iptcap, VRMR_IPV6);
#endif

    /* shape rules */
    pre_rules_shape(conf, ruleset, iptcap, VRMR_IPV4);

    pre_rules_loopback(conf, ruleset, VRMR_IPV4);
#ifdef IPV6_ENABLED
    pre_rules_loopback(conf, ruleset, VRMR_IPV6);
#endif

    /* interface counters, IPv4 only for now */
    pre_rules_interface_counters_ipv4(conf, ruleset, interfaces);

    /* set the policy */
    pre_rules_set_policy(conf, ruleset, VRMR_IPV4);
#ifdef IPV6_ENABLED
    pre_rules_set_policy(conf, ruleset, VRMR_IPV6);
#endif

    /* rules for logging and dropping bad packets */
    pre_rules_bad_packets(conf, ruleset, iptcap, VRMR_IPV4);
#ifdef IPV6_ENABLED
    pre_rules_bad_packets(conf, ruleset, iptcap, VRMR_IPV6);
#endif

    /* syn-flooding protection */
    if (pre_rules_synlimit(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_synlimit(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    /* udp-flooding protection */
    if (pre_rules_udplimit(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_udplimit(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    if (pre_rules_newaccept(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_newaccept(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    /* Add the TCPMSS rules before the RELATED rules. */
    if (create_interface_tcpmss_rules(
                conf, ruleset, interfaces, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (create_interface_tcpmss_rules(
                conf, ruleset, interfaces, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    if (pre_rules_nfqueue(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_nfqueue(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    if (pre_rules_nflog(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_nflog(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    /* blocklist and antispoof jumps must precede the conntrack state accept
     * rules: an established or related flow must not bypass them */
    if (pre_rules_blocklist_ipv4(conf, ruleset, iptcap) < 0)
        retval = -1;

#ifdef IPV6_ENABLED
    if (pre_rules_blocklist_ipv6(conf, ruleset, iptcap) < 0)
        retval = -1;
#endif

    if (pre_rules_antispoof_ipv4(conf, ruleset) < 0)
        retval = -1;

#ifdef IPV6_ENABLED
    if (pre_rules_antispoof_ipv6(conf, ruleset, iptcap) < 0)
        retval = -1;
#endif

    /* create the conntrack rules */
    if (pre_rules_conntrack(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_conntrack(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    /* create the conntrack invalid log & drop rules */
    if (pre_rules_conntrack_invalid(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_conntrack_invalid(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

    /* conntrack accounting */
    if (conf->conntrack_accounting) {
        if (conf->bash_out)
            fprintf(stdout, "\n# Enabling conntrack accounting...\n");
        (void)sysctl_exec(
                conf, "net.netfilter.nf_conntrack_acct", "1", conf->bash_out);
    } else {
        if (conf->bash_out)
            fprintf(stdout, "\n# Disabling conntrack accounting...\n");
        (void)sysctl_exec(
                conf, "net.netfilter.nf_conntrack_acct", "0", conf->bash_out);
    }

    /* create the conntrack invalid log & drop rules */
    if (pre_rules_tcpreset(conf, ruleset, iptcap, VRMR_IPV4) < 0)
        retval = -1;
#ifdef IPV6_ENABLED
    if (pre_rules_tcpreset(conf, ruleset, iptcap, VRMR_IPV6) < 0)
        retval = -1;
#endif

#ifdef IPV6_ENABLED
    pre_rules_icmp_ipv6(conf, ruleset);
#endif

    return (retval);
}

/**
 *  \brief Creates/updates the the rules in the SYNLIMIT chain.
 *
 *  \note if the limit-match is not supported, bail out of here.
 */
int update_synlimit_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0, result = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char logprefix[64] = "";

    /* caps */
    if (conf->vrmr_check_iptcaps == TRUE && VR_CAP(ipv, iptcap->match_limit, iptcap->match_ip6_limit) == FALSE) {
        vrmr_warning("Warning", "synlimit rules not setup. "
                                "Limit-match not supported by system.");
        return (0); /* no error */
    }

    if (conf->syn_limit == 0 || conf->syn_limit_burst == 0) {
        vrmr_error(-1, "Error", "limit of 0 cannot be used");
        return (-1);
    }

    /* flush the chain if we are not in ruleset mode */
    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            /* first flush the chain */
            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --flush SYNLIMIT",
                    conf->iptables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --flush SYNLIMIT",
                    conf->ip6tables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;
#endif
        }
    }

    /* if we don't use syn_limit bail out now */
    if (!conf->use_syn_limit)
        return (0);

    /* create the return rule */
    snprintf(cmd, sizeof(cmd),
            "-m limit --limit %u/s --limit-burst %u -j RETURN", conf->syn_limit,
            conf->syn_limit_burst);

    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_SYNLIMITTARGET, cmd, 0,
                0) < 0)
        retval = -1;

    /* the log rule */
    if (conf->vrmr_check_iptcaps == FALSE || VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_INPUT, "DROP", "SYNLIMIT reach.");

        snprintf(cmd, sizeof(cmd),
                "-m limit --limit 1/s --limit-burst 2 "
                "-j NFLOG %s --nflog-group %u",
                logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_SYNLIMITTARGET, cmd,
                    0, 0) < 0)
            retval = -1;
    }

    /* and finally the drop rule */
    snprintf(cmd, sizeof(cmd), "-j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_SYNLIMITTARGET, cmd, 0,
                0) < 0)
        retval = -1;

    return (retval);
}

/**
 *  \brief Creates/updates the the rules in the UDPLIMIT chain.
 *
 *  \note if the limit-match is not supported, bail out of here.
 */
int update_udplimit_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        int ipv)
{
    int retval = 0, result = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char logprefix[64] = "";

    /* caps */
    if (conf->vrmr_check_iptcaps == TRUE && VR_CAP(ipv, iptcap->match_limit, iptcap->match_ip6_limit) == FALSE) {
        vrmr_warning("Warning", "udplimit rules not setup. "
                                "Limit-match not supported by system.");
        return (0); /* no error */
    }

    if (conf->udp_limit == 0 || conf->udp_limit_burst == 0) {
        vrmr_error(-1, "Error", "limit of 0 cannot be used");
        return (-1);
    }

    /* flush the chain if we are not in ruleset mode */
    if (ruleset == NULL) {
        if (ipv == VRMR_IPV4) {
            /* first flush the chain */
            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --flush UDPLIMIT",
                    conf->iptables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;
        } else {
#ifdef IPV6_ENABLED
            snprintf(cmd, VRMR_MAX_PIPE_COMMAND, "%s --flush UDPLIMIT",
                    conf->ip6tables_location);
            result = vrmr_pipe_command(conf, cmd, VRMR_PIPE_VERBOSE);
            if (result < 0)
                retval = -1;
#endif
        }
    }

    /* if we don't use udp_limit bail out now */
    if (!conf->use_udp_limit)
        return (0);

    /* create the return rule */
    snprintf(cmd, sizeof(cmd),
            "-m limit --limit %u/s --limit-burst %u -j RETURN", conf->udp_limit,
            conf->udp_limit_burst);
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_UDPLIMITTARGET, cmd, 0,
                0) < 0)
        retval = -1;

    /* the log rule */
    if (conf->vrmr_check_iptcaps == FALSE || VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == TRUE) {
        create_logprefix_string(conf, logprefix, sizeof(logprefix),
                VRMR_RT_INPUT, "DROP", "UDPLIMIT reach.");

        snprintf(cmd, sizeof(cmd),
                "-m limit --limit 1/s --limit-burst 2 "
                "-j NFLOG %s --nflog-group %u",
                logprefix, conf->nfgrp);

        if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_UDPLIMITTARGET, cmd,
                    0, 0) < 0)
            retval = -1;
    }

    /* and finally the drop rule */
    snprintf(cmd, sizeof(cmd), "-j DROP");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_UDPLIMITTARGET, cmd, 0,
                0) < 0)
        retval = -1;

    return (retval);
}

/**
 *  \brief Finallize the ruleset: policy logging, ip-forwarding
 *
 *  Enables logging in the INPUT, OUTPUT and FORWARD chains.
 *
 *  If forward_rules == 1, then /proc/sys/net/ipv4/ip_forward will be enabled.
 *  Otherwise it will be disabled.
 *
 *  \retval 0 ok
 *  \retval -1 error
 *
 *  \todo IP forwarding for IPv6
 */
int post_rules(struct vrmr_config *conf, /*@null@*/ struct rule_set *ruleset,
        struct vrmr_iptcaps *iptcap, int forward_rules, int ipv)
{
    int retval = 0, result = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    char my_limit[64] = "";
    char logprefix[64] = "";

    assert(iptcap);

    /* do we want to log the default policy? */
    if (conf->log_policy == TRUE) {
        /* cap */
        if (conf->vrmr_check_iptcaps == TRUE && VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE) {
            vrmr_warning("Warning",
                    "not creating policy logging "
                    "rules. LOG-target not supported by system.");
        } else {
            /* see if we want to my_limit the logging of the default policy */
            if (conf->log_policy_limit > 0) {
                /* cap */
                if (conf->vrmr_check_iptcaps == FALSE ||
                        VR_CAP(ipv, iptcap->match_limit, iptcap->match_ip6_limit) == TRUE) {
                    snprintf(my_limit, sizeof(my_limit),
                            "-m limit --limit %u/s "
                            "--limit-burst %u",
                            conf->log_policy_limit, conf->log_policy_burst);
                } else {
                    vrmr_warning("Warning",
                            "not setting limits on "
                            "policy logging rules. Limit-match not supported "
                            "by system.");
                }
            }

            /* enable logging for all packets which don't have a rule */
            if (conf->bash_out == TRUE)
                fprintf(stdout, "\n# Enabling logging...\n");
            vrmr_debug(LOW, "Enabling logging...");

            /* input */
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_INPUT, "DROP", "in policy");

            snprintf(cmd, sizeof(cmd), "%s -j NFLOG %s --nflog-group %u",
                    my_limit, logprefix, conf->nfgrp);

            if (process_rule(
                        conf, ruleset, ipv, TB_FILTER, CH_INPUT, cmd, 0, 0) < 0)
                retval = -1;

            /* output */
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_OUTPUT, "DROP", "out policy");

            snprintf(cmd, sizeof(cmd), "%s -j NFLOG %s --nflog-group %u",
                    my_limit, logprefix, conf->nfgrp);

            if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_OUTPUT, cmd, 0,
                        0) < 0)
                retval = -1;

            /* forward */
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_FORWARD, "DROP", "fw policy");

            snprintf(cmd, sizeof(cmd), "%s -j NFLOG %s --nflog-group %u",
                    my_limit, logprefix, conf->nfgrp);

            if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_FORWARD, cmd, 0,
                        0) < 0)
                retval = -1;
        }
    }

    /* enable or disable ip-forwarding */
    if (forward_rules) {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Enabling ip-forwarding...\n");
        vrmr_debug(LOW, "Enabling ip-forwarding because "
                        "forwarding rules were created.");

        if (ipv == VRMR_IPV4) {
            result = sysctl_exec(
                    conf, "net.ipv4.ip_forward", "1", conf->bash_out);
            if (result != 0) {
                /* if it fails, we dont really care, its not fatal */
                vrmr_error(-1, "Error", "enabling ip-forwarding failed.");
            }
        }

#ifdef IPV6_ENABLED
        else {
            result = sysctl_exec(
                    conf, "net.ipv6.conf.all.forwarding", "1", conf->bash_out);
            if (result != 0) {
                /* if it fails, we dont really care, its not fatal */
                vrmr_error(
                        -1, "Error", "enabling ip-forwarding for ipv6 failed.");
            }
        }
#endif
    } else {
        if (conf->bash_out == TRUE)
            fprintf(stdout, "\n# Disabling ip-forwarding...\n");
        vrmr_debug(LOW, "Disabling ip-forwarding because no "
                        "forwarding rules were created.");

        if (ipv == VRMR_IPV4) {
            result = sysctl_exec(
                    conf, "net.ipv4.ip_forward", "0", conf->bash_out);
            if (result != 0) {
                /* if it fails, we dont really care, its not fatal */
                vrmr_error(-1, "Error", "enabling ip-forwarding failed.");
            }
        }

#ifdef IPV6_ENABLED
        else {
            result = sysctl_exec(
                    conf, "net.ipv6.conf.all.forwarding", "0", conf->bash_out);
            if (result != 0) {
                /* if it fails, we dont really care, its not fatal */
                vrmr_error(
                        -1, "Error", "enabling ip-forwarding for ipv6 failed.");
            }
        }
#endif
    }

    return (retval);
}

static int create_interface_rpfilter_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        struct vrmr_interface *if_ptr)
{
    char input_device[16 + 3] = ""; /* 16 + '-i ' */
    const char *my_limit = log_limit_match(conf, iptcap, VRMR_IPV4);
    char logprefix[64] = "";
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    if (if_ptr->device_virtual_oldstyle == TRUE) {
        /* here we print the description if we are in bashmode */
        if (conf->bash_out == TRUE) {
            fprintf(stdout,
                    "# rpfilter rule for interface '%s' "
                    "not created. The interface uses \"old style\" "
                    "virtual setting.\n",
                    if_ptr->name);
        }

        return (0);
    }

    /*  see if the interface is active - with no device the rule would carry
     * '-i ' and be a malformed line rather than a filter */
    if (if_ptr->active == FALSE || if_ptr->device[0] == '\0' ||
            (if_ptr->dynamic == TRUE && if_ptr->up == FALSE)) {
        /* here we print the description if we are in bashmode */
        if (conf->bash_out == TRUE) {
            fprintf(stdout,
                    "# rpfilter rule for interface '%s' "
                    "not created. The interface is inactive or "
                    "dynamic and down.\n",
                    if_ptr->name);
        }

        return (0);
    }

    snprintf(input_device, sizeof(input_device), "-i %s", if_ptr->device);

    if (conf->vrmr_check_iptcaps == TRUE &&
            !(iptcap->table_raw && iptcap->match_rpfilter)) {
        vrmr_warning("Warning",
                "rpfilter rules for interface '%s' not created: raw table or "
                "rpfilter match not supported by this system.",
                if_ptr->name);
    }

    /* create the log rule */

    /* create the logprefix string */
    create_logprefix_string(conf, logprefix, sizeof(logprefix), VRMR_RT_NOTSET,
            "DROP", "%s", "rpfilter");

    /* log rule string */
    snprintf(cmd, sizeof(cmd),
            "%s -m rpfilter --invert %s -j NFLOG %s --nflog-group %u",
            input_device, my_limit, logprefix, conf->nfgrp);

    if (conf->vrmr_check_iptcaps == FALSE ||
            (iptcap->table_raw && iptcap->match_rpfilter &&
                    iptcap->target_nflog == TRUE)) {
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_RAW, CH_PREROUTING, cmd,
                    0, 0) < 0)
            return (-1);
    }
#ifdef IPV6_ENABLED
    if (vrmr_interface_ipv6_enabled(if_ptr)) {
        /* the v6 rule needs its own limit string; the log target is
         * NFLOG, so require it as well. */
        char cmd6[VRMR_MAX_PIPE_COMMAND] = "";

        if (conf->vrmr_check_iptcaps == TRUE &&
                !(iptcap->table_ip6_raw && iptcap->match_ip6_rpfilter)) {
            vrmr_warning("Warning",
                    "rpfilter rules for interface '%s' not created: raw table "
                    "or rpfilter match not supported by this system.",
                    if_ptr->name);
        }

        snprintf(cmd6, sizeof(cmd6),
                "%s -m rpfilter --invert %s -j NFLOG %s --nflog-group %u",
                input_device, log_limit_match(conf, iptcap, VRMR_IPV6),
                logprefix, conf->nfgrp);

        if (conf->vrmr_check_iptcaps == FALSE ||
                (iptcap->table_ip6_raw && iptcap->match_ip6_rpfilter &&
                        iptcap->target_ip6_nflog == TRUE)) {
            if (process_rule(conf, ruleset, VRMR_IPV6, TB_RAW, CH_PREROUTING,
                        cmd6, 0, 0) < 0)
                return (-1);
        }
    }
#endif

    /* and the DROP rule */
    snprintf(cmd, sizeof(cmd), "%s -m rpfilter --invert -j DROP", input_device);

    if (conf->vrmr_check_iptcaps == FALSE ||
            (iptcap->table_raw && iptcap->match_rpfilter)) {
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_RAW, CH_PREROUTING, cmd,
                    0, 0) < 0)
            return (-1);
    }
#ifdef IPV6_ENABLED
    if (vrmr_interface_ipv6_enabled(if_ptr)) {
        if (conf->vrmr_check_iptcaps == FALSE ||
                (iptcap->table_ip6_raw && iptcap->match_ip6_rpfilter)) {
            if (process_rule(conf, ruleset, VRMR_IPV6, TB_RAW, CH_PREROUTING,
                        cmd, 0, 0) < 0)
                return (-1);
        }
    }
#endif
    return (0);
}

static int interface_wants_proc_entry(const struct vrmr_interfaces *interfaces,
        const char *device, const char *proc_entry)
{
    struct vrmr_list_node *d_node = NULL, *if_d_node = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    struct vrmr_rule *rule_ptr = NULL;

    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        if (!(iface_ptr = d_node->data))
            continue;

        if (iface_ptr->status == VRMR_ST_REMOVED &&
                iface_ptr->active == FALSE)
            continue;

        /* same condition as the apply loop below */
        if (!iface_ptr->active || !iface_ptr->up)
            continue;
        if (strcmp(iface_ptr->device, device) != 0)
            continue;

        for (if_d_node = iface_ptr->ProtectList.top; if_d_node;
                if_d_node = if_d_node->next) {
            if (!(rule_ptr = if_d_node->data))
                continue;
            if (rule_ptr->rulecache.danger.solution != VRMR_PROT_PROC_INT)
                continue;
            if (strcmp(rule_ptr->rulecache.danger.proc_entry, proc_entry) == 0)
                return TRUE;
        }
    }

    return FALSE;
}

static int record_applied_proc_entry(struct vrmr_interfaces *interfaces,
        const struct vrmr_rule_cache *create)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_proc_applied *entry = NULL;

    for (d_node = interfaces->proc_applied.top; d_node;
            d_node = d_node->next) {
        if (!(entry = d_node->data))
            continue;
        if (strcmp(entry->device, create->who_int->device) == 0 &&
                strcmp(entry->proc_entry, create->danger.proc_entry) == 0)
            return (0);
    }

    if (!(entry = malloc(sizeof(*entry)))) {
        vrmr_error(-1, "Internal Error", "malloc failed: %s", strerror(errno));
        return (-1);
    }
    (void)strlcpy(entry->device, create->who_int->device,
            sizeof(entry->device));
    (void)strlcpy(entry->proc_entry, create->danger.proc_entry,
            sizeof(entry->proc_entry));
    entry->proc_set_off = create->danger.proc_set_off;

    if (vrmr_list_append(&interfaces->proc_applied, entry) == NULL) {
        free(entry);
        return (-1);
    }

    return (0);
}

int create_interface_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        struct vrmr_interfaces *interfaces)
{
    struct vrmr_rule_cache *create = NULL;
    struct vrmr_list_node *d_node = NULL, *if_d_node = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_interface *iface_ptr = NULL;
    struct vrmr_list_node *applied_node = NULL;
    struct vrmr_proc_applied *applied = NULL;

    assert(interfaces);

    if (conf->bash_out)
        fprintf(stdout, "\n# Loading interfaces protection rules...\n");

    /* turn off per-device entries the previous generation applied but this
       configuration no longer wants: removed or swapped rules, an inactive,
       down or virtual interface, or a changed device */
    for (applied_node = interfaces->proc_applied.top; applied_node;
            applied_node = applied_node->next) {
        if (!(applied = applied_node->data))
            continue;
        if (interface_wants_proc_entry(interfaces, applied->device,
                    applied->proc_entry))
            continue;

        vrmr_debug(MEDIUM, "restoring '%s' for '%s' to %d.",
                applied->proc_entry, applied->device, applied->proc_set_off);
        if (vrmr_set_proc_entry(conf, applied->proc_entry,
                    applied->proc_set_off, applied->device) != 0) {
            vrmr_error(-1, "Error",
                    "restoring proc entry '%s' for '%s' failed.",
                    applied->proc_entry, applied->device);
        }
    }
    vrmr_list_cleanup(&interfaces->proc_applied);
    vrmr_list_setup(&interfaces->proc_applied, free);

    /* loop through the interfaces */
    for (d_node = interfaces->list.top; d_node; d_node = d_node->next) {
        if (!(iface_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (iface_ptr->status == VRMR_ST_REMOVED &&
                iface_ptr->active == FALSE)
            continue;

        /* now loop through the ruleslist */
        for (if_d_node = iface_ptr->ProtectList.top; if_d_node;
                if_d_node = if_d_node->next) {
            if (!(rule_ptr = if_d_node->data)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                return (-1);
            }
            if (!(create = &rule_ptr->rulecache)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                return (-1);
            }

            if (rule_ptr->active != TRUE) {
                if (create->description != NULL) {
                    free(create->description);
                    create->description = NULL;
                }
                vrmr_warning("Warning",
                        "not creating protect rule for interface '%s': "
                        "danger '%s' is invalid for an interface.",
                        iface_ptr->name, rule_ptr->danger);
                continue;
            }

            /* here we print the description if we are in bashmode */
            if (conf->bash_out && create->description != NULL) {
                fprintf(stdout, "\n# %s\n", create->description);
                free(create->description);
                create->description = NULL;
            }

            /*
                prot rule, proc only for interface
            */
            if (create->danger.solution == VRMR_PROT_PROC_INT) {
                vrmr_debug(HIGH, "protect proc (int)... ");

                if (!create->who_int) {
                    vrmr_error(-1, "Internal Error", "NULL pointer");
                    return (-1);
                }

                /* special case: for rp-filter we create iptables rules as well
                 */
                if (strcasecmp(rule_ptr->danger, "rp-filter") == 0) {
                    if (create_interface_rpfilter_rules(
                                conf, ruleset, iptcap, create->who_int) < 0) {
                        vrmr_error(
                                -1, "Error", "creating rpfilter rules failed");
                    }
                }

                /*  only set if int is active and up.

                    NOTE: this is different from iptables rules, which are also
                   created if the interface is down. However the proc entries
                   are only available when the interface is up!
                */
                if (create->who_int->active && create->who_int->up) {
                    vrmr_debug(MEDIUM,
                            "Setting '%d' to '%s' (where * is %s)... ",
                            create->danger.proc_set_on,
                            create->danger.proc_entry, create->who_int->device);

                    if (vrmr_set_proc_entry(conf, create->danger.proc_entry,
                                create->danger.proc_set_on,
                                create->who_int->device) != 0) {
                        /* if it fails, we dont really care, its not fatal */
                        vrmr_error(-1, "Error", "setting proc entry failed");
                    } else if (record_applied_proc_entry(interfaces, create) <
                            0) {
                        vrmr_error(-1, "Error",
                                "recording applied proc entry failed");
                        return (-1);
                    }
                } else {
                    if (conf->bash_out) {
                        fprintf(stdout, "# not created: interface is inactive "
                                        "or down.\n");
                    }
                }
            }
            else {
                vrmr_warning("Warning",
                        "not creating protect rule for interface '%s': "
                        "danger type %d is not an interface protect rule.",
                        iface_ptr->name, create->danger.solution);
                continue;
            }
        }
    }

    return (0);
}

/*  two types of rules:

    normal interfaces:
    -i <dev> and -o <dev> WITHOUT the ipaddress, so they match in
    forward chain as well

    oldstyle virtual interfaces:
    -i/-o <parent dev> (the alias label itself is not a netdev),
    no ipaddress; the parent scopes all aliases of the interface

    returncodes:
         0: ok
        -1: error
*/

static int create_network_antispoof_rule(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_iptcaps *iptcap,
        struct vrmr_rule_cache *create, struct vrmr_interface *from_if_ptr)
{
    char input_device[16 + 3] = "";  /* 16 + '-i ' */
    char output_device[16 + 3] = ""; /* 16 + '-i ' */
    const char *my_limit = log_limit_match(conf, iptcap, VRMR_IPV4);
    char logprefix[64] = "";
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    /*  see if the interface is active */
    if (from_if_ptr->active == FALSE ||
            (from_if_ptr->dynamic == TRUE && from_if_ptr->up == FALSE)) {
        /* here we print the description if we are in bashmode */
        if (conf->bash_out == TRUE) {
            fprintf(stdout,
                    "# anti-spoof rule for interface '%s' "
                    "not created. The interface is inactive or "
                    "dynamic and down.\n",
                    from_if_ptr->name);
        }

        return (0);
    }

    /*  get the input_device

        an oldstyle virtual alias (eth0:0) is not a netdev: match its parent
        device instead.
    */
    if (from_if_ptr->device_virtual_oldstyle == FALSE) {
        snprintf(input_device, sizeof(input_device), "-i %s",
                from_if_ptr->device);
        snprintf(output_device, sizeof(output_device), "-o %s",
                from_if_ptr->device);
    } else {
        /* oldstyle virtual: the alias label (eth0:0) is not a netdev;
         * match on the parent device, which covers all of its aliases.
         * the parent name goes into a scratch buffer so that snprintf
         * never mixes the destination buffer with its own argument */
        char parentdev[16] = "";
        (void)strlcpy(parentdev, from_if_ptr->device, sizeof(parentdev));
        if (strchr(parentdev, ':') != NULL)
            *strchr(parentdev, ':') = '\0';
        snprintf(input_device, sizeof(input_device), "-i %s", parentdev);
        snprintf(output_device, sizeof(output_device), "-o %s", parentdev);
    }

    /* virtual oldstyle */
    if (from_if_ptr->device_virtual_oldstyle == TRUE) {
        /* create the log rule */
        if (conf->vrmr_check_iptcaps == FALSE || iptcap->target_nflog == TRUE) {
            /* create the logprefix string */
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_NOTSET, "DROP", "%s %s", create->danger.type,
                    create->danger.source);

            /* log rule string */
            snprintf(cmd, sizeof(cmd),
                    "%s -s %s/%s %s -j NFLOG %s --nflog-group %u",
                    input_device, create->danger.source_ip.ipaddress,
                    create->danger.source_ip.netmask, my_limit, logprefix,
                    conf->nfgrp);

            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF,
                        cmd, 0, 0) < 0)
                return (-1);
        }

        /* and the DROP rule */
        snprintf(cmd, sizeof(cmd), "%s -s %s/%s -j DROP", input_device,
                create->danger.source_ip.ipaddress,
                create->danger.source_ip.netmask);

        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF, cmd,
                    0, 0) < 0)
            return (-1);

        /* create the log rule */
        if (conf->vrmr_check_iptcaps == FALSE || iptcap->target_nflog == TRUE) {
            /* create the logprefix string */
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_INPUT, "DROP", "%s %s", create->danger.type,
                    create->danger.source);

            /* log rule string */
            snprintf(cmd, sizeof(cmd),
                    "%s -d %s/%s %s -j NFLOG %s --nflog-group %u",
                    output_device, create->danger.source_ip.ipaddress,
                    create->danger.source_ip.netmask, my_limit, logprefix,
                    conf->nfgrp);

            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF,
                        cmd, 0, 0) < 0)
                return (-1);
        }

        /* and the DROP rule */
        snprintf(cmd, sizeof(cmd), "%s -d %s/%s -j DROP", output_device,
                create->danger.source_ip.ipaddress, create->danger.source_ip.netmask);

        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF, cmd,
                    0, 0) < 0)
            return (-1);
    }
    /* normal interface */
    else {
        /* RFC 2131: the first DHCPOFFER may be sourced from 0.0.0.0.
         * Let it pass the brdcst-src drop so a dynamic interface can
         * get an address; RETURN only skips the rest of this chain,
         * the rest of INPUT (including the dhcp-client accept rules)
         * still decides. Scoped on the keyword: iana-0/8 protects the
         * same 0.0.0.0 address and must not gain this exception. */
        if (from_if_ptr->dynamic == TRUE &&
                strcmp(create->danger.source, "brdcst-src") == 0) {
            snprintf(cmd, sizeof(cmd),
                    "%s -s 0.0.0.0/255.255.255.255 -p udp -m udp --sport 67 "
                    "-d 255.255.255.255 --dport 68 -j RETURN",
                    input_device);

            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER,
                        CH_ANTISPOOF, cmd, 0, 0) < 0)
                return (-1);
        }

        /* create the log rule */
        if (conf->vrmr_check_iptcaps == FALSE || iptcap->target_nflog == TRUE) {
            /* create the logprefix string */
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_NOTSET, "DROP", "%s %s", create->danger.type,
                    create->danger.source);

            /* log rule string */
            snprintf(cmd, sizeof(cmd),
                    "%s -s %s/%s %s -j NFLOG %s --nflog-group %u", input_device,
                    create->danger.source_ip.ipaddress,
                    create->danger.source_ip.netmask, my_limit, logprefix,
                    conf->nfgrp);
            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF,
                        cmd, 0, 0) < 0)
                return (-1);
        }

        /* and the DROP rule */
        snprintf(cmd, sizeof(cmd), "%s -s %s/%s -j DROP", input_device,
                create->danger.source_ip.ipaddress,
                create->danger.source_ip.netmask);

        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF, cmd,
                    0, 0) < 0)
            return (-1);

        /* create the log rule */
        if (conf->vrmr_check_iptcaps == FALSE || iptcap->target_nflog == TRUE) {
            /* create the logprefix string */
            create_logprefix_string(conf, logprefix, sizeof(logprefix),
                    VRMR_RT_INPUT, "DROP", "%s %s", create->danger.type,
                    create->danger.source);

            /* log rule string */
            snprintf(cmd, sizeof(cmd),
                    "%s -d %s/%s %s -j NFLOG %s --nflog-group %u",
                    output_device, create->danger.source_ip.ipaddress,
                    create->danger.source_ip.netmask, my_limit, logprefix,
                    conf->nfgrp);

            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF,
                        cmd, 0, 0) < 0)
                return (-1);
        }

        /* and the DROP rule */
        snprintf(cmd, sizeof(cmd), "%s -d %s/%s -j DROP", output_device,
                create->danger.source_ip.ipaddress,
                create->danger.source_ip.netmask);

        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_ANTISPOOF, cmd,
                    0, 0) < 0)
            return (-1);
    }

    /*
        IPv6 counterpart. The same protect rule carries the v6 special
        ranges; only the sources with a v6 counterpart produce these.
    */
#ifdef IPV6_ENABLED
    if (vrmr_interface_ipv6_enabled(from_if_ptr) &&
            create->danger.source_ip6.cidr6 >= 0) {
        const char *v6_limit = log_limit_match(conf, iptcap, VRMR_IPV6);

        /* virtual oldstyle: the alias label is not a netdev, so scope
         * on the parent device like the v4 rules do */
        if (from_if_ptr->device_virtual_oldstyle == TRUE) {
            if (conf->vrmr_check_iptcaps == FALSE ||
                    iptcap->target_ip6_nflog == TRUE) {
                create_logprefix_string(conf, logprefix, sizeof(logprefix),
                        VRMR_RT_NOTSET, "DROP", "%s %s", create->danger.type,
                        create->danger.source);

                snprintf(cmd, sizeof(cmd),
                        "%s -s %s/%d %s -j NFLOG %s --nflog-group %u",
                        input_device, create->danger.source_ip6.net6,
                        create->danger.source_ip6.cidr6,
                        v6_limit, logprefix, conf->nfgrp);

                if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                            CH_ANTISPOOF, cmd, 0, 0) < 0)
                    return (-1);
            }

            snprintf(cmd, sizeof(cmd), "%s -s %s/%d -j DROP", input_device,
                    create->danger.source_ip6.net6, create->danger.source_ip6.cidr6);

            if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                        CH_ANTISPOOF, cmd, 0, 0) < 0)
                return (-1);

            if (conf->vrmr_check_iptcaps == FALSE ||
                    iptcap->target_ip6_nflog == TRUE) {
                create_logprefix_string(conf, logprefix, sizeof(logprefix),
                        VRMR_RT_INPUT, "DROP", "%s %s", create->danger.type,
                        create->danger.source);

                snprintf(cmd, sizeof(cmd),
                        "%s -d %s/%d %s -j NFLOG %s --nflog-group %u",
                        output_device, create->danger.source_ip6.net6,
                        create->danger.source_ip6.cidr6,
                        v6_limit, logprefix, conf->nfgrp);

                if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                            CH_ANTISPOOF, cmd, 0, 0) < 0)
                    return (-1);
            }

            snprintf(cmd, sizeof(cmd), "%s -d %s/%d -j DROP", output_device,
                    create->danger.source_ip6.net6, create->danger.source_ip6.cidr6);

            if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                        CH_ANTISPOOF, cmd, 0, 0) < 0)
                return (-1);
        }
        /* normal interface */
        else {
            if (conf->vrmr_check_iptcaps == FALSE ||
                    iptcap->target_ip6_nflog == TRUE) {
                create_logprefix_string(conf, logprefix, sizeof(logprefix),
                        VRMR_RT_NOTSET, "DROP", "%s %s", create->danger.type,
                        create->danger.source);

                snprintf(cmd, sizeof(cmd),
                        "%s -s %s/%d %s -j NFLOG %s --nflog-group %u",
                        input_device, create->danger.source_ip6.net6,
                        create->danger.source_ip6.cidr6, v6_limit, logprefix,
                        conf->nfgrp);

                if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                            CH_ANTISPOOF, cmd, 0, 0) < 0)
                    return (-1);
            }

            snprintf(cmd, sizeof(cmd), "%s -s %s/%d -j DROP", input_device,
                    create->danger.source_ip6.net6, create->danger.source_ip6.cidr6);

            if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                        CH_ANTISPOOF, cmd, 0, 0) < 0)
                return (-1);

            if (conf->vrmr_check_iptcaps == FALSE ||
                    iptcap->target_ip6_nflog == TRUE) {
                create_logprefix_string(conf, logprefix, sizeof(logprefix),
                        VRMR_RT_INPUT, "DROP", "%s %s", create->danger.type,
                        create->danger.source);

                snprintf(cmd, sizeof(cmd),
                        "%s -d %s/%d %s -j NFLOG %s --nflog-group %u",
                        output_device, create->danger.source_ip6.net6,
                        create->danger.source_ip6.cidr6, v6_limit, logprefix,
                        conf->nfgrp);

                if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                            CH_ANTISPOOF, cmd, 0, 0) < 0)
                    return (-1);
            }

            snprintf(cmd, sizeof(cmd), "%s -d %s/%d -j DROP", output_device,
                    create->danger.source_ip6.net6, create->danger.source_ip6.cidr6);

            if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER,
                        CH_ANTISPOOF, cmd, 0, 0) < 0)
                return (-1);
        }
    }
#endif
    return (0);
}

/*
    TODO: add some descriptions to each rule. What they do, etc.
*/
static int create_network_protect_rules_dhcp_server(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_rule_cache *create,
        struct vrmr_interface *if_ptr)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    if (if_ptr->device_virtual_oldstyle == TRUE) {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dhcp-server rules for interface '%s' not created. The "
                    "interface is an oldstyle virtual interface.\n",
                    if_ptr->name);
        return (0);
    } else if (if_ptr->device[0] == '\0') {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dhcp-server rules for interface '%s' not created. The "
                    "DEVICE is not set.\n",
                    if_ptr->name);
        return (0);
    } else if (if_ptr->active == FALSE) {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dhcp-server rules for interface '%s' not created. The "
                    "interface is inactive.\n",
                    if_ptr->name);
        return (0);
    }

    /*  external DHCP client request to server
        DHCPDISCOVER; DHCPREQUEST */
    snprintf(cmd, sizeof(cmd),
            "-i %s -p udp -m udp -s 0.0.0.0 --sport 68 -d 255.255.255.255 "
            "--dport 67 -j ACCEPT",
            if_ptr->device);
    if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0, 0) <
            0)
        retval = -1;

    /* the request for a host that already has an ip. */
    /* make sure we have everything set */
    if (create->who->ipv4.network[0] != '\0' &&
            create->who->ipv4.netmask[0] != '\0') {
        snprintf(cmd, sizeof(cmd),
                "-i %s -p udp -m udp -s %s/%s --sport 68 -d 255.255.255.255 "
                "--dport 67 -j ACCEPT",
                if_ptr->device, create->who->ipv4.network,
                create->who->ipv4.netmask);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0,
                    0) < 0)
            retval = -1;
    }

    /* DHCPOFFER */
    snprintf(cmd, sizeof(cmd),
            "-o %s -p udp -m udp -s 0.0.0.0 --sport 67 -d 255.255.255.255 "
            "--dport 68 -j ACCEPT",
            if_ptr->device);
    if (process_rule(
                conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;

    /* make sure we have everything set */
    if (create->who->ipv4.network[0] != '\0' &&
            create->who->ipv4.netmask[0] != '\0' &&
            if_ptr->ipv4.ipaddress[0] != '\0') {
        /* DHCPOFFER and negative response to external DHCP client */
        snprintf(cmd, sizeof(cmd),
                "-o %s -p udp -m udp -s %s/255.255.255.255 --sport 67 -d %s/%s "
                "--dport 68 -j ACCEPT",
                if_ptr->device, if_ptr->ipv4.ipaddress,
                create->who->ipv4.network, create->who->ipv4.netmask);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0,
                    0) < 0)
            retval = -1;

        /* DHCPREQUEST; DHCPRELEASE */
        snprintf(cmd, sizeof(cmd),
                "-i %s -p udp -m udp -s %s/%s --sport 68 -d %s/255.255.255.255 "
                "--dport 67 -j ACCEPT",
                if_ptr->device, create->who->ipv4.network,
                create->who->ipv4.netmask, if_ptr->ipv4.ipaddress);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0,
                    0) < 0)
            retval = -1;
    }

    /* make sure we have everything set */
    if (if_ptr->ipv4.ipaddress[0] != '\0') {
        /* DHCPREQUEST; DHCPDECLINE */
        snprintf(cmd, sizeof(cmd),
                "-i %s -p udp -m udp -s 0.0.0.0 --sport 68 -d "
                "%s/255.255.255.255 --dport 67 -j ACCEPT",
                if_ptr->device, if_ptr->ipv4.ipaddress);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0,
                    0) < 0)
            retval = -1;

        /* DHCPACK; DHCPNAK */
        snprintf(cmd, sizeof(cmd),
                "-o %s -p udp -m udp -s %s/255.255.255.255 --sport 67 -d "
                "255.255.255.255 --dport 68 -j ACCEPT",
                if_ptr->device, if_ptr->ipv4.ipaddress);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0,
                    0) < 0)
            retval = -1;
    }

    return (retval);
}

/*
    TODO: add some descriptions to each rule. What they do, etc.
*/
static int create_network_protect_rules_dhcp_client(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_rule_cache *create,
        struct vrmr_interface *if_ptr)
{
    int retval = 0;
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";

    if (if_ptr->dynamic == FALSE) {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dhcp-client rules for interface '%s' not created. The "
                    "interface is not dynamic.\n",
                    if_ptr->name);
        return (0);
    } else if (if_ptr->device_virtual_oldstyle == TRUE) {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dhcp-client rules for interface '%s' not created. The "
                    "interface is an oldstyle virtual interface.\n",
                    if_ptr->name);
        return (0);
    } else if (if_ptr->device[0] == '\0') {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dhcp-client rules for interface '%s' not created. The "
                    "DEVICE is not set.\n",
                    if_ptr->name);
        return (0);
    } else if (if_ptr->active == FALSE) {
        if (conf->bash_out == TRUE)
            fprintf(stdout,
                    "# dhcp-client rules for interface '%s' not created. The "
                    "interface is inactive.\n",
                    if_ptr->name);
        return (0);
    }

    snprintf(cmd, sizeof(cmd),
            "-o %s -p udp -m udp -s 0.0.0.0 --sport 68 -d 255.255.255.255 "
            "--dport 67 -j ACCEPT",
            if_ptr->device);
    if (process_rule(
                conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0, 0) < 0)
        retval = -1;

    snprintf(cmd, sizeof(cmd),
            "-i %s -p udp -m udp -s 0.0.0.0 --sport 67 -d 255.255.255.255 "
            "--dport 68 -j ACCEPT",
            if_ptr->device);
    if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0, 0) <
            0)
        retval = -1;

    if (create->who->ipv4.network[0] != '\0' &&
            create->who->ipv4.netmask[0] != '\0') {
        snprintf(cmd, sizeof(cmd),
                "-i %s -p udp -m udp -s %s/%s --sport 67 -d 255.255.255.255 "
                "--dport 68 -j ACCEPT",
                if_ptr->device, create->who->ipv4.network,
                create->who->ipv4.netmask);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0,
                    0) < 0)
            retval = -1;

        snprintf(cmd, sizeof(cmd),
                "-o %s -p udp -m udp -s 0.0.0.0 --sport 68 -d %s/%s --dport 67 "
                "-j ACCEPT",
                if_ptr->device, create->who->ipv4.network,
                create->who->ipv4.netmask);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0,
                    0) < 0)
            retval = -1;

        snprintf(cmd, sizeof(cmd),
                "-i %s -p udp -m udp -s %s/%s --sport 67 -d %s/%s --dport 68 "
                "-j ACCEPT",
                if_ptr->device, create->who->ipv4.network,
                create->who->ipv4.netmask, create->who->ipv4.network,
                create->who->ipv4.netmask);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_INPUT, cmd, 0,
                    0) < 0)
            retval = -1;

        snprintf(cmd, sizeof(cmd),
                "-o %s -p udp -m udp -s %s/%s --sport 68 -d %s/%s --dport 67 "
                "-j ACCEPT",
                if_ptr->device, create->who->ipv4.network,
                create->who->ipv4.netmask, create->who->ipv4.network,
                create->who->ipv4.netmask);
        if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_OUTPUT, cmd, 0,
                    0) < 0)
            retval = -1;
    }

    return (retval);
}

/*
    we don't care if the network is active or not
*/
int create_network_protect_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_zones *zones,
        struct vrmr_iptcaps *iptcap)
{
    struct vrmr_rule_cache *create = NULL;
    struct vrmr_list_node *d_node = NULL, *net_d_node = NULL,
                          *from_if_node = NULL;
    struct vrmr_zone *zone_ptr = NULL;
    struct vrmr_rule *rule_ptr = NULL;
    struct vrmr_interface *from_if_ptr = NULL;

    assert(zones && iptcap);

    /* check capability */
    if (conf->vrmr_check_iptcaps == TRUE && iptcap->match_limit == FALSE) {
        vrmr_warning("Warning",
                "not setting limits on "
                "logrules. Limit-match not supported by system.");
        memset(limit, 0, sizeof(limit));
    }

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Loading anti-spoofing rules...\n");

    /* loop through the zones to look for networks */
    for (d_node = zones->list.top; d_node; d_node = d_node->next) {
        if (!(zone_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (zone_ptr->status == VRMR_ST_REMOVED &&
                zone_ptr->active == FALSE)
            continue;

        if (zone_ptr->type == VRMR_TYPE_NETWORK) {
            /* anti-spoofing stays on for an inactive network (an inactive
             * network can still be reached by spoofed traffic), but the DHCP
             * accept rules represent a service of that network and follow
             * the active state like every other object rule */
            const int network_active = zone_ptr->active == TRUE &&
                    (zone_ptr->zone_parent == NULL ||
                            zone_ptr->zone_parent->active == TRUE);

            /* now loop through the ruleslist */
            for (net_d_node = zone_ptr->ProtectList.top; net_d_node;
                    net_d_node = net_d_node->next) {
                if (!(rule_ptr = net_d_node->data)) {
                    vrmr_error(-1, "Internal Error", "NULL pointer");
                    return (-1);
                }
                if (!(create = &rule_ptr->rulecache)) {
                    vrmr_error(-1, "Internal Error", "NULL pointer");
                    return (-1);
                }
                if (rule_ptr->active != TRUE) {
                    if (create->description != NULL) {
                        free(create->description);
                        create->description = NULL;
                    }
                    vrmr_warning("Warning",
                            "not creating protect rule for network '%s': "
                            "danger '%s' is invalid.",
                            zone_ptr->name, rule_ptr->danger);
                    continue;
                }
                if (create->who == NULL) {
                    vrmr_error(-1, "Internal Error", "NULL pointer");
                    return (-1);
                }

                /* here we print the description if we are in bashmode */
                if (conf->bash_out == TRUE && create->description != NULL) {
                    fprintf(stdout, "\n# %s\n", create->description);

                    free(create->description);
                    create->description = NULL;
                }

                /* iptables protect */
                if (create->danger.solution == VRMR_PROT_IPTABLES) {
                    vrmr_debug(HIGH, "protect iptables.");

                    /* check if all is filled in right */
                    if (strcmp(create->danger.source_ip.ipaddress, "") != 0 &&
                            strcmp(create->danger.source_ip.netmask, "") != 0 &&
                            strcmp(create->danger.type, "") != 0 &&
                            strcmp(create->danger.source, "") != 0) {
                        struct vrmr_list *ifaces =
                                vrmr_zones_effective_interface_list(
                                        create->who);
                        for (from_if_node = ifaces != NULL ? ifaces->top : NULL;
                                from_if_node;
                                from_if_node = from_if_node->next) {
                            if (!(from_if_ptr = from_if_node->data)) {
                                vrmr_error(
                                        -1, "Internal Error", "NULL pointer");
                                return (-1);
                            }

                            if (create_network_antispoof_rule(conf, ruleset,
                                        iptcap, create, from_if_ptr) < 0) {
                                vrmr_error(-1, "Error",
                                        "creating anti-spoofing rule failed.");
                                return (-1);
                            }
                        }
                    } else if (strcasecmp(rule_ptr->service, "dhcp-client") ==
                               0) {
                        if (network_active == FALSE)
                            continue;
                        struct vrmr_list *ifaces =
                                vrmr_zones_effective_interface_list(
                                        create->who);
                        for (from_if_node = ifaces != NULL ? ifaces->top : NULL;
                                from_if_node;
                                from_if_node = from_if_node->next) {
                            if (!(from_if_ptr = from_if_node->data)) {
                                vrmr_error(
                                        -1, "Internal Error", "NULL pointer");
                                return (-1);
                            }

                            if (create_network_protect_rules_dhcp_client(
                                        conf, ruleset, create, from_if_ptr) < 0)
                                return (-1);
                        }
                    } else if (strcasecmp(rule_ptr->service, "dhcp-server") ==
                               0) {
                        if (network_active == FALSE)
                            continue;
                        struct vrmr_list *ifaces =
                                vrmr_zones_effective_interface_list(
                                        create->who);
                        for (from_if_node = ifaces != NULL ? ifaces->top : NULL;
                                from_if_node;
                                from_if_node = from_if_node->next) {
                            if (!(from_if_ptr = from_if_node->data)) {
                                vrmr_error(
                                        -1, "Internal Error", "NULL pointer");
                                return (-1);
                            }

                            if (create_network_protect_rules_dhcp_server(
                                        conf, ruleset, create, from_if_ptr) < 0)
                                return (-1);
                        }
                    }
                }
                else {
                    vrmr_warning("Warning",
                            "not creating protect rule for network '%s': "
                            "danger type %d is not supported.",
                            zone_ptr->name, create->danger.solution);
                    continue;
                }
            }
        }
    }

    return (0);
}

int create_block_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_blocklist *blocklist)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "", *ipaddress = NULL;
    struct vrmr_list_node *d_node = NULL;
    int retval = 0;

    assert(blocklist);

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Loading Blocklist...\n");

    if (blocklist->list.len == 0) {
        vrmr_debug(HIGH, "no items in blocklist.");
        return (0);
    }

    /* create two rules for each ipaddress */
    for (d_node = blocklist->list.top; d_node; d_node = d_node->next) {
        if (!(ipaddress = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }
        vrmr_debug(HIGH, "ipaddress to add: '%s'.", ipaddress);

        if (vrmr_check_ipv6address(NULL, NULL, ipaddress, 1) == 1) {
#ifdef IPV6_ENABLED
            /* ip is source */
            snprintf(cmd, sizeof(cmd), "-s %s/128 -j BLOCK", ipaddress);
            if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER, CH_BLOCKLIST,
                        cmd, 0, 0) < 0)
                retval = -1;

            /* ip is dst */
            snprintf(cmd, sizeof(cmd), "-d %s/128 -j BLOCK", ipaddress);
            if (process_rule(conf, ruleset, VRMR_IPV6, TB_FILTER, CH_BLOCKLIST,
                        cmd, 0, 0) < 0)
                retval = -1;
#endif
        } else {
            /* ip is source */
            snprintf(cmd, sizeof(cmd), "-s %s/255.255.255.255 -j BLOCK",
                    ipaddress);
            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_BLOCKLIST,
                        cmd, 0, 0) < 0)
                retval = -1;

            /* ip is dst */
            snprintf(cmd, sizeof(cmd), "-d %s/255.255.255.255 -j BLOCK",
                    ipaddress);
            if (process_rule(conf, ruleset, VRMR_IPV4, TB_FILTER, CH_BLOCKLIST,
                        cmd, 0, 0) < 0)
                retval = -1;
        }
    }

    return (retval);
}

/* create_estrelnfqueue_rules
 *
 * Create the rules for RELATED and ESTABLISHED traffic for nfqueue.
 *
 * Return:  0: ok
 *          -1: error
 */
int create_estrelnfqueue_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_rules *rules,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    struct vrmr_list_node *d_node = NULL;
    int retval = 0;
    struct vrmr_rule *rule_ptr = NULL;
    uint16_t queue_num = 0;
    char queues[65536 / 8];

    assert(rules);

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up NFQueue state rules...\n");

    if (rules->list.len == 0) {
        vrmr_debug(HIGH, "no items in ruleslist.");
        return (0);
    }
    /* the mangle table, state match, connmark and NFQUEUE target are needed for the ESTABLISHED/RELATED NFQUEUE state rules
     */
    if (conf->vrmr_check_iptcaps == TRUE &&
            (!state_match_usable(conf, iptcap, ipv)
            || VR_CAP(ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == FALSE
            || !connmark_usable(conf, iptcap, ipv))) {
        vrmr_warning("Warning", "ESTABLISHED/RELATED NFQUEUE state rules not created: not all needed iptables functionality is supported for this address family.");
        return (0); /* this is not an error */
    }


    memset(&queues, 0, sizeof(queues));

    /* create two rules for each ipaddress */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(rule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (rule_ptr->action == VRMR_AT_NFQUEUE) {
            if (rule_ptr->opt != NULL)
                queue_num = rule_ptr->opt->nfqueue_num;
            else
                queue_num = 0;

            /* check if we already handled this queue num */
            if (!(queues[(queue_num / 8)] & (1 << (queue_num % 8)))) {
                /* ESTABLISHED */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s ESTABLISHED -j NFQUEUE --queue-num %u",
                        queue_num + NFQ_MARK_BASE,
                        create_state_string(conf, ipv, iptcap), queue_num);
                if (process_rule(conf, ruleset, ipv, TB_FILTER,
                            CH_ESTRELNFQUEUE, cmd, 0, 0) < 0)
                    retval = -1;

                /* RELATED */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s RELATED -j NEWNFQUEUE",
                        queue_num + NFQ_MARK_BASE,
                        create_state_string(conf, ipv, iptcap));
                if (process_rule(conf, ruleset, ipv, TB_FILTER,
                            CH_ESTRELNFQUEUE, cmd, 0, 0) < 0)
                    retval = -1;

                /* mark this queue num processed */
                queues[(queue_num / 8)] |= 1 << (queue_num % 8);
            }
        }
    }

    return (retval);
}

/* create_newnfqueue_rules
 *
 * Create the rules for the NEWQUEUE target.
 *
 * Return:  0: ok
 *          -1: error
 */
int create_newnfqueue_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_rules *rules,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    struct vrmr_list_node *d_node = NULL;
    int retval = 0;
    struct vrmr_rule *rule_ptr = NULL;
    uint16_t queue_num = 0;
    char queues[65536 / 8];

    assert(rules);

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up NFQueue NEWNFQUEUE target rules...\n");

    /* TCP and UDP limits */
    snprintf(cmd, sizeof(cmd), "-p tcp -m tcp --syn -j SYNLIMIT");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWNFQUEUE, cmd, 0, 0) <
            0)
        retval = -1;

    snprintf(cmd, sizeof(cmd), "-p udp %s NEW,RELATED -j UDPLIMIT",
            create_state_string(conf, ipv, iptcap));
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWNFQUEUE, cmd, 0, 0) <
            0)
        retval = -1;

    if (rules->list.len == 0) {
        vrmr_debug(HIGH, "no items in ruleslist.");
        return (0);
    }
    /* the mangle table, state match, connmark and NFQUEUE target are
     * needed for the NEW NFQUEUE state rules */
    if (conf->vrmr_check_iptcaps == TRUE &&
            (!state_match_usable(conf, iptcap, ipv)
            || VR_CAP(ipv, iptcap->target_nfqueue, iptcap->target_ip6_nfqueue) == FALSE
            || !connmark_usable(conf, iptcap, ipv))) {
        vrmr_warning("Warning", "NEW NFQUEUE state rules not created: not all needed iptables functionality is supported for this address family.");
        return (0); /* this is not an error */
    }


    memset(&queues, 0, sizeof(queues));

    /* create two rules for each ipaddress */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(rule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (rule_ptr->action == VRMR_AT_NFQUEUE) {
            if (rule_ptr->opt != NULL)
                queue_num = rule_ptr->opt->nfqueue_num;
            else
                queue_num = 0;

            /* check if we already handled this queue num */
            if (!(queues[(queue_num / 8)] & (1 << (queue_num % 8)))) {
                /* NEW */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s NEW,RELATED -j NFQUEUE --queue-num %u",
                        queue_num + NFQ_MARK_BASE,
                        create_state_string(conf, ipv, iptcap), queue_num);

                if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWNFQUEUE,
                            cmd, 0, 0) < 0)
                    retval = -1;

                /* mark this queue num processed */
                queues[(queue_num / 8)] |= 1 << (queue_num % 8);
            }
        }
    }

    return (retval);
}

/* create_estrelnflog_rules
 *
 * Create the rules for RELATED and ESTABLISHED traffic for nflog.
 *
 * Return:  0: ok
 *          -1: error
 */
int create_estrelnflog_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_rules *rules,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    struct vrmr_list_node *d_node = NULL;
    int retval = 0;
    struct vrmr_rule *rule_ptr = NULL;
    uint16_t nflog_num = 0;
    char queues[65536 / 8];

    assert(rules);

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up NFLog state rules...\n");

    if (rules->list.len == 0) {
        vrmr_debug(HIGH, "no items in ruleslist.");
        return (0);
    }
    /* the mangle table, state match, connmark and NFLOG target are needed for the ESTABLISHED/RELATED NFLOG state rules
     */
    if (conf->vrmr_check_iptcaps == TRUE &&
            (!state_match_usable(conf, iptcap, ipv)
            || VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE
            || !connmark_usable(conf, iptcap, ipv))) {
        vrmr_warning("Warning", "ESTABLISHED/RELATED NFLOG state rules not created: not all needed iptables functionality is supported for this address family.");
        return (0); /* this is not an error */
    }


    memset(&queues, 0, sizeof(queues));

    /* create two rules for each ipaddress */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(rule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (rule_ptr->action == VRMR_AT_NFLOG) {
            if (rule_ptr->opt != NULL)
                nflog_num = rule_ptr->opt->nflog_num;
            else
                nflog_num = 0;

            /* check if we already handled this queue num */
            if (!(queues[(nflog_num / 8)] & (1 << (nflog_num % 8)))) {
                /* ESTABLISHED */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s ESTABLISHED -j NFLOG --nflog-group %u",
                        nflog_num + NFLOG_MARK_BASE,
                        create_state_string(conf, ipv, iptcap), nflog_num);
                if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_ESTRELNFLOG,
                            cmd, 0, 0) < 0)
                    retval = -1;

                /* ACCEPT rule to make it terminating */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s ESTABLISHED -j ACCEPT",
                        nflog_num + NFLOG_MARK_BASE,
                        create_state_string(conf, ipv, iptcap));

                if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_ESTRELNFLOG,
                            cmd, 0, 0) < 0)
                    retval = -1;

                /* RELATED */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s RELATED -j NEWNFLOG",
                        nflog_num + NFLOG_MARK_BASE,
                        create_state_string(conf, ipv, iptcap));
                if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_ESTRELNFLOG,
                            cmd, 0, 0) < 0)
                    retval = -1;

                /* mark this queue num processed */
                queues[(nflog_num / 8)] |= 1 << (nflog_num % 8);

                /* ACCEPT rule to make it terminating */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s NEW,RELATED -j ACCEPT",
                        nflog_num + NFLOG_MARK_BASE,
                        create_state_string(conf, ipv, iptcap));

                if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_ESTRELNFLOG,
                            cmd, 0, 0) < 0)
                    retval = -1;
            }
        }
    }

    return (retval);
}

/* create_newnflog_rules
 *
 * Create the rules for the NEWQUEUE target.
 *
 * Return:  0: ok
 *          -1: error
 */
int create_newnflog_rules(struct vrmr_config *conf,
        /*@null@*/ struct rule_set *ruleset, struct vrmr_rules *rules,
        struct vrmr_iptcaps *iptcap, int ipv)
{
    char cmd[VRMR_MAX_PIPE_COMMAND] = "";
    struct vrmr_list_node *d_node = NULL;
    int retval = 0;
    struct vrmr_rule *rule_ptr = NULL;
    uint16_t nflog_num = 0;
    char queues[65536 / 8];

    assert(rules);

    if (conf->bash_out == TRUE)
        fprintf(stdout, "\n# Setting up NFLog NEWNFLOG target rules...\n");

    /* TCP and UDP limits */
    snprintf(cmd, sizeof(cmd), "-p tcp -m tcp --syn -j SYNLIMIT");
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWNFLOG, cmd, 0, 0) < 0)
        retval = -1;

    snprintf(cmd, sizeof(cmd), "-p udp %s NEW,RELATED -j UDPLIMIT",
            create_state_string(conf, ipv, iptcap));
    if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWNFLOG, cmd, 0, 0) < 0)
        retval = -1;

    if (rules->list.len == 0) {
        vrmr_debug(HIGH, "no items in ruleslist.");
        return (0);
    }
    /* the mangle table, state match, connmark and NFLOG target are
     * needed for the NEW NFLOG state rules */
    if (conf->vrmr_check_iptcaps == TRUE &&
            (!state_match_usable(conf, iptcap, ipv)
            || VR_CAP(ipv, iptcap->target_nflog, iptcap->target_ip6_nflog) == FALSE
            || !connmark_usable(conf, iptcap, ipv))) {
        vrmr_warning("Warning", "NEW NFLOG state rules not created: not all needed iptables functionality is supported for this address family.");
        return (0); /* this is not an error */
    }


    memset(&queues, 0, sizeof(queues));

    /* create two rules for each ipaddress */
    for (d_node = rules->list.top; d_node; d_node = d_node->next) {
        if (!(rule_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (rule_ptr->action == VRMR_AT_NFLOG) {
            if (rule_ptr->opt != NULL)
                nflog_num = rule_ptr->opt->nflog_num;
            else
                nflog_num = 0;

            /* check if we already handled this queue num */
            if (!(queues[(nflog_num / 8)] & (1 << (nflog_num % 8)))) {
                /* NEW */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s NEW,RELATED -j NFLOG --nflog-group %u",
                        nflog_num + NFLOG_MARK_BASE,
                        create_state_string(conf, ipv, iptcap), nflog_num);

                if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWNFLOG,
                            cmd, 0, 0) < 0)
                    retval = -1;

                /* mark this queue num processed */
                queues[(nflog_num / 8)] |= 1 << (nflog_num % 8);

                /* ACCEPT rule to make it terminating */
                snprintf(cmd, sizeof(cmd),
                        "-m connmark --mark %u "
                        "%s NEW,RELATED -j ACCEPT",
                        nflog_num + NFLOG_MARK_BASE,
                        create_state_string(conf, ipv, iptcap));

                if (process_rule(conf, ruleset, ipv, TB_FILTER, CH_NEWNFLOG,
                            cmd, 0, 0) < 0)
                    retval = -1;
            }
        }
    }

    return (retval);
}
