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

int vrmr_get_ip_info(struct vrmr_ctx *vctx, const char *name,
        struct vrmr_zone *answer_ptr, struct vrmr_regex *reg)
{
    int retval = 0, result = 0;

    assert(name && answer_ptr && reg);

    vrmr_debug(MEDIUM, "determining info for '%s'.", name);

    switch (answer_ptr->type) {
        case VRMR_TYPE_HOST:

            /* ask the ipaddress for this host */
            result = vctx->zf->ask(vctx->zone_backend, name, "IPADDRESS",
                    answer_ptr->ipv4.ipaddress,
                    sizeof(answer_ptr->ipv4.ipaddress), VRMR_TYPE_HOST, 0);
            if (result == VRMR_ASK_TOO_LONG) {
                vrmr_error(-1, "Error",
                        "host '%s' has an IPADDRESS value that is too long, "
                        "deactivating it",
                        name);
                answer_ptr->ipv4.ipaddress[0] = '\0';
                answer_ptr->active = FALSE;
            } else if (result < 0) {
                vrmr_error(-1, "Internal Error", "zf->ask() failed");
                return (-1);
            }

            /* get the mac-address */
            result = vrmr_get_mac_address(vctx, name, answer_ptr->mac,
                    sizeof(answer_ptr->mac), reg->macaddr);
            if (result < 0) {
                /* invalid MAC: keep has_mac a boolean and deactivate the host
                 * so no rule can be emitted with an invalid --mac-source */
                answer_ptr->has_mac = 0;
                answer_ptr->mac[0] = '\0';
                answer_ptr->active = FALSE;
            } else {
                answer_ptr->has_mac = (result == 1) ? 1 : 0;
            }
            vrmr_debug(MEDIUM, "has_mac: %d", answer_ptr->has_mac);

            /*  for iptables, the netmask of a single host is always
               255.255.255.255, we do this after check_ip because otherwise
               check_ip would not work */
            strcpy(answer_ptr->ipv4.netmask, "255.255.255.255");

            /* ask the ipaddress for this host */
            answer_ptr->ipv6.ip6[0] = '\0';
            answer_ptr->ipv6.cidr6 = -1;
            result = vctx->zf->ask(vctx->zone_backend, name, "IPV6ADDRESS",
                    answer_ptr->ipv6.ip6, sizeof(answer_ptr->ipv6.ip6),
                    VRMR_TYPE_HOST, 0);
            if (result == VRMR_ASK_TOO_LONG) {
                vrmr_error(-1, "Error",
                        "host '%s' has an IPV6ADDRESS value that is too long, "
                        "deactivating it",
                        name);
                answer_ptr->ipv6.ip6[0] = '\0';
                answer_ptr->ipv6.cidr6 = -1;
                answer_ptr->active = FALSE;
            } else if (result < 0) {
                vrmr_error(-1, "Internal Error", "zf->ask() failed");
                return (-1);
            }

            if (answer_ptr->ipv6.ip6[0] != '\0') {
                const char *net6 = NULL;
                char cidr[16] = "";
                int check = 0;

                if (answer_ptr->network_parent != NULL &&
                        answer_ptr->network_parent->ipv6.net6[0] != '\0' &&
                        answer_ptr->network_parent->ipv6.cidr6 >= 0) {
                    net6 = answer_ptr->network_parent->ipv6.net6;
                    snprintf(cidr, sizeof(cidr), "%d",
                            answer_ptr->network_parent->ipv6.cidr6);
                }

                check = vrmr_check_ipv6address(
                        net6, net6 != NULL ? cidr : NULL,
                        answer_ptr->ipv6.ip6, 1);
                if (check != 1) {
                    vrmr_error(-1, "Error",
                            "host '%s' has an invalid ipv6 address '%s' for "
                            "its network, deactivating it",
                            name, answer_ptr->ipv6.ip6);
                    answer_ptr->ipv6.ip6[0] = '\0';
                    answer_ptr->ipv6.cidr6 = -1;
                    answer_ptr->active = FALSE;
                } else {
                    /*  for iptables, the netmask of a single host is always
                        /128 */
                    answer_ptr->ipv6.cidr6 = 128;
                }
            }
            break;

        case VRMR_TYPE_NETWORK:

            /*
                get the network address
            */
            vrmr_debug(HIGH, "get network_ip for '%s', max_size: %d.", name,
                    (int)sizeof(answer_ptr->ipv4.network));

            result = vctx->zf->ask(vctx->zone_backend, name, "NETWORK",
                    answer_ptr->ipv4.network, sizeof(answer_ptr->ipv4.network),
                    VRMR_TYPE_NETWORK, 0);
            if (result == VRMR_ASK_TOO_LONG) {
                vrmr_error(-1, "Error",
                        "network '%s' has a NETWORK value that is too long, "
                        "deactivating it",
                        name);
                answer_ptr->ipv4.network[0] = '\0';
                answer_ptr->active = FALSE;
            } else if (result < 0) {
                vrmr_error(-1, "Internal Error", "zf->ask() failed");
                return (-1);
            }

            /*
                netmask
            */
            result = vctx->zf->ask(vctx->zone_backend, name, "NETMASK",
                    answer_ptr->ipv4.netmask, sizeof(answer_ptr->ipv4.netmask),
                    VRMR_TYPE_NETWORK, 0);
            if (result == VRMR_ASK_TOO_LONG) {
                vrmr_error(-1, "Error",
                        "network '%s' has a NETMASK value that is too long, "
                        "deactivating it",
                        name);
                answer_ptr->ipv4.netmask[0] = '\0';
                answer_ptr->active = FALSE;
            } else if (result < 0) {
                vrmr_error(-1, "Internal Error", "zf->ask() failed");
                return (-1);
            }

            /* get the broadcast address for this network/netmask combination */
            if (strcmp(answer_ptr->ipv4.network, "") != 0 &&
                    strcmp(answer_ptr->ipv4.netmask, "") != 0) {
                result = vrmr_create_broadcast_ip(answer_ptr->ipv4.network,
                        answer_ptr->ipv4.netmask, answer_ptr->ipv4.broadcast,
                        sizeof(answer_ptr->ipv4.broadcast));
                if (result != 0) {
                    vrmr_error(-1, "Error",
                            "creating broadcast ip for zone '%s' failed.",
                            answer_ptr->name);
                    answer_ptr->active = 0;
                }
            }

            answer_ptr->ipv6.net6[0] = '\0';
            answer_ptr->ipv6.cidr6 = -1;
            result = vctx->zf->ask(vctx->zone_backend, name, "IPV6NETWORK",
                    answer_ptr->ipv6.net6, sizeof(answer_ptr->ipv6.net6),
                    VRMR_TYPE_NETWORK, 0);
            if (result == VRMR_ASK_TOO_LONG) {
                vrmr_error(-1, "Error",
                        "network '%s' has an IPV6NETWORK value that is too "
                        "long, deactivating it",
                        name);
                answer_ptr->ipv6.net6[0] = '\0';
                answer_ptr->ipv6.cidr6 = -1;
                answer_ptr->active = FALSE;
            } else if (result < 0) {
                vrmr_error(-1, "Internal Error", "zf->ask() failed");
                return (-1);
            }

            char cidrstr[16] = "";
            int cidr_too_long = 0;
            result = vctx->zf->ask(vctx->zone_backend, name, "IPV6CIDR",
                    cidrstr, sizeof(cidrstr), VRMR_TYPE_NETWORK, 0);
            if (result == VRMR_ASK_TOO_LONG) {
                cidr_too_long = 1;
            } else if (result < 0) {
                vrmr_error(-1, "Internal Error", "zf->ask() failed");
                return (-1);
            }

            const int have_net6 = answer_ptr->ipv6.net6[0] != '\0';
            const int have_cidr = cidrstr[0] != '\0';
            if (cidr_too_long) {
                vrmr_error(-1, "Error",
                        "network '%s' has an invalid IPV6CIDR value that is "
                        "too long, deactivating it",
                        answer_ptr->name);
                answer_ptr->ipv6.net6[0] = '\0';
                answer_ptr->ipv6.cidr6 = -1;
                answer_ptr->active = FALSE;
            } else if (!have_net6 && !have_cidr) {
                /* IPv4-only network: no IPv6 match is generated */
            } else if (!have_net6 || !have_cidr) {
                vrmr_error(-1, "Error",
                        "network '%s' has incomplete IPv6 configuration, "
                        "deactivating it",
                        answer_ptr->name);
                answer_ptr->ipv6.net6[0] = '\0';
                answer_ptr->ipv6.cidr6 = -1;
                answer_ptr->active = FALSE;
            } else if (vrmr_check_ipv6address(
                               NULL, NULL, answer_ptr->ipv6.net6, 1) != 1) {
                vrmr_error(-1, "Error",
                        "network '%s' has an invalid ipv6 address '%s', "
                        "deactivating it",
                        answer_ptr->name, answer_ptr->ipv6.net6);
                answer_ptr->ipv6.net6[0] = '\0';
                answer_ptr->ipv6.cidr6 = -1;
                answer_ptr->active = FALSE;
            } else if (vrmr_check_ipv6cidr(cidrstr) != 1) {
                vrmr_error(-1, "Error",
                        "network '%s' has an invalid IPV6CIDR '%s', "
                        "deactivating it",
                        answer_ptr->name, cidrstr);
                answer_ptr->ipv6.net6[0] = '\0';
                answer_ptr->ipv6.cidr6 = -1;
                answer_ptr->active = FALSE;
            } else {
                answer_ptr->ipv6.cidr6 = atoi(cidrstr);
            }
            break;

        default:
            vrmr_error(-1, "Internal Error",
                    "expected a host or a network, got a %d", answer_ptr->type);
            retval = -1;
            break;
    }

    return (retval);
}

/* vrmr_create_broadcast_ip

    For broadcasting protocols we need an ipaddress to broadcast to.
    This function creates this ipaddress.

    Returncodes:
     0: ok
    -1: error
*/
int vrmr_create_broadcast_ip(
        char *network, char *netmask, char *broadcast_ip, size_t size)
{
    int retval = 0;

    struct in_addr net;   /* the network address against we want to check */
    struct in_addr mask;  /* the netmask of the network */
    struct in_addr broad; /* the broadcast address of this network */

    unsigned long int netmaskvalue = 0;
    // unsigned long int networkvalue=0;

    vrmr_debug(MEDIUM, "network: %s, netmask: %s", network, netmask);

    if (inet_aton(netmask, &mask) == 0) {
        vrmr_error(-1, "Error", "invalid netmask: '%s'", netmask);
        return (-1);
    } else {
        netmaskvalue = ntohl(mask.s_addr);

        vrmr_debug(HIGH, "netmask = %s", inet_ntoa(mask));
    }

    if (inet_aton(network, &net) == 0) {
        vrmr_error(-1, "Error", "Invalid network: '%s'", network);
        return (-1);
    } else {
        // networkvalue=ntohl(net.s_addr);

        vrmr_debug(HIGH, "network = %s", inet_ntoa(net));
    }

    broad = net;
    broad.s_addr |= ~ntohl(netmaskvalue);

    if (strlcpy(broadcast_ip, inet_ntoa(broad), size) >= size) {
        vrmr_error(-1, "Internal Error", "string overflow");
        return (-1);
    }

    vrmr_debug(LOW, "broadcast-address for network %s with netmask %s is %s.",
            network, netmask, broadcast_ip);

    return (retval);
}

/*  vrmr_get_group_info

    This function reads the groupfile.

    Returncodes:
         0: ok
        -1: error
 */
int vrmr_get_group_info(struct vrmr_ctx *vctx, struct vrmr_zones *zones,
        const char *groupname, struct vrmr_zone *answer_ptr)
{
    int result = 0;
    char total_zone[VRMR_MAX_HOST_NET_ZONE] = "", cur_mem[VRMR_MAX_HOST] = "";
    struct vrmr_zone *zone_ptr = NULL;

    assert(groupname && answer_ptr && zones);
    assert(answer_ptr->type == VRMR_TYPE_GROUP);

    /* setup the list (allready done in vrmr_zone_malloc?) */
    vrmr_list_setup(&answer_ptr->GroupList, NULL);
    answer_ptr->group_member_count = 0;

    /* get the members */
    while ((result = vctx->zf->ask(vctx->zone_backend, groupname, "MEMBER",
                    cur_mem, sizeof(cur_mem), VRMR_TYPE_GROUP, 1)) == 1) {
        answer_ptr->group_member_count++;

        snprintf(total_zone, sizeof(total_zone), "%s.%s.%s", cur_mem,
                answer_ptr->network_name, answer_ptr->zone_name);

        zone_ptr = vrmr_search_zonedata(zones, total_zone);
        if (zone_ptr == NULL || (zone_ptr->status == VRMR_ST_REMOVED &&
                                        zone_ptr->active == FALSE)) {
            vrmr_debug(NONE,
                    "the member '%s' of group '%s' was not found in memory.",
                    total_zone, groupname);
            answer_ptr->group_member_count--;
        } else {
            if (zone_ptr->type == VRMR_TYPE_GROUP) {
                vrmr_debug(NONE,
                        "only hosts can be groupmembers. Member '%s' of '%s' "
                        "is a group.",
                        zone_ptr->name, groupname);
                answer_ptr->group_member_count--;
            } else {
                /* increase the refcnt of the host */
                zone_ptr->refcnt_group++;

                if (zone_ptr->active == 0) {
                    vrmr_debug(LOW, "member %s is not active", zone_ptr->name);
                }

                if (vrmr_list_append(&answer_ptr->GroupList, zone_ptr) ==
                        NULL) {
                    vrmr_error(
                            -1, "Internal Error", "vrmr_list_append() failed");
                    return (-1);
                }

                vrmr_debug(HIGH, "refcnt_group of host '%s' is now '%u'.",
                        zone_ptr->name, zone_ptr->refcnt_group);
            }
        }
    }
    if (result < 0) {
        vrmr_error(-1, "Internal Error", "zf->ask() failed");
        return (-1);
    }

    return (0);
}

/*  returns a string with a list of ports.
    if option_name == NULL, then we just print the ports
    else we print it in the format for use in the rules languague

    returns NULL on error
*/
char *vrmr_list_to_portopts(
        struct vrmr_list *dlist, /*@null@*/ char *option_name)
{
    struct vrmr_list_node *d_node = NULL;
    char options[VRMR_MAX_OPTIONS_LENGTH] = "", oneport[32] = "",
         *return_ptr = NULL;
    struct vrmr_portdata *portrange_ptr = NULL;
    int have_port = 0;

    if (option_name != NULL) {
        /* option name + starting trema */
        snprintf(options, sizeof(options), "%s=\"", option_name);
    }

    /* loop trough the list and strcat */
    for (d_node = dlist->top; d_node; d_node = d_node->next) {
        portrange_ptr = d_node->data;

        /* single port */
        if (portrange_ptr->dst_high == -1) {
            snprintf(oneport, sizeof(oneport), "%d,", portrange_ptr->dst_low);

            if (strlcat(options, oneport, sizeof(options)) >= sizeof(options)) {
                vrmr_error(-1, "Internal Error", "string overflow");
                return (NULL);
            }
        }
        /* range */
        else {
            snprintf(oneport, sizeof(oneport), "%d:%d,", portrange_ptr->dst_low,
                    portrange_ptr->dst_high);

            if (strlcat(options, oneport, sizeof(options)) >= sizeof(options)) {
                vrmr_error(-1, "Internal Error", "string overflow");
                return (NULL);
            }
        }
        have_port = 1;
    }
    if (have_port) {
        /* overwrite the last comma */
        options[strlen(options) - 1] = '\0';
    } else if (option_name != NULL) {
        /* an option name around an empty list has no valid representation,
         * so refuse it instead of emitting an unbalanced name=" */
        vrmr_error(-1, "Error", "cannot assemble an empty '%s' port list",
                option_name);
        return (NULL);
    }

    if (option_name != NULL) {
        /* the trailing trema */
        if (strlcat(options, "\"", sizeof(options)) >= sizeof(options)) {
            vrmr_error(-1, "Internal Error", "string overflow");
            return (NULL);
        }
    }

    if (!(return_ptr = strdup(options))) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (NULL);
    }

    vrmr_debug(MEDIUM, "options: '%s'.", return_ptr);
    return (return_ptr);
}

static void portopts_rollback(struct vrmr_list *dlist, unsigned int orig_len)
{
    while (dlist->len > orig_len) {
        /* some callers use rule option lists with no remove callback */
        if (dlist->remove == NULL && dlist->bot != NULL)
            free(dlist->bot->data);
        if (vrmr_list_remove_bot(dlist) < 0)
            break;
    }
}

int vrmr_portopts_to_list(const char *opt, struct vrmr_list *dlist)
{
    int done = 0, range = 0, o = 0, p = 0;
    char option_string[VRMR_MAX_OPTIONS_LENGTH] = "";
    struct vrmr_portdata *portrange_ptr = NULL;
    unsigned int orig_len = 0;

    vrmr_debug(MEDIUM, "opt: '%s'", opt);

    if (dlist == NULL)
        return (-1);

    /* each port option replaces the previous list: a duplicate token takes
     * the same last-wins semantics as every other scalar option instead of
     * accumulating into a wider rule */
    portopts_rollback(dlist, 0);
    orig_len = dlist->len;

    /* a leading whitespace is not a valid port option and returning success
     * with an empty list lets the caller store an option it cannot assemble */
    if (opt == NULL || opt[0] == '\0' ||
            isspace((unsigned char)opt[0])) {
        vrmr_error(-1, "Error", "listenport/remoteport option is empty or "
                                "starts with whitespace.");
        return (-1);
    }

    for (o = 0, p = 0; o <= (int)strlen(opt); o++) {
        if (opt[o] != '"') {
            if (opt[o] == ':')
                range = 1;

            if (opt[o] == ',') {
                option_string[p] = '\0';
                done = 1;
                p = 0;
            } else if (opt[o] == '"' || opt[o] == '\0') {
                option_string[p] = '\0';
                done = 1;
            } else {
                if (p >= (int)sizeof(option_string) - 1) {
                    portopts_rollback(dlist, orig_len);
                    return (-1);
                }
                option_string[p] = opt[o];
                p++;
            }

            if (done == 1) {
                const int is_range = range;

                /* a token ends here: the next token starts without a colon */
                range = 0;

                vrmr_debug(HIGH, "now trying to insert: %s", option_string);

                if (!(portrange_ptr = malloc(sizeof(struct vrmr_portdata)))) {
                    vrmr_error(
                            -1, "Error", "malloc failed: %s", strerror(errno));
                    portopts_rollback(dlist, orig_len);
                    return (-1);
                }
                portrange_ptr->protocol = -1;
                portrange_ptr->src_low = -1;
                portrange_ptr->src_high = -1;
                portrange_ptr->dst_low = -1;
                portrange_ptr->dst_high = -1;

                if (is_range == 0) {
                    int high = 0;

                    if (vrmr_split_portrange(option_string,
                                &portrange_ptr->dst_low, &high) < 0 ||
                            high != 0 || portrange_ptr->dst_low <= 0 ||
                            portrange_ptr->dst_low > 65535) {
                        vrmr_error(-1, "Error", "listenport must be 1-65535.");

                        free(portrange_ptr);
                        portopts_rollback(dlist, orig_len);
                        return (-1);
                    }
                } else {
                    /* split it! */
                    if (vrmr_split_portrange(option_string,
                                &portrange_ptr->dst_low,
                                &portrange_ptr->dst_high) < 0 ||
                            portrange_ptr->dst_low <= 0 ||
                            portrange_ptr->dst_low > 65535) {
                        vrmr_error(-1, "Error", "listenport must be 1-65535.");
                        free(portrange_ptr);
                        portopts_rollback(dlist, orig_len);
                        return (-1);
                    }

                    /* it is not a range after all */
                    if (portrange_ptr->dst_high == 0)
                        portrange_ptr->dst_high = -1;

                    vrmr_debug(HIGH, "listen: %d, %d", portrange_ptr->dst_low,
                            portrange_ptr->dst_high);
                }

                /* append to the list */
                if (vrmr_list_append(dlist, portrange_ptr) == NULL) {
                    vrmr_error(
                            -1, "Internal Error", "appending to list failed");
                    free(portrange_ptr);
                    portopts_rollback(dlist, orig_len);
                    return (-1);
                }
                done = 0;
            }
        }
    }

    return (0);
}

/*  vrmr_check_active

    Checks if the supplied zoneinfo is active. It does this by calling
   ask_backend with the question 'ACTIVE'.

    return codes:
    -1: error
     0: not active
     1: active
 */
int vrmr_check_active(struct vrmr_ctx *vctx, char *name, int type)
{
    int result = 0;
    char active[32] = "";

    assert(name);
    assert(type < VRMR_TYPE_TOO_BIG);

    vrmr_debug(MEDIUM, "type: %d, name = '%s'.", type, name);

    /* fw active: only the literal pseudo-zone names are the firewall */
    if (strcasecmp(name, "firewall") == 0 ||
            strcasecmp(name, "firewall(any)") == 0) {
        vrmr_debug(MEDIUM, "'firewall' is always active.");
        return (1);
    }

    /* service */
    if (type == VRMR_TYPE_SERVICE || type == VRMR_TYPE_SERVICEGRP) {
        result = vctx->sf->ask(vctx->serv_backend, name, "ACTIVE", active,
                sizeof(active), type, 0);
    }
    /* interface */
    else if (type == VRMR_TYPE_INTERFACE) {
        result = vctx->af->ask(vctx->ifac_backend, name, "ACTIVE", active,
                sizeof(active), type, 0);
    }
    /* zone, network, host, group */
    else if (type == VRMR_TYPE_ZONE || type == VRMR_TYPE_NETWORK ||
             type == VRMR_TYPE_HOST || type == VRMR_TYPE_GROUP) {
        result = vctx->zf->ask(vctx->zone_backend, name, "ACTIVE", active,
                sizeof(active), type, 0);
    } else {
        vrmr_error(-1, "Internal Error", "type '%d' is unsupported", type);
        return (-1);
    }

    vrmr_debug(HIGH, "'%s' (result: %d).", active, result);

    /* if we have an anwser, check it out */
    if (result == 1) {
        if (strcasecmp(active, "yes") == 0) {
            vrmr_debug(LOW, "'%s' is active.", name);
            return (1);
        }
        if (strcasecmp(active, "no") != 0) {
            vrmr_error(-1, "Error",
                    "'%s' has an invalid ACTIVE value '%s', assuming "
                    "inactive",
                    name, active);
        }
        vrmr_debug(LOW, "'%s' is not active.", name);
        return (0);
    } else if (result == 0) {
        vrmr_debug(LOW, "keyword ACTIVE not found in '%s', assuming inactive.",
                name);
        return (0);
    } else if (result == VRMR_ASK_TOO_LONG) {
        vrmr_error(-1, "Error",
                "'%s' has an ACTIVE value that is too long, assuming "
                "inactive",
                name);
        return (0);
    } else {
        vrmr_error(-1, "Error", "ask_backend returned error");
        return (-1);
    }
}

/*  vrmr_get_dynamic_ip

    partly ripped from Net-tools 1.60 (c) Phil Blundell philb@gnu.org and
    Bernd Eckenfels net-tools@lina.inka.de

    Returncodes:
        1: ok
        0: not found
        -1: error
 */
int vrmr_get_dynamic_ip(char *device, char *answer_ptr, size_t size)
{
    int numreqs = 30;
    struct ifconf ifc;
    struct ifreq *ifr_ptr = NULL, ifr_struct;

    /* ioctl may read fields we never touch */
    memset(&ifr_struct, 0, sizeof(ifr_struct));
    char ipaddress[16] = "";
    struct sockaddr *sa = NULL;
    struct sockaddr_in *sin = NULL;

    assert(size);
    assert(device && answer_ptr);

    /* open a socket for ioctl */
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd == -1) {
        vrmr_error(-1, "Error", "couldn't open socket: %s", strerror(errno));
        return (-1);
    }

    /* initialize the buf otherwise realloc will freak out (read segv) */
    ifc.ifc_buf = NULL;
    for (;;) {
        ifc.ifc_len = (int)(sizeof(struct ifreq) * numreqs);
        /* get some mem */
        if (!(ifc.ifc_buf = realloc(ifc.ifc_buf, (size_t)ifc.ifc_len))) {
            vrmr_error(-1, "Error", "realloc failed: %s", strerror(errno));
            (void)close(sockfd);
            return (-1);
        }

        /* get the interfaces from the system */
        if (ioctl(sockfd, SIOCGIFCONF, &ifc) < 0) {
            vrmr_error(-1, "Error", "ioctl(SIOCGIFCONF) failed: %s",
                    strerror(errno));
            free(ifc.ifc_buf);
            (void)close(sockfd);
            return (-1);
        }
        if (ifc.ifc_len == (int)(sizeof(struct ifreq) * numreqs)) {
            /* assume it overflowed and try again */
            numreqs += 10;
            continue;
        }
        break;
    }

    ifr_ptr = ifc.ifc_req;
    for (int n = 0; n < ifc.ifc_len; n += sizeof(struct ifreq)) {
        vrmr_debug(HIGH, "ifr_ptr->ifr_name: '%s'.", ifr_ptr->ifr_name);

        if (strcmp(device, ifr_ptr->ifr_name) == 0) {
            if (strlcpy(ifr_struct.ifr_name, ifr_ptr->ifr_name,
                        sizeof(ifr_struct.ifr_name)) >=
                    sizeof(ifr_struct.ifr_name)) {
                vrmr_error(-1, "Error", "buffer overflow");
                (void)close(sockfd);
                free(ifc.ifc_buf);
                return (-1);
            }
            /* we only care about IPv4 */
            ifr_struct.ifr_addr.sa_family = AF_INET;

            /* cast to a socketaddr */
            sa = &ifr_struct.ifr_addr;

            if (ioctl(sockfd, SIOCGIFADDR, &ifr_struct) == 0) {
                sin = (struct sockaddr_in *)sa;

                /* get the ipaddress into a string */
                if (inet_ntop(AF_INET, &sin->sin_addr, ipaddress,
                            (socklen_t)sizeof(ipaddress)) == NULL) {
                    vrmr_error(-1, "Error",
                            "getting ipaddress for device '%s' failed: %s",
                            device, strerror(errno));
                    (void)close(sockfd);
                    free(ifc.ifc_buf);
                    return (-1);
                }

                vrmr_debug(LOW, ", device: '%s', ipaddress: '%s'.", device,
                        ipaddress);

                /* copy back to the caller */
                if (strlcpy(answer_ptr, ipaddress, size) >= size) {
                    vrmr_error(-1, "Error",
                            "copying ipaddress for device '%s' failed: "
                            "destination buffer too small",
                            device);
                    (void)close(sockfd);
                    free(ifc.ifc_buf);
                    return (-1);
                }

                /* found! */
                (void)close(sockfd);
                free(ifc.ifc_buf);
                return (1);
            }
        }
        ifr_ptr++;
    }

    /* not found */
    vrmr_debug(LOW, "device '%s' not found.", device);
    close(sockfd);
    free(ifc.ifc_buf);
    return (0);
}

/**
  fill list with device names from the system

  partly ripped from Net-tools 1.60 (c) Phil Blundell philb@gnu.org and
  Bernd Eckenfels net-tools@lina.inka.de

  \retval 0 ok
  \retval -1 error
 */
int vrmr_get_devices(struct vrmr_list *list)
{
    int numreqs = 30;
    struct ifconf ifc;

    assert(list);

    /* open a socket for ioctl */
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd == -1) {
        vrmr_error(-1, "Error", "couldn't open socket: %s", strerror(errno));
        return (-1);
    }

    /* initialize the buf otherwise realloc will freak out (read segv) */
    ifc.ifc_buf = NULL;
    for (;;) {
        ifc.ifc_len = (int)(sizeof(struct ifreq) * numreqs);
        /* get some mem */
        if (!(ifc.ifc_buf = realloc(ifc.ifc_buf, (size_t)ifc.ifc_len))) {
            vrmr_error(-1, "Error", "realloc failed: %s", strerror(errno));
            (void)close(sockfd);
            return (-1);
        }

        /* get the interfaces from the system */
        if (ioctl(sockfd, SIOCGIFCONF, &ifc) < 0) {
            vrmr_error(-1, "Error", "ioctl(SIOCGIFCONF) failed: %s",
                    strerror(errno));
            free(ifc.ifc_buf);
            (void)close(sockfd);
            return (-1);
        }
        if (ifc.ifc_len == (int)(sizeof(struct ifreq) * numreqs)) {
            /* assume it overflowed and try again */
            numreqs += 10;
            continue;
        }
        break;
    }

    struct ifreq *ifr_ptr = ifc.ifc_req;
    for (int n = 0; n < ifc.ifc_len; n += sizeof(struct ifreq)) {
        vrmr_debug(HIGH, "ifr_ptr->ifr_name: '%s'.", ifr_ptr->ifr_name);

        char *device = strdup(ifr_ptr->ifr_name);
        if (device == NULL) {
            vrmr_error(-1, "Error", "strdup failed %s", strerror(errno));
            (void)close(sockfd);
            free(ifc.ifc_buf);
            return (-1);
        }

        if (vrmr_list_append(list, device) == NULL) {
            vrmr_error(-1, "Error", "vrmr_list_append() failed");
            free(device);
            (void)close(sockfd);
            free(ifc.ifc_buf);
            return (-1);
        }

        ifr_ptr++;
    }

    close(sockfd);
    free(ifc.ifc_buf);
    return (0);
}

/*  vrmr_check_ipv4address

    Checks if a ipaddress is valid, in two steps
        1: check if the ipaddress itself is valid
        2: check if it belong to the network/netmask combo supplied

    network and netmask may be NULL. If this is the case 'ipaddress' will
    only be checked for validity, not for belonging in a network.

    if 'quiet' is 1, we don't print errors, just return the code.

    Returncodes:
         1: valid
         0: error: not in network/netmask
        -1: error: no valid ip/net/mask
*/
int vrmr_check_ipv4address(const char *network, const char *netmask,
        const char *ipaddress, char quiet)
{
    int retval = 0;

    struct in_addr ip;    /* the ipaddress we want to check */
    struct in_addr net;   /* the network address against we want to check */
    struct in_addr mask;  /* the netmask of the network */
    struct in_addr broad; /* the broadcast address of this network */

    unsigned long int netmaskvalue = 0;

    unsigned long int high;
    unsigned long int low;
    unsigned long int current;

    /* safety */
    assert(ipaddress);

    /* first check if the ipaddress itself is valid: inet_pton accepts only
     * canonical dotted-quad, unlike inet_aton's octal/hex/short forms which
     * the firewall would later interpret as a different address */
    if (inet_pton(AF_INET, ipaddress, &ip) != 1) {
        if (!quiet) {
            vrmr_error(-1, "Error", "invalid ipaddress: '%s'", ipaddress);
        }
        return (-1);
    } else {
        vrmr_debug(HIGH, "ipaddress = %s", inet_ntoa(ip));

        /* if either network parameter is missing we cannot check membership,
         * so only the address validity above is verified. */
        if (network == NULL || netmask == NULL)
            return (1);
    }

    /* check if the networkadress is valid */
    if (inet_pton(AF_INET, network, &net) != 1) {
        vrmr_error(-1, "Error", "invalid network: '%s'", network);
        return (-1);
    }
    vrmr_debug(HIGH, "network = %s", inet_ntoa(net));

    /* check if the netmask is valid */
    if (inet_pton(AF_INET, netmask, &mask) != 1) {
        vrmr_error(-1, "Error", "invalid netmask: '%s'", netmask);
        return (-1);
    }
    netmaskvalue = ntohl(mask.s_addr);
    vrmr_debug(HIGH, "netmask = %s", inet_ntoa(mask));

    broad = net;
    broad.s_addr |= ~ntohl(netmaskvalue);
    vrmr_debug(HIGH, "broad = %s", inet_ntoa(broad));

    /* get the lowest possible ip in this network/netmask combi */
    low = ntohl(net.s_addr);
    /* get the highest possible ip in this network/netmask combi */
    high = ntohl(broad.s_addr);
    /* get our ip */
    current = ntohl(ip.s_addr);

    /* finally check if the ipaddress fits in the range.
     * A /32 has only the network address and a /31 (RFC 3021) has two
     * usable addresses, so for ranges of at most two addresses both
     * endpoints are hosts; wider networks reserve them as network and
     * broadcast addresses. */
    if ((high - low <= 1 && current >= low && current <= high) ||
            (high - low > 1 && current > low && current < high)) {
        vrmr_debug(HIGH, "ipaddress %s belongs to network %s with netmask %s",
                ipaddress, network, netmask);
        retval = 1;
    }
    return (retval);
}

/*  vrmr_check_ipv6cidr

    Returncodes:
         1: valid
        -1: error
*/
int vrmr_check_ipv6cidr(const char *cidr)
{
    char *end = NULL;
    long v = 0;

    assert(cidr);

    if (cidr[0] == '\0')
        return (-1);

    errno = 0;
    v = strtol(cidr, &end, 10);
    if (errno != 0 || end == cidr || *end != '\0' || v < 0 || v > 128) {
        vrmr_error(-1, "Error", "invalid ipv6 cidr: '%s'", cidr);
        return (-1);
    }

    return (1);
}

/*  vrmr_check_ipv6address

    network and cidr may be NULL. If this is the case the address is only
    checked for validity, not for belonging in a network.

    Returncodes:
         1: valid
         0: not in network/cidr
        -1: error: no valid address/net/cidr
*/
int vrmr_check_ipv6address(const char *network, const char *cidr,
        const char *ip6address, char quiet)
{
    struct in6_addr ip;
    struct in6_addr net;
    long prefix = 128;

    assert(ip6address);

    if (inet_pton(AF_INET6, ip6address, &ip) != 1) {
        if (!quiet)
            vrmr_error(-1, "Error", "invalid ipv6 address: '%s'", ip6address);
        return (-1);
    }

    /* only checking the address itself */
    if (network == NULL && cidr == NULL)
        return (1);

    if (network != NULL) {
        if (inet_pton(AF_INET6, network, &net) != 1) {
            if (!quiet)
                vrmr_error(-1, "Error", "invalid ipv6 network: '%s'", network);
            return (-1);
        }
    } else
        memset(&net, 0, sizeof(net));

    if (cidr != NULL) {
        char *end = NULL;

        errno = 0;
        prefix = strtol(cidr, &end, 10);
        if (errno != 0 || end == cidr || *end != '\0' || prefix < 0 ||
                prefix > 128) {
            if (!quiet)
                vrmr_error(-1, "Error", "invalid ipv6 cidr: '%s'", cidr);
            return (-1);
        }
    }

    /* the address has to agree with the network on the first 'prefix' bits */
    for (int i = 0; i < (int)sizeof(ip.s6_addr); i++) {
        unsigned int bits =
                (unsigned int)prefix > (unsigned int)(i + 1) * 8
                        ? 8u
                        : ((unsigned int)prefix > (unsigned int)i * 8
                                          ? (unsigned int)prefix -
                                                    (unsigned int)i * 8
                                          : 0u);
        unsigned int mask =
                bits == 0 ? 0u : (unsigned int)(0xffu << (8 - bits));

        if ((ip.s6_addr[i] & mask) != (net.s6_addr[i] & mask))
            return (0);
    }

    return (1);
}

/*  vrmr_get_mac_address

    Gets the mac address of a host from the backend and checks it.

    Returncodes:
         1: valid mac address found
         0: no mac address configured
        -1: invalid mac address or backend error
*/
int vrmr_get_mac_address(struct vrmr_ctx *vctx, const char *hostname,
        char *answer_ptr, size_t size, regex_t *mac_rgx)
{
    int retval = 0;

    assert(hostname && mac_rgx);

    /* ask the backend */
    int result = vctx->zf->ask(vctx->zone_backend, hostname, "MAC", answer_ptr,
            size, VRMR_TYPE_HOST, 0);
    if (result == 1) {
        vrmr_debug(HIGH, "found!");
        retval = 1;

        if (strcmp(answer_ptr, "none") == 0) {
            retval = 0;
        } else {
            /* test against the regex */
            if (regexec(mac_rgx, answer_ptr, 0, NULL, 0) != 0) {
                vrmr_error(-1, "Error", "MAC '%s' for host '%s' is invalid.",
                        answer_ptr, hostname);
                retval = -1;
            }
        }
    } else if (result == 0) {
        vrmr_debug(HIGH, "not found");
    } else {
        vrmr_error(-1, "Error", "getting macaddress for %s failed", hostname);
        retval = -1;
    }
    return (retval);
}

/*  TODO: in 0.8 we need to rethink this. Hardcoding this makes no sense.

    returncodes
         0: ok
        -1: error
*/
int vrmr_get_danger_info(const char *danger, const char *source,
        struct vrmr_danger_info *danger_struct)
{
    assert(danger && source && danger_struct);

    /* spoofing dangers */
    if (strcasecmp(danger, "spoofing") == 0) {
        if (strlcpy(danger_struct->type, "spoof",
                    sizeof(danger_struct->type)) >=
                sizeof(danger_struct->type)) {
            vrmr_error(-1, "Internal Error", "string overflow");
            return (-1);
        }

        if (strlcpy(danger_struct->source, source,
                    sizeof(danger_struct->source)) >=
                sizeof(danger_struct->source)) {
            vrmr_error(-1, "Internal Error", "string overflow");
            return (-1);
        }

        /* no v6 counterpart by default; zeroing of the rulecache
         * gives cidr6 = 0, which would read as a valid /0. */
        danger_struct->source_ip6.cidr6 = -1;

        if (strcasecmp(source, "loopback") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "127.0.0.0");
            strcpy(danger_struct->source_ip.netmask, "255.0.0.0");
            strcpy(danger_struct->source_ip6.net6, "::1");
            danger_struct->source_ip6.cidr6 = 128;
        } else if (strcasecmp(source, "class-a") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "10.0.0.0");
            strcpy(danger_struct->source_ip.netmask, "255.0.0.0");
        } else if (strcasecmp(source, "class-b") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "172.16.0.0");
            strcpy(danger_struct->source_ip.netmask, "255.240.0.0");
            /* the v6 ULA range; class-b carries it as the closest
             * single v4 private range (ULA covers all three of them) */
            strcpy(danger_struct->source_ip6.net6, "fc00::");
            danger_struct->source_ip6.cidr6 = 7;
        } else if (strcasecmp(source, "class-c") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "192.168.0.0");
            strcpy(danger_struct->source_ip.netmask, "255.255.0.0");
        } else if (strcasecmp(source, "class-d") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "224.0.0.0");
            strcpy(danger_struct->source_ip.netmask, "240.0.0.0");
        } else if (strcasecmp(source, "class-e") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "240.0.0.0");
            strcpy(danger_struct->source_ip.netmask, "240.0.0.0");
        } else if (strcasecmp(source, "test-net") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "192.0.2.0");
            strcpy(danger_struct->source_ip.netmask, "255.255.255.0");
            strcpy(danger_struct->source_ip6.net6, "2001:db8::");
            danger_struct->source_ip6.cidr6 = 32;
        } else if (strcasecmp(source, "lnk-loc-net") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "169.254.0.0");
            strcpy(danger_struct->source_ip.netmask, "255.255.0.0");
            strcpy(danger_struct->source_ip6.net6, "fe80::");
            danger_struct->source_ip6.cidr6 = 10;
        } else if (strcasecmp(source, "iana-0/8") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "0.0.0.0");
            strcpy(danger_struct->source_ip.netmask, "255.0.0.0");
        } else if (strcasecmp(source, "brdcst-src") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "0.0.0.0");
            strcpy(danger_struct->source_ip.netmask, "255.255.255.255");
        } else if (strcasecmp(source, "brdcst-dst") == 0) {
            danger_struct->solution = VRMR_PROT_IPTABLES;
            strcpy(danger_struct->source_ip.ipaddress, "255.255.255.255");
            /* coverity[copy_paste_error : FALSE] */
            strcpy(danger_struct->source_ip.netmask, "255.255.255.255");
        } else {
            vrmr_error(-1, "Internal Error", "unknown source");
            return (-1);
        }
    }
    /* system dangers */
    else if (strcasecmp(danger, "syn-flood") == 0) {
        danger_struct->solution = VRMR_PROT_PROC_SYS;
        (void)strlcpy(danger_struct->proc_entry,
                "/proc/sys/net/ipv4/tcp_syncookies",
                sizeof(danger_struct->proc_entry));
        danger_struct->proc_set_on = 1;
        danger_struct->proc_set_off = 0;
    } else if (strcasecmp(danger, "echo-broadcast") == 0) {
        danger_struct->solution = VRMR_PROT_PROC_SYS;
        (void)strlcpy(danger_struct->proc_entry,
                "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts",
                sizeof(danger_struct->proc_entry));
        danger_struct->proc_set_on = 1;
        danger_struct->proc_set_off = 0;
    }
    /* interface dangers */
    else if (strcasecmp(danger, "source-routed-packets") == 0) {
        danger_struct->solution = VRMR_PROT_PROC_INT;
        (void)strlcpy(danger_struct->proc_entry,
                "/proc/sys/net/ipv4/conf/*/accept_source_route",
                sizeof(danger_struct->proc_entry));
        danger_struct->proc_set_on = 0;
        danger_struct->proc_set_off = 1;
    } else if (strcasecmp(danger, "icmp-redirect") == 0) {
        danger_struct->solution = VRMR_PROT_PROC_INT;
        (void)strlcpy(danger_struct->proc_entry,
                "/proc/sys/net/ipv4/conf/*/accept_redirects",
                sizeof(danger_struct->proc_entry));
        danger_struct->proc_set_on = 0;
        danger_struct->proc_set_off = 1;
    } else if (strcasecmp(danger, "send-redirect") == 0) {
        danger_struct->solution = VRMR_PROT_PROC_INT;
        (void)strlcpy(danger_struct->proc_entry,
                "/proc/sys/net/ipv4/conf/*/send_redirects",
                sizeof(danger_struct->proc_entry));
        danger_struct->proc_set_on = 0;
        danger_struct->proc_set_off = 1;
    } else if (strcasecmp(danger, "rp-filter") == 0) {
        danger_struct->solution = VRMR_PROT_PROC_INT;
        (void)strlcpy(danger_struct->proc_entry,
                "/proc/sys/net/ipv4/conf/*/rp_filter",
                sizeof(danger_struct->proc_entry));
        danger_struct->proc_set_on = 1;
        danger_struct->proc_set_off = 0;
    } else if (strcasecmp(danger, "log-martians") == 0) {
        danger_struct->solution = VRMR_PROT_PROC_INT;
        (void)strlcpy(danger_struct->proc_entry,
                "/proc/sys/net/ipv4/conf/*/log_martians",
                sizeof(danger_struct->proc_entry));
        danger_struct->proc_set_on = 1;
        danger_struct->proc_set_off = 0;
    }
    /* default case */
    else {
        vrmr_error(-1, "Internal Error", "unknown danger: '%s'", danger);
        return (-1);
    }

    return (0);
}

/*  vrmr_get_network_for_ipv4

    This functions checks to which network a ipv4 address belongs. It does
    this by looping trough the zoneslist and checking if the ipaddress
    fits in a network it returns a pointer to the name of the network,
    or else NULL.

    CAUTION!!! -> there is one major problem with this aproach. Its can be
    so slooooowwwwww!

    A solution is providing a list of only networks...
*/
char *vrmr_get_network_for_ipv4(
        const char *ipaddress, struct vrmr_list *zonelist)
{
    struct in_addr ip;    /* the ipaddress we want to check */
    struct in_addr net;   /* the network address against we want to check */
    struct in_addr mask;  /* the netmask of the network */
    struct in_addr broad; /* the broadcast address of this network */

    unsigned long int netmaskvalue = 0;
    // unsigned long int   ipaddressvalue = 0;
    // unsigned long int   networkvalue = 0;

    unsigned long int high = 0;
    unsigned long int low = 0;
    unsigned long int current = 0;

    unsigned long int best_so_far = 0;

    struct vrmr_zone *zone_ptr = NULL, *best_so_far_ptr = NULL;

    char *result_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(ipaddress && zonelist);

    /* we don't want the local loopback */
    if (strncmp(ipaddress, "127.", 4) == 0)
        return (NULL);

    /* first check if the ipaddress itself is valid */
    if (inet_aton(ipaddress, &ip) == 0)
        return (NULL);

    // ipaddressvalue = ntohl(ip.s_addr);

    /* get our ip */
    current = ntohl(ip.s_addr);

    /*
        now loop trough the zonelist in search of networks
    */
    for (d_node = zonelist->top; d_node; d_node = d_node->next) {
        if (!(zone_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (NULL);
        }

        if (zone_ptr->type == VRMR_TYPE_NETWORK) {
            /* check if the networkadress is valid */
            if (inet_aton(zone_ptr->ipv4.network, &net) != 0) {
                // networkvalue = ntohl(net.s_addr);

                /* check if the netmask is valid */
                if (inet_aton(zone_ptr->ipv4.netmask, &mask) != 0) {
                    netmaskvalue = ntohl(mask.s_addr);

                    /* create broadcast */
                    broad = net;
                    broad.s_addr |= ~ntohl(netmaskvalue);

                    /* get the lowest possible ip in this network/netmask combi
                     */
                    low = ntohl(net.s_addr);

                    /* get the highest possible ip in this network/netmask combi
                     */
                    high = ntohl(broad.s_addr);

                    /* the network address and broadcastaddress are part of
                     * the range (a /31 and /32 have no other hosts) */
                    if ((current >= low) && (current <= high)) {
                        /* a /32 has high == low, so its size is 0: use the
                         * pointer, not the size, to tell 'nothing chosen' */
                        if (best_so_far_ptr == NULL ||
                                (high - low) < best_so_far) {
                            best_so_far = high - low;
                            best_so_far_ptr = zone_ptr;
                        }
                    }
                }
            }
        }
    }

    if (best_so_far_ptr != NULL) {
        if (!(result_ptr = (char *)strdup(best_so_far_ptr->name))) {
            vrmr_error(-1, "Error", "strdup failed: %s", strerror(errno));
            return (NULL);
        }
    }

    return (result_ptr);
}

/* Prefer sudo's SUDO_USER/SUDO_UID pair: newer sudo versions may allocate
 * their own root-owned pty (use_pty), which defeats the tty-owner heuristic
 * below. Validate the name and numeric id against the password database
 * before using them for display/audit attribution. */
static int user_real_from_sudo(struct vrmr_user *user)
{
    const char *sudo_user = getenv("SUDO_USER");
    const char *sudo_uid = getenv("SUDO_UID");
    struct passwd *pwd = NULL;
    char *end = NULL;
    unsigned long uid = 0;

    if (sudo_user == NULL || sudo_user[0] == '\0' || sudo_uid == NULL ||
            !isdigit((unsigned char)sudo_uid[0]))
        return (-1);

    errno = 0;
    uid = strtoul(sudo_uid, &end, 10);
    if (errno != 0 || end == sudo_uid || *end != '\0' ||
            (unsigned long)(uid_t)uid != uid)
        return (-1);

    pwd = getpwnam(sudo_user);
    if (pwd == NULL || pwd->pw_uid != (uid_t)uid)
        return (-1);

    user->realuser = pwd->pw_uid;
    (void)strlcpy(user->realusername, pwd->pw_name,
            sizeof(user->realusername));
    return (0);
}

/**
 *
 * @param user - pointer to user data
 * @return  0: ok
 *          -1: error
 */
int vrmr_user_get_info(struct vrmr_user *user)
{
    char *proc_self_fd_0 = "/proc/self/fd/0", term_path[256] = "";
    int n = 0;
    struct stat stat_buf;
    struct passwd *pwd = NULL;

    assert(user);

    /* clear the memory */
    memset(user, 0, sizeof(*user));

    /* get the effective user id */
    user->user = getuid();
    user->group = getgid();

    const char *test_user = getenv("VUURMUUR_TEST_USERNAME");
    if (test_user != NULL) {
        if (test_user[0] != '\0') {
            if (vrprint.warning != NULL) {
                vrmr_warning("Warning",
                        "audit username overridden by "
                        "VUURMUUR_TEST_USERNAME ('%s')",
                        test_user);
            }
            (void)strlcpy(user->username, test_user, sizeof(user->username));
            (void)strlcpy(user->realusername, test_user,
                    sizeof(user->realusername));
            user->realuser = user->user;
            return (0);
        }
        if (vrprint.warning != NULL) {
            vrmr_warning("Warning",
                    "ignoring empty VUURMUUR_TEST_USERNAME");
        }
    }

    pwd = getpwuid(user->user);
    if (pwd != NULL) {
        (void)strlcpy(user->username, pwd->pw_name, sizeof(user->username));

        if (user_real_from_sudo(user) == 0)
            return (0);

        /* see where the procfile links to */
        n = readlink(proc_self_fd_0, term_path, sizeof(term_path) - 1);
        if (n > 0) {
            /* terminate the string */
            term_path[n] = '\0';

            /* stat the damn thing */
            if (lstat(term_path, &stat_buf) != -1) {
                /* get the owner of the 'file' */
                user->realuser = stat_buf.st_uid;

                /* get the name of this user */
                pwd = getpwuid(user->realuser);
                if (pwd != NULL) {
                    (void)strlcpy(user->realusername, pwd->pw_name,
                            sizeof(user->realusername));

                    return (0);
                }
            }
        }
    }

    /* something went wrong */
    (void)strlcpy(user->username, "unknown", sizeof(user->username));
    (void)strlcpy(user->groupname, "unknown", sizeof(user->groupname));
    (void)strlcpy(user->realusername, "unknown", sizeof(user->realusername));

    return (-1);
}
