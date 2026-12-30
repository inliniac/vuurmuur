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

#include <ctype.h>

static void vrmr_service_free(struct vrmr_service *service)
{
    assert(service);
    vrmr_list_cleanup(&service->PortrangeList);
    free(service);
}

static int vrmr_insert_service_list(
        struct vrmr_services *services, const struct vrmr_service *ser_ptr)
{
    struct vrmr_service *check_ser_ptr = NULL;
    int insert_here = 0;
    struct vrmr_list_node *d_node = NULL;

    assert(services && ser_ptr);

    if (services->list.len == 0) {
        insert_here = 1;
    } else {
        for (d_node = services->list.top; d_node && insert_here == 0;
                d_node = d_node->next) {
            if (!(check_ser_ptr = d_node->data)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                return (-1);
            }

            vrmr_debug(HIGH, "ser_ptr->name: %s, check_ser_ptr->name: %s",
                    ser_ptr->name, check_ser_ptr->name);

            int result = strcmp(ser_ptr->name, check_ser_ptr->name);
            if (result <= 0) {
                vrmr_debug(HIGH, "insert here.");
                insert_here = 1;
                break;
            }
        }
    }

    if (insert_here == 1 && d_node == NULL) {
        vrmr_debug(HIGH, "prepend %s", ser_ptr->name);

        /* prepend if an empty list */
        if (!(vrmr_list_prepend(&services->list, ser_ptr))) {
            vrmr_error(-1, "Internal Error", "vrmr_list_prepend() failed");
            return (-1);
        }
    } else if (insert_here == 1 && d_node != NULL) {
        vrmr_debug(HIGH, "insert %s", ser_ptr->name);

        /*
            insert before the current node
        */
        if (!(vrmr_list_insert_before(&services->list, d_node, ser_ptr))) {
            vrmr_error(
                    -1, "Internal Error", "vrmr_list_insert_before() failed");
            return (-1);
        }
    } else {
        vrmr_debug(HIGH, "append %s", ser_ptr->name);

        /*
            append if we were bigger than all others
        */
        if (!(vrmr_list_append(&services->list, ser_ptr))) {
            vrmr_error(-1, "Internal Error", "vrmr_list_append() failed");
            return (-1);
        }
    }

    return (0);
}

/*  vrmr_insert_service

    Inserts the service 'name' into the linked-list.

    Returncodes:
        -1: error
         0: succes
         1: service failed (maybe it is inactive?)

    The difference between error and failed is that with failed we mean an
   usererror, and by error an internal program error.
*/
int vrmr_insert_service(
        struct vrmr_ctx *vctx, struct vrmr_services *services, char *name)
{
    int retval = 0, result = 0;
    struct vrmr_service *ser_ptr = NULL;

    assert(services && name);

    /* claiming the memory we need */
    if (!(ser_ptr = vrmr_service_malloc())) {
        vrmr_error(-1, "Internal Error", "vrmr_service_malloc() failed: %s",
                strerror(errno));
        return (-1);
    }

    /* reading the service information */
    result = vrmr_read_service(vctx, name, ser_ptr);
    if (result == -1) {
        vrmr_error(-1, "Internal Error", "vrmr_read_service() failed");
        vrmr_service_free(ser_ptr);
        return (-1);
    }

    /* insert into the list (sorted) */
    if (vrmr_insert_service_list(services, ser_ptr) < 0) {
        vrmr_service_free(ser_ptr);
        return (-1);
    }

    /* set the status */
    ser_ptr->status = VRMR_ST_KEEP;
    return (retval);
}

/*  vrmr_search_service

    Function to search the ServicesList.

    It returns the pointer or a NULL-pointer if not found.
*/
void *vrmr_search_service(
        const struct vrmr_services *services, const char *name)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_service *service_ptr = NULL;

    assert(services && name);

    vrmr_debug(MEDIUM, "looking for service '%s'.", name);

    /* loop the list and compare */
    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        if (!(service_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (NULL);
        }

        if (strcmp(service_ptr->name, name) == 0) {
            vrmr_debug(
                    HIGH, "service %s found at address: %p", name, service_ptr);
            return (service_ptr);
        }
    }

    vrmr_debug(LOW, "service '%s' not found.", name);
    return (NULL);
}

/* Read and process every multi-value entry of one portrange question. A
 * malformed user entry is logged and skipped so that one typo cannot abort the
 * whole service/interfaces/zones load; a backend failure is still an error. */
static int service_ask_portranges(struct vrmr_ctx *vctx, const char *sername,
        struct vrmr_service *service_ptr, const char *question,
        char *portrange, size_t portrange_size)
{
    int result = 0;

    while ((result = vctx->sf->ask(vctx->serv_backend, sername, question,
                    portrange, portrange_size, VRMR_TYPE_SERVICE, 1)) == 1) {
        if (vrmr_process_portrange(question, portrange, service_ptr) < 0) {
            vrmr_warning("Warning",
                    "ignoring invalid %s entry for service '%s'", question,
                    sername);
        }
    }
    if (result == VRMR_ASK_TOO_LONG) {
        vrmr_warning("Warning",
                "ignoring %s entry for service '%s' that is too long",
                question, sername);
        return (0);
    }
    if (result < 0) {
        vrmr_error(-1, "Internal Error", "sf->ask() failed");
        return (-1);
    }

    return (0);
}

/*  vrmr_validate_helper

    Helper names are inserted into iptables rules, so only a short token
    without whitespace, quotes or shell metacharacters is accepted. An empty
    value means "no helper" and is valid.

    Returncodes:
         0: ok
        -1: invalid
*/
int vrmr_validate_helper(const char *helper)
{
    assert(helper);

    if (helper[0] == '\0')
        return (0);

    if (strlen(helper) >= sizeof(((struct vrmr_service *)0)->helper))
        return (-1);

    for (const char *p = helper; *p != '\0'; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-')
            return (-1);
    }

    return (0);
}

/*  vrmr_read_service

    This function takes the service 'sername', and reads the info from the
   service. It ask the data from 'ask_backend', and then analyses it, splits it
   and puts them into the 'struct vrmr_service_' structure.

    Returncodes:
         0: succes (malformed entries are skipped with a warning)
        -1: error
*/
int vrmr_read_service(
        struct vrmr_ctx *vctx, char *sername, struct vrmr_service *service_ptr)
{
    int result = 0;
    char portrange[512] =
            ""; /* string in which we store the line from the backend */
    char broadcast[32] = "";
    char helper[64] = "";

    assert(sername && service_ptr);

    /* set the name in the structure */
    if (strlcpy(service_ptr->name, sername, sizeof(service_ptr->name)) >=
            sizeof(service_ptr->name)) {
        vrmr_error(-1, "Internal Error", "buffer overflow");
        return (-1);
    }

    /* first the active check */
    result = vrmr_check_active(vctx, sername, VRMR_TYPE_SERVICE);
    if (result == 1) {
        /* active */
        service_ptr->active = TRUE;
    } else if (result == 0) {
        service_ptr->active = FALSE;
    } else {
        vrmr_error(-1, "Internal Error", "vrmr_check_active() failed");
        return (-1);
    }

    vrmr_list_setup(&service_ptr->PortrangeList, free);

    /* first check RANGE */
    if (service_ask_portranges(vctx, sername, service_ptr, "RANGE",
                portrange, sizeof(portrange)) < 0)
        return (-1);

    /* no ranges, fallback to old behavior */
    if (service_ptr->PortrangeList.len == 0) {
        static const char *const legacy_questions[] = {"TCP", "UDP", "ICMP",
                "GRE", "AH", "ESP", "PROTO_41"};
        size_t i = 0;

        for (i = 0; i < sizeof(legacy_questions) /
                        sizeof(legacy_questions[0]);
                i++) {
            if (service_ask_portranges(vctx, sername, service_ptr,
                        legacy_questions[i], portrange, sizeof(portrange)) < 0)
                return (-1);
        }
    }

    /* see if we need a helper */
    result = vctx->sf->ask(vctx->serv_backend, sername, "HELPER", helper,
            sizeof(helper), VRMR_TYPE_SERVICE, 0);
    if (result == VRMR_ASK_TOO_LONG) {
        vrmr_error(-1, "Error",
                "service '%s' has a HELPER value that is too long, ignoring "
                "it",
                sername);
        service_ptr->helper[0] = '\0';
    } else if (result < 0) {
        vrmr_error(-1, "Internal Error", "sf->ask() failed");
        return (-1);
    } else if (result == 1) {
        if (vrmr_validate_helper(helper) < 0 ||
                strlcpy(service_ptr->helper, helper,
                        sizeof(service_ptr->helper)) >=
                        sizeof(service_ptr->helper)) {
            vrmr_error(-1, "Error",
                    "service '%s' has an invalid HELPER value '%s', ignoring "
                    "it",
                    sername, helper);
            service_ptr->helper[0] = '\0';
        }
    } else {
        service_ptr->helper[0] = '\0';
    }

    /* check if the protocol is broadcasting */
    result = vctx->sf->ask(vctx->serv_backend, sername, "BROADCAST", broadcast,
            sizeof(broadcast), VRMR_TYPE_SERVICE, 0);
    if (result == VRMR_ASK_TOO_LONG) {
        vrmr_error(-1, "Error",
                "service '%s' has a BROADCAST value that is too long, "
                "assuming not broadcasting",
                sername);
        service_ptr->broadcast = FALSE;
    } else if (result < 0) {
        vrmr_error(-1, "Internal Error", "sf->ask() failed");
        return (-1);
    } else if (result == 0) {
        service_ptr->broadcast = FALSE;
    } else {
        if (strcasecmp(broadcast, "yes") == 0) {
            vrmr_debug(LOW, "%s is broadcasting protocol.", sername);
            service_ptr->broadcast = TRUE;
        } else {
            if (strcasecmp(broadcast, "no") != 0) {
                vrmr_error(-1, "Error",
                        "service '%s' has an invalid BROADCAST value '%s', "
                        "assuming not broadcasting",
                        sername, broadcast);
            }
            service_ptr->broadcast = FALSE;
        }
    }

    return (0);
}

/* debug function */
void vrmr_services_print_list(const struct vrmr_services *services)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_service *ser_ptr = NULL;

    fprintf(stdout, "list size: %u\n", services->list.len);

    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        ser_ptr = d_node->data;

        fprintf(stdout,
                "service: %12s, status: %2d, broadcast: %2d (%-3s), active: "
                "%2d (%-3s)\n",
                ser_ptr->name, ser_ptr->status, ser_ptr->broadcast,
                ser_ptr->broadcast ? "Yes" : "No", ser_ptr->active,
                ser_ptr->active ? "Yes" : "No");
    }

    return;
}

/* debug function */
void vrmr_portrange_print_dlist(const struct vrmr_list *dlist)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_portdata *port_ptr = NULL;

    // Display the linked list.
    fprintf(stdout, "list size: %u\n", dlist->len);

    for (d_node = dlist->top; d_node; d_node = d_node->next) {
        port_ptr = d_node->data;

        fprintf(stdout,
                "protocol: %2d, dst_low: %5d, dst_high: %5d, src_low: %5d, "
                "src_high: %5d\n",
                port_ptr->protocol, port_ptr->dst_low, port_ptr->dst_high,
                port_ptr->src_low, port_ptr->src_high);
    }

    return;
}

/*  vrmr_split_portrange

    Splits a portrange like 135:139 into two integers. A single port has
    highport 0. Each half must be a non-empty decimal number in 0..65535 and
    a range must have low <= high; trailing or non-numeric input is refused
    instead of being truncated or read as port 0.

    Returncodes:
         0: ok
        -1: error
*/
static int split_portrange_internal(char *portrange, int *lowport,
        int *highport, int require_order)
{
    char *end = NULL;
    long lp = 0, /* low port */
            hp = 0; /* high port */

    assert(portrange);

    /* first initialize the ports */
    *lowport = 0;
    *highport = 0;

    if (!isdigit((unsigned char)portrange[0]))
        return (-1);

    errno = 0;
    lp = strtol(portrange, &end, 10);
    if (errno != 0 || end == portrange || lp < 0 || lp > 65535)
        return (-1);

    if (*end == ':') {
        const char *high = end + 1;

        if (!isdigit((unsigned char)*high))
            return (-1);

        errno = 0;
        hp = strtol(high, &end, 10);
        if (errno != 0 || end == high || *end != '\0' || hp < 0 || hp > 65535)
            return (-1);

        if (require_order && lp > hp)
            return (-1);

        *highport = (int)hp;
    } else if (*end != '\0') {
        return (-1);
    }

    *lowport = (int)lp;
    return (0);
}

int vrmr_split_portrange(char *portrange, int *lowport, int *highport)
{
    return (split_portrange_internal(portrange, lowport, highport, 1));
}

/*  portrange_take

    Copies current_portrange[*pos..] into dst up to 'sep' (or to the end when
    'sep' is 0), stepping over the separator. Returns -1 when what is left does
    not fit in dst: truncating a port range would quietly widen a rule.
*/
static int portrange_take(
        char *dst, size_t dstlen, const char *src, size_t *pos, char sep)
{
    size_t i = 0;

    assert(dst && src && pos);

    while (src[*pos] != '\0' && (sep == '\0' || src[*pos] != sep) &&
            i < dstlen - 1)
        dst[i++] = src[(*pos)++];
    dst[i] = '\0';

    if (sep != '\0' && src[*pos] == sep) {
        (*pos)++;
        return (0);
    } else if (src[*pos] != '\0')
        return (-1);

    return (0);
}

/*  vrmr_protocol_has_ports

    Returns 1 for the protocols Vuurmuur can emit an iptables port match for.
    The port-bearing protocols beyond TCP/UDP are the ones iptables has match
    modules for: DCCP (33), SCTP (132) and UDP-Lite (136).
*/
int vrmr_protocol_has_ports(int protocol)
{
    return protocol == 6 || protocol == 17 || protocol == 33 ||
           protocol == 132 || protocol == 136;
}

/*  vrmr_protocol_supports_redirect

    REDIRECT --to-ports accepts tcp, udp, dccp and sctp according to
    iptables-extensions(8). UDP-Lite is port-bearing but not redirectable.
*/
int vrmr_protocol_supports_redirect(int protocol)
{
    return protocol == 6 || protocol == 17 || protocol == 33 ||
           protocol == 132;
}

/*  vrmr_process_portrange

    Splits up a portranges string and inserts the portranges into the portranges
   list of the service.

    Example portrange: 135:139*1024:65535,445*1024:65535

    You need to supply the protocol as well, so we know what ports we are
   talking about.

    Returncodes:
         0: ok
        -1: error
*/
int vrmr_process_portrange(
        const char *proto, const char *portrange, struct vrmr_service *ser_ptr)
{
    size_t range = 0;

    char current_portrange[32] =
            "", /* 3+1+5+1+5+1+5+1+5+1 eg. 6,12345:56789*12345:56789 */
            src_portrange[16] = "", dst_portrange[16] = "";

    struct vrmr_portdata *portrange_ptr = NULL;

    size_t cur_pos = 0,   /* current position in the protocol string */
            port_pos = 0; /* position in portrange string */

    assert(portrange && proto && ser_ptr);

    /* loop trough the portrange */
    while (strlen(portrange) >= port_pos) {
        if (cur_pos >= sizeof(current_portrange) - 1) {
            vrmr_error(-1, "Error",
                    "a portrange entry is longer than %zu characters",
                    sizeof(current_portrange) - 1);
            return (-1);
        }

        current_portrange[cur_pos] = portrange[port_pos];
        cur_pos++;

        /* next portrange */
        if ((portrange[port_pos] == ',') || (portrange[port_pos] == '\0')) {
            /* terminate current_portrange */
            current_portrange[cur_pos - 1] = '\0';

            /* a stray comma used to add a 0/0 entry, which matches every port
             */
            if (current_portrange[0] == '\0') {
                vrmr_error(-1, "Error", "empty entry in portrange '%s'",
                        portrange);
                return (-1);
            }

            /* alloc memory */
            if (!(portrange_ptr = malloc(sizeof(struct vrmr_portdata)))) {
                vrmr_error(-1, "Internal Error", "malloc() failed: %s",
                        strerror(errno));
                return (-1);
            }
            /* init */
            memset(portrange_ptr, 0, sizeof(struct vrmr_portdata));

            range = 0;
            /* parse new RANGE format first */
            if (strncasecmp(proto, "RANGE", 5) == 0) {
                char protostr[8] = "";
                range = 0;
                size_t i = 0;
                while (range < strlen(current_portrange) &&
                        i < sizeof(protostr) - 1 &&
                        current_portrange[range] != ';') {
                    protostr[i] = current_portrange[range];
                    i++;
                    range++;
                }
                protostr[i] = '\0';

                if (current_portrange[range] != ';') {
                    vrmr_error(-1, "Error",
                            "no protocol in RANGE portrange '%s'",
                            current_portrange);
                    free(portrange_ptr);
                    return (-1);
                }

                range++;

                char *end = NULL;
                long l = 0;

                errno = 0;
                l = strtol(protostr, &end, 10);
                if (errno != 0 || end == protostr ||
                        (end != NULL && *end != '\0') || l < 1 || l > 255) {
                    vrmr_error(-1, "Error", "invalid protocol '%s'", protostr);
                    free(portrange_ptr);
                    return (-1);
                }

                portrange_ptr->protocol = (int)l;

            } else if (strncasecmp(proto, "TCP", 3) == 0) {
                portrange_ptr->protocol = 6;
            } else if (strncasecmp(proto, "UDP", 3) == 0) {
                portrange_ptr->protocol = 17;
            } else if (strncasecmp(proto, "GRE", 3) == 0) {
                portrange_ptr->protocol = 47;
            } else if (strncasecmp(proto, "AH", 2) == 0) {
                portrange_ptr->protocol = 51;
            } else if (strncasecmp(proto, "ESP", 3) == 0) {
                portrange_ptr->protocol = 50;
            } else if (strncasecmp(proto, "ICMP", 4) == 0) {
                portrange_ptr->protocol = 1;
            } else if (strncasecmp(proto, "PROTO_41", 8) == 0) {
                portrange_ptr->protocol = 41;
            }
            /*
                this should never happen
            */
            else {
                vrmr_error(
                        -1, "Internal Error", "unknown protocol '%s'", proto);
                free(portrange_ptr);
                return (-1);
            }

            /*
                split current_portrange to dst_portrange and src_portrange, and
               split both of them
            */
            if (portrange_take(dst_portrange, sizeof(dst_portrange),
                        current_portrange, &range, '*') < 0) {
                vrmr_error(-1, "Error",
                        "the destination part of portrange '%s' is too long",
                        current_portrange);
                free(portrange_ptr);
                return (-1);
            }

            if (dst_portrange[0] == '\0') {
                vrmr_error(-1, "Error", "no destination port in portrange '%s'",
                        current_portrange);
                free(portrange_ptr);
                return (-1);
            }

            /* ICMP/ICMPv6 carry type:code, not a port range: type may be
             * larger than code (e.g. echo request 8:0) */
            int require_order = !(portrange_ptr->protocol == 1 ||
                    portrange_ptr->protocol == 58);

            if (split_portrange_internal(dst_portrange,
                        &portrange_ptr->dst_low, &portrange_ptr->dst_high,
                        require_order) < 0) {
                free(portrange_ptr);
                return (-1);
            }

            /* ICMP/ICMPv6: an omitted code means every code, not code 0.
             * Keep -1 (the no-code sentinel) distinct from an explicit 0. */
            if ((portrange_ptr->protocol == 1 ||
                        portrange_ptr->protocol == 58) &&
                    strchr(dst_portrange, ':') == NULL)
                portrange_ptr->dst_high = -1;

            if (portrange_take(src_portrange, sizeof(src_portrange),
                        current_portrange, &range, '\0') < 0) {
                vrmr_error(-1, "Error",
                        "the source part of portrange '%s' is too long",
                        current_portrange);
                free(portrange_ptr);
                return (-1);
            }

            /* an omitted source half means any source port */
            if (src_portrange[0] != '\0' &&
                    split_portrange_internal(src_portrange,
                            &portrange_ptr->src_low,
                            &portrange_ptr->src_high, require_order) < 0) {
                free(portrange_ptr);
                return (-1);
            }

            /* Only TCP/UDP/DCCP/SCTP/UDP-Lite carry ports and only ICMP/
             * ICMPv6 carry type/code. A port written for any other protocol
             * would be dropped at emission time and widen the rule, so refuse
             * it here; the portless form (0*0) stays valid. */
            if (!vrmr_protocol_has_ports(portrange_ptr->protocol) &&
                    portrange_ptr->protocol != 1 &&
                    portrange_ptr->protocol != 58 &&
                    (portrange_ptr->dst_low != 0 ||
                            portrange_ptr->dst_high != 0 ||
                            portrange_ptr->src_low != 0 ||
                            portrange_ptr->src_high != 0)) {
                vrmr_error(-1, "Error",
                        "protocol %d does not carry ports in portrange '%s'",
                        portrange_ptr->protocol, current_portrange);
                free(portrange_ptr);
                return (-1);
            }

            /*
                if all went well, insert the portrange into the list, and update
               the counter now insert the entry into the list
            */
            if (vrmr_list_append(&ser_ptr->PortrangeList, portrange_ptr) ==
                    NULL) {
                vrmr_error(-1, "Internal Error", "vrmr_list_append() failed");
                return (-1);
            }

            vrmr_debug(HIGH, "proto: %s, dl: %d, dh: %d, sl: %d, sh: %d", proto,
                    portrange_ptr->dst_low, portrange_ptr->dst_high,
                    portrange_ptr->src_low, portrange_ptr->src_high);

            /* reset cur_pos */
            cur_pos = 0;
        }

        port_pos++;
    }

    return (0);
}

/*  vrmr_destroy_serviceslist

*/
void vrmr_destroy_serviceslist(struct vrmr_services *services)
{
    struct vrmr_list_node *d_node = NULL;
    struct vrmr_service *ser_ptr = NULL;

    assert(services);

    /* first destroy all PortrangeLists */
    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        if (!(ser_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return;
        }

        vrmr_list_cleanup(&ser_ptr->PortrangeList);
    }

    /* then the list itself */
    vrmr_list_cleanup(&services->list);
}

/*  vrmr_new_service

    Creates a new service.

    Returncodes:
         0: ok
        -1: error
*/
int vrmr_new_service(struct vrmr_ctx *vctx, struct vrmr_services *services,
        const char *name, int sertype)
{
    struct vrmr_service *ser_ptr = NULL;

    assert(name && services);

    if ((vrmr_search_service(services, name) != NULL)) {
        vrmr_error(-1, "Internal Error", "service %s already exists", name);
        return (-1);
    }

    if (!(ser_ptr = vrmr_service_malloc()))
        return (-1);

    /* set the bare minimum */
    strlcpy(ser_ptr->name, name, sizeof(ser_ptr->name));
    vrmr_list_setup(&ser_ptr->PortrangeList, free);

    /* insert into the list */
    if (vrmr_insert_service_list(services, ser_ptr) < 0) {
        vrmr_error(-1, "Internal Error", "vrmr_insert_service_list() failed");
        vrmr_service_free(ser_ptr);
        return (-1);
    }

    vrmr_debug(MEDIUM, "calling sf->add for '%s'.", name);

    /* add to the backend */
    int backend_added = 0;
    int result = vctx->sf->add(vctx->serv_backend, name, sertype);
    if (result == 0) {
        backend_added = 1;
        /* set active and broadcast */
        result |= vctx->sf->tell(vctx->serv_backend, ser_ptr->name, "ACTIVE",
                ser_ptr->active ? "Yes" : "No", 1, VRMR_TYPE_SERVICE);
        result |= vctx->sf->tell(vctx->serv_backend, ser_ptr->name, "BROADCAST",
                ser_ptr->broadcast ? "Yes" : "No", 1, VRMR_TYPE_SERVICE);
    }

    if (result != 0) {
        vrmr_error(-1, "Internal Error", "sf->add()/tell() failed");
        if (backend_added)
            (void)vctx->sf->del(vctx->serv_backend, name, sertype, 1);
        for (struct vrmr_list_node *n = services->list.top; n;
                n = n->next) {
            if (n->data == ser_ptr) {
                (void)vrmr_list_remove_node(&services->list, n);
                break;
            }
        }
        vrmr_service_free(ser_ptr);
        return (-1);
    }

    return (0);
}

/*  vrmr_delete_service

    Deletes a service from the backend and from memory.

    Returncodes:
         0: ok
        -1: error

    TODO: memory is not freed?
*/
int vrmr_delete_service(struct vrmr_ctx *vctx, struct vrmr_services *services,
        const char *name, int sertype)
{
    struct vrmr_service *ser_list_ptr = NULL;
    struct vrmr_list_node *d_node = NULL;

    assert(name && services);

    /* this is a bit overkill right now, but when we start using hash-searching,
     * it wont be */
    if ((vrmr_search_service(services, name) == NULL)) {
        vrmr_error(-1, "Internal Error", "service %s not found", name);
        return (-1);
    }

    /* delete from backend */
    if (vctx->sf->del(vctx->serv_backend, name, sertype, 1) < 0)
        return (-1);

    /* now look for the service in the list */
    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        if (!(ser_list_ptr = d_node->data)) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        if (strcmp(name, ser_list_ptr->name) == 0) {
            vrmr_list_cleanup(&ser_list_ptr->PortrangeList);
            if (vrmr_list_remove_node(&services->list, d_node) < 0) {
                vrmr_error(
                        -1, "Internal Error", "vrmr_list_remove_node() failed");
                return (-1);
            }

            /* we're done */
            return (0);
        }
    }

    /* we should never get here */
    abort();
}

int vrmr_validate_servicename(const char *name, regex_t *reg_ex)
{
    assert(name && reg_ex);

    vrmr_debug(MEDIUM, "checking: %s", name);

    /* exec the regex */
    if (regexec(reg_ex, name, 0, NULL, 0) != 0) {
        vrmr_debug(MEDIUM, "%s is invalid", name);
        return (-1);
    }

    /* ignore make files in the services dir */
    if (strncasecmp(name, "Makefile", 8) == 0) {
        vrmr_debug(MEDIUM, "%s is invalid", name);
        return (-1);
    }

    vrmr_debug(MEDIUM, "%s is valid", name);
    return (0);
}

int vrmr_services_save_portranges(
        struct vrmr_ctx *vctx, struct vrmr_service *ser_ptr)
{
    struct vrmr_portdata *port_ptr = NULL;
    char prot_format[32] = "", frmt_src[16] = "", frmt_dst[16] = "";
    struct vrmr_list_node *d_node = NULL;
    char overwrite = 1;
    static const char *const legacy_keys[] = {"TCP", "UDP", "ICMP", "GRE",
            "AH", "ESP", "PROTO_41"};
    size_t k = 0;

    assert(ser_ptr);

    /* empty list, so clear all. The legacy per-protocol keys have to be
     * cleared too: leave TCP="22" next to RANGE="" and vrmr_read_service()
     * falls back to the legacy keys and resurrects the deleted ports. */
    if (ser_ptr->PortrangeList.len == 0) {
        if (vctx->sf->tell(vctx->serv_backend, ser_ptr->name, "RANGE", "", 1,
                    VRMR_TYPE_SERVICE) < 0) {
            vrmr_error(-1, "Internal Error", "sf->tell() failed");
            return (-1);
        }
        for (k = 0; k < sizeof(legacy_keys) / sizeof(legacy_keys[0]); k++) {
            if (vctx->sf->tell(vctx->serv_backend, ser_ptr->name,
                        legacy_keys[k], "", 1, VRMR_TYPE_SERVICE) < 0) {
                vrmr_error(-1, "Internal Error", "sf->tell() failed");
                return (-1);
            }
        }
    } else {
        /* one representation per service: clear the legacy keys before
         * writing the RANGE lines, otherwise they stay in the file and a
         * later read would ignore or resurrect them */
        for (k = 0; k < sizeof(legacy_keys) / sizeof(legacy_keys[0]); k++) {
            if (vctx->sf->tell(vctx->serv_backend, ser_ptr->name,
                        legacy_keys[k], "", 1, VRMR_TYPE_SERVICE) < 0) {
                vrmr_error(-1, "Internal Error", "sf->tell() failed");
                return (-1);
            }
        }

        /* safe the ports */
        for (d_node = ser_ptr->PortrangeList.top; d_node;
                d_node = d_node->next) {
            if (!(port_ptr = d_node->data)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                return (-1);
            }

            snprintf(prot_format, sizeof(prot_format), "%d;",
                    port_ptr->protocol);

            /* tcp, udp and the other port-bearing protocols */
            if (vrmr_protocol_has_ports(port_ptr->protocol)) {
                /* assemble the string */
                if (port_ptr->dst_high == 0)
                    snprintf(frmt_dst, sizeof(frmt_dst), "%d",
                            port_ptr->dst_low);
                else
                    snprintf(frmt_dst, sizeof(frmt_dst), "%d:%d",
                            port_ptr->dst_low, port_ptr->dst_high);

                if (port_ptr->src_high == 0)
                    snprintf(frmt_src, sizeof(frmt_src), "%d",
                            port_ptr->src_low);
                else
                    snprintf(frmt_src, sizeof(frmt_src), "%d:%d",
                            port_ptr->src_low, port_ptr->src_high);

                if (strlcat(prot_format, frmt_dst, sizeof(prot_format)) >=
                        sizeof(prot_format)) {
                    vrmr_error(-1, "Internal Error", "string overflow");
                    return (-1);
                }
                if (strlcat(prot_format, "*", sizeof(prot_format)) >=
                        sizeof(prot_format)) {
                    vrmr_error(-1, "Internal Error", "string overflow");
                    return (-1);
                }
                if (strlcat(prot_format, frmt_src, sizeof(prot_format)) >=
                        sizeof(prot_format)) {
                    vrmr_error(-1, "Internal Error", "string overflow");
                    return (-1);
                }

                /* write to the backend */
                if (vctx->sf->tell(vctx->serv_backend, ser_ptr->name, "RANGE",
                            prot_format, overwrite, VRMR_TYPE_SERVICE) < 0) {
                    vrmr_error(-1, "Internal Error", "sf->tell() failed");
                    return (-1);
                }
            }
            /* icmp and icmpv6 */
            else if (port_ptr->protocol == 1 || port_ptr->protocol == 58) {
                /* assemble the string */
                if (port_ptr->dst_high == -1)
                    snprintf(frmt_dst, sizeof(frmt_dst), "%d",
                            port_ptr->dst_low);
                else
                    snprintf(frmt_dst, sizeof(frmt_dst), "%d:%d",
                            port_ptr->dst_low, port_ptr->dst_high);

                if (port_ptr->src_high == -1)
                    snprintf(frmt_src, sizeof(frmt_src), "%d",
                            port_ptr->src_low);
                else
                    snprintf(frmt_src, sizeof(frmt_src), "%d:%d",
                            port_ptr->src_low, port_ptr->src_high);

                if (strlcat(prot_format, frmt_dst, sizeof(prot_format)) >=
                        sizeof(prot_format)) {
                    vrmr_error(-1, "Internal Error", "string overflow");
                    return (-1);
                }
                if (strlcat(prot_format, "*", sizeof(prot_format)) >=
                        sizeof(prot_format)) {
                    vrmr_error(-1, "Internal Error", "string overflow");
                    return (-1);
                }
                if (strlcat(prot_format, frmt_src, sizeof(prot_format)) >=
                        sizeof(prot_format)) {
                    vrmr_error(-1, "Internal Error", "string overflow");
                    return (-1);
                }

                /* write to the backend */
                if (vctx->sf->tell(vctx->serv_backend, ser_ptr->name, "RANGE",
                            prot_format, overwrite, VRMR_TYPE_SERVICE) < 0) {
                    vrmr_error(-1, "Internal Error", "sf->tell() failed");
                    return (-1);
                }
            } else {
                /* assemble the string */
                if (strlcat(prot_format, "0*0", sizeof(prot_format)) >=
                        sizeof(prot_format)) {
                    vrmr_error(-1, "Internal Error", "string overflow");
                    return (-1);
                }

                /* write to the backend */
                if (vctx->sf->tell(vctx->serv_backend, ser_ptr->name, "RANGE",
                            prot_format, overwrite, VRMR_TYPE_SERVICE) < 0) {
                    vrmr_error(-1, "Internal Error", "sf->tell() failed");
                    return (-1);
                }
            }

            overwrite = 0;
        }
    }

    return (0);
}

/*
    returns 0 if invalid
        1 if valid
*/
int vrmr_valid_tcpudp_port(int port)
{
    if (port < 0 || port > 65535)
        return (0);

    return (1);
}

/*  vrmr_init_services

    Loads all services in memory.

    Returncodes:
         0: succes
        -1: error
*/
int vrmr_init_services(struct vrmr_ctx *vctx, struct vrmr_services *services,
        struct vrmr_regex *reg)
{
    char name[VRMR_MAX_SERVICE] = "";
    int zonetype = 0;

    assert(services && reg);

    /* init */
    memset(services, 0, sizeof(*services));

    /* setup the list */
    vrmr_list_setup(&services->list, free);

    /*
        now loop trough the list and insert
    */
    while (vctx->sf->list(vctx->serv_backend, name, &zonetype,
                   VRMR_BT_SERVICES) != NULL) {
        vrmr_debug(MEDIUM, "loading service '%s' ...", name);

        /* but first validate the name */
        if (vrmr_validate_servicename(name, reg->servicename) == 0) {
            /* now call vrmr_insert_service, which will gather the info and
             * insert it into the list */
            int result = vrmr_insert_service(vctx, services, name);
            if (result == 0) {
                vrmr_debug(LOW, "loading service succes: '%s'.", name);
            } else if (result == 1) {
                /* we failed, but non-fatal (e.g. inactive) */
                vrmr_debug(LOW,
                        "loading service failed with a non fatal failure: "
                        "'%s'.",
                        name);
            } else {
                /* failed with fatal error */
                vrmr_error(
                        -1, "Internal Error", "vrmr_insert_service() failed");
                return (-1);
            }
        }
    }
    return (0);
}

/*
    returncodes:
         1: ok
         0: warning (set inactive)
        -1: error
*/
int vrmr_services_check(struct vrmr_service *ser_ptr)
{
    assert(ser_ptr);

    if (ser_ptr->PortrangeList.len == 0) {
        vrmr_warning("Warning",
                "no portranges/protocols defined in service '%s'.",
                ser_ptr->name);
        return (0);
    }
    return (1);
}

/*  load_services

    calls vrmr_init_services and does some checking

    returncodes:
         0: ok
        -1: error
*/
int vrmr_services_load(struct vrmr_ctx *vctx, struct vrmr_services *services,
        struct vrmr_regex *reg)
{
    struct vrmr_list_node *d_node = NULL;

    vrmr_info("Info", "Loading services...");

    int result = vrmr_init_services(vctx, services, reg);
    if (result == -1) {
        vrmr_error(-1, "Error", "Loading services failed.");
        return (-1);
    }

    for (d_node = services->list.top; d_node; d_node = d_node->next) {
        struct vrmr_service *ser_ptr = d_node->data;
        if (ser_ptr == NULL) {
            vrmr_error(-1, "Internal Error", "NULL pointer");
            return (-1);
        }

        result = vrmr_services_check(ser_ptr);
        if (result == -1)
            return (-1);
        else if (result == 0) {
            vrmr_info("Info",
                    "Service '%s' has been deactivated because of errors while "
                    "checking it.",
                    ser_ptr->name);
            ser_ptr->active = FALSE;
        }
    }

    vrmr_info("Info", "Loading services succesfull.");
    return (0);
}
