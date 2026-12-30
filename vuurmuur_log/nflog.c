/***************************************************************************
 *   Copyright (C) 2003-2019 by Victor Julien                              *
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

/** \file
 *  nflog.c implements functions to communicate with the NFLOG iptables target.
 */

#include "vuurmuur_log.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <linux/icmp.h>
#include <net/if.h>
#include <netinet/if_ether.h>
#include <libnetfilter_log/libnetfilter_log.h>
#include <sys/time.h>

#include "nflog.h"

#ifdef IPV6_ENABLED
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#endif /* IPV6_ENABLED */

/* nflog_set_mode() asks for up to NFLOG_SNAPLEN payload bytes, so the receive
 * buffer must leave room for the netlink, nfgenmsg and attribute headers. */
#define NFLOG_SNAPLEN 0xffff
#define NFLOG_RECV_BUF_SIZE (NFLOG_SNAPLEN + 4096)

static int fd = -1;
static struct nflog_handle *h = NULL;
static struct nflog_g_handle *qh = NULL;
static unsigned int bound_nfgrp = 0;

union ipv4_adress {
    uint8_t a[4];
    uint32_t saddr;
};

static char *mac2str(char *mac, char *strmac, size_t len)
{
    snprintf(strmac, len, "%02x:%02x:%02x:%02x:%02x:%02x", (uint8_t)mac[0],
            (uint8_t)mac[1], (uint8_t)mac[2], (uint8_t)mac[3], (uint8_t)mac[4],
            (uint8_t)mac[5]);
    return strmac;
}

#ifdef IPV6_ENABLED
/* Walk the IPv6 extension header chain starting at payload. Returns the
 * upper-layer protocol and stores the offset of its header in *l4off. Sets
 * *skip_l4 when a non-first fragment or a malformed/truncated header chain
 * leaves no transport header to decode. */
static uint8_t ipv6_next_header(const uint8_t *payload, size_t payload_len,
        uint8_t first_next, size_t *l4off, int *skip_l4)
{
    size_t off = 0;
    uint8_t next = first_next;

    *l4off = 0;
    *skip_l4 = 0;

    for (;;) {
        size_t hdr_len;

        switch (next) {
            case IPPROTO_HOPOPTS:
            case IPPROTO_ROUTING:
            case IPPROTO_DSTOPTS:
                if (payload_len - off < 2) {
                    *l4off = off;
                    *skip_l4 = 1;
                    return next;
                }
                hdr_len = ((size_t)payload[off + 1] + 1) * 8;
                if (hdr_len > payload_len - off) {
                    *l4off = off;
                    *skip_l4 = 1;
                    return next;
                }
                next = payload[off];
                off += hdr_len;
                break;
            case IPPROTO_FRAGMENT: {
                uint16_t frag_off;

                if (payload_len - off < 8) {
                    *l4off = off;
                    *skip_l4 = 1;
                    return next;
                }
                next = payload[off];
                frag_off = ((uint16_t)payload[off + 2] << 8) |
                           (uint16_t)payload[off + 3];
                off += 8;
                if ((frag_off & 0xfff8) != 0) {
                    *l4off = off;
                    *skip_l4 = 1;
                    return next;
                }
                break;
            }
            case IPPROTO_AH:
                if (payload_len - off < 2) {
                    *l4off = off;
                    *skip_l4 = 1;
                    return next;
                }
                hdr_len = ((size_t)payload[off + 1] + 2) * 4;
                if (hdr_len > payload_len - off) {
                    *l4off = off;
                    *skip_l4 = 1;
                    return next;
                }
                next = payload[off];
                off += hdr_len;
                break;
            default:
                *l4off = off;
                return next;
        }

        if (off >= payload_len) {
            *l4off = off;
            *skip_l4 = 1;
            return next;
        }
    }
}
#endif /* IPV6_ENABLED */

/**
 * \brief createlogrule_callback (struct nflog_g_handle *gh, struct nfgenmsg
 * *nfmsg, struct nflog_data *nfa, void *data)
 *
 * NFLOG callback to transform the data in the received package into structured
 * data required by writing the traffic log in the main program. Taken initially
 * from nfulnl.c in the ulogd2 source code.
 *
 * \pre the callback should have been registered with 'data' pointing to a
 * struct logrule * \post the struct pointed to by 'data' contains properly
 * fmt'ed fields \param[in] gh: \param[in] nfgenmsg: \param[in] nfa:
 * \param[in,out] data A pointer to the result struct
 * \return 0
 * \retval n.a.
 * \note n.a.
 */
static int createlogrule_callback(struct nflog_g_handle *gh ATTR_UNUSED,
        struct nfgenmsg *nfmsg ATTR_UNUSED, struct nflog_data *nfa, void *data)
{
    struct nfulnl_msg_packet_hdr *ph;
    char *hwhdr;
    char macstr[18]; // 17 + nul
    void *protoh;
    struct tcphdr *tcph;
    struct udphdr *udph;
    struct icmphdr *icmph;
    char *payload;
    int payload_len;
    struct timeval tv;
    struct vrmr_log_record *log_record = data;
    char s[256];
    union ipv4_adress ip;

    memset(log_record, 0, sizeof(struct vrmr_log_record));

    /* Check first if this pkt comes from a vuurmuur logrule */
    char *prefix = nflog_get_prefix(nfa);
    vrmr_log_record_parse_prefix(log_record, prefix);

    /* Copy hostname in log_rule struct, seems kind of silly to do this every
     * time */
    if (gethostname(log_record->hostname, HOST_NAME_MAX) == -1) {
        vrmr_debug(NONE, "Error getting hostname");
        return -1;
    }

    /* Alright, get the nflog packet header and determine what hw_protocol we're
     * dealing with */
    if (!(ph = nflog_get_msg_packet_hdr(nfa))) {
        vrmr_error(-1, "Error", "Can't get packet header");
        return -1;
    }

    /* Convert MAC src and dst to strings and copy into log_record */
    uint16_t hwhdrlen = nflog_get_msg_packet_hwhdrlen(nfa);
    if (hwhdrlen >= 12) {
        hwhdr = nflog_get_msg_packet_hwhdr(nfa);
        if (hwhdr != NULL) {
            mac2str(hwhdr, macstr, sizeof(macstr));
            snprintf(log_record->dst_mac, sizeof(log_record->dst_mac), "(%17s)",
                    macstr);
            mac2str(hwhdr + 6, macstr, sizeof(macstr));
            snprintf(log_record->src_mac, sizeof(log_record->src_mac), "(%17s)",
                    macstr);
        }
    }

    /* Find indev idx for pkg and translate to interface name */
    uint32_t indev = nflog_get_indev(nfa);
    if (indev) {
        if_indextoname(indev, log_record->interface_in);
        snprintf(log_record->from_int, sizeof(log_record->from_int), "in: %s ",
                log_record->interface_in);
    } else {
        *log_record->interface_in = 0;
        *log_record->from_int = 0;
    }

    /* Find outdev idx for pkg and translate to interface name */
    uint32_t outdev = nflog_get_outdev(nfa);
    if (outdev) {
        if_indextoname(outdev, log_record->interface_out);
        snprintf(log_record->to_int, sizeof(log_record->to_int), "out: %s ",
                log_record->interface_out);
    } else {
        *log_record->interface_out = 0;
        *log_record->to_int = 0;
    }

    /* Put packet's timestamp in log_rule struct */
    /* If not in pkt, generate it ourselves */
    if (nflog_get_timestamp(nfa, &tv) == -1) {
        gettimeofday(&tv, NULL);
    }
    time_t when = tv.tv_sec;
    struct tm tmbuf;
    struct tm *tm = localtime_r(&when, &tmbuf);
    if (tm == NULL) {
        /* An out-of-range timestamp from a malformed record: fall back to the
         * current time instead of passing NULL to strftime(). */
        gettimeofday(&tv, NULL);
        when = tv.tv_sec;
        tm = localtime_r(&when, &tmbuf);
        if (tm == NULL) {
            vrmr_debug(NONE, "did not find properly formatted timestamp");
            return -1;
        }
    }
    if (strftime(s, sizeof(s), "%b %d %T", tm) == 0) {
        vrmr_debug(NONE, "did not find properly formatted timestamp");
        return -1;
    }
    if (sscanf(s, "%3s %2d %2d:%2d:%2d", log_record->month, &log_record->day,
                &log_record->hour, &log_record->minute,
                &log_record->second) != 5) {
        vrmr_debug(NONE, "did not find properly formatted timestamp");
        return -1;
    }

    /* Now we still need to look into the packet itself for source/dest ports */
    if ((payload_len = nflog_get_payload(nfa, &payload)) == -1) {
        vrmr_error(-1, "Error", "Can't get payload");
        return -1;
    } else {
        uint16_t hw_protocol = ntohs(ph->hw_protocol);
        if (hw_protocol == 0x0000) {
            struct iphdr *iph = (struct iphdr *)payload;
#ifdef IPV6_ENABLED
            struct ip6_hdr *ip6h = (struct ip6_hdr *)payload;
#endif
            if (payload_len >= (int)sizeof(struct iphdr) && iph->version == 4) {
                vrmr_debug(LOW, "IPv4");
                hw_protocol = ETH_P_IP;
#ifdef IPV6_ENABLED
            } else if (payload_len >= (int)sizeof(struct ip6_hdr) &&
                       ((ip6h->ip6_vfc & 0xf0) >> 4) == 6) {
                vrmr_debug(LOW, "IPv6");
                hw_protocol = ETH_P_IPV6;
#endif
            }

            vrmr_debug(LOW, "hw_protocol 0x%04X", hw_protocol);
        }

        switch (hw_protocol) {
            /* netfilter not always sets the hw_protocol */
            case 0x0000:
                /* we tried, but failed */
                break;
            case ETH_P_IP: {
                if (payload_len < (int)sizeof(struct iphdr))
                    break;

                struct iphdr *iph = (struct iphdr *)payload;
                if (iph->ihl < 5) {
                    vrmr_debug(LOW, "IPv4 header length %u is too small",
                            iph->ihl);
                    break;
                }
                size_t l4off = (size_t)iph->ihl * 4;
                uint16_t tot_len = ntohs(iph->tot_len);
                if (l4off > (size_t)payload_len ||
                        (size_t)tot_len < l4off) {
                    vrmr_debug(LOW,
                            "IPv4 length invalid: ihl %u tot_len %u "
                            "payload %d",
                            iph->ihl, tot_len, payload_len);
                    break;
                }
                protoh = (uint8_t *)payload + l4off;
                log_record->protocol = iph->protocol;
                log_record->packet_len = tot_len - l4off;
                /* second and further fragments have no transport header */
                if ((ntohs(iph->frag_off) & IP_OFFMASK) == 0) {
                    switch (log_record->protocol) {
                        case IPPROTO_TCP:
                            if ((size_t)tot_len >=
                                            l4off + sizeof(struct tcphdr) &&
                                    (size_t)payload_len >=
                                            l4off + sizeof(struct tcphdr)) {
                                tcph = (struct tcphdr *)protoh;
                                log_record->src_port = ntohs(tcph->source);
                                log_record->dst_port = ntohs(tcph->dest);
                                log_record->syn = tcph->syn;
                                log_record->fin = tcph->fin;
                                log_record->rst = tcph->rst;
                                log_record->ack = tcph->ack;
                                log_record->psh = tcph->psh;
                                log_record->urg = tcph->urg;
                            }
                            break;
                        case IPPROTO_ICMP:
                            if ((size_t)tot_len >=
                                            l4off + sizeof(struct icmphdr) &&
                                    (size_t)payload_len >=
                                            l4off + sizeof(struct icmphdr)) {
                                icmph = (struct icmphdr *)protoh;
                                log_record->icmp_type = icmph->type;
                                log_record->icmp_code = icmph->code;
                            }
                            break;
                        case IPPROTO_UDP:
                            if ((size_t)tot_len >=
                                            l4off + sizeof(struct udphdr) &&
                                    (size_t)payload_len >=
                                            l4off + sizeof(struct udphdr)) {
                                udph = (struct udphdr *)protoh;
                                log_record->src_port = ntohs(udph->source);
                                log_record->dst_port = ntohs(udph->dest);
                            }
                            break;
                    }
                }
                ip.saddr = iph->saddr;
                snprintf(log_record->src_ip, sizeof(log_record->src_ip),
                        "%u.%u.%u.%u", ip.a[0], ip.a[1], ip.a[2], ip.a[3]);
                ip.saddr = iph->daddr;
                snprintf(log_record->dst_ip, sizeof(log_record->dst_ip),
                        "%u.%u.%u.%u", ip.a[0], ip.a[1], ip.a[2], ip.a[3]);
                log_record->ttl = iph->ttl;
                break;
            }
            case ETH_P_IPV6: {
#ifdef IPV6_ENABLED
                vrmr_debug(LOW, "hw proto said IPv6, lets try to decode.");

                if (payload_len < (int)sizeof(struct ip6_hdr))
                    break;

                struct ip6_hdr *ip6h = (struct ip6_hdr *)payload;
                uint16_t plen = ntohs(ip6h->ip6_plen);
                size_t avail;
                size_t l4off = 0;
                int skip_l4 = 0;

                payload += sizeof(struct ip6_hdr);
                payload_len -= sizeof(struct ip6_hdr);

                inet_ntop(AF_INET6, (const void *)&ip6h->ip6_src,
                        log_record->src_ip, sizeof(log_record->src_ip));
                inet_ntop(AF_INET6, (const void *)&ip6h->ip6_dst,
                        log_record->dst_ip, sizeof(log_record->dst_ip));

                log_record->ttl = ip6h->ip6_hlim;
                log_record->packet_len = 40 + plen;

                avail = (size_t)payload_len;
                if ((size_t)plen < avail)
                    avail = (size_t)plen;

                log_record->protocol = ipv6_next_header(
                        (const uint8_t *)payload, avail, ip6h->ip6_nxt,
                        &l4off, &skip_l4);

                if (!skip_l4) {
                    const void *l4hdr = (const uint8_t *)payload + l4off;
                    size_t l4len = avail - l4off;

                    switch (log_record->protocol) {
                        case IPPROTO_ICMPV6:
                            if (l4len >= sizeof(struct icmp6_hdr)) {
                                struct icmp6_hdr *icmp6h =
                                        (struct icmp6_hdr *)l4hdr;
                                log_record->icmp_type = icmp6h->icmp6_type;
                                log_record->icmp_code = icmp6h->icmp6_code;
                                vrmr_debug(NONE, "ICMPv6: type %d code %d",
                                        log_record->icmp_type,
                                        log_record->icmp_code);
                            }
                            break;
                        case IPPROTO_TCP:
                            if (l4len >= sizeof(struct tcphdr)) {
                                tcph = (struct tcphdr *)l4hdr;
                                log_record->src_port = ntohs(tcph->source);
                                log_record->dst_port = ntohs(tcph->dest);
                                log_record->syn = tcph->syn;
                                log_record->fin = tcph->fin;
                                log_record->rst = tcph->rst;
                                log_record->ack = tcph->ack;
                                log_record->psh = tcph->psh;
                                log_record->urg = tcph->urg;
                            }
                            break;
                        case IPPROTO_UDP:
                            if (l4len >= sizeof(struct udphdr)) {
                                udph = (struct udphdr *)l4hdr;
                                log_record->src_port = ntohs(udph->source);
                                log_record->dst_port = ntohs(udph->dest);
                            }
                            break;
                    }
                }

                log_record->ipv6 = 1;

                vrmr_debug(LOW, "IPV6 %s -> %s (%d)", log_record->src_ip,
                        log_record->dst_ip, log_record->protocol);
#endif /* IPV6_ENABLED */
                break;
            }
            default:
                vrmr_debug(NONE, "unknown HW Protocol: 0x%04x", hw_protocol);
                break;
        }
    }

    /* process the record */
    process_logrecord(log_record);
    return 0; /* success */
}

/**
 * \brief subscribe_nflog sets up the nflog handles and callback
 *
 * And a more detailed description of the function that doesn't fit
 * on 1 line
 *
 * \pre The preconditions of the function, which should be checked by the
 * function \post The postconditions of the function \param[in] var1 The value
 * that is used to devide \param[in,out] var2 A pointer to the result, and ...
 * \return The function returns the value of the calculation.
 * \retval -1 When var1 or var2 is 0
 * \note A note that applies to the function
 */
int subscribe_nflog(
        const struct vrmr_config *conf, struct vrmr_log_record *log_record)
{
    struct nflog_handle *new_h = NULL;
    struct nflog_g_handle *new_qh = NULL;

    /* already listening to this group: nothing to do on reload */
    if (h != NULL && bound_nfgrp == conf->nfgrp)
        return 0;

    new_h = nflog_open();
    if (!new_h) {
        vrmr_error(-1, "Internal Error", "nflog_open error");
        return (-1);
    }

    if (nflog_bind_pf(new_h, AF_INET) < 0) {
        vrmr_error(-1, "Internal Error", "nflog_bind_pf error");
        nflog_close(new_h);
        return (-1);
    }

    new_qh = nflog_bind_group(new_h, conf->nfgrp);
    if (!new_qh) {
        vrmr_error(-1, "Internal Error",
                "nflog_bind_group(%p, %d) error, other process attached? %s",
                new_h, conf->nfgrp, strerror(errno));
        (void)nflog_unbind_pf(new_h, AF_INET);
        nflog_close(new_h);
        return (-1);
    }

    if (nflog_set_mode(new_qh, NFULNL_COPY_PACKET, NFLOG_SNAPLEN) < 0) {
        vrmr_error(-1, "Internal Error", "nflog_set_mode error %s",
                strerror(errno));
        (void)nflog_unbind_group(new_qh);
        (void)nflog_unbind_pf(new_h, AF_INET);
        nflog_close(new_h);
        return (-1);
    }

    nflog_callback_register(new_qh, &createlogrule_callback, log_record);

    /* switch over only after the new group is fully set up, so a failed
       rebind leaves the old subscription serving */
    if (h != NULL) {
        if (qh != NULL)
            (void)nflog_unbind_group(qh);
        (void)nflog_unbind_pf(h, AF_INET);
        nflog_close(h);
    }

    h = new_h;
    qh = new_qh;
    fd = nflog_fd(h);
    bound_nfgrp = conf->nfgrp;

    vrmr_info("Info", "subscribed to nflog group %u", conf->nfgrp);
    return 0;
}

int readnflog(void)
{
    int rv;
    ssize_t n;
    char buf[NFLOG_RECV_BUF_SIZE];

    n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT | MSG_TRUNC);
    if (n == -1) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        } else if (errno == ENOBUFS) {
            vrmr_error(-1, "Error",
                    "ENOBUFS on recv, may need to "
                    "increase netlink_socket_buffer_size");
            return 0;
        } else if (errno == EINTR) {
            vrmr_debug(LOW, "recv interrupted by a signal");
            return 0;
        } else {
            vrmr_error(
                    -1, "Internal Error", "cannot recv: %s", strerror(errno));
            return -1;
        }
    }

    if ((size_t)n > sizeof(buf)) {
        vrmr_error(-1, "Error",
                "NFLOG record of %ld bytes does not fit in %zu-byte buffer",
                (long)n, sizeof(buf));
        return (2); /* truncated record */
    }

    errno = 0;
    rv = nflog_handle_packet(h, buf, (int)n);
    if (rv != 0) {
        if (errno != 0)
            vrmr_debug(NONE, "nflog_handle_packet() returned %d: %s", rv,
                    strerror(errno));
        else
            vrmr_debug(LOW, "nflog_handle_packet() returned %d", rv);
        return (2); /* invalid record */
    }
    return (1);
}
