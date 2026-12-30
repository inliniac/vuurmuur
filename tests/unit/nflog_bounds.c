/*
 * vuurmuur - linux firewall management tool
 *
 * The NFLOG decoder in vuurmuur_log/nflog.c receives whatever the kernel (or
 * a malformed peer) put into an NFLOG record. These cases drive the real
 * createlogrule_callback() with crafted IPv4, IPv6 and hardware headers and
 * pin the lengths it may rely on: it must not read past the payload or
 * hardware-header bounds, must not decode fragment payload as a transport
 * header, and must still decode valid packets normally.
 *
 * (c) Victor Julien <victor@vuurmuur.org>
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/if.h>
#include <linux/icmp.h>
#include <sys/time.h>
#include <libnetfilter_log/libnetfilter_log.h>

#include "vuurmuur.h"

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

#include "../../vuurmuur_log/vuurmuur_log.h"
#include "../../vuurmuur_log/nflog.h"

/* the real nflog.c code under test, with the nflog API stubbed below */
#include "../../vuurmuur_log/nflog.c"

/* fake nflog_data for the harness */
struct nflog_data {
    char *prefix;
    struct nfulnl_msg_packet_hdr ph;
    uint16_t hwhdrlen;
    char *hwhdr;
    uint32_t indev, outdev;
    int has_ts;
    struct timeval tv;
    char *payload;
    int payload_len;
};

/* stubs for the nflog API the unit does not exercise */
struct nflog_handle *nflog_open(void)
{
    return NULL;
}

int nflog_bind_pf(struct nflog_handle *handle, uint16_t pf)
{
    (void)handle;
    (void)pf;
    return -1;
}

struct nflog_g_handle *nflog_bind_group(struct nflog_handle *handle,
        uint16_t num)
{
    (void)handle;
    (void)num;
    return NULL;
}

int nflog_set_mode(
        struct nflog_g_handle *gh, uint8_t mode, unsigned int len)
{
    (void)gh;
    (void)mode;
    (void)len;
    return -1;
}

int nflog_callback_register(
        struct nflog_g_handle *gh, nflog_callback *cb, void *data)
{
    (void)gh;
    (void)cb;
    (void)data;
    return -1;
}

int nflog_fd(struct nflog_handle *handle)
{
    (void)handle;
    return -1;
}

int nflog_unbind_group(struct nflog_g_handle *gh)
{
    (void)gh;
    return 0;
}

int nflog_unbind_pf(struct nflog_handle *handle, uint16_t pf)
{
    (void)handle;
    (void)pf;
    return 0;
}

int nflog_close(struct nflog_handle *handle)
{
    (void)handle;
    return 0;
}

int nflog_handle_packet(struct nflog_handle *handle, char *buf, int len)
{
    (void)handle;
    (void)buf;
    (void)len;
    return -1;
}

char *nflog_get_prefix(struct nflog_data *nfad)
{
    return nfad->prefix;
}

struct nfulnl_msg_packet_hdr *nflog_get_msg_packet_hdr(struct nflog_data *nfad)
{
    return &nfad->ph;
}

uint16_t nflog_get_msg_packet_hwhdrlen(struct nflog_data *nfad)
{
    return nfad->hwhdrlen;
}

char *nflog_get_msg_packet_hwhdr(struct nflog_data *nfad)
{
    return nfad->hwhdr;
}

int nflog_get_timestamp(struct nflog_data *nfad, struct timeval *tv)
{
    if (!nfad->has_ts)
        return -1;

    *tv = nfad->tv;
    return 0;
}

uint32_t nflog_get_indev(struct nflog_data *nfad)
{
    return nfad->indev;
}

uint32_t nflog_get_outdev(struct nflog_data *nfad)
{
    return nfad->outdev;
}

int nflog_get_payload(struct nflog_data *nfad, char **data)
{
    *data = nfad->payload;
    return nfad->payload_len;
}

/* process_logrecord lives in vuurmuur_log.c; capture what the decoder built */
static struct vrmr_log_record captured;
static int process_calls;

int process_logrecord(struct vrmr_log_record *log_record)
{
    captured = *log_record;
    process_calls++;
    return 0;
}

static void nd_init(struct nflog_data *nd)
{
    memset(nd, 0, sizeof(*nd));
    nd->prefix = "vrmr: DROP probe ";
    nd->ph.hw_protocol = 0; /* let the decoder sniff the IP version */
    nd->has_ts = 1;
    nd->tv.tv_sec = 1700000000;
    nd->tv.tv_usec = 0;
}

static int run_callback(struct nflog_data *nd)
{
    memset(&captured, 0, sizeof(captured));
    process_calls = 0;
    return createlogrule_callback(NULL, NULL, nd, &captured);
}

static void fill_ipv4(unsigned char *pkt, size_t len, size_t ihl,
        size_t tot_len, uint8_t protocol)
{
    struct iphdr *iph;

    memset(pkt, 0, len);
    iph = (struct iphdr *)pkt;
    iph->version = 4;
    iph->ihl = (unsigned int)ihl;
    iph->ttl = 64;
    iph->protocol = protocol;
    iph->tot_len = htons((uint16_t)tot_len);
    iph->saddr = inet_addr("192.0.2.1");
    iph->daddr = inet_addr("198.51.100.2");
}

static void fill_tcp(unsigned char *l4, uint16_t source, uint16_t dest,
        int syn)
{
    struct tcphdr *tcph = (struct tcphdr *)l4;

    memset(l4, 0, sizeof(*tcph));
    tcph->source = htons(source);
    tcph->dest = htons(dest);
    tcph->syn = syn ? 1 : 0;
}

static void fill_udp(unsigned char *l4, uint16_t source, uint16_t dest,
        uint16_t len)
{
    struct udphdr *udph = (struct udphdr *)l4;

    memset(l4, 0, sizeof(*udph));
    udph->source = htons(source);
    udph->dest = htons(dest);
    udph->len = htons(len);
}

#ifdef IPV6_ENABLED
static void fill_ipv6(unsigned char *pkt, size_t len, uint16_t plen,
        uint8_t next_header)
{
    struct ip6_hdr *ip6h;

    memset(pkt, 0, len);
    ip6h = (struct ip6_hdr *)pkt;
    ip6h->ip6_vfc = 0x60;
    ip6h->ip6_plen = htons(plen);
    ip6h->ip6_nxt = next_header;
    ip6h->ip6_hlim = 64;
}

/* Hop-by-Hop, Routing and Destination Options share the 8-octet-unit length */
static void fill_ipv6_ext(unsigned char *hdr, uint8_t next, uint8_t len)
{
    memset(hdr, 0, ((size_t)len + 1) * 8);
    hdr[0] = next;
    hdr[1] = len;
}

static void fill_ipv6_fragment(
        unsigned char *hdr, uint8_t next, uint16_t frag_off)
{
    memset(hdr, 0, 8);
    hdr[0] = next;
    hdr[2] = (uint8_t)(frag_off >> 8);
    hdr[3] = (uint8_t)(frag_off & 0xff);
}
#endif

/* non-first IPv4 fragments carry payload, not a transport header */
static void test_ipv4_fragments(void)
{
    unsigned char pkt[20 + sizeof(struct tcphdr)];
    struct iphdr *iph;
    struct nflog_data nd;

    /* second fragment (offset 185 * 8): payload starts with bytes that look
     * like ports 80 -> 443 and TCP flags SYN+ACK */
    fill_ipv4(pkt, sizeof(pkt), 5, sizeof(pkt), IPPROTO_TCP);
    iph = (struct iphdr *)pkt;
    iph->frag_off = htons(185);
    pkt[20] = 0x00;
    pkt[21] = 0x50;
    pkt[22] = 0x01;
    pkt[23] = 0xbb;
    pkt[33] = 0x12;

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = (int)sizeof(pkt);
    run_callback(&nd);

    tap_int_eq("IPv4 non-first TCP fragment: protocol", captured.protocol,
            IPPROTO_TCP);
    tap_int_eq("IPv4 non-first TCP fragment: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv4 non-first TCP fragment: dest port stays zero",
            captured.dst_port, 0);
    tap_ok(captured.syn == 0 && captured.ack == 0 && captured.psh == 0 &&
                    captured.rst == 0 && captured.urg == 0 &&
                    captured.fin == 0,
            "IPv4 non-first TCP fragment: TCP flags stay clear");
    tap_int_eq("IPv4 non-first TCP fragment: packet length",
            captured.packet_len, 20);
    tap_int_eq("IPv4 non-first TCP fragment: ttl", captured.ttl, 64);
    tap_str_eq("IPv4 non-first TCP fragment: source address",
            captured.src_ip, "192.0.2.1");
    tap_str_eq("IPv4 non-first TCP fragment: dest address", captured.dst_ip,
            "198.51.100.2");

    /* non-first UDP fragment: payload looks like ports 53 -> 5353 */
    fill_ipv4(pkt, sizeof(pkt), 5, 20 + sizeof(struct udphdr), IPPROTO_UDP);
    iph = (struct iphdr *)pkt;
    iph->frag_off = htons(2);
    pkt[20] = 0x00;
    pkt[21] = 0x35;
    pkt[22] = 0x14;
    pkt[23] = 0xe9;

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 20 + (int)sizeof(struct udphdr);
    run_callback(&nd);

    tap_int_eq("IPv4 non-first UDP fragment: protocol", captured.protocol,
            IPPROTO_UDP);
    tap_int_eq("IPv4 non-first UDP fragment: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv4 non-first UDP fragment: dest port stays zero",
            captured.dst_port, 0);

    /* non-first ICMP fragment: payload looks like echo request */
    fill_ipv4(pkt, 20 + sizeof(struct icmphdr), 5,
            20 + sizeof(struct icmphdr), IPPROTO_ICMP);
    iph = (struct iphdr *)pkt;
    iph->frag_off = htons(1);
    pkt[20] = 8;
    pkt[21] = 0;

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 20 + (int)sizeof(struct icmphdr);
    run_callback(&nd);

    tap_int_eq("IPv4 non-first ICMP fragment: protocol", captured.protocol,
            IPPROTO_ICMP);
    tap_int_eq("IPv4 non-first ICMP fragment: type stays zero",
            captured.icmp_type, 0);
    tap_int_eq("IPv4 non-first ICMP fragment: code stays zero",
            captured.icmp_code, 0);

    /* first fragment (MF set, offset zero) still carries the L4 header */
    fill_ipv4(pkt, sizeof(pkt), 5, sizeof(pkt), IPPROTO_TCP);
    iph = (struct iphdr *)pkt;
    iph->frag_off = htons(IP_MF);
    fill_tcp(pkt + 20, 1234, 5678, 1);

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = (int)sizeof(pkt);
    run_callback(&nd);

    tap_int_eq("IPv4 first TCP fragment: source port", captured.src_port, 1234);
    tap_int_eq("IPv4 first TCP fragment: dest port", captured.dst_port, 5678);
    tap_int_eq("IPv4 first TCP fragment: SYN flag", captured.syn, 1);
}

/* an IPv4 TCP packet with tot_len=20 has no room for a TCP header */
static void test_ipv4_no_l4_header(void)
{
    unsigned char *heap;
    struct nflog_data nd;
    int rc;

    heap = malloc(sizeof(struct iphdr));
    if (heap == NULL) {
        tap_ok(0, "IPv4 no-L4 case could not allocate a 20-byte payload");
        return;
    }
    fill_ipv4(heap, sizeof(struct iphdr), 5, 20, IPPROTO_TCP);

    nd_init(&nd);
    nd.payload = (char *)heap;
    nd.payload_len = (int)sizeof(struct iphdr);
    rc = run_callback(&nd);

    tap_int_eq("IPv4 TCP tot_len=20: callback returns success", rc, 0);
    tap_int_eq("IPv4 TCP tot_len=20: record is passed on once", process_calls,
            1);
    tap_int_eq("IPv4 TCP tot_len=20: protocol decoded, no L4", captured.protocol,
            IPPROTO_TCP);
    tap_int_eq("IPv4 TCP tot_len=20: source port stays zero", captured.src_port,
            0);
    tap_int_eq("IPv4 TCP tot_len=20: destination port stays zero",
            captured.dst_port, 0);
    tap_ok(captured.syn == 0 && captured.ack == 0 && captured.psh == 0 &&
                    captured.rst == 0 && captured.urg == 0 &&
                    captured.fin == 0,
            "IPv4 TCP tot_len=20: TCP flags stay clear");
    tap_int_eq("IPv4 TCP tot_len=20: packet length is zero", captured.packet_len,
            0);

    free(heap);
}

/* the payload allocation holds a TCP header, but payload_len stops before it */
static void test_ipv4_payload_bound(void)
{
    unsigned char pkt[20 + sizeof(struct tcphdr)];
    struct nflog_data nd;

    fill_ipv4(pkt, sizeof(pkt), 5, sizeof(pkt), IPPROTO_TCP);
    fill_tcp(pkt + 20, 1234, 5678, 1);

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 20; /* TCP header is outside the reported payload */
    run_callback(&nd);

    tap_int_eq("IPv4 TCP: payload_len before header leaves source port zero",
            captured.src_port, 0);
    tap_int_eq("IPv4 TCP: payload_len before header leaves dest port zero",
            captured.dst_port, 0);
    tap_int_eq("IPv4 TCP: payload_len before header leaves SYN clear",
            captured.syn, 0);
}

/* tot_len stops at the IPv4 header even though payload_len covers a TCP header */
static void test_ipv4_tot_len_bound(void)
{
    unsigned char pkt[20 + sizeof(struct tcphdr)];
    struct nflog_data nd;

    fill_ipv4(pkt, sizeof(pkt), 5, 20, IPPROTO_TCP);
    fill_tcp(pkt + 20, 1234, 5678, 1);

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = (int)sizeof(pkt);
    run_callback(&nd);

    tap_int_eq("IPv4 TCP: tot_len=20 leaves source port zero", captured.src_port,
            0);
    tap_int_eq("IPv4 TCP: tot_len=20 leaves dest port zero", captured.dst_port,
            0);
    tap_int_eq("IPv4 TCP: tot_len=20 leaves SYN clear", captured.syn, 0);
    tap_int_eq("IPv4 TCP: tot_len=20 keeps packet length zero",
            captured.packet_len, 0);
}

/* the truncated L4 cases for UDP and ICMP use the same payload bound */
static void test_ipv4_udp_icmp_payload_bound(void)
{
    unsigned char pkt[20 + sizeof(struct icmphdr)];
    struct nflog_data nd;

    fill_ipv4(pkt, sizeof(pkt), 5, sizeof(pkt), IPPROTO_UDP);
    fill_udp(pkt + 20, 1111, 2222, 8);

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 20;
    run_callback(&nd);
    tap_int_eq("IPv4 UDP: payload_len before header leaves source port zero",
            captured.src_port, 0);
    tap_int_eq("IPv4 UDP: payload_len before header leaves dest port zero",
            captured.dst_port, 0);

    fill_ipv4(pkt, sizeof(pkt), 5, sizeof(pkt), IPPROTO_ICMP);
    pkt[20] = 8; /* type */
    pkt[21] = 3; /* code */

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 20;
    run_callback(&nd);
    tap_int_eq("IPv4 ICMP: payload_len before header leaves type zero",
            captured.icmp_type, 0);
    tap_int_eq("IPv4 ICMP: payload_len before header leaves code zero",
            captured.icmp_code, 0);
}

/* an IPv4 header that is too short or runs past the payload is not parsed */
static void test_ipv4_header_bounds(void)
{
    unsigned char pkt[20 + sizeof(struct tcphdr)];
    unsigned char *heap;
    struct nflog_data nd;

    /* ihl=4 is below the minimum 5 */
    fill_ipv4(pkt, sizeof(pkt), 4, sizeof(pkt), IPPROTO_TCP);
    fill_tcp(pkt + 20, 1234, 5678, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = (int)sizeof(pkt);
    run_callback(&nd);
    tap_int_eq("IPv4 ihl=4: record is left undecoded", captured.protocol, 0);
    tap_ok(captured.src_ip[0] == '\0',
            "IPv4 ihl=4: no source address is derived");

    /* ihl=6 claims 24 header bytes in a 20-byte payload */
    heap = malloc(sizeof(struct iphdr));
    if (heap == NULL) {
        tap_ok(0, "IPv4 ihl overflow case could not allocate a 20-byte payload");
        return;
    }
    fill_ipv4(heap, sizeof(struct iphdr), 6, 24, IPPROTO_TCP);
    nd_init(&nd);
    nd.payload = (char *)heap;
    nd.payload_len = (int)sizeof(struct iphdr);
    run_callback(&nd);
    tap_int_eq("IPv4 ihl=6 in 20 bytes: record is left undecoded",
            captured.protocol, 0);
    free(heap);

    /* tot_len shorter than the header is inconsistent */
    fill_ipv4(pkt, sizeof(pkt), 5, 10, IPPROTO_TCP);
    fill_tcp(pkt + 20, 1234, 5678, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = (int)sizeof(pkt);
    run_callback(&nd);
    tap_int_eq("IPv4 tot_len=10 with ihl=5: record is left undecoded",
            captured.protocol, 0);
}

/* valid IPv4 packets still decode their transport headers */
static void test_ipv4_valid_packets(void)
{
    unsigned char pkt[20 + sizeof(struct tcphdr)];
    struct nflog_data nd;

    fill_ipv4(pkt, sizeof(pkt), 5, sizeof(pkt), IPPROTO_TCP);
    fill_tcp(pkt + 20, 1234, 5678, 1);

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = (int)sizeof(pkt);
    run_callback(&nd);

    tap_int_eq("IPv4 valid TCP: protocol", captured.protocol, IPPROTO_TCP);
    tap_int_eq("IPv4 valid TCP: source port", captured.src_port, 1234);
    tap_int_eq("IPv4 valid TCP: dest port", captured.dst_port, 5678);
    tap_int_eq("IPv4 valid TCP: SYN flag", captured.syn, 1);
    tap_int_eq("IPv4 valid TCP: packet length", captured.packet_len, 20);
    tap_int_eq("IPv4 valid TCP: ttl", captured.ttl, 64);
    tap_str_eq("IPv4 valid TCP: source address", captured.src_ip,
            "192.0.2.1");
    tap_str_eq("IPv4 valid TCP: dest address", captured.dst_ip,
            "198.51.100.2");

    fill_ipv4(pkt, 20 + sizeof(struct udphdr), 5,
            20 + sizeof(struct udphdr), IPPROTO_UDP);
    fill_udp(pkt + 20, 53, 5353, 8);

    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 20 + (int)sizeof(struct udphdr);
    run_callback(&nd);

    tap_int_eq("IPv4 valid UDP: source port", captured.src_port, 53);
    tap_int_eq("IPv4 valid UDP: dest port", captured.dst_port, 5353);
    tap_int_eq("IPv4 valid UDP: packet length", captured.packet_len, 8);
}

#ifdef IPV6_ENABLED
/* valid IPv6 UDP datagrams smaller than a TCP header still carry ports */
static void test_ipv6_udp_bounds(void)
{
    unsigned char pkt[40 + 20];
    struct nflog_data nd;
    const uint16_t small_plen[] = {8, 19};
    size_t i;

    for (i = 0; i < sizeof(small_plen) / sizeof(small_plen[0]); i++) {
        uint16_t plen = small_plen[i];
        int total = (int)(40 + plen);

        fill_ipv6(pkt, sizeof(pkt), plen, IPPROTO_UDP);
        fill_udp(pkt + 40, 1234, 5678, plen);

        nd_init(&nd);
        nd.payload = (char *)pkt;
        nd.payload_len = total;
        run_callback(&nd);

        tap_int_eq("IPv6 UDP small datagram: source port", captured.src_port,
                1234);
        tap_int_eq("IPv6 UDP small datagram: dest port", captured.dst_port,
                5678);
        tap_int_eq("IPv6 UDP small datagram: packet length",
                captured.packet_len, total);
    }

    /* a 20-byte payload was already accepted; keep that regression guard */
    fill_ipv6(pkt, sizeof(pkt), 20, IPPROTO_UDP);
    fill_udp(pkt + 40, 1234, 5678, 20);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 60;
    run_callback(&nd);
    tap_int_eq("IPv6 UDP 20-byte payload: source port", captured.src_port,
            1234);
    tap_int_eq("IPv6 UDP 20-byte payload: dest port", captured.dst_port, 5678);

    /* fewer than 8 bytes cannot hold a UDP header */
    fill_ipv6(pkt, sizeof(pkt), 7, IPPROTO_UDP);
    fill_udp(pkt + 40, 1234, 5678, 7);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 47;
    run_callback(&nd);
    tap_int_eq("IPv6 UDP 7-byte payload: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv6 UDP 7-byte payload: dest port stays zero",
            captured.dst_port, 0);

    /* declared payload length 0 means no UDP header even with trailing bytes */
    fill_ipv6(pkt, sizeof(pkt), 0, IPPROTO_UDP);
    fill_udp(pkt + 40, 1234, 5678, 8);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 48;
    run_callback(&nd);
    tap_int_eq("IPv6 UDP plen=0 with trailing bytes: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv6 UDP plen=0 with trailing bytes: dest port stays zero",
            captured.dst_port, 0);

    /* declared payload length 0 also rejects trailing TCP/ICMPv6 bytes */
    fill_ipv6(pkt, sizeof(pkt), 0, IPPROTO_TCP);
    fill_tcp(pkt + 40, 80, 443, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 TCP plen=0 with trailing bytes: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv6 TCP plen=0 with trailing bytes: dest port stays zero",
            captured.dst_port, 0);

    fill_ipv6(pkt, sizeof(pkt), 0, IPPROTO_ICMPV6);
    pkt[40] = 128; /* ICMPv6 echo request */
    pkt[41] = 0;
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 48;
    run_callback(&nd);
    tap_int_eq("IPv6 ICMPv6 plen=0 with trailing bytes: type stays zero",
            captured.icmp_type, 0);
    tap_int_eq("IPv6 ICMPv6 plen=0 with trailing bytes: code stays zero",
            captured.icmp_code, 0);

    /* IPv6 TCP needs its full 20-byte header */
    fill_ipv6(pkt, sizeof(pkt), sizeof(struct tcphdr), IPPROTO_TCP);
    fill_tcp(pkt + 40, 80, 443, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 valid TCP: source port", captured.src_port, 80);
    tap_int_eq("IPv6 valid TCP: dest port", captured.dst_port, 443);
    tap_int_eq("IPv6 valid TCP: SYN flag", captured.syn, 1);
}
/* IPv6 extension headers are walked to reach the upper-layer protocol */
static void test_ipv6_extension_headers(void)
{
    unsigned char pkt[128];
    struct nflog_data nd;

    /* Hop-by-Hop before TCP */
    fill_ipv6(pkt, sizeof(pkt), 8 + sizeof(struct tcphdr),
            IPPROTO_HOPOPTS);
    fill_ipv6_ext(pkt + 40, IPPROTO_TCP, 0);
    fill_tcp(pkt + 48, 443, 51000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 8 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 Hop-by-Hop TCP: protocol", captured.protocol,
            IPPROTO_TCP);
    tap_int_eq("IPv6 Hop-by-Hop TCP: source port", captured.src_port, 443);
    tap_int_eq("IPv6 Hop-by-Hop TCP: dest port", captured.dst_port, 51000);
    tap_int_eq("IPv6 Hop-by-Hop TCP: SYN flag", captured.syn, 1);
    tap_int_eq("IPv6 Hop-by-Hop TCP: packet length", captured.packet_len,
            40 + 8 + sizeof(struct tcphdr));

    /* Destination Options with one extra 8-octet unit */
    fill_ipv6(pkt, sizeof(pkt), 16 + sizeof(struct tcphdr),
            IPPROTO_DSTOPTS);
    fill_ipv6_ext(pkt + 40, IPPROTO_TCP, 1);
    fill_tcp(pkt + 56, 443, 51000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 16 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 Destination Options TCP: protocol", captured.protocol,
            IPPROTO_TCP);
    tap_int_eq("IPv6 Destination Options TCP: source port", captured.src_port,
            443);
    tap_int_eq("IPv6 Destination Options TCP: dest port", captured.dst_port,
            51000);

    /* Routing header before TCP */
    fill_ipv6(pkt, sizeof(pkt), 8 + sizeof(struct tcphdr), IPPROTO_ROUTING);
    fill_ipv6_ext(pkt + 40, IPPROTO_TCP, 0);
    fill_tcp(pkt + 48, 8443, 50000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 8 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 Routing TCP: protocol", captured.protocol, IPPROTO_TCP);
    tap_int_eq("IPv6 Routing TCP: source port", captured.src_port, 8443);
    tap_int_eq("IPv6 Routing TCP: dest port", captured.dst_port, 50000);

    /* AH header length is (len + 2) * 4 */
    fill_ipv6(pkt, sizeof(pkt), 12 + sizeof(struct tcphdr), IPPROTO_AH);
    fill_ipv6_ext(pkt + 40, IPPROTO_TCP, 1);
    fill_tcp(pkt + 52, 443, 51000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 12 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 AH TCP: protocol", captured.protocol, IPPROTO_TCP);
    tap_int_eq("IPv6 AH TCP: source port", captured.src_port, 443);
    tap_int_eq("IPv6 AH TCP: dest port", captured.dst_port, 51000);

    /* chained Hop-by-Hop then Destination Options */
    fill_ipv6(pkt, sizeof(pkt), 16 + sizeof(struct tcphdr),
            IPPROTO_HOPOPTS);
    fill_ipv6_ext(pkt + 40, IPPROTO_DSTOPTS, 0);
    fill_ipv6_ext(pkt + 48, IPPROTO_TCP, 0);
    fill_tcp(pkt + 56, 443, 51000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 16 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 chained extension headers: protocol", captured.protocol,
            IPPROTO_TCP);
    tap_int_eq("IPv6 chained extension headers: source port", captured.src_port,
            443);
    tap_int_eq("IPv6 chained extension headers: dest port", captured.dst_port,
            51000);

    /* first fragment still carries the transport header */
    fill_ipv6(pkt, sizeof(pkt), 8 + sizeof(struct tcphdr),
            IPPROTO_FRAGMENT);
    fill_ipv6_fragment(pkt + 40, IPPROTO_TCP, 1);
    fill_tcp(pkt + 48, 443, 51000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 8 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 first fragment: protocol", captured.protocol, IPPROTO_TCP);
    tap_int_eq(
            "IPv6 first fragment: source port", captured.src_port, 443);
    tap_int_eq("IPv6 first fragment: dest port", captured.dst_port, 51000);

    /* non-first fragment (offset 1 = 8 bytes) has no transport header */
    fill_ipv6(pkt, sizeof(pkt), 8 + sizeof(struct tcphdr),
            IPPROTO_FRAGMENT);
    fill_ipv6_fragment(pkt + 40, IPPROTO_TCP, (1 << 3));
    fill_tcp(pkt + 48, 443, 51000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 8 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 non-first fragment: protocol", captured.protocol,
            IPPROTO_TCP);
    tap_int_eq("IPv6 non-first fragment: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv6 non-first fragment: dest port stays zero",
            captured.dst_port, 0);
    tap_int_eq("IPv6 non-first fragment: SYN stays clear", captured.syn, 0);

    /* UDP after Destination Options */
    fill_ipv6(pkt, sizeof(pkt), 8 + sizeof(struct udphdr),
            IPPROTO_DSTOPTS);
    fill_ipv6_ext(pkt + 40, IPPROTO_UDP, 0);
    fill_udp(pkt + 48, 1234, 5353, 8);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 8 + (int)sizeof(struct udphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 Destination Options UDP: protocol", captured.protocol,
            IPPROTO_UDP);
    tap_int_eq("IPv6 Destination Options UDP: source port", captured.src_port,
            1234);
    tap_int_eq("IPv6 Destination Options UDP: dest port", captured.dst_port,
            5353);

    /* ICMPv6 after Destination Options */
    fill_ipv6(pkt, sizeof(pkt), 8 + 8, IPPROTO_DSTOPTS);
    fill_ipv6_ext(pkt + 40, IPPROTO_ICMPV6, 0);
    pkt[48] = 128;
    pkt[49] = 1;
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 8 + 8;
    run_callback(&nd);
    tap_int_eq("IPv6 Destination Options ICMPv6: protocol", captured.protocol,
            IPPROTO_ICMPV6);
    tap_int_eq("IPv6 Destination Options ICMPv6: type", captured.icmp_type,
            128);
    tap_int_eq("IPv6 Destination Options ICMPv6: code", captured.icmp_code, 1);

    /* a truncated extension header chain leaves the transport fields zero */
    fill_ipv6(pkt, sizeof(pkt), 4, IPPROTO_HOPOPTS);
    pkt[40] = IPPROTO_TCP;
    pkt[41] = 0;
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 4;
    run_callback(&nd);
    tap_int_eq("IPv6 truncated extension header: protocol stays next",
            captured.protocol, IPPROTO_HOPOPTS);
    tap_int_eq("IPv6 truncated extension header: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv6 truncated extension header: dest port stays zero",
            captured.dst_port, 0);
    tap_int_eq("IPv6 truncated extension header: SYN stays clear",
            captured.syn, 0);

    /* extension header claims a larger length than the declared payload */
    fill_ipv6(pkt, sizeof(pkt), 8, IPPROTO_HOPOPTS);
    fill_ipv6_ext(pkt + 40, IPPROTO_TCP, 1);
    fill_tcp(pkt + 48, 443, 51000, 1);
    nd_init(&nd);
    nd.payload = (char *)pkt;
    nd.payload_len = 40 + 8 + (int)sizeof(struct tcphdr);
    run_callback(&nd);
    tap_int_eq("IPv6 overlong extension header: protocol stays next",
            captured.protocol, IPPROTO_HOPOPTS);
    tap_int_eq("IPv6 overlong extension header: source port stays zero",
            captured.src_port, 0);
    tap_int_eq("IPv6 overlong extension header: dest port stays zero",
            captured.dst_port, 0);
}
#endif

/* short hardware headers must not be turned into MAC strings */
static void test_hw_header_bounds(void)
{
    struct nflog_data nd;
    unsigned char backing[12];
    unsigned char ethernet[14];
    unsigned char *short_hdr;
    size_t i;

    /* an exactly 6-byte allocation: baseline reads 12 bytes from it */
    short_hdr = malloc(6);
    if (short_hdr == NULL) {
        tap_ok(0, "short hardware-header case could not allocate 6 bytes");
        return;
    }
    memset(short_hdr, 0x11, 6);

    nd_init(&nd);
    nd.hwhdrlen = 6;
    nd.hwhdr = (char *)short_hdr;
    nd.payload = NULL;
    nd.payload_len = 0;
    run_callback(&nd);

    tap_ok(captured.dst_mac[0] == '\0',
            "6-byte hardware header emits no destination MAC");
    tap_ok(captured.src_mac[0] == '\0',
            "6-byte hardware header emits no source MAC");
    free(short_hdr);

    /* the same length backed by 12 bytes: deterministic without ASan */
    for (i = 0; i < sizeof(backing); i++)
        backing[i] = (unsigned char)i;
    nd_init(&nd);
    nd.hwhdrlen = 6;
    nd.hwhdr = (char *)backing;
    nd.payload = NULL;
    nd.payload_len = 0;
    run_callback(&nd);
    tap_ok(captured.dst_mac[0] == '\0',
            "hwhdrlen=6 with 12 bytes allocated emits no destination MAC");
    tap_ok(captured.src_mac[0] == '\0',
            "hwhdrlen=6 with 12 bytes allocated emits no source MAC");

    /* an Ethernet header is 14 bytes and both MACs decode */
    for (i = 0; i < sizeof(ethernet); i++)
        ethernet[i] = (unsigned char)(0xa0 + i);
    nd_init(&nd);
    nd.hwhdrlen = 14;
    nd.hwhdr = (char *)ethernet;
    nd.payload = NULL;
    nd.payload_len = 0;
    run_callback(&nd);
    tap_str_eq("14-byte hardware header: destination MAC", captured.dst_mac,
            "(a0:a1:a2:a3:a4:a5)");
    tap_str_eq("14-byte hardware header: source MAC", captured.src_mac,
            "(a6:a7:a8:a9:aa:ab)");
}

/* Out-of-range NFLOG timestamps make localtime() return NULL.  Feeding one
 * must not crash strftime(). */
static void test_timestamp_bounds(void)
{
    struct nflog_data nd;

    nd_init(&nd);
    nd.has_ts = 1;
    nd.tv.tv_sec = (time_t)INT64_MAX;
    nd.tv.tv_usec = 0;
    nd.payload = NULL;
    nd.payload_len = 0;
    (void)tap_int_eq("out-of-range timestamp: callback returns success",
            run_callback(&nd), 0);
    (void)tap_int_eq("out-of-range timestamp: record is still processed",
            process_calls, 1);
    (void)tap_ok(captured.month[0] != '\0' && captured.day >= 1 &&
                    captured.day <= 31 && captured.hour >= 0 &&
                    captured.hour <= 23 && captured.minute >= 0 &&
                    captured.minute <= 59 && captured.second >= 0 &&
                    captured.second <= 60,
            "out-of-range timestamp: falls back to a usable current time");

    nd_init(&nd);
    nd.has_ts = 1;
    nd.tv.tv_sec = (time_t)INT64_MIN;
    nd.tv.tv_usec = 0;
    nd.payload = NULL;
    nd.payload_len = 0;
    (void)tap_int_eq("negative out-of-range timestamp: callback returns success",
            run_callback(&nd), 0);
    (void)tap_int_eq(
            "negative out-of-range timestamp: record is still processed",
            process_calls, 1);
    (void)tap_ok(captured.month[0] != '\0' && captured.day >= 1 &&
                    captured.day <= 31,
            "negative out-of-range timestamp: falls back to a usable time");
}

int main(void)
{
    if (vrmr_test_setup() != 0) {
        (void)fprintf(stderr, "vrmr_test_setup failed\n");
        return (1);
    }

    test_ipv4_no_l4_header();
    test_ipv4_payload_bound();
    test_ipv4_tot_len_bound();
    test_ipv4_udp_icmp_payload_bound();
    test_ipv4_header_bounds();
    test_ipv4_fragments();
    test_ipv4_valid_packets();
#ifdef IPV6_ENABLED
    test_ipv6_udp_bounds();
    test_ipv6_extension_headers();
#endif
    test_hw_header_bounds();
    test_timestamp_bounds();

    vrmr_test_teardown();

    return (tap_finish());
}
