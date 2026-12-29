/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,         *
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of        *
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         *
 *   GNU General Public License for more details.                          *
 *                                                                         *
 *   You should have received a copy of the GNU General Public License     *
 *   along with this program; if not, write to the                         *
 *   Free Software Foundation, Inc.,                                       *
 *   59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.             *
 ***************************************************************************/

/* Tier 0: vrmr_process_portrange(), the parser behind every portrange= line in
 * a service definition. It wrote each part of an entry into fixed stack
 * buffers without bounding itself to them, so one long line in a service file
 * overwrote the return address. The service hash lookup is driven from the same
 * parsed entries so a source-any definition matches a real client source port.
 * Plain strings, no root, no UI. */

#include "config.h"
#include "vuurmuur.h"

#include <stdlib.h>
#include <string.h>

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static void list_free(struct vrmr_list *list)
{
    (void)vrmr_list_cleanup(list);
}

/* what vrmr_services_save_portranges() asked the backend to write */
static char saved_question[32] = "";
static char saved_answer[64] = "";
static int saved_tell_calls = 0;

#define MAX_SAVED_TELL 32
static struct {
    char question[32];
    char answer[64];
} saved_calls[MAX_SAVED_TELL];

static void reset_saved_calls(void)
{
    saved_tell_calls = 0;
    saved_question[0] = '\0';
    saved_answer[0] = '\0';
    memset(saved_calls, 0, sizeof(saved_calls));
}

/* The last call that used this key, or -1 when the key was never written. */
static int last_saved_call(const char *question)
{
    int i = 0, found = -1;

    for (i = 0; i < saved_tell_calls && i < MAX_SAVED_TELL; i++) {
        if (strcmp(saved_calls[i].question, question) == 0)
            found = i;
    }
    return found;
}

static int capture_tell(void *backend ATTR_UNUSED, const char *name ATTR_UNUSED,
        const char *question, const char *answer, int overwrite ATTR_UNUSED,
        enum vrmr_objecttypes type ATTR_UNUSED)
{
    if (saved_tell_calls >= 0 && saved_tell_calls < MAX_SAVED_TELL) {
        (void)snprintf(saved_calls[saved_tell_calls].question,
                sizeof(saved_calls[saved_tell_calls].question), "%s",
                question != NULL ? question : "");
        (void)snprintf(saved_calls[saved_tell_calls].answer,
                sizeof(saved_calls[saved_tell_calls].answer), "%s",
                answer != NULL ? answer : "");
    }
    saved_tell_calls++;
    (void)snprintf(saved_question, sizeof(saved_question), "%s",
            question != NULL ? question : "");
    (void)snprintf(saved_answer, sizeof(saved_answer), "%s",
            answer != NULL ? answer : "");
    return 0;
}

/* one parsed service, for the hash-lookup assertions below */
static struct vrmr_service *make_service(
        const char *name, const char *proto, const char *portrange)
{
    struct vrmr_service *svc = vrmr_service_malloc();

    if (svc == NULL)
        return NULL;
    (void)snprintf(svc->name, sizeof(svc->name), "%s", name);
    vrmr_list_setup(&svc->PortrangeList, free);
    if (vrmr_process_portrange(proto, portrange, svc) != 0) {
        list_free(&svc->PortrangeList);
        free(svc);
        return NULL;
    }
    return svc;
}

static void free_service(struct vrmr_service *svc)
{
    if (svc == NULL)
        return;
    list_free(&svc->PortrangeList);
    free(svc);
}

/* one call, one service: what it returns, how many entries it made */
static int parse(const char *proto, const char *portrange, size_t *count)
{
    struct vrmr_service svc;
    struct vrmr_list_node *d_node = NULL;
    int r = 0;

    memset(&svc, 0, sizeof(svc));
    vrmr_list_setup(&svc.PortrangeList, free);

    r = vrmr_process_portrange(proto, portrange, &svc);

    *count = 0;
    for (d_node = svc.PortrangeList.top; d_node != NULL; d_node = d_node->next)
        (*count)++;

    list_free(&svc.PortrangeList);

    return r;
}

/* the first entry the call produced */
static void parse_first(
        const char *proto, const char *portrange, struct vrmr_portdata *out)
{
    struct vrmr_service svc;
    int r = 0;

    memset(out, 0, sizeof(*out));
    memset(&svc, 0, sizeof(svc));
    vrmr_list_setup(&svc.PortrangeList, free);

    r = vrmr_process_portrange(proto, portrange, &svc);
    if (r == 0 && svc.PortrangeList.top != NULL)
        memcpy(out, svc.PortrangeList.top->data, sizeof(*out));

    list_free(&svc.PortrangeList);
}

/* one vrmr_portopts_to_list() call: what it returns, how many entries */
static int portopts(const char *opt, size_t *count)
{
    struct vrmr_list list;
    struct vrmr_list_node *d_node = NULL;
    int r = 0;

    vrmr_list_setup(&list, free);

    r = vrmr_portopts_to_list(opt, &list);

    *count = 0;
    for (d_node = list.top; d_node != NULL; d_node = d_node->next)
        (*count)++;

    list_free(&list);

    return r;
}

int main(void)
{
    struct vrmr_portdata pd;
    size_t count = 0;
    char long_entry[128];

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    /* the documented form: dst*src */
    parse_first("TCP", "1024:65535*445", &pd);
    (void)tap_int_eq("portrange: dst low", pd.dst_low, 1024);
    (void)tap_int_eq("portrange: dst high", pd.dst_high, 65535);
    (void)tap_int_eq("portrange: src port", pd.src_low, 445);
    (void)tap_int_eq("portrange: protocol is TCP", pd.protocol, 6);

    /* a list of them */
    (void)tap_int_eq("portrange: comma separated entries",
            parse("TCP", "445*1024:65535,135:139*1024:65535", &count), 0);
    (void)tap_int_eq("portrange: both entries are there", (long)count, 2);

    /* an entry longer than the 32 byte scratch buffer used to run off the end
     * of it */
    memset(long_entry, '9', sizeof(long_entry) - 1);
    long_entry[sizeof(long_entry) - 1] = '\0';
    (void)tap_int_eq("portrange: an over-long entry is refused",
            parse("TCP", long_entry, &count), -1);
    (void)tap_int_eq("portrange: nothing half parsed is kept", (long)count, 0);

    /* the source half of an entry, same thing in smaller print: it fits the
     * 32 byte scratch buffer but not the 16 byte half it is split into */
    char src_case[64] = "";
    (void)snprintf(src_case, sizeof(src_case), "80*%s", "12345678901234567890");
    (void)tap_int_eq("portrange: an over-long source half is refused",
            parse("TCP", src_case, &count), -1);

    /* a trailing comma is not a port range, and used to answer with 0/0 */
    (void)tap_int_eq("portrange: a trailing comma is refused",
            parse("TCP", "80:90,", &count), -1);

    /* RANGE entries lead with the protocol number */
    parse_first("RANGE", "6;80:90*1:2", &pd);
    (void)tap_int_eq("portrange: RANGE protocol", pd.protocol, 6);
    (void)tap_int_eq("portrange: RANGE dst low", pd.dst_low, 80);

    /* a protocol the rule generator cannot represent is refused instead of
     * silently emitting a rule with no -p match at all */
    (void)tap_int_eq("portrange: RANGE protocol 300 is refused",
            parse("RANGE", "300;80:80*0:0", &count), -1);
    (void)tap_int_eq("portrange: RANGE protocol 0 is refused",
            parse("RANGE", "0;80:80*0:0", &count), -1);
    (void)tap_int_eq("portrange: RANGE protocol 255 is accepted",
            parse("RANGE", "255;0*0", &count), 0);

    /* SCTP ports are real ports and have to survive parsing and saving */
    (void)tap_int_eq("portrange: SCTP portrange is accepted",
            parse("RANGE", "132;80:80*0:0", &count), 0);
    parse_first("RANGE", "132;80:80*0:0", &pd);
    (void)tap_int_eq("portrange: SCTP protocol", pd.protocol, 132);
    (void)tap_int_eq("portrange: SCTP dst low", pd.dst_low, 80);
    (void)tap_int_eq("portrange: SCTP dst high", pd.dst_high, 80);

    /* protocols that carry no ports accept the portless 0*0 form only */
    (void)tap_int_eq("portrange: GRE without ports is accepted",
            parse("RANGE", "47;0*0", &count), 0);
    (void)tap_int_eq("portrange: GRE with a destination port is refused",
            parse("RANGE", "47;80*0", &count), -1);

    /* not a number: atoi() answered 0, which is IP, and kept the entry */
    (void)tap_int_eq("portrange: RANGE with a junk protocol is refused",
            parse("RANGE", "abc;80:90", &count), -1);

    /* no ';' at all: the parse used to walk past the end of the entry */
    (void)tap_int_eq("portrange: RANGE without a separator is refused",
            parse("RANGE", "6*80:90", &count), -1);

    /* more than five digits used to be cut to five: 100000 became 10000 and
     * 655350 became 65535 */
    (void)tap_int_eq("portrange: a six digit port is refused",
            parse("TCP", "123456", &count), -1);
    (void)tap_int_eq("portrange: a refused port adds no entry", (long)count, 0);
    (void)tap_int_eq("portrange: 100000 is refused",
            parse("TCP", "100000", &count), -1);
    (void)tap_int_eq("portrange: 655350 is refused",
            parse("TCP", "655350", &count), -1);
    (void)tap_int_eq("portrange: an over-long high half is refused",
            parse("TCP", "12345:234567", &count), -1);

    /* trailing characters are no longer silently dropped */
    (void)tap_int_eq("portrange: trailing letters are refused",
            parse("TCP", "80abc", &count), -1);
    (void)tap_int_eq("portrange: trailing letters after a range are refused",
            parse("TCP", "80:90xyz", &count), -1);
    (void)tap_int_eq("portrange: an x separator is not a delimiter",
            parse("TCP", "80x443", &count), -1);

    /* empty, non-numeric and negative halves are errors, not port 0 */
    (void)tap_int_eq("portrange: a negative port is refused",
            parse("TCP", "-1", &count), -1);
    (void)tap_int_eq("portrange: a non-numeric port is refused",
            parse("TCP", "abc", &count), -1);
    (void)tap_int_eq("portrange: a non-numeric low half is refused",
            parse("TCP", "abc:80", &count), -1);
    (void)tap_int_eq("portrange: a non-numeric high half is refused",
            parse("TCP", "80:abc", &count), -1);
    (void)tap_int_eq("portrange: an empty high half is refused",
            parse("TCP", "80:", &count), -1);
    (void)tap_int_eq("portrange: an empty low half is refused",
            parse("TCP", ":80", &count), -1);

    /* a reversed range is malformed, not a range to hand to iptables */
    (void)tap_int_eq("portrange: low above high is refused",
            parse("TCP", "90:80", &count), -1);

    /* ICMP dst_low/dst_high are type:code, not ports: type 8 code 0 is valid
     * even though 8 > 0 */
    (void)tap_int_eq("portrange: ICMP type 8 code 0 is accepted",
            parse("ICMP", "8:0*0:0", &count), 0);
    (void)tap_int_eq("portrange: ICMP type:code makes one entry", (long)count,
            1);
    parse_first("ICMP", "8:0*0:0", &pd);
    (void)tap_int_eq("portrange: ICMP type is dst low", pd.dst_low, 8);
    (void)tap_int_eq("portrange: ICMP code is dst high", pd.dst_high, 0);
    (void)tap_int_eq("portrange: ICMP protocol is 1", pd.protocol, 1);
    (void)tap_int_eq("portrange: ICMP type 3 code 0 is accepted",
            parse("ICMP", "3:0*0:0", &count), 0);
    parse_first("ICMP", "3:0*0:0", &pd);
    (void)tap_int_eq("portrange: explicit ICMP code 0 stays 0", pd.dst_high, 0);

    /* Finding 134: an omitted code is not code 0 */
    (void)tap_int_eq("portrange: ICMP type without code is accepted",
            parse("ICMP", "3", &count), 0);
    parse_first("ICMP", "3", &pd);
    (void)tap_int_eq("portrange: ICMP type without code keeps low", pd.dst_low,
            3);
    (void)tap_int_eq("portrange: ICMP type without code uses -1 sentinel",
            pd.dst_high, -1);
    parse_first("ICMP", "3*0", &pd);
    (void)tap_int_eq("portrange: ICMP type without code and source half",
            pd.dst_high, -1);
    (void)tap_int_eq("portrange: explicit empty code is refused",
            parse("ICMP", "3:", &count), -1);
    (void)tap_int_eq(
            "portrange: RANGE ICMPv6 type 128 code 0 is accepted",
            parse("RANGE", "58;128:0*0", &count), 0);
    parse_first("RANGE", "58;128:0*0", &pd);
    (void)tap_int_eq("portrange: ICMPv6 type is dst low", pd.dst_low, 128);
    (void)tap_int_eq("portrange: ICMPv6 code is dst high", pd.dst_high, 0);
    (void)tap_int_eq("portrange: ICMPv6 protocol is 58", pd.protocol, 58);

    /* the source half goes through the same parser */
    (void)tap_int_eq("portrange: a junk source half is refused",
            parse("TCP", "80*443abc", &count), -1);
    (void)tap_int_eq("portrange: a six digit source port is refused",
            parse("TCP", "80*100000", &count), -1);

    /* valid edges still parse */
    parse_first("TCP", "65535", &pd);
    (void)tap_int_eq("portrange: 65535 is a valid port", pd.dst_low, 65535);
    (void)tap_int_eq("portrange: a single port keeps high 0", pd.dst_high, 0);
    (void)tap_int_eq(
            "portrange: omitted source half is any source port", pd.src_low, 0);
    (void)tap_int_eq(
            "portrange: omitted source half keeps high 0", pd.src_high, 0);
    parse_first("TCP", "12345:23456", &pd);
    (void)tap_int_eq("portrange: valid range low", pd.dst_low, 12345);
    (void)tap_int_eq("portrange: valid range high", pd.dst_high, 23456);

    /* vrmr_portopts_to_list() shares the parser for colon input and its
     * single-port branch used atoi() */
    (void)tap_int_eq("portopts: trailing letters after a range are refused",
            portopts("80:90xyz", &count), -1);
    (void)tap_int_eq("portopts: a refused range adds no entry", (long)count, 0);
    (void)tap_int_eq("portopts: a truncated range is refused",
            portopts("100000:200000", &count), -1);
    (void)tap_int_eq("portopts: a truncated range with a small high is refused",
            portopts("655350:1", &count), -1);
    (void)tap_int_eq("portopts: a non-numeric low half is refused",
            portopts("abc:80", &count), -1);
    (void)tap_int_eq(
            "portopts: trailing letters after a single port are refused",
            portopts("80abc", &count), -1);
    (void)tap_int_eq("portopts: a valid range still parses",
            portopts("80:90", &count), 0);
    (void)tap_int_eq("portopts: a valid range makes one entry", (long)count, 1);

    /* finding 293: the range flag is per token, so a plain token after a
     * range still gets single-port validation */
    (void)tap_int_eq("portopts: zero after a range is refused",
            portopts("80:90,0", &count), -1);
    (void)tap_int_eq("portopts: zero range low is refused",
            portopts("0:90", &count), -1);
    (void)tap_int_eq("portopts: zero after a range adds no entry",
            (long)count, 0);
    (void)tap_int_eq("portopts: trailing comma after a range is refused",
            portopts("80:90,", &count), -1);
    (void)tap_int_eq("portopts: garbage after a range is refused",
            portopts("80:90,abc", &count), -1);
    (void)tap_int_eq("portopts: overlong port after a range is refused",
            portopts("80:90,100000", &count), -1);
    (void)tap_int_eq("portopts: single port after a range is accepted",
            portopts("80:90,443", &count), 0);
    (void)tap_int_eq("portopts: mixed range and single port has two entries",
            (long)count, 2);

    /* finding 230: leading whitespace is not an empty list, and an empty
     * named list has no valid representation */
    (void)tap_int_eq("portopts: leading whitespace is refused",
            portopts(" 80", &count), -1);
    (void)tap_int_eq("portopts: leading whitespace adds no entry",
            (long)count, 0);
    {
        struct vrmr_list empty;
        char *str = NULL;

        vrmr_list_setup(&empty, free);
        str = vrmr_list_to_portopts(&empty, "listenport");
        tap_is_null("portopts: empty named list has no representation", str);
        free(str);
        str = vrmr_list_to_portopts(&empty, NULL);
        tap_non_null("portopts: empty unnamed list still assembles", str);
        if (str != NULL)
            (void)tap_str_eq("portopts: empty unnamed list is empty", str, "");
        free(str);
        vrmr_list_cleanup(&empty);
    }

    /* service hash lookup: an omitted source half parses to src 0:0 and must
     * match any client source port; explicit source ranges keep their bounds */
    {
        struct vrmr_service *svcs[] = {
            make_service("web-any", "TCP", "80"),
            make_service("dns-any", "UDP", "53"),
            make_service("range-any", "RANGE", "6;6060*0"),
            make_service("web-range", "TCP", "8080:8081*1024:65535"),
            make_service("web-exact-src", "TCP", "4444*443"),
            make_service("icmp6echo", "RANGE", "58;128:0*0"),
            make_service("icmp6reply", "RANGE", "58;129:0*0"),
            make_service("icmp6param", "RANGE", "58;4:1*0"),
            make_service("icmp4reply", "ICMP", "0:0*0:0"),
            make_service("icmp4dest", "RANGE", "1;3:3*0:0"),
            make_service("icmp4echo", "RANGE", "1;8:0*0:0"),
            make_service("icmp4wild", "ICMP", "5"),
        };
        struct vrmr_list svc_list;
        struct vrmr_hash_table hash;
        struct vrmr_service *found = NULL;
        size_t i = 0;

        for (i = 0; i < sizeof(svcs) / sizeof(svcs[0]); i++)
            (void)tap_ok(svcs[i] != NULL, "hash: fixture service parsed");

        vrmr_list_setup(&svc_list, NULL);
        for (i = 0; i < sizeof(svcs) / sizeof(svcs[0]); i++) {
            if (svcs[i] != NULL)
                (void)tap_ok(vrmr_list_append(&svc_list, svcs[i]) != NULL,
                        "hash: fixture service listed");
        }
        (void)tap_int_eq("hash: table builds from parsed services",
                vrmr_init_services_hashtable(16, &svc_list, vrmr_hash_port,
                        vrmr_compare_ports, &hash),
                0);

        found = vrmr_search_service_in_hash(51234, 80, 6, &hash);
        (void)tap_str_eq(
                "hash: dest-only TCP=\"80\" matches client 51234->80",
                found ? found->name : "(not found)", "web-any");

        found = vrmr_search_service_in_hash(40000, 53, 17, &hash);
        (void)tap_str_eq(
                "hash: dest-only UDP=\"53\" matches client 40000->53",
                found ? found->name : "(not found)", "dns-any");

        found = vrmr_search_service_in_hash(51234, 6060, 6, &hash);
        (void)tap_str_eq("hash: RANGE=\"6;6060*0\" matches any source",
                found ? found->name : "(not found)", "range-any");

        found = vrmr_search_service_in_hash(51234, 81, 6, &hash);
        (void)tap_ok(found == NULL,
                "hash: dest-only TCP=\"80\" does not match dst 81");

        found = vrmr_search_service_in_hash(51234, 80, 17, &hash);
        (void)tap_ok(found == NULL,
                "hash: dest-only TCP=\"80\" does not match protocol 17");

        found = vrmr_search_service_in_hash(51234, 8080, 6, &hash);
        (void)tap_str_eq(
                "hash: explicit source range matches its first dst and src",
                found ? found->name : "(not found)", "web-range");

        found = vrmr_search_service_in_hash(51234, 8081, 6, &hash);
        (void)tap_str_eq(
                "hash: explicit source range matches its last dst and src",
                found ? found->name : "(not found)", "web-range");

        found = vrmr_search_service_in_hash(1023, 8080, 6, &hash);
        (void)tap_ok(found == NULL,
                "hash: explicit source range rejects src below its low port");

        found = vrmr_search_service_in_hash(51234, 8082, 6, &hash);
        (void)tap_ok(found == NULL,
                "hash: explicit source range rejects dst above its high port");

        found = vrmr_search_service_in_hash(443, 4444, 6, &hash);
        (void)tap_str_eq("hash: explicit single source port matches exactly",
                found ? found->name : "(not found)", "web-exact-src");

        found = vrmr_search_service_in_hash(444, 4444, 6, &hash);
        (void)tap_ok(found == NULL,
                "hash: explicit single source port rejects another src");

        found = vrmr_search_service_in_hash(0, 4444, 6, &hash);
        (void)tap_ok(found == NULL,
                "hash: explicit single source port is not treated as any");

        /* protocol 58 services are keyed by and compared on type/code */
        found = vrmr_search_service_in_hash(128, 0, 58, &hash);
        (void)tap_str_eq("hash: protocol 58 service matches its type/code",
                found ? found->name : "(not found)", "icmp6echo");

        found = vrmr_search_service_in_hash(129, 0, 58, &hash);
        (void)tap_str_eq("hash: protocol 58 service distinguishes types",
                found ? found->name : "(not found)", "icmp6reply");

        found = vrmr_search_service_in_hash(134, 0, 58, &hash);
        (void)tap_ok(found == NULL,
                "hash: protocol 58 service rejects router-advert type 134");

        found = vrmr_search_service_in_hash(135, 0, 58, &hash);
        (void)tap_ok(found == NULL,
                "hash: protocol 58 service rejects neighbor-solicit type 135");

        found = vrmr_search_service_in_hash(128, 1, 58, &hash);
        (void)tap_ok(found == NULL,
                "hash: protocol 58 service rejects another code");

        found = vrmr_search_service_in_hash(4, 1, 58, &hash);
        (void)tap_str_eq("hash: protocol 58 nonzero-code service matches",
                found ? found->name : "(not found)", "icmp6param");

        found = vrmr_search_service_in_hash(4, 0, 58, &hash);
        (void)tap_ok(found == NULL,
                "hash: protocol 58 nonzero-code service rejects code 0");

        found = vrmr_search_service_in_hash(0, 0, 1, &hash);
        (void)tap_str_eq("hash: protocol 1 type 0 service matches",
                found ? found->name : "(not found)", "icmp4reply");

        /* Finding 165: a protocol-1 row match on the type must still compare
         * the code; a mismatch is not a match. */
        found = vrmr_search_service_in_hash(3, 3, 1, &hash);
        (void)tap_str_eq("hash: protocol 1 type/code matches exactly",
                found ? found->name : "(not found)", "icmp4dest");

        found = vrmr_search_service_in_hash(3, 0, 1, &hash);
        (void)tap_ok(found == NULL,
                "hash: protocol 1 service rejects another code 0");

        found = vrmr_search_service_in_hash(3, 255, 1, &hash);
        (void)tap_ok(found == NULL,
                "hash: protocol 1 service rejects another code 255");

        found = vrmr_search_service_in_hash(8, 0, 1, &hash);
        (void)tap_str_eq("hash: protocol 1 echo type/code 8:0 matches",
                found ? found->name : "(not found)", "icmp4echo");

        found = vrmr_search_service_in_hash(8, 5, 1, &hash);
        (void)tap_ok(found == NULL,
                "hash: protocol 1 service rejects another code 5");

        /* Finding 134: a type-only ICMP service matches every code */
        found = vrmr_search_service_in_hash(5, 4, 1, &hash);
        (void)tap_str_eq("hash: type-only ICMP service matches any code",
                found ? found->name : "(not found)", "icmp4wild");

        found = vrmr_search_service_in_hash(5, 0, 1, &hash);
        (void)tap_str_eq("hash: type-only ICMP service matches code 0",
                found ? found->name : "(not found)", "icmp4wild");

        found = vrmr_search_service_in_hash(6, 0, 1, &hash);
        (void)tap_ok(found == NULL,
                "hash: type-only ICMP service rejects another type");

        (void)vrmr_hash_cleanup(&hash);
        (void)vrmr_list_cleanup(&svc_list);
        for (i = 0; i < sizeof(svcs) / sizeof(svcs[0]); i++)
            free_service(svcs[i]);
    }

    /* Finding 166: ICMP type:code is indexed once by type, never as a port
     * range, and ranged SCTP services expand their destination ports. */
    {
        struct vrmr_service *svc = NULL;
        struct vrmr_service *found = NULL;
        struct vrmr_hash_table hash;
        struct vrmr_list list;

        vrmr_list_setup(&list, NULL);
        svc = make_service("icmp3c1", "RANGE", "1;3:1*0:0");
        (void)tap_ok(svc != NULL, "hash 166: ICMP type 3 code 1 parses");
        if (svc != NULL) {
            (void)tap_ok(vrmr_list_append(&list, svc) != NULL,
                    "hash 166: ICMP 3:1 listed");
            (void)tap_int_eq("hash 166: ICMP 3:1 table builds",
                    vrmr_init_services_hashtable(256, &list, vrmr_hash_port,
                            vrmr_compare_ports, &hash),
                    0);
            (void)tap_int_eq("hash 166: ICMP 3:1 inserts once", hash.cells, 1);
            (void)tap_ok(hash.table[3].len == 1,
                    "hash 166: ICMP 3:1 sits under type row 3");
            found = vrmr_search_service_in_hash(3, 1, 1, &hash);
            (void)tap_str_eq("hash 166: ICMP 3:1 matches type and code",
                    found ? found->name : "(not found)", "icmp3c1");
            found = vrmr_search_service_in_hash(3, 0, 1, &hash);
            (void)tap_ok(found == NULL,
                    "hash 166: ICMP 3:1 rejects another code");
            (void)vrmr_hash_cleanup(&hash);
            (void)vrmr_list_cleanup(&list);
            free_service(svc);
        }

        vrmr_list_setup(&list, NULL);
        svc = make_service("icmp3c4", "RANGE", "1;3:4*0:0");
        (void)tap_ok(svc != NULL, "hash 166: ICMP type 3 code 4 parses");
        if (svc != NULL) {
            (void)tap_ok(vrmr_list_append(&list, svc) != NULL,
                    "hash 166: ICMP 3:4 listed");
            (void)tap_int_eq("hash 166: ICMP 3:4 table builds",
                    vrmr_init_services_hashtable(256, &list, vrmr_hash_port,
                            vrmr_compare_ports, &hash),
                    0);
            (void)tap_int_eq("hash 166: ICMP 3:4 inserts once", hash.cells, 1);
            (void)tap_ok(hash.table[3].len == 1 && hash.table[4].len == 0,
                    "hash 166: ICMP 3:4 is not expanded over type 4");
            found = vrmr_search_service_in_hash(3, 4, 1, &hash);
            (void)tap_str_eq("hash 166: ICMP 3:4 matches type and code",
                    found ? found->name : "(not found)", "icmp3c4");
            found = vrmr_search_service_in_hash(4, 0, 1, &hash);
            (void)tap_ok(found == NULL,
                    "hash 166: ICMP 3:4 does not answer for type 4");
            (void)vrmr_hash_cleanup(&hash);
            (void)vrmr_list_cleanup(&list);
            free_service(svc);
        }

        vrmr_list_setup(&list, NULL);
        svc = make_service("sctp-range", "RANGE", "132;80:81*0:0");
        (void)tap_ok(svc != NULL, "hash 166: SCTP range parses");
        if (svc != NULL) {
            (void)tap_ok(vrmr_list_append(&list, svc) != NULL,
                    "hash 166: SCTP range listed");
            (void)tap_int_eq("hash 166: SCTP range table builds",
                    vrmr_init_services_hashtable(256, &list, vrmr_hash_port,
                            vrmr_compare_ports, &hash),
                    0);
            (void)tap_int_eq("hash 166: SCTP range expands both ports",
                    hash.cells, 2);
            found = vrmr_search_service_in_hash(0, 80, 132, &hash);
            (void)tap_str_eq("hash 166: SCTP range matches first dst port",
                    found ? found->name : "(not found)", "sctp-range");
            found = vrmr_search_service_in_hash(0, 81, 132, &hash);
            (void)tap_str_eq("hash 166: SCTP range matches last dst port",
                    found ? found->name : "(not found)", "sctp-range");
            found = vrmr_search_service_in_hash(0, 82, 132, &hash);
            (void)tap_ok(found == NULL,
                    "hash 166: SCTP range rejects an outside dst port");
            (void)vrmr_hash_cleanup(&hash);
            (void)vrmr_list_cleanup(&list);
            free_service(svc);
        }
    }

    /* saving a service keeps protocol-58 type/code instead of 0*0 */
    {
        struct vrmr_ctx vctx;
        struct vrmr_plugin_data sf;
        struct vrmr_service *svc =
                make_service("icmp6echo", "RANGE", "58;128:0*0");

        memset(&vctx, 0, sizeof(vctx));
        memset(&sf, 0, sizeof(sf));
        sf.tell = capture_tell;
        vctx.sf = &sf;
        reset_saved_calls();

        (void)tap_int_eq("save: protocol 58 service saves",
                svc != NULL ? vrmr_services_save_portranges(&vctx, svc) : -1,
                0);
        /* seven legacy keys are cleared, then the one RANGE line is written */
        (void)tap_int_eq(
                "save: legacy keys cleared and one RANGE line written",
                saved_tell_calls, 8);
        (void)tap_str_eq(
                "save: RANGE is the question", saved_question, "RANGE");
        (void)tap_str_eq("save: protocol 58 type/code is preserved",
                saved_answer, "58;128:0*0:0");
        free_service(svc);

        svc = make_service("icmp4echo", "ICMP", "8:0*0");
        reset_saved_calls();
        (void)tap_int_eq("save: protocol 1 service saves",
                svc != NULL ? vrmr_services_save_portranges(&vctx, svc) : -1,
                0);
        (void)tap_str_eq("save: protocol 1 type/code is unchanged",
                saved_answer, "1;8:0*0:0");
        free_service(svc);

        /* Finding 134: type-only service saves without a code */
        svc = make_service("icmp4type3", "ICMP", "3");
        reset_saved_calls();
        (void)tap_int_eq("save: type-only ICMP service saves",
                svc != NULL ? vrmr_services_save_portranges(&vctx, svc) : -1,
                0);
        (void)tap_str_eq("save: type-only ICMP drops the code",
                saved_answer, "1;3*0:0");
        free_service(svc);

        svc = make_service("sctp80", "RANGE", "132;80:80*0:0");
        reset_saved_calls();
        (void)tap_int_eq("save: protocol 132 service saves",
                svc != NULL ? vrmr_services_save_portranges(&vctx, svc) : -1,
                0);
        (void)tap_str_eq("save: protocol 132 ports are preserved",
                saved_answer, "132;80:80*0");
        free_service(svc);

        /* Finding 170: deleting the last range of a legacy service must not
         * leave TCP/UDP/... behind for the loader to resurrect. */
        svc = make_service("legacy", "TCP", "22");
        reset_saved_calls();
        (void)tap_int_eq("save empty: last range is removed",
                svc != NULL ? vrmr_list_remove_top(&svc->PortrangeList) : -1,
                0);
        (void)tap_int_eq("save empty: empty list saves",
                svc != NULL ? vrmr_services_save_portranges(&vctx, svc) : -1,
                0);
        {
            static const char *const keys[] = {"RANGE", "TCP", "UDP", "ICMP",
                    "GRE", "AH", "ESP", "PROTO_41"};
            size_t k = 0;

            for (k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
                char desc[96] = "";
                int idx = last_saved_call(keys[k]);

                (void)snprintf(desc, sizeof(desc),
                        "save empty: legacy key %s is cleared", keys[k]);
                (void)tap_ok(idx >= 0 &&
                                saved_calls[idx].answer[0] == '\0',
                        desc);
            }
        }
        free_service(svc);
    }

    vrmr_test_teardown();

    return tap_finish();
}
