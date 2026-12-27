/*
 * vuurmuur - linux firewall management tool
 *
 * vuurmuur_log statistics: every decoded record must count in the total,
 * vuurmuur/other split and protocol counters that show_stats() prints, and an
 * invalid record must count as invalid without touching the match counters.
 *
 * (c) Victor Julien <victor@vuurmuur.org>
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "vuurmuur.h"

#include "../../vuurmuur_log/stats.h"
/* The counter updates live in the vuurmuur_log program, not in a library, so
 * compile the real stats.c into this check program. */
#include "../../vuurmuur_log/stats.c"

#include "../lib/tap.h"

struct want {
    uint32_t total;
    uint32_t totalvuurmuur;
    uint32_t noipt;
    uint32_t invalid_loglines;
    uint32_t accept;
    uint32_t queue;
    uint32_t reject;
    uint32_t drop;
    uint32_t other_match;
    uint32_t tcp;
    uint32_t udp;
    uint32_t icmp;
    uint32_t other_proto;
};

static void check_counters(const char *what, const struct logcounters *got,
        const struct want *want)
{
    char name[128];

#define CHECK(field)                                                          \
    do {                                                                      \
        (void)snprintf(name, sizeof(name), "%s: %s", what, #field);           \
        tap_int_eq(name, (long)got->field, (long)want->field);                \
    } while (0)

    CHECK(total);
    CHECK(totalvuurmuur);
    CHECK(noipt);
    CHECK(invalid_loglines);
    CHECK(accept);
    CHECK(queue);
    CHECK(reject);
    CHECK(drop);
    CHECK(other_match);
    CHECK(tcp);
    CHECK(udp);
    CHECK(icmp);
    CHECK(other_proto);

#undef CHECK
}

static void make_record(struct vrmr_log_record *lr, const char *prefix,
        int protocol)
{
    memset(lr, 0, sizeof(*lr));
    vrmr_log_record_parse_prefix(lr, prefix);
    lr->protocol = protocol;
}

static void one_vuurmuur_record(void)
{
    struct logcounters c;
    struct vrmr_log_record lr;
    const struct want want = {.total = 1,
            .totalvuurmuur = 1,
            .noipt = 0,
            .invalid_loglines = 0,
            .accept = 1,
            .queue = 0,
            .reject = 0,
            .drop = 0,
            .other_match = 0,
            .tcp = 1,
            .udp = 0,
            .icmp = 0,
            .other_proto = 0};

    memset(&c, 0, sizeof(c));
    make_record(&lr, "vrmr: ACCEPT policy ", 6);
    upd_record_ctrs(&lr, &c, 1);
    check_counters("vuurmuur TCP ACCEPT", &c, &want);
}

static void external_record(void)
{
    struct logcounters c;
    struct vrmr_log_record lr;
    const struct want want = {.total = 1,
            .totalvuurmuur = 0,
            .noipt = 1,
            .invalid_loglines = 0,
            .accept = 0,
            .queue = 0,
            .reject = 0,
            .drop = 0,
            .other_match = 1,
            .tcp = 0,
            .udp = 1,
            .icmp = 0,
            .other_proto = 0};

    memset(&c, 0, sizeof(c));
    make_record(&lr, "kernel: something else", 17);
    upd_record_ctrs(&lr, &c, 1);
    check_counters("external UDP record", &c, &want);
}

static void icmp_records(void)
{
    struct logcounters c;
    struct vrmr_log_record lr;
    const struct want want = {.total = 2,
            .totalvuurmuur = 2,
            .noipt = 0,
            .invalid_loglines = 0,
            .accept = 1,
            .queue = 0,
            .reject = 0,
            .drop = 1,
            .other_match = 0,
            .tcp = 0,
            .udp = 0,
            .icmp = 2,
            .other_proto = 0};

    memset(&c, 0, sizeof(c));
    make_record(&lr, "vrmr: DROP policy ", 1);
    upd_record_ctrs(&lr, &c, 1);
    make_record(&lr, "vrmr: ACCEPT policy ", 58);
    upd_record_ctrs(&lr, &c, 1);
    check_counters("ICMP and ICMPv6 records", &c, &want);
}

static void other_protocol_record(void)
{
    struct logcounters c;
    struct vrmr_log_record lr;
    const struct want want = {.total = 1,
            .totalvuurmuur = 1,
            .noipt = 0,
            .invalid_loglines = 0,
            .accept = 0,
            .queue = 1,
            .reject = 0,
            .drop = 0,
            .other_match = 0,
            .tcp = 0,
            .udp = 0,
            .icmp = 0,
            .other_proto = 1};

    memset(&c, 0, sizeof(c));
    make_record(&lr, "vrmr: NFQUEUE policy ", 47);
    upd_record_ctrs(&lr, &c, 1);
    check_counters("GRE record", &c, &want);
}

static void bare_marker_record(void)
{
    struct logcounters c;
    struct vrmr_log_record lr;
    const struct want want = {.total = 1,
            .totalvuurmuur = 1,
            .noipt = 0,
            .invalid_loglines = 0,
            .accept = 0,
            .queue = 0,
            .reject = 0,
            .drop = 0,
            .other_match = 1,
            .tcp = 1,
            .udp = 0,
            .icmp = 0,
            .other_proto = 0};

    memset(&c, 0, sizeof(c));
    make_record(&lr, "vrmr: ", 6);
    upd_record_ctrs(&lr, &c, 1);
    check_counters("bare vrmr marker", &c, &want);
}

static void invalid_record(void)
{
    struct logcounters c;
    struct vrmr_log_record lr;
    const struct want want = {.total = 1,
            .totalvuurmuur = 1,
            .noipt = 0,
            .invalid_loglines = 1,
            .accept = 0,
            .queue = 0,
            .reject = 0,
            .drop = 0,
            .other_match = 0,
            .tcp = 1,
            .udp = 0,
            .icmp = 0,
            .other_proto = 0};

    memset(&c, 0, sizeof(c));
    make_record(&lr, "vrmr: DROP policy ", 6);
    upd_record_ctrs(&lr, &c, 0);
    check_counters("invalid record", &c, &want);
}

static void invalid_external_record(void)
{
    struct logcounters c;
    struct vrmr_log_record lr;
    const struct want want = {.total = 1,
            .totalvuurmuur = 0,
            .noipt = 1,
            .invalid_loglines = 1,
            .accept = 0,
            .queue = 0,
            .reject = 0,
            .drop = 0,
            .other_match = 0,
            .tcp = 0,
            .udp = 1,
            .icmp = 0,
            .other_proto = 0};

    memset(&c, 0, sizeof(c));
    make_record(&lr, "external-log", 17);
    upd_record_ctrs(&lr, &c, 0);
    check_counters("invalid external record", &c, &want);
}

int main(void)
{
    one_vuurmuur_record();
    external_record();
    icmp_records();
    other_protocol_record();
    bare_marker_record();
    invalid_record();
    invalid_external_record();

    return (tap_finish());
}
