/***************************************************************************
 *   Copyright (C) 2002-2026 by Victor Julien                              *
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

/* Tier 0: the rule options grammar (vrmr_rules_read_options/parse_option). */

#include "config.h"
#include "vuurmuur.h"

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

/* Read one options string into a fresh struct, hand it to check(), free it. */
static void with_options(const char *optstr, int expected,
        void (*check)(struct vrmr_rule_options *, const char *),
        const char *what)
{
    struct vrmr_rule_options *opt = vrmr_test_opt_new();
    int result = 0;

    if (opt == NULL) {
        (void)tap_note("%s: no options struct", what);
        return;
    }

    result = vrmr_test_opt_read(opt, optstr);
    (void)tap_int_eq(what, result, expected);

    if (result == expected)
        check(opt, what);

    vrmr_rules_free_options(opt);
}

static void check_empty(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: empty string sets no logging", opt->rule_log, 0);
    (void)tap_int_eq("options: empty string sets no limit", opt->limit, 0);
}

static void check_log(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: log sets rule_log", opt->rule_log, 1);
}

static void check_random(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: random sets random", opt->random, 1);
}

static void check_loglimit(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: loglimit value", opt->loglimit, 25);
    /* the burst is derived, not parsed */
    (void)tap_int_eq("options: logburst is twice loglimit", opt->logburst, 50);
}

static void check_limit_sec(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: limit value", opt->limit, 10);
    (void)tap_str_eq("options: limit unit", opt->limit_unit, "sec");
}

static void check_limit_bare(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: limit without unit keeps value", opt->limit, 7);
    (void)tap_str_eq("options: limit without unit defaults to sec",
            opt->limit_unit, "sec");
}

static void check_none(struct vrmr_rule_options *opt, const char *what)
{
    (void)opt;
    (void)what;
}

static void check_numeric_unset(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: rejected loglimit stays unset", opt->loglimit, 0);
    (void)tap_int_eq("options: rejected logburst stays unset", opt->logburst, 0);
    (void)tap_int_eq("options: rejected limit stays unset", opt->limit, 0);
    (void)tap_int_eq("options: rejected burst stays unset", opt->burst, 0);
    (void)tap_int_eq("options: rejected nfqueue stays unset", opt->nfqueue_num, 0);
    (void)tap_int_eq("options: rejected nflog stays unset", opt->nflog_num, 0);
    (void)tap_int_eq("options: rejected prio stays unset", opt->prio, 0);
    (void)tap_int_eq("options: rejected nfmark stays unset", opt->nfmark, 0);
}

static void check_comment_unset(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: ignored comment prefix leaves flag clear",
            opt->rule_comment, 0);
    (void)tap_str_eq("options: ignored comment prefix leaves value empty",
            opt->comment, "");
}

static void check_reject_type_disabled(
        struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: rejected rejecttype leaves option clear",
            opt->reject_option, 0);
}

static void check_reject_proto_unreachable(
        struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: longest valid rejecttype sets flag",
            opt->reject_option, 1);
    (void)tap_str_eq("options: longest valid rejecttype value",
            opt->reject_type, "icmp-proto-unreachable");
}

static void check_nfqueue_max(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: nfqueuenum 65535", opt->nfqueue_num, 65535);
}

static void check_nflog_max(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: nflognum 65535", opt->nflog_num, 65535);
}

static void check_prio_max(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: prio 255", opt->prio, 255);
}

static void check_nfmark_max(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq(
            "options: nfmark 4294967295", (long)opt->nfmark, 4294967295L);
}

static void check_burst(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: burst value", opt->burst, 30);
}

static void check_in_int(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq("options: in_int value", opt->in_int, "eth0");
}

/* read_options splits on commas outside quotes, so an unquoted list value is
 * really two options and the second is silently dropped as unknown. */
static void check_port_comma_split(struct vrmr_rule_options *opt,
        const char *what)
{
    struct vrmr_portdata *port = NULL;

    (void)what;
    (void)tap_int_eq("options: remoteport flag set", opt->remoteport, 1);
    (void)tap_int_eq("options: unquoted comma ends the list",
            opt->RemoteportList.len, 1);

    port = vrmr_test_port_first(&opt->RemoteportList);
    (void)tap_non_null("options: first port survives", port);
    if (port != NULL) {
        (void)tap_int_eq("options: first port value", port->dst_low, 80);
        (void)tap_int_eq("options: range marker is lost", port->dst_high, -1);
    }
}

static void check_out_via_int(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq("options: out_int", opt->out_int, "eth1");
    (void)tap_str_eq("options: via_int", opt->via_int, "ppp0");
}

static void check_comment(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq(
            "options: comment with spaces", opt->comment, "web server");
    (void)tap_int_eq("options: comment flag", opt->rule_comment, 1);
}

static void check_comment_comma(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq("options: comma inside quotes stays in the value",
            opt->comment, "a,b");
}

static void check_logprefix(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq("options: logprefix", opt->logprefix, "WEB");
    (void)tap_int_eq("options: logprefix flag", opt->rule_logprefix, 1);
}

static void check_logprefix_max(
        struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq("options: maximum logprefix is kept", opt->logprefix,
            "01234567890123");
    (void)tap_int_eq("options: maximum logprefix stays enabled",
            opt->rule_logprefix, 1);
}

static void check_logprefix_overlong(
        struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq("options: overlong logprefix is cleared", opt->logprefix,
            "");
    (void)tap_int_eq("options: overlong logprefix stays disabled",
            opt->rule_logprefix, 0);
}

static void check_nums(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: nfmark", opt->nfmark, 42);
    (void)tap_int_eq("options: nfqueuenum", opt->nfqueue_num, 3);
    (void)tap_int_eq("options: nflognum", opt->nflog_num, 5);
    (void)tap_int_eq("options: prio", opt->prio, 5);
}

static void check_chain(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_str_eq("options: custom chain name", opt->chain, "MYCHAIN");
}

static void check_redirectport(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: redirectport", opt->redirectport, 8080);
}

static void check_reject_type(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: rejecttype flag", opt->reject_option, 1);
    (void)tap_str_eq(
            "options: rejecttype value", opt->reject_type, "tcp-reset");
}

static void check_bw(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: in_max rate", opt->bw_in_max, 10);
    (void)tap_str_eq("options: in_max unit", opt->bw_in_max_unit, "mbit");
    (void)tap_int_eq("options: in_min rate", opt->bw_in_min, 2);
    (void)tap_str_eq("options: in_min unit", opt->bw_in_min_unit, "kbit");
    (void)tap_int_eq("options: out_max rate", opt->bw_out_max, 5);
    (void)tap_str_eq("options: out_max unit", opt->bw_out_max_unit, "kbps");
    (void)tap_int_eq("options: out_min rate", opt->bw_out_min, 1);
    (void)tap_str_eq("options: out_min unit", opt->bw_out_min_unit, "mbps");
}

static void check_bw_max(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: in_max max rate", (long)opt->bw_in_max,
            4294967295L);
    (void)tap_str_eq("options: in_max max unit", opt->bw_in_max_unit, "kbit");
    (void)tap_int_eq("options: in_min max rate", (long)opt->bw_in_min,
            4294967295L);
    (void)tap_str_eq("options: in_min max unit", opt->bw_in_min_unit, "mbit");
    (void)tap_int_eq("options: out_max max rate", (long)opt->bw_out_max,
            4294967295L);
    (void)tap_str_eq(
            "options: out_max max unit", opt->bw_out_max_unit, "kbps");
    (void)tap_int_eq("options: out_min max rate", (long)opt->bw_out_min,
            4294967295L);
    (void)tap_str_eq(
            "options: out_min max unit", opt->bw_out_min_unit, "mbps");
}

static void check_bw_unset(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: rejected in_max stays unset", opt->bw_in_max, 0);
    (void)tap_str_eq("options: rejected in_max unit stays empty",
            opt->bw_in_max_unit, "");
    (void)tap_int_eq("options: rejected in_min stays unset", opt->bw_in_min, 0);
    (void)tap_str_eq("options: rejected in_min unit stays empty",
            opt->bw_in_min_unit, "");
    (void)tap_int_eq(
            "options: rejected out_max stays unset", opt->bw_out_max, 0);
    (void)tap_str_eq("options: rejected out_max unit stays empty",
            opt->bw_out_max_unit, "");
    (void)tap_int_eq(
            "options: rejected out_min stays unset", opt->bw_out_min, 0);
    (void)tap_str_eq("options: rejected out_min unit stays empty",
            opt->bw_out_min_unit, "");
}

static void check_ports(struct vrmr_rule_options *opt, const char *what)
{
    struct vrmr_portdata *port = NULL;

    (void)what;
    (void)tap_int_eq("options: remoteport flag", opt->remoteport, 1);
    (void)tap_int_eq(
            "options: remoteport list length", opt->RemoteportList.len, 2);

    port = vrmr_test_port_first(&opt->RemoteportList);
    (void)tap_non_null("options: remoteport first entry", port);
    if (port != NULL)
        (void)tap_int_eq("options: remoteport first port", port->dst_low, 80);

    (void)tap_int_eq("options: listenport flag", opt->listenport, 1);
    (void)tap_int_eq(
            "options: listenport list length", opt->ListenportList.len, 1);

    port = vrmr_test_port_first(&opt->ListenportList);
    (void)tap_non_null("options: listenport first entry", port);
    if (port != NULL) {
        (void)tap_int_eq("options: listenport range low", port->dst_low, 8000);
        (void)tap_int_eq(
                "options: listenport range high", port->dst_high, 8100);
    }
}

static void check_no_remoteport(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq(
            "options: rejected remoteport leaves flag clear", opt->remoteport,
            0);
    (void)tap_int_eq("options: rejected remoteport leaves list empty",
            opt->RemoteportList.len, 0);
}

static void check_no_listenport(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq(
            "options: rejected listenport leaves flag clear", opt->listenport,
            0);
    (void)tap_int_eq("options: rejected listenport leaves list empty",
            opt->ListenportList.len, 0);
}

static void check_remoteport_single(struct vrmr_rule_options *opt,
        const char *what)
{
    struct vrmr_portdata *port = NULL;

    (void)what;
    (void)tap_int_eq(
            "options: remoteport=80 sets flag", opt->remoteport, 1);
    (void)tap_int_eq(
            "options: remoteport=80 has one entry", opt->RemoteportList.len,
            1);

    port = vrmr_test_port_first(&opt->RemoteportList);
    (void)tap_non_null("options: remoteport=80 entry", port);
    if (port != NULL) {
        (void)tap_int_eq("options: remoteport=80 value", port->dst_low, 80);
        (void)tap_int_eq(
                "options: remoteport=80 has no upper bound", port->dst_high,
                -1);
    }
}

static void check_listenport_single(struct vrmr_rule_options *opt,
        const char *what)
{
    struct vrmr_portdata *port = NULL;

    (void)what;
    (void)tap_int_eq(
            "options: listenport=80 sets flag", opt->listenport, 1);
    (void)tap_int_eq(
            "options: listenport=80 has one entry", opt->ListenportList.len,
            1);

    port = vrmr_test_port_first(&opt->ListenportList);
    (void)tap_non_null("options: listenport=80 entry", port);
    if (port != NULL) {
        (void)tap_int_eq("options: listenport=80 value", port->dst_low, 80);
        (void)tap_int_eq(
                "options: listenport=80 has no upper bound", port->dst_high,
                -1);
    }
}

/* a duplicate port option replaces the earlier list, like every other
 * scalar option */
static void check_remoteport_replaced(struct vrmr_rule_options *opt,
        const char *what)
{
    struct vrmr_portdata *port = NULL;

    (void)what;
    (void)tap_int_eq("options: duplicate remoteport keeps one entry",
            opt->RemoteportList.len, 1);
    port = vrmr_test_port_first(&opt->RemoteportList);
    (void)tap_non_null("options: duplicate remoteport entry", port);
    if (port != NULL)
        (void)tap_int_eq("options: duplicate remoteport keeps the last value",
                port->dst_low, 443);
}

static void check_listenport_replaced(struct vrmr_rule_options *opt,
        const char *what)
{
    struct vrmr_portdata *port = NULL;

    (void)what;
    (void)tap_int_eq("options: duplicate listenport keeps one entry",
            opt->ListenportList.len, 1);
    port = vrmr_test_port_first(&opt->ListenportList);
    (void)tap_non_null("options: duplicate listenport entry", port);
    if (port != NULL)
        (void)tap_int_eq("options: duplicate listenport keeps the last value",
                port->dst_low, 8080);
}

/* a duplicate limit without a unit keeps the unit parsed before it */
static void check_limit_kept_unit(struct vrmr_rule_options *opt,
        const char *what)
{
    (void)what;
    (void)tap_int_eq("options: duplicate limit takes the last value",
            opt->limit, 2);
    (void)tap_str_eq("options: duplicate limit keeps the earlier unit",
            opt->limit_unit, "hour");
}

static void check_multiple(struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: combined log", opt->rule_log, 1);
    (void)tap_int_eq("options: combined limit", opt->limit, 10);
    (void)tap_str_eq("options: combined in_int", opt->in_int, "eth0");
}

enum string_option_field {
    STRING_OPT_IN_INT,
    STRING_OPT_OUT_INT,
    STRING_OPT_VIA_INT,
    STRING_OPT_COMMENT,
    STRING_OPT_LOGPREFIX,
    STRING_OPT_CHAIN,
};

static const char *string_option_value(
        struct vrmr_rule_options *opt, enum string_option_field field)
{
    switch (field) {
        case STRING_OPT_IN_INT:
            return opt->in_int;
        case STRING_OPT_OUT_INT:
            return opt->out_int;
        case STRING_OPT_VIA_INT:
            return opt->via_int;
        case STRING_OPT_COMMENT:
            return opt->comment;
        case STRING_OPT_LOGPREFIX:
            return opt->logprefix;
        case STRING_OPT_CHAIN:
            return opt->chain;
    }
    return "";
}

static const struct {
    const char *optstr;
    const char *action;
    enum string_option_field field;
    const char *value;
    const char *assembled;
} string_option_cases[] = {
        {"int=eth0", "accept", STRING_OPT_IN_INT, "eth0",
                "options in_int=\"eth0\""},
        {"int=\"eth0\"", "accept", STRING_OPT_IN_INT, "eth0",
                "options in_int=\"eth0\""},
        {"in_int=eth0", "accept", STRING_OPT_IN_INT, "eth0",
                "options in_int=\"eth0\""},
        {"in_int=\"eth0\"", "accept", STRING_OPT_IN_INT, "eth0",
                "options in_int=\"eth0\""},
        {"in_int=e1", "accept", STRING_OPT_IN_INT, "e1",
                "options in_int=\"e1\""},
        {"in_int=\"e1\"", "accept", STRING_OPT_IN_INT, "e1",
                "options in_int=\"e1\""},
        {"out_int=eth1", "snat", STRING_OPT_OUT_INT, "eth1",
                "options out_int=\"eth1\""},
        {"out_int=\"eth1\"", "snat", STRING_OPT_OUT_INT, "eth1",
                "options out_int=\"eth1\""},
        {"via_int=eth0", "bounce", STRING_OPT_VIA_INT, "eth0",
                "options via_int=\"eth0\""},
        {"via_int=\"eth0\"", "bounce", STRING_OPT_VIA_INT, "eth0",
                "options via_int=\"eth0\""},
        {"via_int=\"eth0\"", "accept", STRING_OPT_VIA_INT, "eth0",
                "options via_int=\"eth0\""},
        {"comment=hello world", "accept", STRING_OPT_COMMENT,
                "hello world", "options comment=\"hello world\""},
        {"comment=\"hello world\"", "accept", STRING_OPT_COMMENT,
                "hello world", "options comment=\"hello world\""},
        {"comment=a\"b\"", "accept", STRING_OPT_COMMENT, "a\"b\"",
                "options comment=\"a\"b\"\""},
        {"comment=\"a\"\"b\"", "accept", STRING_OPT_COMMENT, "a\"\"b",
                "options comment=\"a\"\"b\""},
        {"comment=\"a\"b\"\"", "accept", STRING_OPT_COMMENT, "a\"b\"",
                "options comment=\"a\"b\"\""},
        {"logprefix=test", "log", STRING_OPT_LOGPREFIX, "test",
                "options logprefix=\"test\""},
        {"logprefix=\"test\"", "log", STRING_OPT_LOGPREFIX, "test",
                "options logprefix=\"test\""},
        {"logprefix=\"test\"", "accept", STRING_OPT_LOGPREFIX, "test",
                "options logprefix=\"test\""},
        {"chain=custom1", "chain", STRING_OPT_CHAIN, "custom1",
                "options chain=\"custom1\""},
        {"chain=\"custom1\"", "chain", STRING_OPT_CHAIN, "custom1",
                "options chain=\"custom1\""},
};

static void test_string_option_roundtrip(void)
{
    size_t i = 0;

    for (i = 0; i < sizeof(string_option_cases) /
                    sizeof(string_option_cases[0]);
            i++) {
        const char *optstr = string_option_cases[i].optstr;
        char desc[160] = "";
        struct vrmr_rule_options *opt = vrmr_test_opt_new();
        struct vrmr_rule_options *again = NULL;
        char *assembled = NULL;

        if (opt == NULL)
            continue;

        (void)snprintf(desc, sizeof(desc), "string option parse: %s",
                optstr);
        (void)tap_int_eq(desc, vrmr_test_opt_read(opt, optstr), 0);

        (void)snprintf(desc, sizeof(desc), "string option value: %s",
                optstr);
        (void)tap_str_eq(desc,
                string_option_value(opt, string_option_cases[i].field),
                string_option_cases[i].value);

        assembled = vrmr_rules_assemble_options_string(
                opt, string_option_cases[i].action);
        (void)snprintf(desc, sizeof(desc), "string option assemble: %s",
                optstr);
        tap_non_null(desc, assembled);
        if (assembled != NULL) {
            const char *valuestr = assembled;

            (void)snprintf(desc, sizeof(desc),
                    "string option assembled: %s", optstr);
            (void)tap_str_eq(desc, assembled,
                    string_option_cases[i].assembled);

            if (strncmp(valuestr, "options ", 8) == 0)
                valuestr += 8;

            again = vrmr_test_opt_new();
            if (again != NULL) {
                (void)snprintf(desc, sizeof(desc),
                        "string option reparse: %s", optstr);
                (void)tap_int_eq(
                        desc, vrmr_test_opt_read(again, valuestr), 0);
                (void)snprintf(desc, sizeof(desc),
                        "string option reparsed: %s", optstr);
                (void)tap_str_eq(desc, string_option_value(again,
                        string_option_cases[i].field),
                        string_option_cases[i].value);
                vrmr_rules_free_options(again);
            }
            free(assembled);
        }

        vrmr_rules_free_options(opt);
    }
}

static void test_string_option_rule_roundtrip(void)
{
    size_t i = 0;

    for (i = 0; i < sizeof(string_option_cases) /
                    sizeof(string_option_cases[0]);
            i++) {
        const char *optstr = string_option_cases[i].optstr;
        char desc[160] = "";
        char line[256] = "";
        char *assembled = NULL;
        struct vrmr_rule *rule = NULL;
        struct vrmr_rule *again = NULL;

        (void)snprintf(line, sizeof(line),
                "%s service http from lan to dmz options %s",
                string_option_cases[i].action, optstr);

        (void)snprintf(desc, sizeof(desc), "rule option parse: %s", optstr);
        rule = vrmr_test_rule_parse(line);
        tap_non_null(desc, rule);
        if (rule == NULL)
            continue;

        (void)snprintf(desc, sizeof(desc), "rule option value: %s", optstr);
        tap_non_null(desc, rule->opt);
        if (rule->opt != NULL)
            (void)tap_str_eq(desc,
                    string_option_value(
                            rule->opt, string_option_cases[i].field),
                    string_option_cases[i].value);

        assembled = vrmr_rules_assemble_rule(rule);
        (void)snprintf(desc, sizeof(desc), "rule option assemble: %s", optstr);
        tap_non_null(desc, assembled);
        if (assembled != NULL) {
            (void)snprintf(desc, sizeof(desc),
                    "rule option reparse: %s", optstr);
            again = vrmr_test_rule_parse(assembled);
            tap_non_null(desc, again);
            if (again != NULL) {
                (void)snprintf(desc, sizeof(desc),
                        "rule option reparsed: %s", optstr);
                tap_non_null(desc, again->opt);
                if (again->opt != NULL)
                    (void)tap_str_eq(desc,
                            string_option_value(again->opt,
                                    string_option_cases[i].field),
                            string_option_cases[i].value);
                vrmr_test_rule_free(again);
            }
            free(assembled);
        }

        vrmr_test_rule_free(rule);
    }
}

static void test_numeric_bounds(void)
{
    static const struct {
        const char *optstr;
        int expected;
    } cases[] = {
            {"nfqueuenum=0", 0},
            {"nfqueuenum=\"65535\"", 0},
            {"nfqueuenum=65536", -1},
            {"nfqueuenum=-1", -1},
            {"nfqueuenum=99999", -1},
            {"nfqueuenum=12abc", -1},
            {"nflognum=0", 0},
            {"nflognum=\"65535\"", 0},
            {"nflognum=65536", -1},
            {"nflognum=-1", -1},
            {"nflognum=99999", -1},
            {"nflognum=12abc", -1},
            {"prio=0", 0},
            {"prio=255", 0},
            {"prio=256", -1},
            {"prio=300", -1},
            {"prio=-1", -1},
            {"prio=12abc", -1},
            {"nfmark=0", 0},
            {"nfmark=\"4294967295\"", 0},
            {"nfmark=4294967296", -1},
            {"nfmark=-1", -1},
            {"nfmark=12abc", -1},
            {"loglimit=4294967296", -1},
            {"loglimit=4294967297", -1},
            {"limit=4294967297/sec", -1},
            {"burst=4294967297", -1},
            {"redirectport=8080abc", -1},
    };
    size_t i = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct vrmr_rule_options *opt = vrmr_test_opt_new();
        char desc[160] = "";
        int rc = -1;

        if (opt == NULL)
            continue;
        rc = vrmr_test_opt_read(opt, cases[i].optstr);
        (void)snprintf(desc, sizeof(desc), "numeric bounds: %s",
                cases[i].optstr);
        (void)tap_int_eq(desc, rc, cases[i].expected);
        if (cases[i].expected < 0 && rc < 0)
            check_numeric_unset(opt, desc);
        vrmr_rules_free_options(opt);
    }

    with_options("nfqueuenum=65535", 0, check_nfqueue_max,
            "numeric bounds: nfqueuenum 65535 parses");
    with_options("nflognum=65535", 0, check_nflog_max,
            "numeric bounds: nflognum 65535 parses");
    with_options("prio=255", 0, check_prio_max,
            "numeric bounds: prio 255 parses");
    with_options("nfmark=4294967295", 0, check_nfmark_max,
            "numeric bounds: nfmark 4294967295 parses");
}

static void test_shaping_bounds(void)
{
    static const char *const bad[] = {
            "in_max=\"4294967296kbit\"",
            "in_max=\"9999999999kbit\"",
            "in_min=\"9999999999kbit\"",
            "out_max=\"4294967296kbit\"",
            "out_max=\"9999999999kbit\"",
            "out_min=\"9999999999kbit\"",
            "in_max=\"kbit\"",
            "in_max=\"12kbitx\"",
    };
    size_t i = 0;

    with_options("in_max=\"4294967295kbit\",in_min=\"4294967295mbit\","
                 "out_max=\"4294967295kbps\",out_min=\"4294967295mbps\"",
            0, check_bw_max, "shaping bounds: uint32 maximum is accepted");

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char what[128] = "";

        (void)snprintf(what, sizeof(what), "shaping bounds: %s is refused",
                bad[i]);
        with_options(bad[i], -1, check_bw_unset, what);
    }
}

static void check_loglimit_comment(
        struct vrmr_rule_options *opt, const char *what)
{
    (void)what;
    (void)tap_int_eq("options: loglimit with quoted comment", opt->loglimit,
            5);
    (void)tap_str_eq("options: comment with quoted loglimit", opt->comment,
            "hi");
}

static void test_stray_quote_tokens(void)
{
    /* A stray quote must not turn the following commas into part of a quoted
     * string and swallow the options after it. */
    with_options("loglimit=5\",comment=\"hi", -1, check_none,
            "stray quote after loglimit is refused");
    with_options("in_int=\"eth0\",loglimit=5\",comment=\"hi", -1, check_none,
            "stray quote after loglimit keeps the earlier option checked");
    with_options("in_int=eth0\",comment=\"hi", -1, check_none,
            "stray quote after unquoted in_int is refused");
    with_options("comment=a\"b,limit=5\"", -1, check_none,
            "stray quotes around a comma in a string option are refused");
    with_options("comment=\"abc", -1, check_none,
            "unterminated comment quote is refused");
    with_options("loglimit=\"5\",comment=\"hi\"", 0,
            check_loglimit_comment,
            "properly quoted options still parse together");
}

static void test_rejecttype_bounds(void)
{
    with_options("rejecttype=\"icmp-proto-unreachable\"", 0,
            check_reject_proto_unreachable,
            "rejecttype: longest valid value parses");
    with_options("rejecttype=\"icmp-proto-unreachableJUNK\"", -1,
            check_reject_type_disabled,
            "rejecttype: overlong quoted value is refused");
    with_options("rejecttype=\"icmp-proto-unreachable\"extra", -1,
            check_reject_type_disabled,
            "rejecttype: trailing text after quote is refused");
    with_options("rejecttype=\"icmp-net-unreachableJUNK\"", -1,
            check_reject_type_disabled,
            "rejecttype: overlong shorter-prefix value is refused");
}

static void test_comment_quote_bounds(void)
{
    with_options("commentN\"\"q", 0, check_comment_unset,
            "comment: prefix without '=' is not a comment option");
    with_options("comment=\"a\"b", -1, check_comment_unset,
            "comment: unbalanced closing quote is refused");
    with_options("comment=\"a\\b\"", -1, check_comment_unset,
            "comment: backslash in value is refused");
}

static void test_options(void)
{
    with_options("", 0, check_empty, "options: empty string parses");
    with_options("log", 0, check_log, "options: log parses");
    with_options("random", 0, check_random, "options: random parses");
    with_options("loglimit=25", 0, check_loglimit, "options: loglimit parses");
    with_options("limit=10/sec", 0, check_limit_sec, "options: limit parses");
    with_options("limit=7", 0, check_limit_bare,
            "options: limit without a unit parses");
    with_options("limit=3/wobble", -1, check_none,
            "options: unknown limit unit is refused");
    with_options("limit=10/sec,burst=30", 0, check_burst,
            "options: burst parses");
    with_options("burst=30,limit=10/sec", 0, check_burst,
            "options: burst before limit parses");
    with_options("burst=30", -1, check_numeric_unset,
            "options: burst without a limit is refused");
    with_options("burst=0", -1, check_numeric_unset,
            "options: burst 0 is refused");
    with_options("limit=0", -1, check_numeric_unset,
            "options: limit 0 is refused");
    with_options("limit=0/sec", -1, check_numeric_unset,
            "options: limit 0/sec is refused");
    with_options("limit=", -1, check_numeric_unset,
            "options: empty limit is refused");
    with_options("limit=\"\"", -1, check_numeric_unset,
            "options: empty quoted limit is refused");
    with_options("loglimit=0", -1, check_numeric_unset,
            "options: loglimit 0 is refused");
    with_options("loglimit=", -1, check_numeric_unset,
            "options: empty loglimit is refused");
    with_options("in_int=\"eth0\"", 0, check_in_int, "options: in_int parses");
    with_options("in_int=eth0", 0, check_in_int,
            "options: unquoted in_int parses");
    with_options("out_int=\"eth1\",via_int=\"ppp0\"", 0, check_out_via_int,
            "options: interface pair parses");
    with_options("comment=\"web server\"", 0, check_comment,
            "options: comment parses");
    with_options("comment=\"a,b\",log", 0, check_comment_comma,
            "options: quoted comma does not split");
    with_options("logprefix=\"WEB\"", 0, check_logprefix,
            "options: logprefix parses");
    with_options("logprefix=\"01234567890123\"", 0, check_logprefix_max,
            "options: maximum logprefix parses");
    with_options("logprefix=\"012345678901234\"", 0,
            check_logprefix_overlong,
            "options: oversized logprefix is rejected with a warning");
    with_options("nfmark=42,nfqueuenum=3,nflognum=5,prio=5", 0, check_nums,
            "options: numeric fields parse");
    with_options("chain=\"MYCHAIN\"", 0, check_chain, "options: chain parses");
    with_options("redirectport=8080", 0, check_redirectport,
            "options: redirectport parses");
    with_options("rejecttype=tcp-reset", 0, check_reject_type,
            "options: rejecttype parses");
    with_options("rejecttype=nonsense", -1, check_none,
            "options: unknown rejecttype is refused");
    with_options("redirectport=0", -1, check_none,
            "options: redirectport 0 is refused");
    with_options("in_max=10mbit,in_min=2kbit,out_max=5kbps,out_min=1mbps", 0,
            check_bw, "options: shaping rates parse");
    with_options("in_max=10wobble", -1, check_none,
            "options: unknown shaping unit is refused");
    with_options("remoteport=\"80,443\",listenport=\"8000:8100\"", 0,
            check_ports, "options: port lists parse");
    with_options(
            "remoteport=0", -1, check_none, "options: remoteport 0 is refused");
    with_options("remoteport=80,443:500", 0, check_port_comma_split,
            "options: unquoted port list is cut at the comma");
    with_options("remoteport=80", 0, check_remoteport_single,
            "options: remoteport=80 parses");
    with_options("listenport=80", 0, check_listenport_single,
            "options: listenport=80 parses");
    with_options("aaaaaaaaaaa80,remoteport", -1, check_no_remoteport,
            "options: bare remoteport after a long token is refused");
    with_options("aaaaaaaaaaa81,listenport", -1, check_no_listenport,
            "options: bare listenport after a long token is refused");
    with_options("remoteport", -1, check_no_remoteport,
            "options: bare remoteport is refused");
    with_options("listenport", -1, check_no_listenport,
            "options: bare listenport is refused");
    with_options("remoteportfoo=80", -1, check_no_remoteport,
            "options: remoteport prefix without '=' is refused");
    with_options("listenportfoo=80", -1, check_no_listenport,
            "options: listenport prefix without '=' is refused");
    with_options("remoteport=", -1, check_no_remoteport,
            "options: empty remoteport value is refused");
    with_options("listenport=", -1, check_no_listenport,
            "options: empty listenport value is refused");
    with_options("listenport= 8080", -1, check_no_listenport,
            "options: listenport with leading space is refused");
    with_options("remoteport= \"8080\"", -1, check_no_remoteport,
            "options: remoteport with leading space is refused");
    with_options("listenport=\"80:90,0\"", -1, check_no_listenport,
            "options: zero port after a range is refused");
    with_options("listenport=\"80:90,\"", -1, check_no_listenport,
            "options: trailing comma after a range is refused");
    with_options("listenport=\"80:90,abc\"", -1, check_no_listenport,
            "options: garbage after a range is refused");
    with_options("listenport=\"80:90,100000\"", -1, check_no_listenport,
            "options: overlong port after a range is refused");
    with_options("listenport=\"0:90\"", -1, check_no_listenport,
            "options: zero low port range is refused");
    with_options("listenport=\"80:90,443\"", 0, check_none,
            "options: single port after a range is accepted");
    with_options("log,limit=10/sec,in_int=\"eth0\"", 0, check_multiple,
            "options: mixed list parses");
    with_options("remoteport=\"80\",remoteport=\"443\"", 0,
            check_remoteport_replaced,
            "options: duplicate remoteport replaces the list");
    with_options("listenport=\"80\",listenport=\"8080\"", 0,
            check_listenport_replaced,
            "options: duplicate listenport replaces the list");
    with_options("limit=\"5/hour\",limit=\"2\"", 0, check_limit_kept_unit,
            "options: duplicate limit without a unit keeps the unit");

    /* obsolete and unsupported input must not fail the load */
    with_options("markiptstate", 0, check_none,
            "options: obsolete markiptstate is ignored");
    with_options("queue", 0, check_none, "options: retired queue is ignored");
    with_options("frobnicate=1", 0, check_none,
            "options: unknown option is ignored");
}

/* A failing option must stop the whole list, so nothing after it is applied. */
static void test_partial_failure(void)
{
    struct vrmr_rule_options *opt = vrmr_test_opt_new();

    if (opt == NULL) {
        (void)tap_note("partial: no options struct");
        return;
    }

    (void)tap_int_eq("options: failure in the middle is reported",
            vrmr_test_opt_read(opt, "log,limit=3/wobble,in_int=\"eth0\""), -1);
    (void)tap_int_eq("options: earlier option was applied", opt->rule_log, 1);
    (void)tap_str_eq("options: later option was not applied", opt->in_int, "");

    vrmr_rules_free_options(opt);
}


/* Finding 91: a custom chain name becomes --new <name> and -j <name>, so it
 * must fit iptables' chain-name limit, use only safe name characters, and not
 * take over a builtin target/chain or a Vuurmuur internal chain. Prefixes
 * such as LOGFOO and NFLOGX are legal user chains and must stay accepted. */
static void test_chain_validation(void)
{
    static const struct {
        const char *optstr;
        int expected;
        const char *value;
    } cases[] = {
            {"chain=\"CH1\"", 0, "CH1"},
            {"chain=\"LOGFOO\"", 0, "LOGFOO"},
            {"chain=\"NFLOGX\"", 0, "NFLOGX"},
            {"chain=\"logfoo\"", 0, "logfoo"},
            {"chain=\"1234567890123456789012345678\"", 0,
                    "1234567890123456789012345678"},
            {"chain=\"\"", -1, ""},
            {"chain=\"BADCHAIN X\"", -1, ""},
            {"chain=\"BAD!CHAIN\"", -1, ""},
            {"chain=\"A\"B\"", -1, ""},
            {"chain=\"A\"\"B\"", -1, ""},
            {"chain=A\"B", -1, ""},
            {"chain=\"12345678901234567890123456789\"", -1, ""},
            {"chain=\"ACCEPT\"", -1, ""},
            {"chain=\"DROP\"", -1, ""},
            {"chain=\"REJECT\"", -1, ""},
            {"chain=\"LOG\"", -1, ""},
            {"chain=\"NFLOG\"", -1, ""},
            {"chain=\"NFQUEUE\"", -1, ""},
            {"chain=\"NEWACCEPT\"", -1, ""},
            {"chain=\"NEWNFLOG\"", -1, ""},
            {"chain=\"BLOCK\"", -1, ""},
            {"chain=\"BLOCKLIST\"", -1, ""},
            {"chain=\"ANTISPOOF\"", -1, ""},
            {"chain=\"TCPRESET\"", -1, ""},
            {"chain=\"INPUT\"", -1, ""},
            {"chain=\"PRE-VRMR-FORWARD\"", -1, ""},
            {"chain=\"PRE-VRMR-ANY\"", -1, ""},
    };
    size_t i = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct vrmr_rule_options *opt = vrmr_test_opt_new();
        char desc[160] = "";
        int rc = -1;

        if (opt == NULL) {
            (void)tap_note("chain validation: no options struct");
            return;
        }

        rc = vrmr_test_opt_read(opt, cases[i].optstr);
        (void)snprintf(desc, sizeof(desc), "chain validation: %s",
                cases[i].optstr);
        (void)tap_int_eq(desc, rc, cases[i].expected);
        if (rc == 0) {
            (void)snprintf(desc, sizeof(desc), "chain validation value: %s",
                    cases[i].optstr);
            (void)tap_str_eq(desc, opt->chain, cases[i].value);
        }

        vrmr_rules_free_options(opt);
    }
}

/* A chain value carrying a quote must be refused by the assembler too: the
 * old writer pasted it verbatim and made the next load reject the whole rule. */
static void test_chain_quote_assemble(void)
{
    struct vrmr_rule_options *opt = vrmr_test_opt_new();
    char *assembled = NULL;

    if (opt == NULL)
        return;

    (void)strlcpy(opt->chain, "A\"B", sizeof(opt->chain));
    assembled = vrmr_rules_assemble_options_string(opt, "chain");
    tap_is_null("chain assemble: quote in chain value is refused", assembled);
    free(assembled);

    (void)strlcpy(opt->chain, "A\\B", sizeof(opt->chain));
    assembled = vrmr_rules_assemble_options_string(opt, "chain");
    tap_is_null("chain assemble: backslash in chain value is refused",
            assembled);
    free(assembled);

    vrmr_rules_free_options(opt);
}

/* Only rules with the CHAIN action own a custom chain, whatever chain= option
 * was attached to another action. */
static void test_custom_chain_collection_action(void)
{
    struct vrmr_rules rules;
    struct vrmr_rule *chain_rule = NULL, *accept_rule = NULL;

    memset(&rules, 0, sizeof(rules));
    vrmr_list_setup(&rules.list, NULL);

    chain_rule = vrmr_test_rule_parse(
            "chain service http from lan to dmz options chain=\"REALCHAIN\"");
    accept_rule = vrmr_test_rule_parse(
            "accept service http from lan to dmz options chain=\"GHOSTCHAIN\"");
    tap_non_null("collector: chain rule parses", chain_rule);
    tap_non_null("collector: accept rule parses", accept_rule);
    if (chain_rule == NULL || accept_rule == NULL) {
        vrmr_test_rule_free(chain_rule);
        vrmr_test_rule_free(accept_rule);
        return;
    }
    if (accept_rule->opt != NULL)
        (void)tap_str_eq("collector: parser clears chain on non-CHAIN action",
                accept_rule->opt->chain, "");

    /* force the wrong action past the parser's chain= filter */
    (void)strlcpy(accept_rule->opt->chain, "GHOSTCHAIN",
            sizeof(accept_rule->opt->chain));
    accept_rule->action = VRMR_AT_ACCEPT;

    tap_non_null("collector: chain rule appended",
            vrmr_list_append(&rules.list, chain_rule));
    tap_non_null("collector: accept rule appended",
            vrmr_list_append(&rules.list, accept_rule));

    (void)tap_int_eq("collector: custom chain scan succeeds",
            vrmr_rules_get_custom_chains(&rules), 0);
    (void)tap_int_eq("collector: CHAIN action chain is collected",
            vrmr_rules_chain_in_list(&rules.custom_chain_list, "REALCHAIN"),
            1);
    (void)tap_int_eq("collector: non-CHAIN action chain is ignored",
            vrmr_rules_chain_in_list(&rules.custom_chain_list, "GHOSTCHAIN"),
            0);

    vrmr_list_cleanup(&rules.custom_chain_list);
    vrmr_list_cleanup(&rules.list);
    vrmr_test_rule_free(chain_rule);
    vrmr_test_rule_free(accept_rule);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_options();
    test_numeric_bounds();
    test_shaping_bounds();
    test_stray_quote_tokens();
    test_rejecttype_bounds();
    test_comment_quote_bounds();
    test_partial_failure();
    test_string_option_roundtrip();
    test_string_option_rule_roundtrip();
    test_chain_validation();
    test_chain_quote_assemble();
    test_custom_chain_collection_action();

    vrmr_test_teardown();

    return tap_finish();
}
