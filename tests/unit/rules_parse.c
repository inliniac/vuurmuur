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

/* Tier 0: the rules.conf line parser. No filesystem, no root, no iptables. */

#include "config.h"
#include "vuurmuur.h"

#include <stddef.h> /* offsetof, for the over-long token table */

#include "../lib/tap.h"
#include "../lib/vrmr_test.h"

static void test_basic_line(void)
{
    struct vrmr_rule *rule =
            vrmr_test_rule_parse("accept service http from lan to dmz.host1\n");

    tap_non_null("parse: accept line is accepted", rule);
    if (rule == NULL)
        return;

    tap_int_eq("parse: action is accept", rule->action, VRMR_AT_ACCEPT);
    tap_int_eq("parse: rule is active", rule->active, TRUE);
    tap_str_eq("parse: service", rule->service, "http");
    tap_str_eq("parse: from", rule->from, "lan");
    tap_str_eq("parse: to", rule->to, "dmz.host1");
    tap_is_null("parse: no options means no opt struct", rule->opt);

    vrmr_test_rule_free(rule);
}

static void test_inactive_line(void)
{
    struct vrmr_rule *rule =
            vrmr_test_rule_parse(";accept service http from lan to dmz\n");

    tap_non_null("parse: inactive line is accepted", rule);
    if (rule == NULL)
        return;

    tap_int_eq("parse: inactive flag from leading ;", rule->active, FALSE);
    tap_int_eq("parse: action of inactive rule", rule->action, VRMR_AT_ACCEPT);
    tap_str_eq("parse: service of inactive rule", rule->service, "http");

    vrmr_test_rule_free(rule);
}

static void test_separator(void)
{
    struct vrmr_rule *rule = vrmr_test_rule_parse("separator\n");

    tap_non_null("parse: separator line is accepted", rule);
    if (rule == NULL)
        return;

    tap_int_eq("parse: separator action", rule->action, VRMR_AT_SEPARATOR);
    tap_is_null("parse: separator has no options", rule->opt);

    vrmr_test_rule_free(rule);
}

static const struct {
    const char *name;
    int action;
} action_names[] = {
        {"accept", VRMR_AT_ACCEPT},
        {"drop", VRMR_AT_DROP},
        {"reject", VRMR_AT_REJECT},
        {"log", VRMR_AT_LOG},
        {"portfw", VRMR_AT_PORTFW},
        {"redirect", VRMR_AT_REDIRECT},
        {"snat", VRMR_AT_SNAT},
        {"masq", VRMR_AT_MASQ},
        {"chain", VRMR_AT_CHAIN},
        {"dnat", VRMR_AT_DNAT},
        {"bounce", VRMR_AT_BOUNCE},
        {"nfqueue", VRMR_AT_NFQUEUE},
        {"nflog", VRMR_AT_NFLOG},
        {"protect", VRMR_AT_PROTECT},
        {"separator", VRMR_AT_SEPARATOR},
        {"sepparator", VRMR_AT_SEPARATOR},
        {"ACCEPT", VRMR_AT_ACCEPT},
};

static void test_action_names(void)
{
    char desc[128] = "";
    size_t i = 0;

    for (i = 0; i < sizeof(action_names) / sizeof(action_names[0]); i++) {
        char line[256] = "";

        /*
            the table is the claim, so every row has to assert: the two
            special actions are skipped below, not here
        */
        (void)snprintf(
                desc, sizeof(desc), "actiontoi: %s", action_names[i].name);
        (void)tap_ok(vrmr_rules_actiontoi(action_names[i].name) ==
                action_names[i].action, desc);

        /* protect needs against and separator never appears in this form:
         * both are pinned by their own cases further down */
        if (action_names[i].action == VRMR_AT_SEPARATOR ||
                action_names[i].action == VRMR_AT_PROTECT)
            continue;

        /* the line form must round trip through the action table */
        (void)snprintf(line, sizeof(line), "%s service http from lan to dmz",
                action_names[i].name);
        struct vrmr_rule *rule = vrmr_test_rule_parse(line);

        (void)snprintf(desc, sizeof(desc), "parse: action of '%s' line",
                action_names[i].name);
        if (rule == NULL) {
            (void)tap_ok(0, desc);
            continue;
        }
        (void)tap_int_eq(desc, rule->action, action_names[i].action);

        /* and back out again through itoaction */
        (void)snprintf(desc, sizeof(desc), "itoaction: %s is its own name",
                action_names[i].name);
        const char *back = vrmr_rules_itoaction(rule->action);
        (void)tap_ok(
                back != NULL && strcasecmp(back, action_names[i].name) == 0,
                desc);

        vrmr_test_rule_free(rule);
    }

    /* 'queue' was replaced by nfqueue, so it must be refused by name */
    tap_int_eq("actiontoi: queue is refused", vrmr_rules_actiontoi("queue"),
            VRMR_AT_ERROR);
    tap_int_eq("actiontoi: unknown action", vrmr_rules_actiontoi("frobnicate"),
            VRMR_AT_ERROR);
    tap_int_eq(
            "itoaction: negative index", vrmr_rules_itoaction(-1) == NULL, 1);
}

static const struct {
    const char *line;
    int ruletype;
    const char *what;
} ruletypes[] = {
        {"accept service ssh from firewall to lan", VRMR_RT_OUTPUT,
                "ruletype: firewall as source is output"},
        {"accept service ssh from lan to firewall", VRMR_RT_INPUT,
                "ruletype: firewall as destination is input"},
        {"accept service ssh from lan to dmz", VRMR_RT_FORWARD,
                "ruletype: zone to zone is forward"},
        {"masq service http from lan to internet.address", VRMR_RT_MASQ,
                "ruletype: masq keeps its own chain"},
        {"snat service http from lan to internet.address", VRMR_RT_SNAT,
                "ruletype: snat keeps its own chain"},
        {"portfw service http from internet.address to dmz.host1",
                VRMR_RT_PORTFW, "ruletype: portfw is prerouting"},
        {"redirect service http from lan to dmz.host1", VRMR_RT_REDIRECT,
                "ruletype: redirect is prerouting"},
        {"dnat service http from internet.address to dmz.host1", VRMR_RT_DNAT,
                "ruletype: dnat is prerouting"},
        {"bounce service http from lan.host1 to dmz.host1", VRMR_RT_BOUNCE,
                "ruletype: bounce is dnat plus snat"},
};

static void test_ruletypes(void)
{
    size_t i = 0;

    for (i = 0; i < sizeof(ruletypes) / sizeof(ruletypes[0]); i++) {
        struct vrmr_rule *rule = vrmr_test_rule_parse(ruletypes[i].line);

        tap_non_null(ruletypes[i].what, rule);
        if (rule == NULL)
            continue;

        (void)tap_int_eq(ruletypes[i].what, vrmr_rules_determine_ruletype(rule),
                ruletypes[i].ruletype);

        vrmr_test_rule_free(rule);
    }
}

static void test_protect_lines(void)
{
    struct vrmr_rule *rule = vrmr_test_rule_parse("protect against synflood\n");

    tap_non_null("protect: system protect rule parses", rule);
    if (rule != NULL) {
        (void)tap_int_eq("protect: action", rule->action, VRMR_AT_PROTECT);
        (void)tap_str_eq("protect: no zone means empty who", rule->who, "");
        (void)tap_str_eq("protect: danger", rule->danger, "synflood");
        vrmr_test_rule_free(rule);
    }

    rule = vrmr_test_rule_parse("protect lan against portscan\n");
    tap_non_null("protect: zone protect rule parses", rule);
    if (rule != NULL) {
        (void)tap_str_eq("protect: who is the zone", rule->who, "lan");
        (void)tap_str_eq(
                "protect: danger of zone rule", rule->danger, "portscan");
        (void)tap_str_eq(
                "protect: unused source stays empty", rule->source, "");
        vrmr_test_rule_free(rule);
    }

    rule = vrmr_test_rule_parse(
            "protect dmz against spoofing from dmz.host1\n");
    tap_non_null("protect: spoofing rule parses", rule);
    if (rule != NULL) {
        (void)tap_str_eq("protect: spoofing danger", rule->danger, "spoofing");
        (void)tap_str_eq("protect: spoofing source", rule->source, "dmz.host1");
        vrmr_test_rule_free(rule);
    }
}

static const struct {
    const char *line;
    const char *what;
} bad_lines[] = {
        {"accept http from lan to dmz", "syntax: service keyword required"},
        {"accept service http lan to dmz", "syntax: from keyword required"},
        {"accept service http from lan dmz", "syntax: to keyword required"},
        {"accept service http from lan", "syntax: destination required"},
        {"frobnicate service http from lan to dmz",
                "syntax: unknown action is refused"},
        {"accept service ht!tp from lan to dmz",
                "syntax: invalid service name is refused"},
        {"accept service http from l&n to dmz",
                "syntax: invalid zone name is refused"},
        {"accept service http from lan to dmz.host1.sub.sub",
                "syntax: zone names stop at three parts"},
        {"accept service this-name-is-way-too-long-for-a-service-name from lan "
         "to dmz",
                "syntax: service name longer than 32 is refused"},
        {"protect lan portscan", "syntax: protect needs 'against'"},
        {"", "syntax: an empty line is refused"},
        {"\n", "syntax: a bare newline is refused"},
        {"accept service http from lan to dmz options comment=\"unbalanced",
                "options: unbalanced quote is refused"},
        {"chain service http from lan to dmz options chain=\"NEWACCEPT\"",
                "options: reserved internal chain name is refused"},
        {"chain service http from lan to dmz options chain=\"ACCEPT\"",
                "options: builtin target chain name is refused"},
        {"chain service http from lan to dmz options chain=\"BADCHAIN X\"",
                "options: chain name with whitespace is refused"},
};

/*
    A failed option parse must clear rule->opt and release everything the
    earlier options allocated: remoteport/listenport populate port lists before
    a later option can reject the line.
*/
static void test_option_parse_failure_cleanup(void)
{
    static const struct {
        const char *line;
        const char *what;
    } cases[] = {
            {"accept service ssh from lan to wan options "
             "remoteport=1024,listenport=80,limit=1/minute\n",
                    "options cleanup: failure after both port lists"},
            {"accept service ssh from lan to wan options "
             "remoteport=\"80,0\"\n",
                    "options cleanup: partial remoteport list failure"},
    };
    size_t i = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char line[VRMR_MAX_RULE_LENGTH] = "";
        char desc[128] = "";
        struct vrmr_rule *rule = vrmr_rule_malloc();

        (void)snprintf(desc, sizeof(desc), "%s: rule allocated",
                cases[i].what);
        tap_non_null(desc, rule);
        if (rule == NULL)
            continue;

        (void)strlcpy(line, cases[i].line, sizeof(line));
        (void)snprintf(desc, sizeof(desc), "%s: parse is refused",
                cases[i].what);
        (void)tap_int_eq(desc,
                vrmr_rules_parse_line(line, rule, &vrmr_test_ctx.reg) < 0, 1);
        (void)snprintf(desc, sizeof(desc), "%s: opt is cleared",
                cases[i].what);
        tap_is_null(desc, rule->opt);

        vrmr_test_rule_free(rule);
    }
}

/*
    The keyword is "options " with a trailing space. Written as options= the
    line is accepted and every option in it is dropped without a word, which is
    the highest-impact behaviour in this file and needs no fixture to pin.
*/
static void test_options_keyword(void)
{
    struct vrmr_rule *rule = NULL;

    rule = vrmr_test_rule_parse(
            "accept service http from lan to dmz options=limit=5/sec");
    if (rule != NULL) {
        (void)tap_ok(rule->opt == NULL,
                "options: options= is accepted and drops the options");
        vrmr_test_rule_free(rule);
    } else {
        (void)tap_ok(0, "options: options= is accepted and drops the options");
    }

    rule = vrmr_test_rule_parse(
            "accept service http from lan to dmz options limit=5/sec");
    if (rule != NULL) {
        (void)tap_ok(rule->opt != NULL,
                "options: options with a space is read");
        vrmr_test_rule_free(rule);
    } else {
        (void)tap_ok(0, "options: options with a space is read");
    }
}

/*
    One over-long token per destination field, so the clamps are load-bearing for the
    suite and not just for one field. Reverting a listed site to
    `field[var_pos] = '\0';` makes `make check` fail under --with-sanitizers, site by
    site: the guard in AM_TESTS_ENVIRONMENT turns the finding into an abort. Twelve
    sites are listed. Three are not, because their loops cannot reach the end of what
    they write - the action buffer stops at `sizeof(action_str) - 1`, the 'against' and
    'from' keyword copies at the length of those words - so the clamp there is
    defensive rather than load-bearing.
*/
static void test_overlong_tokens(void)
{
    static const struct {
        const char *what;
        const char *fmt;
        size_t off;
        size_t size;
        int accepted;
    } cases[] = {
            { "who", "protect %s against portscan",
                    offsetof(struct vrmr_rule, who),
                    sizeof(((struct vrmr_rule *)0)->who), 0 },
            { "danger", "protect lan against %s",
                    offsetof(struct vrmr_rule, danger),
                    sizeof(((struct vrmr_rule *)0)->danger), 1 },
            { "against keyword", "protect against %s",
                    offsetof(struct vrmr_rule, danger),
                    sizeof(((struct vrmr_rule *)0)->danger), 1 },
            { "source", "protect lan against spoofing from %s",
                    offsetof(struct vrmr_rule, source),
                    sizeof(((struct vrmr_rule *)0)->source), 1 },
            { "service keyword", "accept %s from lan to dmz",
                    offsetof(struct vrmr_rule, service),
                    sizeof(((struct vrmr_rule *)0)->service), 0 },
            { "service value", "accept service %s from lan to dmz",
                    offsetof(struct vrmr_rule, service),
                    sizeof(((struct vrmr_rule *)0)->service), 0 },
            { "from keyword", "accept service http %s to dmz",
                    offsetof(struct vrmr_rule, from),
                    sizeof(((struct vrmr_rule *)0)->from), 0 },
            { "from value", "accept service http from %s to dmz",
                    offsetof(struct vrmr_rule, from),
                    sizeof(((struct vrmr_rule *)0)->from), 0 },
            { "to keyword", "accept service http from lan %s dmz",
                    offsetof(struct vrmr_rule, to),
                    sizeof(((struct vrmr_rule *)0)->to), 0 },
            { "to value", "accept service http from lan to %s",
                    offsetof(struct vrmr_rule, to),
                    sizeof(((struct vrmr_rule *)0)->to), 0 },
            { "options keyword", "accept service http from lan to dmz %s",
                    0, 256, 1 },
            { "options value", "accept service http from lan to dmz options %s",
                    0, 256, 1 },
            { "action", "%s service http from lan to dmz", 0, 32, 0 },
    };
    size_t i = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char token[VRMR_MAX_RULE_LENGTH];
        char line[VRMR_MAX_RULE_LENGTH];
        char name[96] = "";
        struct vrmr_rule *rule = vrmr_rule_malloc();
        int rc;

        if (rule == NULL) {
            (void)tap_note("bounds: vrmr_rule_malloc failed");
            return;
        }

        memset(token, (int)('a' + (i % 26)), cases[i].size + 8);
        token[cases[i].size + 8] = '\0';
        (void)snprintf(line, sizeof(line), cases[i].fmt, token);

        rc = vrmr_rules_parse_line(line, rule, &vrmr_test_ctx.reg);

        (void)snprintf(name, sizeof(name), "bounds: %s token %s", cases[i].what,
                cases[i].accepted ? "still parses" : "is refused");
        tap_int_eq(name, rc < 0, cases[i].accepted ? 0 : 1);

        if (cases[i].off != 0) {
            char *field = (char *)rule + cases[i].off;

            (void)snprintf(name, sizeof(name), "bounds: %s stays a string",
                    cases[i].what);
            tap_int_eq(name, strlen(field) < cases[i].size, 1);
        }

        vrmr_test_rule_free(rule);
    }
}

static void test_bad_lines(void)
{
    size_t i = 0;

    for (i = 0; i < sizeof(bad_lines) / sizeof(bad_lines[0]); i++) {
        struct vrmr_rule *rule = vrmr_test_rule_parse(bad_lines[i].line);

        tap_is_null(bad_lines[i].what, rule);
        vrmr_test_rule_free(rule);
    }

    /* the parser works on a VRMR_MAX_RULE_LENGTH buffer, so an overlong line
     * must be refused instead of parsed truncated */
    char *longline = malloc(VRMR_MAX_RULE_LENGTH + 256);
    tap_non_null("bounds: long line buffer", longline);
    if (longline != NULL) {
        memset(longline, 'a', VRMR_MAX_RULE_LENGTH + 255);
        longline[VRMR_MAX_RULE_LENGTH + 255] = '\0';

        struct vrmr_rule *rule = vrmr_rule_malloc();
        tap_non_null("bounds: long line rule", rule);
        if (rule != NULL) {
            (void)tap_int_eq("bounds: overlong line is refused",
                    vrmr_rules_parse_line(longline, rule, &vrmr_test_ctx.reg) <
                            0,
                    1);
            vrmr_test_rule_free(rule);
        }
        free(longline);
    }

    /* a 32 character zone part is still valid */
    struct vrmr_rule *rule =
            vrmr_test_rule_parse("accept service http from "
                                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa to dmz\n");
    tap_non_null("bounds: 32 character zone name parses", rule);
    vrmr_test_rule_free(rule);
}

/*
    Findings 317 and 232: token loops must stop at the NUL and never read the
    stale bytes a reused currule buffer keeps after a shorter line.
*/
static int parse_exact_heap_line(const char *content, struct vrmr_rule *rule)
{
    const size_t len = strlen(content);
    char *buf = malloc(len + 1);
    int rc = -1;

    if (buf == NULL)
        return (-1);
    memcpy(buf, content, len + 1);
    rc = vrmr_rules_parse_line(buf, rule, &vrmr_test_ctx.reg);
    free(buf);
    return (rc);
}

static void test_parser_token_bounds(void)
{
    static const char *const truncated[] = {
            "accept",
            "accept service",
            "accept service http",
            "accept service http from",
            "accept service http from lan",
            "accept service http from lan to",
            "protect",
            "protect against",
            "protect lan against",
            "protect lan against spoofing from",
    };
    size_t i = 0;

    for (i = 0; i < sizeof(truncated) / sizeof(truncated[0]); i++) {
        struct vrmr_rule *rule = vrmr_rule_malloc();
        char desc[160] = "";

        tap_non_null("bounds: rule allocated for exact heap line", rule);
        if (rule == NULL)
            continue;
        (void)snprintf(desc, sizeof(desc),
                "bounds: exact-size truncated line '%s' is refused",
                truncated[i]);
        (void)tap_int_eq(desc,
                parse_exact_heap_line(truncated[i], rule) < 0, 1);
        vrmr_test_rule_free(rule);
    }

    /* a valid newline-free line is accepted and no longer reads past its NUL */
    {
        struct vrmr_rule *rule = vrmr_rule_malloc();

        if (rule != NULL) {
            (void)tap_int_eq("bounds: valid newline-free line is accepted",
                    parse_exact_heap_line(
                            "accept service http from lan to dmz", rule),
                    0);
            vrmr_test_rule_free(rule);
        }
    }

    /* reused rule buffer: a longer valid line followed by just "accept" must
     * not parse the stale tail as service/from/to */
    {
        char buf[VRMR_MAX_RULE_LENGTH] = "";
        struct vrmr_rule *rule = NULL;
        int rc = 0;

        (void)strlcpy(buf,
                "accept service http from lan to dmz options limit=5/sec",
                sizeof(buf));
        rule = vrmr_rule_malloc();
        if (rule != NULL) {
            rc = vrmr_rules_parse_line(buf, rule, &vrmr_test_ctx.reg);
            (void)tap_int_eq("bounds: stale test setup line parses", rc, 0);
            vrmr_test_rule_free(rule);
        }

        (void)strlcpy(buf, "accept", sizeof(buf));
        rule = vrmr_rule_malloc();
        if (rule != NULL) {
            rc = vrmr_rules_parse_line(buf, rule, &vrmr_test_ctx.reg);
            (void)tap_int_eq(
                    "bounds: short line over stale tail is refused", rc < 0,
                    1);
            (void)tap_str_eq("bounds: no stale service is kept",
                    rule->service, "");
            vrmr_test_rule_free(rule);
        }
    }

    /* protect rule in a reused buffer: the stale "against spoofing from"
     * tail must not turn "protect" into a valid rule */
    {
        char buf[VRMR_MAX_RULE_LENGTH] = "";
        struct vrmr_rule *rule = NULL;
        int rc = 0;

        (void)strlcpy(buf, "protect dmz against spoofing from dmz.host1",
                sizeof(buf));
        rule = vrmr_rule_malloc();
        if (rule != NULL) {
            rc = vrmr_rules_parse_line(buf, rule, &vrmr_test_ctx.reg);
            (void)tap_int_eq("bounds: protect setup line parses", rc, 0);
            vrmr_test_rule_free(rule);
        }

        (void)strlcpy(buf, "protect", sizeof(buf));
        rule = vrmr_rule_malloc();
        if (rule != NULL) {
            rc = vrmr_rules_parse_line(buf, rule, &vrmr_test_ctx.reg);
            (void)tap_int_eq("bounds: short protect over stale tail is refused",
                    rc < 0, 1);
            (void)tap_str_eq("bounds: no stale danger is kept", rule->danger,
                    "");
            vrmr_test_rule_free(rule);
        }
    }
}

static void test_protect_parsers_past_nul(void)
{
    char buf[VRMR_MAX_RULE_LENGTH] = "";
    struct vrmr_rule *rule = NULL;
    int rc = 0;

    /* zones network parser: valid line leaves a stale tail behind "protect" */
    (void)strlcpy(buf, "protect against spoofing from class-a", sizeof(buf));
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        rc = vrmr_zones_network_rule_parse_line(buf, rule);
        (void)tap_int_eq("zones protect: setup line parses", rc, 0);
        vrmr_test_rule_free(rule);
    }

    (void)strlcpy(buf, "protect", sizeof(buf));
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        rc = vrmr_zones_network_rule_parse_line(buf, rule);
        (void)tap_int_eq("zones protect: reused short line is refused", rc < 0,
                1);
        vrmr_test_rule_free(rule);
    }

    /* interfaces parser: same stale-tail case */
    (void)strlcpy(
            buf, "protect against source-routed-packets", sizeof(buf));
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        rc = vrmr_interfaces_rule_parse_line(buf, rule);
        (void)tap_int_eq("interfaces protect: setup line parses", rc, 0);
        vrmr_test_rule_free(rule);
    }

    (void)strlcpy(buf, "protect", sizeof(buf));
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        rc = vrmr_interfaces_rule_parse_line(buf, rule);
        (void)tap_int_eq("interfaces protect: reused short line is refused",
                rc < 0, 1);
        vrmr_test_rule_free(rule);
    }

    /* exact-size heap input catches the one-past-NUL read under ASan */
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        char *heap = strdup("protect");
        rc = heap != NULL ? vrmr_zones_network_rule_parse_line(heap, rule) : 0;
        (void)tap_int_eq("zones protect: exact heap 'protect' is refused",
                rc < 0, 1);
        free(heap);
        vrmr_test_rule_free(rule);
    }
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        char *heap = strdup("protect");
        rc = heap != NULL ? vrmr_interfaces_rule_parse_line(heap, rule) : 0;
        (void)tap_int_eq("interfaces protect: exact heap 'protect' is refused",
                rc < 0, 1);
        free(heap);
        vrmr_test_rule_free(rule);
    }
}

/*
    Finding 291: the length guard has to run before decode/truncation, using
    the 512-byte rule buffer size as the limit.
*/
static void test_line_length_guard(void)
{
    static const char base[] = "accept service http from lan to dmz";
    char line[600] = "";
    struct vrmr_rule *rule = NULL;
    size_t base_len = strlen(base);
    size_t i = 0;

    /* 511 content bytes is the longest string a 512-byte buffer can hold */
    memset(line, ' ', VRMR_MAX_RULE_LENGTH - 1);
    memcpy(line, base, base_len);
    line[VRMR_MAX_RULE_LENGTH - 1] = '\0';
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        (void)tap_int_eq("bounds: 511 byte rule line is accepted",
                vrmr_rules_parse_line(line, rule, &vrmr_test_ctx.reg), 0);
        vrmr_test_rule_free(rule);
    }

    /* 512 content bytes do not fit the rule buffer */
    memset(line, ' ', VRMR_MAX_RULE_LENGTH);
    memcpy(line, base, base_len);
    line[VRMR_MAX_RULE_LENGTH] = '\0';
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        (void)tap_int_eq("bounds: 512 byte rule line is refused",
                vrmr_rules_parse_line(line, rule, &vrmr_test_ctx.reg) < 0, 1);
        vrmr_test_rule_free(rule);
    }

    /* a valid 511-byte prefix followed by options must be rejected instead of
       being truncated to the prefix and parsed as a rule without options */
    memset(line, ' ', sizeof(line) - 1);
    memcpy(line, base, base_len);
    i = VRMR_MAX_RULE_LENGTH - 1;
    (void)strlcpy(line + i, " options log,comment=\"TAIL\"",
            sizeof(line) - i);
    rule = vrmr_rule_malloc();
    if (rule != NULL) {
        (void)tap_int_eq("bounds: overlong valid-prefix line is refused",
                vrmr_rules_parse_line(line, rule, &vrmr_test_ctx.reg) < 0, 1);
        vrmr_test_rule_free(rule);
    }
}

/*
    Finding 66: encode/decode and read_options must bound their local buffers.
*/
static void test_codec_and_options_bounds(void)
{
    char buf[1024] = "";
    char *big = malloc(2048);
    struct vrmr_rule_options *opt = NULL;
    int rc = 0;

    memset(buf, '"', 512);
    buf[512] = '\0';
    (void)tap_int_eq("bounds: 512 quotes do not fit encode buffer",
            vrmr_rules_encode_rule(buf, sizeof(buf)) < 0, 1);

    memset(buf, 'a', 1023);
    buf[0] = '"';
    buf[1023] = '\0';
    (void)tap_int_eq("bounds: 1023 chars with a quote do not fit",
            vrmr_rules_encode_rule(buf, sizeof(buf)) < 0, 1);

    memset(buf, 'a', 1022);
    buf[0] = '"';
    buf[1022] = '\0';
    (void)tap_int_eq("bounds: escaped line that fits is accepted",
            vrmr_rules_encode_rule(buf, sizeof(buf)), 0);

    tap_non_null("bounds: large decode buffer", big);
    if (big != NULL) {
        memset(big, 'a', 1100);
        big[1100] = '\0';
        (void)tap_int_eq("bounds: decode over local line buffer is refused",
                vrmr_rules_decode_rule(big, 2048) < 0, 1);

        memset(big, 'a', 1024);
        big[1024] = '\0';
        (void)tap_int_eq("bounds: decode 1024 chars is refused",
                vrmr_rules_decode_rule(big, 2048) < 0, 1);

        memset(big, 'a', 1023);
        big[1023] = '\0';
        (void)tap_int_eq("bounds: decode 1023 chars is accepted",
                vrmr_rules_decode_rule(big, 2048), 0);
        free(big);
    }

    opt = vrmr_test_opt_new();
    if (opt != NULL) {
        memset(buf, 'a', 600);
        buf[600] = '\0';
        rc = vrmr_test_opt_read(opt, buf);
        (void)tap_int_eq("bounds: 600 byte option is refused", rc < 0, 1);
        vrmr_rules_free_options(opt);
    }

    opt = vrmr_test_opt_new();
    if (opt != NULL) {
        memset(buf, 'a', 512);
        buf[512] = '\0';
        rc = vrmr_test_opt_read(opt, buf);
        (void)tap_int_eq("bounds: 512 byte option is refused", rc < 0, 1);
        vrmr_rules_free_options(opt);
    }

    opt = vrmr_test_opt_new();
    if (opt != NULL) {
        memset(buf, 'a', 511);
        buf[511] = '\0';
        rc = vrmr_test_opt_read(opt, buf);
        (void)tap_int_eq("bounds: 511 byte option fits read_options", rc, 0);
        vrmr_rules_free_options(opt);
    }
}

static void test_encode_decode(void)
{
    char buf[512] = "";
    const char *plain =
            "accept service http from lan to dmz options comment=\"hello\"";
    char original[512] = "";

    (void)strlcpy(original, plain, sizeof(original));

    (void)strlcpy(buf, plain, sizeof(buf));
    tap_int_eq("encode: no error", vrmr_rules_encode_rule(buf, sizeof(buf)), 0);
    tap_non_null("encode: quote is escaped", strstr(buf, "\\\""));

    tap_int_eq("decode: no error", vrmr_rules_decode_rule(buf, sizeof(buf)), 0);
    tap_str_eq("codec: round trip restores the line", buf, original);

    /* encoding twice must not escape the escape */
    (void)strlcpy(buf, plain, sizeof(buf));
    (void)vrmr_rules_encode_rule(buf, sizeof(buf));
    char once[512] = "";
    (void)strlcpy(once, buf, sizeof(once));
    (void)vrmr_rules_encode_rule(buf, sizeof(buf));
    tap_str_eq("codec: encoding is idempotent", buf, once);

    /* decoding a line that was never encoded leaves it alone */
    (void)strlcpy(buf, "accept service http from lan to dmz", sizeof(buf));
    (void)strlcpy(once, buf, sizeof(once));
    (void)vrmr_rules_decode_rule(buf, sizeof(buf));
    tap_str_eq("codec: decode of plain line is a no-op", buf, once);
}

static void test_assemble_roundtrip(void)
{
    char *line1 = NULL, *line2 = NULL;
    struct vrmr_rule *rule =
            vrmr_test_rule_parse("accept service http from lan to dmz.host1 "
                                 "options limit=10/sec,in_int=\"eth0\"\n");

    tap_non_null("assemble: rule with options parses", rule);
    if (rule == NULL)
        return;

    line1 = vrmr_rules_assemble_rule(rule);
    tap_non_null("assemble: produces a line", line1);

    struct vrmr_rule *again =
            line1 != NULL ? vrmr_test_rule_parse(line1) : NULL;
    tap_non_null("assemble: output parses again", again);
    if (again != NULL) {
        (void)tap_int_eq(
                "assemble: action survives", again->action, rule->action);
        (void)tap_str_eq(
                "assemble: service survives", again->service, rule->service);
        (void)tap_str_eq("assemble: from survives", again->from, rule->from);
        (void)tap_str_eq("assemble: to survives", again->to, rule->to);
        tap_non_null("assemble: options survive", again->opt);
        if (again->opt != NULL) {
            (void)tap_int_eq(
                    "assemble: limit value survives", again->opt->limit, 10u);
            (void)tap_str_eq("assemble: limit unit survives",
                    again->opt->limit_unit, "sec");
            (void)tap_str_eq(
                    "assemble: in_int survives", again->opt->in_int, "eth0");
        }

        /* second pass must be a fixed point */
        line2 = vrmr_rules_assemble_rule(again);
        (void)tap_str_eq("assemble: assembling is stable", line2, line1);
        free(line2);
        vrmr_test_rule_free(again);
    }

    free(line1);
    vrmr_test_rule_free(rule);
}

/* Finding 168: bounce consumes listenport/remoteport, so assembling a bounce
 * rule has to keep them. */
static void test_assemble_bounce_ports(void)
{
    char *line1 = NULL, *line2 = NULL;
    struct vrmr_rule *rule = vrmr_test_rule_parse(
            "bounce service http from lan to dmz options "
            "via_int=\"dmz\",listenport=\"8080\",remoteport=\"80\"\n");
    struct vrmr_portdata *port = NULL;

    tap_non_null("assemble: bounce with ports parses", rule);
    if (rule == NULL)
        return;

    line1 = vrmr_rules_assemble_rule(rule);
    tap_non_null("assemble: bounce produces a line", line1);

    struct vrmr_rule *again =
            line1 != NULL ? vrmr_test_rule_parse(line1) : NULL;
    tap_non_null("assemble: bounce output parses again", again);
    if (again != NULL && again->opt != NULL) {
        (void)tap_str_eq(
                "assemble: bounce via survives", again->opt->via_int, "dmz");
        (void)tap_int_eq(
                "assemble: bounce listenport survives", again->opt->listenport,
                1);
        (void)tap_int_eq(
                "assemble: bounce remoteport survives", again->opt->remoteport,
                1);
        (void)tap_int_eq("assemble: bounce keeps one listenport",
                again->opt->ListenportList.len, 1);
        (void)tap_int_eq("assemble: bounce keeps one remoteport",
                again->opt->RemoteportList.len, 1);

        port = vrmr_test_port_first(&again->opt->ListenportList);
        tap_non_null("assemble: bounce listenport entry", port);
        if (port != NULL)
            (void)tap_int_eq(
                    "assemble: bounce listenport value", port->dst_low, 8080);

        port = vrmr_test_port_first(&again->opt->RemoteportList);
        tap_non_null("assemble: bounce remoteport entry", port);
        if (port != NULL)
            (void)tap_int_eq(
                    "assemble: bounce remoteport value", port->dst_low, 80);

        line2 = vrmr_rules_assemble_rule(again);
        (void)tap_str_eq("assemble: bounce assembling is stable", line2, line1);
        free(line2);
        vrmr_test_rule_free(again);
    }

    free(line1);
    vrmr_test_rule_free(rule);
}

/* Finding 352: the parser keeps options that only apply to another action, so
 * assembling has to emit them instead of dropping them on save. */
static void test_assemble_action_mismatched_options(void)
{
    char *line1 = NULL, *line2 = NULL;
    struct vrmr_rule *again = NULL;
    struct vrmr_rule *rule = vrmr_test_rule_parse(
            "accept service http from lan to dmz options "
            "via_int=\"eth0\",chain=\"cust\",nfqueuenum=\"5\","
            "nflognum=\"2\",rejecttype=\"tcp-reset\","
            "redirectport=\"8080\",listenport=\"80\",remoteport=\"443\","
            "loglimit=25,logprefix=\"WEB\"\n");

    tap_non_null("assemble: mismatched options line parses", rule);
    if (rule == NULL)
        return;

    line1 = vrmr_rules_assemble_rule(rule);
    tap_non_null("assemble: mismatched options assemble", line1);

    again = line1 != NULL ? vrmr_test_rule_parse(line1) : NULL;
    tap_non_null("assemble: mismatched options output parses again", again);
    if (again != NULL && again->opt != NULL) {
        (void)tap_str_eq("assemble: mismatched via_int survives",
                again->opt->via_int, "eth0");
        (void)tap_str_eq(
                "assemble: mismatched chain survives", again->opt->chain, "cust");
        (void)tap_int_eq("assemble: mismatched nfqueuenum survives",
                again->opt->nfqueue_num, 5);
        (void)tap_int_eq("assemble: mismatched nflognum survives",
                again->opt->nflog_num, 2);
        (void)tap_int_eq("assemble: mismatched rejecttype flag survives",
                again->opt->reject_option, 1);
        (void)tap_str_eq("assemble: mismatched rejecttype value survives",
                again->opt->reject_type, "tcp-reset");
        (void)tap_int_eq("assemble: mismatched redirectport survives",
                again->opt->redirectport, 8080);
        (void)tap_int_eq("assemble: mismatched listenport survives",
                again->opt->listenport, 1);
        (void)tap_int_eq("assemble: mismatched remoteport survives",
                again->opt->remoteport, 1);
        (void)tap_int_eq("assemble: mismatched loglimit survives",
                again->opt->loglimit, 25);
        (void)tap_str_eq("assemble: mismatched logprefix survives",
                again->opt->logprefix, "WEB");

        line2 = vrmr_rules_assemble_rule(again);
        (void)tap_str_eq("assemble: mismatched assembling is stable", line2,
                line1);
        free(line2);
    }
    vrmr_test_rule_free(again);
    free(line1);
    vrmr_test_rule_free(rule);
}

/* Finding 352: an NFQUEUE rule without a queue number must not gain an
 * nfqueuenum="0" option on save. */
static void test_assemble_nfqueue_default_options(void)
{
    struct vrmr_rule *rule =
            vrmr_test_rule_parse("nfqueue service http from lan to dmz\n");
    struct vrmr_rule *again = NULL;
    char *line1 = NULL;

    tap_non_null("assemble: nfqueue without options parses", rule);
    if (rule == NULL)
        return;

    line1 = vrmr_rules_assemble_rule(rule);
    tap_non_null("assemble: nfqueue without options assembles", line1);
    if (line1 != NULL) {
        (void)tap_ok(strstr(line1, "nfqueuenum") == NULL,
                "assemble: nfqueue without a number invents none");
        again = vrmr_test_rule_parse(line1);
        tap_non_null("assemble: nfqueue output parses again", again);
        if (again != NULL)
            tap_is_null("assemble: nfqueue output stays without options",
                    again->opt);
        vrmr_test_rule_free(again);
        free(line1);
    }
    vrmr_test_rule_free(rule);
}

/*
 * Finding 124: the parser accepts up to 255 option bytes, but the canonical
 * options string adds quotes and separators and can therefore be longer. It
 * must assemble without dropping the options on the floor.
 */
static void test_assemble_long_options(void)
{
    char comment[59] = "";
    char line[1024] = "";
    struct vrmr_rule *rule = NULL;
    struct vrmr_rule *again = NULL;
    char *options = NULL, *assembled = NULL;

    memset(comment, 'A', sizeof(comment) - 1);
    (void)snprintf(line, sizeof(line),
            "drop service ssh from lan to wan options "
            "comment=\"%s\",log,loglimit=25,logprefix=\"WEB\",limit=100/sec,"
            "burst=5,nfmark=123,prio=3,in_max=1kbit,out_max=1kbit,"
            "in_min=1kbit,out_min=1kbit,in_int=\"eth0\",out_int=\"eth1\","
            "random",
            comment);

    rule = vrmr_test_rule_parse(line);
    tap_non_null("assemble: parser accepts long options", rule);
    if (rule == NULL)
        return;
    tap_non_null("assemble: long options parsed", rule->opt);
    if (rule->opt == NULL) {
        vrmr_test_rule_free(rule);
        return;
    }

    options = vrmr_rules_assemble_options_string(rule->opt, "drop");
    tap_non_null("assemble: long options string assembles", options);
    free(options);

    assembled = vrmr_rules_assemble_rule(rule);
    tap_non_null("assemble: long options rule assembles", assembled);
    if (assembled != NULL) {
        (void)tap_ok(strstr(assembled, " options ") != NULL,
                "assemble: long rule keeps its options");

        again = vrmr_test_rule_parse(assembled);
        tap_non_null("assemble: long options output parses again", again);
        if (again != NULL) {
            tap_non_null("assemble: long options survive", again->opt);
            if (again->opt != NULL) {
                (void)tap_int_eq("assemble: long log survives",
                        again->opt->rule_log, 1);
                (void)tap_int_eq("assemble: long limit survives",
                        again->opt->limit, 100u);
                (void)tap_int_eq("assemble: long burst survives",
                        again->opt->burst, 5u);
                (void)tap_int_eq("assemble: long nfmark survives",
                        again->opt->nfmark, 123u);
                (void)tap_int_eq("assemble: long prio survives",
                        again->opt->prio, 3u);
                (void)tap_int_eq("assemble: long random survives",
                        again->opt->random, 1);
                (void)tap_str_eq("assemble: long in_int survives",
                        again->opt->in_int, "eth0");
                (void)tap_str_eq("assemble: long out_int survives",
                        again->opt->out_int, "eth1");
                (void)tap_str_eq("assemble: long comment survives",
                        again->opt->comment, comment);
            }
            vrmr_test_rule_free(again);
        }
        free(assembled);
    }
    vrmr_test_rule_free(rule);
}

int main(void)
{
    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    test_basic_line();
    test_inactive_line();
    test_separator();
    test_action_names();
    test_ruletypes();
    test_protect_lines();
    test_bad_lines();
    test_option_parse_failure_cleanup();
    test_options_keyword();
    test_overlong_tokens();
    test_parser_token_bounds();
    test_protect_parsers_past_nul();
    test_line_length_guard();
    test_codec_and_options_bounds();
    test_encode_decode();
    test_assemble_roundtrip();
    test_assemble_bounce_ports();
    test_assemble_action_mismatched_options();
    test_assemble_nfqueue_default_options();
    test_assemble_long_options();

    vrmr_test_teardown();

    return tap_finish();
}
