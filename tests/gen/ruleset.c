/* Tier 1: generate a ruleset from a fixture tree and compare it against the
 * golden file. Nothing runs as root and no iptables is needed. */

#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "vuurmuur.h"
#include "main.h"

#include "sandbox.h"
#include "tap.h"
#include "vrmr_test.h"

static char actual[768 * 1024];

static struct vrmr_ctx vctx;

/* one assertion, with a formatted description */
static void t_ok(int cond, const char *fmt, ...) ATTR_FMT_PRINTF(2, 3);

static void t_ok(int cond, const char *fmt, ...)
{
    char msg[512] = "";
    va_list ap;

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    tap_ok(cond, msg);
}

static char *read_file(const char *path, size_t *len)
{
    struct stat st;
    char *buf;
    FILE *fp = fopen(path, "r");

    *len = 0;

    if (fp == NULL)
        return NULL;

    if (fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode) ||
            st.st_size > 64 * 1024 * 1024) {
        fclose(fp);
        return NULL;
    }

    if ((buf = malloc((size_t)st.st_size + 1)) == NULL) {
        fclose(fp);
        return NULL;
    }

    *len = fread(buf, 1, (size_t)st.st_size, fp);
    buf[*len] = '\0';
    fclose(fp);

    return buf;
}

/* First line that differs, with one line of context from both sides. */
static void report_diff(const char *want, const char *got)
{
    char wl[256] = "", gl[256] = "";
    size_t line = 1, n = 0;
    const char *a = want, *b = got;

    while (*a != '\0' && *b != '\0' && *a == *b) {
        if (*a == '\n')
            line++;
        a++;
        b++;
    }

    for (n = 0; n < sizeof(wl) - 2 && a[n] != '\0' && a[n] != '\n'; n++)
        wl[n] = a[n];
    for (n = 0; n < sizeof(gl) - 2 && b[n] != '\0' && b[n] != '\n'; n++)
        gl[n] = b[n];

    tap_note("first difference at line %zu", line);
    tap_note("golden: %s", wl);
    tap_note("actual: %s", gl);
}

static int write_file(const char *path, const char *buf, size_t len)
{
    FILE *fp = fopen(path, "w");

    if (fp == NULL) {
        fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        return -1;
    }

    if (fwrite(buf, 1, len, fp) != len) {
        fclose(fp);
        return -1;
    }

    fclose(fp);
    return 0;
}

/* One full pass over the fixture: context, config, objects, analyze, apply, then render
 * into `actual`. Returns the rendered length or -1 after reporting. It tears its own
 * context down, so a case can be generated twice from one sandbox - which is how the
 * driver shows generation is a function of the fixture rather than of the run. */
static int generate_once(const char *name)
{
    int len, result;

    if (vrmr_test_setup_ctx(&vctx, "vuurmuur") != 0) {
        t_ok(0, "%s: vrmr_test_setup_ctx failed", name);
        return -1;
    }

    result = vrmr_init_config(&vctx.conf);
    if (result < VRMR_CNF_OK) {
        t_ok(0, "%s: config result %d", name, result);
        return -1;
    }

    /* normally set in main() of the daemon */
    (void)strlcpy(version_string, VUURMUUR_VERSION, sizeof(version_string));

    /* the capability probe cannot answer meaningfully here: assume a kernel
     * with everything the engine uses, which is what production targets */
    vctx.conf.vrmr_check_iptcaps = FALSE;

    if (vrmr_backends_load(&vctx.conf, &vctx) < 0) {
        t_ok(0, "%s: vrmr_backends_load failed", name);
        return -1;
    }
    if (vrmr_services_load(&vctx, &vctx.services, &vctx.reg) < 0) {
        t_ok(0, "%s: vrmr_services_load failed", name);
        return -1;
    }
    if (vrmr_interfaces_load(&vctx, &vctx.interfaces) < 0) {
        t_ok(0, "%s: vrmr_interfaces_load failed", name);
        return -1;
    }
    if (vrmr_zones_load(&vctx, &vctx.zones, &vctx.interfaces, &vctx.reg) < 0) {
        t_ok(0, "%s: vrmr_zones_load failed", name);
        return -1;
    }

    (void)vrmr_blocklist_init_list(&vctx, &vctx.conf, &vctx.zones,
            &vctx.blocklist, /*load_ips*/ FALSE, /*no_refcnt*/ FALSE);

    if (vrmr_rules_init_list(&vctx, &vctx.conf, &vctx.rules, &vctx.reg) < 0) {
        t_ok(0, "%s: vrmr_rules_init_list failed", name);
        return -1;
    }

    /* only the apply phase is interesting: loading created no ruleset */
    vrmr_test_effects_reset();

    if (analyze_all_rules(&vctx, &vctx.rules) < 0) {
        t_ok(0, "%s: analyze_all_rules failed", name);
        return -1;
    }
    if (load_ruleset(&vctx) < 0) {
        t_ok(0, "%s: load_ruleset failed", name);
        return -1;
    }

    len = vrmr_test_render(actual, sizeof(actual));
    if (len < 0) {
        t_ok(0, "%s: render overflow", name);
        return -1;
    }

    (void)vrmr_backends_unload(&vctx.conf, &vctx);
    (void)vrmr_list_cleanup(&vctx.blocklist.list);
    vrmr_rules_cleanup_list(&vctx.rules);
    vrmr_destroy_zonedatalist(&vctx.zones);
    vrmr_destroy_interfaceslist(&vctx.interfaces);
    vrmr_destroy_serviceslist(&vctx.services);
    vrmr_test_teardown_ctx(&vctx);

    if (len < 0) {
        t_ok(0, "%s: render overflow", name);
        return -1;
    }

    return len;
}

/* Count and echo the fixture complaints the capture layer recorded. */
static int fixture_problems(const char *artifact)
{
    const char *p = artifact;
    static const char *const marks[] = {"# no fixture:", "# bad fixture:",
        "# unreadable:", "# too large:", NULL};
    int n = 0, i;

    while ((p = strstr(p, "\n#")) != NULL) {
        p++;
        for (i = 0; marks[i] != NULL; i++) {
            if (strncmp(p, marks[i], strlen(marks[i])) == 0) {
                const char *e = strchr(p, '\n');

                tap_note("%.*s", (int)(e != NULL ? (size_t)(e - p) : strlen(p)),
                        p);
                n++;
                break;
            }
        }
    }

    return n;
}

#ifndef IPV6_ENABLED
/* A --disable-ipv6 build emits only the IPv4 phase. The canonical golden was
 * generated with IPv6 enabled, so derive the expected artifact by removing
 * exactly the lines the compiled-out IPv6 phase contributes: the IPv6 sysctl
 * and restore side effects, the repeated conntrack sysctl, and the whole
 * # RULESET-2 section. The IPv4 output is still byte-compared. */
static char *golden_without_ipv6(
        const char *golden, size_t len, size_t *out_len)
{
    static const char v6_forward[] =
            "exec: /sbin/sysctl -w net.ipv6.conf.all.forwarding=";
    static const char v6_pipe[] = "pipe: /sbin/ip6tables-restore";
    static const char acct[] =
            "exec: /sbin/sysctl -w net.netfilter.nf_conntrack_acct=1";
    char *out = malloc(len + 1);
    const char *p = golden;
    size_t o = 0;
    int in_v6 = 0, acct_seen = 0;

    if (out == NULL)
        return NULL;

    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t l = (nl != NULL) ? (size_t)(nl - p) + 1 : strlen(p);

        if (l >= 11 && memcmp(p, "# RULESET-2", 11) == 0) {
            in_v6 = 1;
            p += l;
            continue;
        }
        if (in_v6) {
            if (l >= 11 && memcmp(p, "# Completed", 11) == 0)
                in_v6 = 0;
            p += l;
            continue;
        }
        if (l >= sizeof(v6_forward) - 1 &&
                memcmp(p, v6_forward, sizeof(v6_forward) - 1) == 0) {
            p += l;
            continue;
        }
        if (l >= sizeof(v6_pipe) - 1 &&
                memcmp(p, v6_pipe, sizeof(v6_pipe) - 1) == 0) {
            p += l;
            continue;
        }
        if (l >= sizeof(acct) - 1 &&
                memcmp(p, acct, sizeof(acct) - 1) == 0) {
            if (acct_seen++) {
                p += l;
                continue;
            }
        }
        memcpy(out + o, p, l);
        o += l;
        p += l;
    }
    out[o] = '\0';
    *out_len = o;
    return out;
}
#endif /* !IPV6_ENABLED */

/* The pre-rule order is a control-flow property, not just a line order in a
 * golden: a blocklist or antispoof jump after the conntrack state accepts lets
 * an established flow bypass the chain. Check the generated chains directly,
 * for both filter tables, so a golden update cannot quietly move it back. */
struct filter_order {
    int rules;
    int accept;
    int blocklist;
    int antispoof;
};

static int line_contains(const char *line, size_t len, const char *needle)
{
    size_t i, n = strlen(needle);

    if (n == 0 || n > len)
        return 0;
    for (i = 0; i + n <= len; i++) {
        if (memcmp(line + i, needle, n) == 0)
            return 1;
    }
    return 0;
}

static int chain_slot(const char *line, size_t len)
{
    static const char *const chains[] = {"INPUT", "FORWARD", "OUTPUT"};
    size_t n = 0;
    int i;

    if (len < 4 || memcmp(line, "-A ", 3) != 0)
        return -1;
    while (3 + n < len && line[3 + n] != ' ' && line[3 + n] != '\t')
        n++;
    for (i = 0; i < 3; i++) {
        if (strlen(chains[i]) == n && memcmp(line + 3, chains[i], n) == 0)
            return i;
    }
    return -1;
}

static void check_filter_order(const char *name, const char *artifact)
{
    static const char *const chains[] = {"INPUT", "FORWARD", "OUTPUT"};
    struct filter_order order[3];
    char detail[256] = "";
    const char *p = artifact;
    int ok = 1, in_filter = 0, sections = 0;

    memset(order, 0, sizeof(order));

    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - p) : strlen(p);
        const char *next = (nl != NULL) ? nl + 1 : p + len;

        if (len == 7 && memcmp(p, "*filter", 7) == 0) {
            memset(order, 0, sizeof(order));
            in_filter = 1;
            sections++;
        } else if (in_filter && len == 6 && memcmp(p, "COMMIT", 6) == 0) {
            const char *ipv = (sections == 1) ? "IPv4" : "IPv6";
            int c;

            for (c = 0; c < 3; c++) {
                if (ok && order[c].accept == 0) {
                    ok = 0;
                    snprintf(detail, sizeof(detail),
                            "%s %s: no stateful ACCEPT/RELATED rule found",
                            ipv, chains[c]);
                } else if (ok && order[c].blocklist == 0) {
                    ok = 0;
                    snprintf(detail, sizeof(detail),
                            "%s %s: BLOCKLIST jump missing", ipv,
                            chains[c]);
                } else if (ok && order[c].antispoof == 0) {
                    ok = 0;
                    snprintf(detail, sizeof(detail),
                            "%s %s: ANTISPOOF jump missing", ipv,
                            chains[c]);
                } else if (ok && order[c].blocklist != 0 &&
                           order[c].blocklist > order[c].accept) {
                    ok = 0;
                    snprintf(detail, sizeof(detail),
                            "%s %s: BLOCKLIST jump (rule %d) after "
                            "stateful accept (rule %d)", ipv, chains[c],
                            order[c].blocklist, order[c].accept);
                } else if (ok && order[c].antispoof > order[c].accept) {
                    ok = 0;
                    snprintf(detail, sizeof(detail),
                            "%s %s: ANTISPOOF jump (rule %d) after "
                            "stateful accept (rule %d)", ipv, chains[c],
                            order[c].antispoof, order[c].accept);
                }
            }
            in_filter = 0;
        } else if (in_filter) {
            int c = chain_slot(p, len);

            if (c >= 0) {
                order[c].rules++;
                if (order[c].accept == 0 &&
                        ((line_contains(p, len, "--ctstate ESTABLISHED") &&
                                 line_contains(p, len, "-j ACCEPT")) ||
                                (line_contains(p, len, "--ctstate RELATED") &&
                                        line_contains(
                                                p, len, "-j NEWACCEPT"))))
                    order[c].accept = order[c].rules;
                if (order[c].blocklist == 0 &&
                        line_contains(p, len, " -j BLOCKLIST"))
                    order[c].blocklist = order[c].rules;
                if (order[c].antispoof == 0 &&
                        line_contains(p, len, " -j ANTISPOOF"))
                    order[c].antispoof = order[c].rules;
            }
        }
        p = next;
    }

#ifdef IPV6_ENABLED
    if (ok && sections < 2) {
        ok = 0;
        snprintf(detail, sizeof(detail),
                "expected IPv4 and IPv6 filter tables, found %d", sections);
    }
#else
    if (ok && sections < 1) {
        ok = 0;
        snprintf(detail, sizeof(detail),
                "expected an IPv4 filter table, found %d", sections);
    }
#endif

    t_ok(ok, "%s: blocklist/antispoof jumps precede stateful accepts", name);
    if (!ok)
        tap_note("%s", detail);
}

/* Properties that must hold for every generated ruleset regardless of the
 * golden: a prerule cannot whitelist all of a protocol before the operator's
 * rules, an IPv6 address cannot carry an IPv4 /32 netmask, portfw from=any
 * must not turn into an unscoped FORWARD accept, and no tc class may be
 * emitted with a zero rate. */
static void check_generation_invariants(const char *name, const char *artifact)
{
    const char *p = artifact;

    if (name == NULL)
        name = "";
    int bare_icmpv6 = 0, bad_mask = 0;
    int unscoped_pf = 0;
#ifdef IPV6_ENABLED
    int v6_block_s = 0, v6_block_d = 0;
#endif
    int dynamic_addr = 0;
    int zero_rate = 0;
    int fw_bad_out = 0, fw_accepts = 0;
    int host_bad_in = 0, host_accepts = 0;
    int dhcp_rule = 0, antispoof_inact = 0;
    int ipv6only_v4 = 0;
#ifdef IPV6_ENABLED
    int ipv6only_v6 = 0;
#endif
    int drop_classify = 0, drop_filter = 0;
    char detail[256] = "";

    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - p) : strlen(p);
        const char *next = (nl != NULL) ? nl + 1 : p + len;

        if (len > 3 && memcmp(p, "-A ", 3) == 0 &&
                line_contains(p, len, "-p icmpv6 -j ACCEPT")) {
            bare_icmpv6 = 1;
            snprintf(detail, sizeof(detail), "%.*s", (int)len, p);
        }
        if (len > 3 && memcmp(p, "-A ", 3) == 0 &&
                (line_contains(p, len, "-s dynamic") ||
                        line_contains(p, len, "-d dynamic")))
            dynamic_addr = 1;
        if (len > 3 && memcmp(p, "-A ", 3) == 0) {
            const char *a = strstr(p, " -s ");
            const char *b = strstr(p, " -d ");
            const char *q = (a != NULL && (b == NULL || a < b)) ? a : b;

            if (q != NULL && q + 4 < p + len) {
                const char *e = q + 4;

                while (e < p + len && *e != ' ' && *e != '\t')
                    e++;
                if (memchr(q + 4, ':', (size_t)(e - (q + 4))) != NULL &&
                        (size_t)(e - (q + 4)) > strlen("/255.255.255.255") &&
                        memcmp(e - strlen("/255.255.255.255"),
                                "/255.255.255.255",
                                strlen("/255.255.255.255")) == 0)
                    bad_mask = 1;
            }
        }
        if (strcmp(name, "portfw_any") == 0 && len > 10 &&
                memcmp(p, "-A FORWARD ", 11) == 0 &&
                line_contains(p, len, " -d 10.0.0.10/255.255.255.255") &&
                line_contains(p, len, " -j NEWACCEPT") &&
                !line_contains(p, len, " -i "))
            unscoped_pf = 1;
#ifdef IPV6_ENABLED
        if (line_contains(p, len, "-s 2001:db8::1/128 -j BLOCK"))
            v6_block_s = 1;
        if (line_contains(p, len, "-d 2001:db8::1/128 -j BLOCK"))
            v6_block_d = 1;
#endif
        if (line_contains(p, len, "htb rate 0kbit"))
            zero_rate = 1;

        /* Finding 326: the firewall source address and device must belong to
         * the same interface, and only the interfaces selected by out_int may
         * get a rule */
        if (strcmp(name, "fwoutint") == 0 && len > 10 &&
                memcmp(p, "-A OUTPUT ", 10) == 0 &&
                line_contains(p, len, "--dport 80") &&
                line_contains(p, len, "-j NEWACCEPT")) {
            fw_accepts++;
            if ((line_contains(p, len, " -o eth0") &&
                        !line_contains(
                                p, len, " -s 10.0.0.1/255.255.255.255")) ||
                    (line_contains(p, len, " -o eth1") &&
                        !line_contains(
                                p, len, " -s 10.1.0.1/255.255.255.255")))
                fw_bad_out = 1;
        }

        /* Finding 327: only the interface selected by in_int may get a rule,
         * with the firewall address of that same interface */
        if (strcmp(name, "hostin") == 0 && len > 9 &&
                memcmp(p, "-A INPUT ", 9) == 0 &&
                line_contains(p, len, "--dport 80") &&
                line_contains(p, len, "-j NEWACCEPT")) {
            host_accepts++;
            if ((line_contains(p, len, " -i eth0") &&
                        line_contains(
                                p, len, " -s 10.0.0.10/255.255.255.255") &&
                        !line_contains(
                                p, len, " -d 10.0.0.1/255.255.255.255")) ||
                    (line_contains(p, len, " -i eth1") &&
                        line_contains(
                                p, len, " -s 10.0.0.10/255.255.255.255") &&
                        !line_contains(
                                p, len, " -d 10.1.0.1/255.255.255.255")))
                host_bad_in = 1;
        }

        /* Finding 301: an inactive network or zone gets no DHCP rules; the
         * antispoofing rule of an inactive network stays */
        if ((strcmp(name, "protect-dhcp-net") == 0 ||
                    strcmp(name, "protect-dhcp-zone") == 0) &&
                (line_contains(p, len, "--dport 67") ||
                        line_contains(p, len, "--dport 68") ||
                        line_contains(p, len, "--sport 67") ||
                        line_contains(p, len, "--sport 68")))
            dhcp_rule = 1;
        if (strcmp(name, "protect-dhcp-net") == 0 &&
                memcmp(p, "-A ANTISPOOF ", 13) == 0 &&
                line_contains(p, len, "-i eth1") &&
                line_contains(p, len, "-j DROP"))
            antispoof_inact = 1;

        /* Finding 302: an IPv6-only object emits no IPv4 rule, and its IPv6
         * rule is really there */
        if ((strcmp(name, "ipv6only-host") == 0 ||
                    strcmp(name, "ipv6only-net") == 0) &&
                line_contains(p, len, "--dport 80")) {
            if (line_contains(p, len, "10.0.0.0/255.255.255.0") ||
                    line_contains(p, len, "10.1.0.0/255.255.255.0") ||
                    line_contains(p, len, "10.0.0.10/"))
                ipv6only_v4 = 1;
#ifdef IPV6_ENABLED
            if (strcmp(name, "ipv6only-host") == 0 &&
                    line_contains(p, len, "2001:db8:1::16/128"))
                ipv6only_v6 = 1;
            if (strcmp(name, "ipv6only-net") == 0 &&
                    line_contains(p, len, "2001:db8:9::/64"))
                ipv6only_v6 = 1;
#endif
        }

        /* Finding 347: a drop rule with shaping options creates neither a
         * CLASSIFY rule nor a class, while its DROP rule is still emitted */
        if (strcmp(name, "shaping-drop") == 0) {
            if (line_contains(p, len, "CLASSIFY") &&
                    line_contains(p, len, "--dport 80"))
                drop_classify = 1;
            if (line_contains(p, len, "--dport 80") &&
                    line_contains(p, len, " -j DROP"))
                drop_filter = 1;
        }
        p = next;
    }

    t_ok(!bare_icmpv6, "%s: no unrestricted ICMPv6 accept prerule", name);
    if (bare_icmpv6)
        tap_note("%s", detail);
    t_ok(!dynamic_addr,
            "%s: no rule matches the literal dynamic address", name);
    t_ok(!bad_mask, "%s: IPv6 blocklist addresses use IPv6 prefix masks", name);
    if (strcmp(name, "portfw_any") == 0) {
        t_ok(!unscoped_pf,
                "%s: portfw from=any emits no unscoped FORWARD NEWACCEPT",
                name);
    }
#ifdef IPV6_ENABLED
    if (strcmp(name, "blocklist6") == 0) {
        t_ok(v6_block_s && v6_block_d,
                "%s: IPv6 blocklist entries emit source and destination rules",
                name);
    }
#endif
    t_ok(!zero_rate, "%s: no tc class is created with a 0kbit rate", name);
    if (strcmp(name, "fwoutint") == 0) {
        t_ok(!fw_bad_out,
                "%s: every OUTPUT rule uses the firewall address of its "
                "interface",
                name);
        t_ok(fw_accepts == 4,
                "%s: out_int emits the selected interfaces only", name);
    }
    if (strcmp(name, "hostin") == 0) {
        t_ok(!host_bad_in,
                "%s: every INPUT rule uses the firewall address of its "
                "interface",
                name);
        t_ok(host_accepts == 6,
                "%s: in_int emits the selected interfaces only", name);
    }
    if (strcmp(name, "protect-dhcp-net") == 0 ||
            strcmp(name, "protect-dhcp-zone") == 0) {
        t_ok(!dhcp_rule, "%s: inactive network or zone gets no DHCP rules",
                name);
    }
    if (strcmp(name, "protect-dhcp-net") == 0) {
        t_ok(antispoof_inact,
                "%s: anti-spoofing stays for an inactive network", name);
    }
    if (strcmp(name, "ipv6only-host") == 0 ||
            strcmp(name, "ipv6only-net") == 0) {
        t_ok(!ipv6only_v4,
                "%s: an IPv6-only object emits no IPv4 rule", name);
#ifdef IPV6_ENABLED
        t_ok(ipv6only_v6,
                "%s: an IPv6-only object emits its IPv6 rule", name);
#endif
    }
    if (strcmp(name, "shaping-drop") == 0) {
        t_ok(!drop_classify,
                "%s: a drop rule with shaping options emits no CLASSIFY",
                name);
        t_ok(drop_filter, "%s: the drop rule is still in the filter table",
                name);
    }
}

/* One artifact per case from the forward pass, kept for the reverse pass in
 * main(). Only the text is reused, never the sandbox. */
struct kept {
    char *name;
    char *text;
    int len;
};

static struct kept *kept;
static size_t n_kept;
static size_t kept_cap;

static int keep_artifact(const char *name, const char *text, int len)
{
    if (n_kept == kept_cap) {
        size_t new_cap = kept_cap == 0 ? 32 : kept_cap * 2;
        struct kept *grown = realloc(kept, new_cap * sizeof(*kept));

        if (grown == NULL)
            return -1;
        kept = grown;
        kept_cap = new_cap;
    }

    char *copy_name = strdup(name);
    char *copy_text = malloc((size_t)len);
    if (copy_name == NULL || copy_text == NULL) {
        free(copy_name);
        free(copy_text);
        return -1;
    }
    memcpy(copy_text, text, (size_t)len);

    kept[n_kept].name = copy_name;
    kept[n_kept].text = copy_text;
    kept[n_kept].len = len;
    n_kept++;
    return 0;
}

static int run_case(const char *cases_dir, const char *golden_dir,
        const char *name, int update)
{
    char golden_path[PATH_MAX], path[PATH_MAX];
    char *golden = NULL, *first = NULL;
    size_t golden_len = 0;
    int len = 0, len2 = 0, n_bad = 0;

    snprintf(golden_path, sizeof(golden_path), "%s/%s.txt", golden_dir, name);

    if (vrmr_test_sandbox_setup(cases_dir, name) != 0) {
        t_ok(0, "%s: sandbox setup failed", name);
        goto out;
    }

    tap_note("== %s", name);

    len = generate_once(name);
    if (len < 0)
        goto out;

    /* A read with no fixture answers as an empty listing, which is what a
     * kernel without the table answers too, so the commands alone cannot tell
     * the two apart. The names are in the artifact's # fixtures block, and such
     * a generation must not become truth - least of all under --update. */
    n_bad = fixture_problems(actual);
    if (n_bad > 0) {
        t_ok(0, "%s: %d fixture problem(s), golden untouched", name, n_bad);
        goto out;
    }

    /* A golden is only an oracle if generation is a function of the fixture. Snapshot one
     * pass, run it again from the same sandbox, and require the two to be byte-identical: a
     * difference is a dependence the corpus would freeze in place, and a golden that moves
     * between runs is worth less than no golden. */
    first = malloc((size_t)len + 1);
    if (first == NULL) {
        t_ok(0, "%s: out of memory", name);
        goto out;
    }
    memcpy(first, actual, (size_t)len);

    len2 = generate_once(name);
    if (len2 < 0)
        goto out;

    t_ok(len2 == len && memcmp(first, actual, (size_t)len) == 0,
        "%s: two generations of one fixture are byte-identical (%d vs %d bytes)",
        name, len, len2);

    check_filter_order(name, actual);
    check_generation_invariants(name, actual);
#ifndef IPV6_ENABLED
    t_ok(strstr(actual, "# RULESET-2") == NULL &&
                    strstr(actual, "/sbin/ip6tables-restore") == NULL &&
                    strstr(actual, "net.ipv6.conf.all.forwarding") == NULL,
            "%s: IPv4-only build omits the IPv6 ruleset and restore", name);
#endif

    if (len > 0 && keep_artifact(name, first, len) != 0)
        t_ok(0, "%s: out of memory keeping artifact for the reverse pass",
                name);

    if (update) {
        if (write_file(golden_path, actual, (size_t)len) != 0) {
            t_ok(0, "%s: cannot write golden", name);
            goto out;
        }
        t_ok(1, "%s (golden written)", name);
        goto out;
    }

    if ((golden = read_file(golden_path, &golden_len)) == NULL) {
        t_ok(0, "%s: no golden in %s", name, golden_path);
        goto out;
    }

#ifndef IPV6_ENABLED
    {
        size_t filtered_len = 0;
        char *filtered = golden_without_ipv6(golden, golden_len, &filtered_len);

        if (filtered == NULL) {
            t_ok(0, "%s: out of memory", name);
            goto out;
        }
        free(golden);
        golden = filtered;
        golden_len = filtered_len;
    }
#endif

    if (golden_len == (size_t)len && memcmp(golden, actual, (size_t)len) == 0) {
        t_ok(1, "%s: matches golden", name);
    } else {
        /* into the build dir, not beside the goldens: a diff dump that reads
         * like a golden invites the wrong fix */
        (void)mkdir("failures", 0755);
        snprintf(path, sizeof(path), "failures/%s.txt", name);
        (void)write_file(path, actual, strlen(actual));
        t_ok(0, "%s: ruleset differs (see %s)", name, path);
        report_diff(golden, actual);
    }

out:
    free(golden);
    free(first);
    vrmr_test_sandbox_teardown();

    return 0;
}

int main(int argc, char **argv)
{
    const char *cases_dir = NULL, *golden_dir = NULL;
    int i, update = 0, failed = 0, cases_run = 0;

    if (argc < 3) {
        fprintf(stderr,
                "usage: %s <cases-dir> <golden-dir> [--update] [case...]\n",
                argv[0]);
        return 2;
    }

    cases_dir = argv[1];
    golden_dir = argv[2];

    for (i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--update") == 0)
            update = 1;
    }

    for (i = 3; i < argc; i++) {
        int r;

        if (strcmp(argv[i], "--update") == 0)
            continue;

        cases_run++;
        r = run_case(cases_dir, golden_dir, argv[i], update);
        if (r < 0)
            failed = 1;
    }

    if (cases_run == 0)
        t_ok(0, "no cases to run");

    /* The pair inside run_case proves a case does not depend on when it runs;
     * it cannot see state that is carried between cases, because both passes of
     * one case have the same neighbour. Anything with a process lifetime cache
     * (lib/proc.c primed by the previously parsed entry, a static counter, a
     * half reset sandbox) is invisible that way and shows up the moment the
     * corpus is walked in the other direction. */
    if (!update) {
        int k;

        for (k = (int)n_kept - 1; k >= 0; k--) {
            int len;

            if (vrmr_test_sandbox_setup(cases_dir, kept[k].name) != 0) {
                t_ok(0, "%s: reverse pass setup failed", kept[k].name);
                continue;
            }

            len = generate_once(kept[k].name);
            (void)vrmr_test_sandbox_teardown();

            t_ok(len == kept[k].len && len >= 0 &&
                    memcmp(kept[k].text, actual, (size_t) len) == 0,
                    "%s: a different corpus order gives the same bytes (%d vs %d)",
                    kept[k].name, len, kept[k].len);
        }
    }

    for (i = 0; i < (int)n_kept; i++) {
        free(kept[i].name);
        free(kept[i].text);
    }
    free(kept);

    return (tap_finish() != 0 || failed) ? 1 : 0;
}
