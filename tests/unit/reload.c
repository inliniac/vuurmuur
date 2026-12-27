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

/* Tier 1: reload semantics over the sandbox corpus. Covers:
 *  - deleted backend objects become inactive/removed and stop emitting rules;
 *  - objects that fail validation on reload are deactivated even when their
 *    own fields did not change;
 *  - network protect-rule service changes are detected;
 *  - a failed backend reload restores the previous backends instead of
 *    leaving NULL pointers that crash the next reload/shutdown;
 *  - an empty/invalid rules list is refused unless --force-start was given.
 */

#include "config.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "vuurmuur.h"
#include "main.h"

#include "sandbox.h"
#include "tap.h"
#include "vrmr_test.h"

static struct vrmr_ctx vctx;
static struct vrmr_shm_table dummy_shm;
static char render_buf[768 * 1024];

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

static const char *cases_root(char *buf, size_t size)
{
    const char *src = getenv("abs_srcdir");

    (void)snprintf(buf, size, "%s/cases", src != NULL ? src : ".");
    return buf;
}

static void sb_path(char *dst, size_t size, const char *rel)
{
    const char *root = getenv("VUURMUUR_SYSCONFDIR");

    (void)snprintf(dst, size, "%s/%s", root != NULL ? root : "", rel);
}

static void mkdir_parents(const char *file)
{
    char dir[PATH_MAX];
    char *p;

    (void)strlcpy(dir, file, sizeof(dir));
    for (p = dir + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
            /* reported by the following open */
        }
        *p = '/';
    }
}

static void write_rel(const char *rel, const char *content)
{
    char path[PATH_MAX];
    FILE *fp;

    sb_path(path, sizeof(path), rel);
    mkdir_parents(path);
    fp = fopen(path, "w");
    if (fp == NULL) {
        (void)fprintf(stderr, "Bail out! cannot write %s: %s\n", path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
    (void)fputs(content, fp);
    (void)fclose(fp);
    if (chmod(path, 0600) != 0)
        (void)fprintf(stderr, "# chmod %s: %s\n", path, strerror(errno));
}

static void append_rel(const char *rel, const char *extra)
{
    char path[PATH_MAX];
    FILE *fp;

    sb_path(path, sizeof(path), rel);
    fp = fopen(path, "a");
    if (fp == NULL) {
        (void)fprintf(stderr, "Bail out! cannot append %s: %s\n", path,
                strerror(errno));
        exit(EXIT_FAILURE);
    }
    (void)fputs(extra, fp);
    (void)fclose(fp);
}

static void replace_rel(const char *rel, const char *old, const char *new_str)
{
    char path[PATH_MAX];
    char *buf;
    size_t len = 0;
    struct stat st;
    FILE *fp;
    char *at;

    sb_path(path, sizeof(path), rel);
    if ((fp = fopen(path, "r")) == NULL || fstat(fileno(fp), &st) != 0) {
        (void)fprintf(stderr, "Bail out! cannot read %s\n", path);
        exit(EXIT_FAILURE);
    }
    if ((buf = malloc((size_t)st.st_size + 1)) == NULL) {
        (void)fclose(fp);
        exit(EXIT_FAILURE);
    }
    len = fread(buf, 1, (size_t)st.st_size, fp);
    buf[len] = '\0';
    (void)fclose(fp);

    at = strstr(buf, old);
    if (at == NULL) {
        free(buf);
        (void)fprintf(stderr, "Bail out! '%s' not in %s\n", old, path);
        exit(EXIT_FAILURE);
    }

    if ((fp = fopen(path, "w")) == NULL) {
        free(buf);
        exit(EXIT_FAILURE);
    }
    (void)fwrite(buf, 1, (size_t)(at - buf), fp);
    (void)fputs(new_str, fp);
    (void)fputs(at + strlen(old), fp);
    (void)fclose(fp);
    (void)chmod(path, 0600);
    free(buf);
}

static void rm_rf(const char *path)
{
    struct stat st;

    if (lstat(path, &st) != 0)
        return;

    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        struct dirent *de;

        if (d != NULL) {
            while ((de = readdir(d)) != NULL) {
                char child[PATH_MAX];

                if (strcmp(de->d_name, ".") == 0 ||
                        strcmp(de->d_name, "..") == 0)
                    continue;
                if (snprintf(child, sizeof(child), "%s/%s", path,
                            de->d_name) < (int)sizeof(child))
                    rm_rf(child);
            }
            (void)closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void rm_rel(const char *rel)
{
    char path[PATH_MAX];

    sb_path(path, sizeof(path), rel);
    rm_rf(path);
}

static int load_context(void)
{
    memset(&vctx, 0, sizeof(vctx));

    if (vrmr_test_setup_ctx(&vctx, "vuurmuur") != 0) {
        t_ok(0, "context setup failed");
        return -1;
    }
    memset(&cmdline, 0, sizeof(cmdline));
    cmdline.vrmr_check_iptcaps_set = TRUE;
    cmdline.vrmr_check_iptcaps = FALSE;

    if (vrmr_init_config(&vctx.conf) < VRMR_CNF_OK) {
        t_ok(0, "initial config failed");
        return -1;
    }
    (void)strlcpy(version_string, VUURMUUR_VERSION, sizeof(version_string));
    cmdline_override_config(&vctx.conf);

    if (vrmr_backends_load(&vctx.conf, &vctx) < 0) {
        t_ok(0, "loading backends failed");
        return -1;
    }
    if (vrmr_services_load(&vctx, &vctx.services, &vctx.reg) < 0 ||
            vrmr_interfaces_load(&vctx, &vctx.interfaces) < 0 ||
            vrmr_zones_load(&vctx, &vctx.zones, &vctx.interfaces, &vctx.reg) <
                    0) {
        t_ok(0, "loading objects failed");
        return -1;
    }
    if (vrmr_blocklist_init_list(&vctx, &vctx.conf, &vctx.zones,
                &vctx.blocklist, /*load_ips*/ TRUE, /*no_refcnt*/ FALSE) < 0) {
        t_ok(0, "loading blocklist failed");
        return -1;
    }
    if (vrmr_rules_init_list(&vctx, &vctx.conf, &vctx.rules, &vctx.reg) < 0) {
        t_ok(0, "loading rules failed");
        return -1;
    }
    if (analyze_all_rules(&vctx, &vctx.rules) != 0) {
        t_ok(0, "analyzing rules failed");
        return -1;
    }
    if (load_ruleset(&vctx) < 0) {
        t_ok(0, "initial ruleset load failed");
        return -1;
    }

    memset(&dummy_shm, 0, sizeof(dummy_shm));
    shm_table = &dummy_shm;
    sem_id = -1;

    vrmr_test_effects_reset();
    return 0;
}

static void unload_context(void)
{
    (void)vrmr_backends_unload(&vctx.conf, &vctx);
    (void)vrmr_rules_cleanup_list(&vctx.rules);
    vrmr_destroy_zonedatalist(&vctx.zones);
    vrmr_destroy_interfaceslist(&vctx.interfaces);
    vrmr_destroy_serviceslist(&vctx.services);
    (void)vrmr_list_cleanup(&vctx.blocklist.list);
    vrmr_test_teardown_ctx(&vctx);
    memset(&vctx, 0, sizeof(vctx));
    shm_table = NULL;
    sem_id = -1;
}

static int render_has(const char *needle)
{
    int len = vrmr_test_render(render_buf, sizeof(render_buf));

    return len > 0 && strstr(render_buf, needle) != NULL;
}

static struct vrmr_service *find_service(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.services.list.top; n; n = n->next) {
        struct vrmr_service *s = n->data;

        if (s != NULL && strcmp(s->name, name) == 0)
            return s;
    }
    return NULL;
}

static struct vrmr_zone *find_zone(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.zones.list.top; n; n = n->next) {
        struct vrmr_zone *z = n->data;

        if (z != NULL && strcmp(z->name, name) == 0)
            return z;
    }
    return NULL;
}

static struct vrmr_interface *find_iface(const char *name)
{
    struct vrmr_list_node *n;

    for (n = vctx.interfaces.list.top; n; n = n->next) {
        struct vrmr_interface *i = n->data;

        if (i != NULL && strcmp(i->name, name) == 0)
            return i;
    }
    return NULL;
}

static void begin(const char *name)
{
    char root[PATH_MAX];

    (void)name;
    if (vrmr_test_sandbox_setup(cases_root(root, sizeof(root)), "simple") !=
            0) {
        t_ok(0, "%s: sandbox setup failed", name);
        exit(EXIT_FAILURE);
    }
}

static void test_deleted_objects(void)
{
    struct vrmr_service *svc;
    struct vrmr_zone *zone;
    struct vrmr_interface *iface;
    int rc;

    /* deleted service stops generating rules */
    begin("deleted service");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/services/http");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "deleted service: reload succeeds (%d)", rc);
    t_ok(!render_has("--dport 80"),
            "deleted service: its rule is no longer emitted");
    svc = find_service("http");
    t_ok(svc != NULL && svc->status == VRMR_ST_REMOVED && svc->active == FALSE,
            "deleted service: marked removed and inactive");
    unload_context();
    vrmr_test_sandbox_teardown();

    /* deleted zone/network stops generating rules */
    begin("deleted zone");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/zones/dmz");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "deleted zone: reload succeeds (%d)", rc);
    t_ok(!render_has("--dport 80"), "deleted zone: its rule is not emitted");
    zone = find_zone("dmz");
    t_ok(zone != NULL && zone->status == VRMR_ST_REMOVED &&
                    zone->active == FALSE,
            "deleted zone: marked removed and inactive");
    unload_context();
    vrmr_test_sandbox_teardown();

    /* deleted interface deactivates the network and stops rule generation */
    begin("deleted interface");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    rm_rel("state/interfaces/lan.conf");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "deleted interface: reload succeeds (%d)", rc);
    t_ok(!render_has("--dport 80"),
            "deleted interface: its rule is not emitted");
    iface = find_iface("lan");
    t_ok(iface != NULL && iface->status == VRMR_ST_REMOVED &&
                    iface->active == FALSE,
            "deleted interface: marked removed and inactive");
    zone = find_zone("home.lan");
    t_ok(zone != NULL && zone->active == FALSE,
            "deleted interface: attached network is inactive");
    unload_context();
    vrmr_test_sandbox_teardown();
}

static void write_host_fixture(void)
{
    write_rel("state/zones/lan/networks/home/hosts/web.host",
            "ACTIVE=\"Yes\"\n"
            "IPADDRESS=\"10.0.0.10\"\n"
            "MACADDRESS=\"\"\n"
            "COMMENT=\"web\"\n");
}

static void test_validation_deactivation(void)
{
    struct vrmr_zone *host;
    struct vrmr_zone *zone;
    int rc;

    /* parent network address change: unchanged host no longer belongs */
    begin("network change");
    write_host_fixture();
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->active == TRUE,
            "network change: host starts active");
    replace_rel("state/zones/lan/networks/home/network.config",
            "NETWORK=\"10.0.0.0\"", "NETWORK=\"10.0.1.0\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "network change: reload succeeds (%d)", rc);
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->active == FALSE,
            "network change: unchanged host is deactivated");
    t_ok(!render_has("10.0.0.10"),
            "network change: stale host rules are not generated");
    unload_context();
    vrmr_test_sandbox_teardown();

    /* deactivating the zone deactivates network, hosts and groups */
    begin("zone inactive");
    write_host_fixture();
    write_rel("state/zones/lan/networks/home/groups/servers.group",
            "ACTIVE=\"Yes\"\n"
            "MEMBER=\"web\"\n"
            "COMMENT=\"servers\"\n");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    t_ok(find_zone("servers.home.lan") != NULL &&
                    find_zone("servers.home.lan")->active == TRUE,
            "zone inactive: group starts active");
    replace_rel(
            "state/zones/lan/zone.config", "ACTIVE=\"Yes\"", "ACTIVE=\"No\"");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "zone inactive: reload succeeds (%d)", rc);
    zone = find_zone("home.lan");
    t_ok(zone != NULL && zone->active == FALSE,
            "zone inactive: network is deactivated");
    host = find_zone("web.home.lan");
    t_ok(host != NULL && host->active == FALSE,
            "zone inactive: unchanged host is deactivated");
    zone = find_zone("servers.home.lan");
    t_ok(zone != NULL && zone->active == FALSE,
            "zone inactive: unchanged group is deactivated");
    t_ok(!render_has("--dport 80"),
            "zone inactive: no rules generated from the inactive zone");
    unload_context();
    vrmr_test_sandbox_teardown();
}

static void test_protect_rule_change(void)
{
    struct vrmr_zone *net;
    int rc;

    begin("protect rule change");
    replace_rel("state/zones/lan/networks/home/network.config", "RULE=\"\"",
            "RULE=\"accept dhcp-client\"");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    replace_rel("state/zones/lan/networks/home/network.config",
            "accept dhcp-client", "accept dhcp-server");
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "protect rule change: reload succeeds (%d)", rc);
    net = find_zone("home.lan");
    t_ok(net != NULL && net->status == VRMR_ST_CHANGED,
            "protect rule change: network is marked changed");
    t_ok(render_has("--dport 67"),
            "protect rule change: dhcp-server rules are generated after reload");
    unload_context();
    vrmr_test_sandbox_teardown();
}

/* run in a child so a crash shows up as a failed assertion, not a dead test */
static int failed_backend_child(void)
{
    int rc;

    replace_rel("vuurmuur/config.conf", "SERVICES_BACKEND=\"textdir\"",
            "SERVICES_BACKEND=\"nosuchbackend\"");

    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 10;
    if (vctx.sf == NULL || vctx.sf->close == NULL)
        return 11;
    if (strcmp(vctx.conf.serv_backend_name, "textdir") != 0)
        return 12;

    /* a second reload must neither crash nor lose the backends */
    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 13;
    if (vctx.sf == NULL || vctx.sf->close == NULL)
        return 14;

    /* now fail in a later backend: the services plugin gets loaded first and
       has to be cleaned up before the old backends are restored */
    replace_rel("vuurmuur/config.conf",
            "SERVICES_BACKEND=\"nosuchbackend\"",
            "SERVICES_BACKEND=\"textdir\"");
    replace_rel("vuurmuur/config.conf", "ZONES_BACKEND=\"textdir\"",
            "ZONES_BACKEND=\"nosuchbackend\"");

    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 17;
    if (vctx.sf == NULL || vctx.zf == NULL || vctx.zf->close == NULL)
        return 18;
    if (strcmp(vctx.conf.zone_backend_name, "textdir") != 0)
        return 19;

    rc = apply_changes(&vctx, &vctx.reg);
    if (rc >= 0)
        return 20;
    if (vctx.zf == NULL || vctx.zf->close == NULL)
        return 21;

    if (vrmr_backends_unload(&vctx.conf, &vctx) < 0)
        return 22;
    if (vctx.sf != NULL || vctx.zf != NULL || vctx.af != NULL ||
            vctx.rf != NULL)
        return 23;

    return 0;
}

static int unload_null_child(void)
{
    struct vrmr_ctx zero;
    struct vrmr_config cfg;

    memset(&zero, 0, sizeof(zero));
    memset(&cfg, 0, sizeof(cfg));

    if (vrmr_backends_unload(&cfg, &zero) < 0)
        return 20;
    if (zero.sf != NULL || zero.zf != NULL || zero.af != NULL ||
            zero.rf != NULL)
        return 21;

    return 0;
}

static int run_child(int (*fn)(void))
{
    pid_t pid = fork();
    int status = 0;

    if (pid < 0)
        return -1;
    if (pid == 0)
        _exit(fn());

    if (waitpid(pid, &status, 0) < 0)
        return -1;

    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    if (!WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static void test_failed_backend_reload(void)
{
    int code;

    begin("failed backend reload");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }

    code = run_child(failed_backend_child);
    t_ok(code == 0,
            "failed backend reload: backends restored and second reload safe "
            "(code %d)",
            code);

    unload_context();
    vrmr_test_sandbox_teardown();

    code = run_child(unload_null_child);
    t_ok(code == 0, "unload on unopened/NULL backends is safe (code %d)",
            code);
}

static void test_empty_rules_reload(void)
{
    size_t before;
    int rc;

    begin("empty rules reload");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    before = vctx.rules.list.len;
    t_ok(before == 1, "empty rules reload: starts with one rule");

    /* missing rules.conf must not silently install the deny-all ruleset */
    rm_rel("state/rules/rules.conf");
    cmdline.force_start = FALSE;
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "empty rules reload: refused without --force-start (%d)", rc);
    t_ok(vctx.rules.list.len == before,
            "empty rules reload: previous rules are retained (%u)",
            vctx.rules.list.len);
    t_ok(!render_has("iptables-restore"),
            "empty rules reload: no ruleset was applied");

    /* the same empty ruleset is accepted when explicitly forced */
    cmdline.force_start = TRUE;
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc == 0, "empty rules reload: --force-start accepts the reload (%d)",
            rc);

    unload_context();
    vrmr_test_sandbox_teardown();

    /* unparseable-only rules file is empty after loading too */
    begin("garbage rules reload");
    if (load_context() < 0) {
        vrmr_test_sandbox_teardown();
        return;
    }
    write_rel("state/rules/rules.conf", "RULE=\"\"\n");
    cmdline.force_start = FALSE;
    rc = apply_changes(&vctx, &vctx.reg);
    t_ok(rc < 0, "garbage rules reload: refused without --force-start (%d)",
            rc);
    t_ok(vctx.rules.list.len == 1,
            "garbage rules reload: previous rule is retained (%u)",
            vctx.rules.list.len);

    unload_context();
    vrmr_test_sandbox_teardown();
}

int main(void)
{
    test_deleted_objects();
    test_validation_deactivation();
    test_protect_rule_change();
    test_failed_backend_reload();
    test_empty_rules_reload();

    return tap_finish();
}
