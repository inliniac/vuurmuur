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

/* Tier 2: drive the real vuurmuur_script binary against a sandbox fixture.
 * CRUD, listing/printing, blocklist changes and validation errors are checked
 * through the command line, the same way an operator or a script uses it.
 * The sandbox is the TUI fixture (base corpus plus rules/blocklist overlay)
 * and the non-root gate is opened by the test-only VUURMUUR_ALLOW_NONROOT
 * opt-in. No root, firewall or daemons are needed: changes stop at the textdir
 * backend files and the apply path is not used. */

#include "config.h"
#include "vuurmuur.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "../tui/fixture.h"

#define OUT_SIZE 32768

static const char *script_bin;
static struct tui_fixture fx;

static int fixture_open(void)
{
    const char *tests_dir = getenv("abs_srcdir");

    if (script_bin == NULL || script_bin[0] == '\0') {
        (void)fprintf(stderr, "VUURMUUR_SCRIPT_BIN is not set\n");
        return -1;
    }
    if (tests_dir == NULL || tests_dir[0] == '\0') {
        (void)fprintf(stderr, "abs_srcdir is not set\n");
        return -1;
    }
    if (tui_fixture_create(&fx, tests_dir) != 0)
        return -1;
    if (setenv("VUURMUUR_ALLOW_NONROOT", "1", 1) != 0)
        return -1;
    return 0;
}

static void fixture_close(void)
{
    unsetenv("VUURMUUR_ALLOW_NONROOT");
    tui_fixture_destroy(&fx);
}

static int run_script(char *const argv[], char *out, size_t outsize)
{
    FILE *tmp = NULL;
    pid_t pid;
    int status = 0;
    size_t n = 0;

    if (outsize == 0)
        return -1;
    out[0] = '\0';

    tmp = tmpfile();
    if (tmp == NULL) {
        (void)tap_note("tmpfile failed: %s", strerror(errno));
        return -1;
    }

    (void)fflush(stdout);
    (void)fflush(stderr);
    pid = fork();
    if (pid < 0) {
        (void)tap_note("fork failed: %s", strerror(errno));
        (void)fclose(tmp);
        return -1;
    }
    if (pid == 0) {
        int fd = fileno(tmp);
        (void)dup2(fd, STDOUT_FILENO);
        (void)dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO)
            (void)close(fd);
        execv(script_bin, argv);
        _exit(127);
    }

    if (waitpid(pid, &status, 0) < 0) {
        (void)tap_note("waitpid failed: %s", strerror(errno));
        (void)fclose(tmp);
        return -1;
    }

    rewind(tmp);
    n = fread(out, 1, outsize - 1, tmp);
    out[n] = '\0';
    (void)fclose(tmp);

    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return -1;
}

static int out_has(const char *out, const char *needle)
{
    return strstr(out, needle) != NULL;
}

static int out_has_line(const char *out, const char *line)
{
    size_t len = strlen(line);
    const char *p = out;

    while ((p = strstr(p, line)) != NULL) {
        if ((p == out || p[-1] == '\n') &&
                (p[len] == '\n' || p[len] == '\0'))
            return 1;
        p += len;
    }
    return 0;
}

static int fixture_path(char *dst, size_t size, const char *rel)
{
    int n = snprintf(dst, size, "%s/%s", fx.root, rel);
    return n >= 0 && (size_t)n < size ? 0 : -1;
}

static int fixture_has_file(const char *rel)
{
    char path[PATH_MAX];
    struct stat st;

    if (fixture_path(path, sizeof(path), rel) < 0)
        return 0;
    return stat(path, &st) == 0;
}

static int fixture_file_has(const char *rel, const char *needle)
{
    char path[PATH_MAX];
    char buf[8192];
    FILE *fp = NULL;
    size_t n = 0;

    if (fixture_path(path, sizeof(path), rel) < 0)
        return 0;
    fp = fopen(path, "r");
    if (fp == NULL)
        return 0;
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    (void)fclose(fp);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

static int fixture_file_lacks(const char *rel, const char *needle)
{
    char path[PATH_MAX];
    char buf[8192];
    FILE *fp = NULL;
    size_t n = 0;

    if (fixture_path(path, sizeof(path), rel) < 0)
        return 0;
    fp = fopen(path, "r");
    if (fp == NULL)
        return 1;
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    (void)fclose(fp);
    buf[n] = '\0';
    return strstr(buf, needle) == NULL;
}

static int fixture_write(const char *rel, const char *content)
{
    char path[PATH_MAX];
    FILE *fp = NULL;
    size_t len = strlen(content);

    if (fixture_path(path, sizeof(path), rel) < 0)
        return -1;
    fp = fopen(path, "w");
    if (fp == NULL)
        return -1;
    if (len > 0 && fwrite(content, 1, len, fp) != len) {
        (void)fclose(fp);
        return -1;
    }
    return fclose(fp) == 0 ? 0 : -1;
}

static void test_version_help_paths(void)
{
    char out[OUT_SIZE];
    char expect[PATH_MAX + 64];
    char custom_conf[PATH_MAX];
    char optarg_conf[PATH_MAX + 32];
    char *argv_version[] = {(char *)"vuurmuur_script", (char *)"--version",
            NULL};
    char *argv_version_short[] = {(char *)"vuurmuur_script", (char *)"-V",
            NULL};
    char *argv_help[] = {(char *)"vuurmuur_script", (char *)"--help", NULL};
    char *argv_paths[] = {(char *)"vuurmuur_script", (char *)"--list-paths",
            NULL};
    int rc;

    if (snprintf(custom_conf, sizeof(custom_conf), "%s/custom.conf",
                fx.root) >= (int)sizeof(custom_conf)) {
        (void)tap_ok(0, "custom configfile path fits");
        return;
    }
    char *argv_configfile[] = {(char *)"vuurmuur_script",
            (char *)"--configfile", custom_conf, (char *)"--list-paths", NULL};
    if (snprintf(optarg_conf, sizeof(optarg_conf), "--configfile=%s",
                custom_conf) >= (int)sizeof(optarg_conf)) {
        (void)tap_ok(0, "custom --configfile= path fits");
        return;
    }
    char *argv_configfile_eq[] = {(char *)"vuurmuur_script", optarg_conf,
            (char *)"--list-paths", NULL};

    rc = run_script(argv_version, out, sizeof(out));
    (void)tap_int_eq("version exits 0", rc, 0);
    (void)tap_ok(out_has(out, "Vuurmuur_script "),
            "version prints the banner");
    (void)tap_ok(out_has(out, "(using libvuurmuur "),
            "version prints the library version");
    (void)tap_ok(
            out_has(out, "VUURMUUR_ALLOW_NONROOT=1"),
            "unprivileged opt-in warns at startup");

    rc = run_script(argv_help, out, sizeof(out));
    (void)tap_int_eq("help exits 0", rc, 0);
    (void)tap_ok(out_has(out, "Usage: vuurmuur_script"),
            "help prints the usage line");
    (void)tap_ok(out_has(out, "--block <name>"), "help lists --block");
    (void)tap_ok(out_has(out, "--list-blocked"), "help lists --list-blocked");

    rc = run_script(argv_version_short, out, sizeof(out));
    (void)tap_int_eq("-V without an argument exits 1", rc, 1);
    (void)tap_ok(!out_has(out, "Vuurmuur_script "),
            "-V does not print the version banner");

    rc = run_script(argv_paths, out, sizeof(out));
    (void)tap_int_eq("list-paths exits 0", rc, 0);
    (void)snprintf(expect, sizeof(expect), "SYSCONFDIR %s", fx.root);
    (void)tap_ok(out_has_line(out, expect),
            "list-paths reports the sandbox sysconfdir");
    (void)snprintf(expect, sizeof(expect), "CONFIGFILE %s/vuurmuur/config.conf",
            fx.root);
    (void)tap_ok(out_has_line(out, expect),
            "list-paths reports the sandbox configfile");
    (void)snprintf(expect, sizeof(expect), "DATADIR %s/share", fx.root);
    (void)tap_ok(out_has_line(out, expect),
            "list-paths reports the sandbox datadir");

    rc = run_script(argv_configfile, out, sizeof(out));
    (void)tap_int_eq("--configfile <file> exits 0", rc, 0);
    (void)snprintf(expect, sizeof(expect), "CONFIGFILE %s", custom_conf);
    (void)tap_ok(out_has_line(out, expect),
            "--configfile <file> sets the configfile");

    rc = run_script(argv_configfile_eq, out, sizeof(out));
    (void)tap_int_eq("--configfile=<file> exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, expect),
            "--configfile=<file> sets the configfile");
}

static void test_lists_and_prints(void)
{
    char out[OUT_SIZE];
    char *argv_services[] = {(char *)"vuurmuur_script", (char *)"-L",
            (char *)"-s", (char *)"any", NULL};
    char *argv_zones[] = {(char *)"vuurmuur_script", (char *)"-L",
            (char *)"-z", (char *)"any", NULL};
    char *argv_hosts[] = {(char *)"vuurmuur_script", (char *)"-L", (char *)"-o",
            (char *)"any", NULL};
    char *argv_groups[] = {(char *)"vuurmuur_script", (char *)"-L",
            (char *)"-g", (char *)"any", NULL};
    char *argv_ifaces[] = {(char *)"vuurmuur_script", (char *)"-L",
            (char *)"-i", (char *)"any", NULL};
    char *argv_rules[] = {(char *)"vuurmuur_script", (char *)"-L", (char *)"-r",
            (char *)"any", NULL};
    char *argv_blocked[] = {(char *)"vuurmuur_script",
            (char *)"--list-blocked", NULL};
    char *argv_print_service[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-s", (char *)"http", NULL};
    char *argv_print_rules[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-r", (char *)"rules", NULL};
    int rc;

    rc = run_script(argv_services, out, sizeof(out));
    (void)tap_int_eq("list services exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "http"), "list services includes http");
    (void)tap_ok(out_has_line(out, "https"), "list services includes https");

    rc = run_script(argv_zones, out, sizeof(out));
    (void)tap_int_eq("list zones exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "lan"), "list zones includes lan");
    (void)tap_ok(out_has_line(out, "dmz"), "list zones includes dmz");
    (void)tap_ok(out_has_line(out, "empty"), "list zones includes empty");

    rc = run_script(argv_hosts, out, sizeof(out));
    (void)tap_int_eq("list hosts exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "pc1.dmznet.dmz"),
            "list hosts includes the fixture host");

    rc = run_script(argv_groups, out, sizeof(out));
    (void)tap_int_eq("list groups exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "grp1.dmznet.dmz"),
            "list groups includes the fixture group");

    rc = run_script(argv_ifaces, out, sizeof(out));
    (void)tap_int_eq("list interfaces exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "lan"), "list interfaces includes lan");
    (void)tap_ok(out_has_line(out, "dmz"), "list interfaces includes dmz");

    rc = run_script(argv_rules, out, sizeof(out));
    (void)tap_int_eq("list rules exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "rules"), "list rules includes rules");
    (void)tap_ok(out_has_line(out, "blocklist"),
            "list rules includes blocklist");

    rc = run_script(argv_blocked, out, sizeof(out));
    (void)tap_int_eq("list-blocked exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "192.0.2.1"),
            "list-blocked includes the fixture entry");

    rc = run_script(argv_print_service, out, sizeof(out));
    (void)tap_int_eq("print service exits 0", rc, 0);
    (void)tap_ok(out_has(out, "TCP=\"80\""),
            "print service shows the TCP port range");
    (void)tap_ok(out_has(out, "COMMENT=\"HTTP\""),
            "print service shows the comment");

    rc = run_script(argv_print_rules, out, sizeof(out));
    (void)tap_int_eq("print rules exits 0", rc, 0);
    (void)tap_ok(out_has(out, "RULE=\"accept service http from lan to dmz\""),
            "print rules shows the first rule");
}

/* A service saved by the TUI keeps its port definition in RANGE lines, not
 * in the legacy TCP/UDP/... keys. Printing must expose RANGE instead of only
 * showing the empty legacy fields. */
static void test_print_service_range(void)
{
    char out[OUT_SIZE];
    const char range_service[] = "ACTIVE=\"Yes\"\n"
                                 "RANGE=\"6;8080*1024:65535\"\n"
                                 "RANGE=\"17;53*1024:65535\"\n"
                                 "TCP=\"\"\n"
                                 "UDP=\"\"\n"
                                 "COMMENT=\"RANGE only\"\n";
    char *argv_print_range_any[] = {(char *)"vuurmuur_script",
            (char *)"-P", (char *)"-s", (char *)"rangesvc", (char *)"-V",
            (char *)"any", NULL};
    char *argv_print_range_only[] = {(char *)"vuurmuur_script",
            (char *)"-P", (char *)"-s", (char *)"rangesvc", (char *)"-V",
            (char *)"RANGE", NULL};
    char *argv_print_http_range[] = {(char *)"vuurmuur_script",
            (char *)"-P", (char *)"-s", (char *)"http", (char *)"-V",
            (char *)"RANGE", NULL};
    char *argv_print_http_any[] = {(char *)"vuurmuur_script",
            (char *)"-P", (char *)"-s", (char *)"http", (char *)"-V",
            (char *)"any", NULL};
    int rc;

    rc = fixture_write("state/services/rangesvc", range_service);
    (void)tap_int_eq("range fixture service is written", rc, 0);

    rc = run_script(argv_print_range_any, out, sizeof(out));
    (void)tap_int_eq("print RANGE service with -V any exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "RANGE=\"6;8080*1024:65535\""),
            "-V any prints the first RANGE line");
    (void)tap_ok(out_has_line(out, "RANGE=\"17;53*1024:65535\""),
            "-V any prints the second RANGE line");

    rc = run_script(argv_print_range_only, out, sizeof(out));
    (void)tap_int_eq("print RANGE service with -V RANGE exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "RANGE=\"6;8080*1024:65535\""),
            "-V RANGE prints the first RANGE line");
    (void)tap_ok(out_has_line(out, "RANGE=\"17;53*1024:65535\""),
            "-V RANGE prints the second RANGE line");

    rc = run_script(argv_print_http_range, out, sizeof(out));
    (void)tap_int_eq("print legacy service with -V RANGE exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "RANGE=\"\""),
            "a service without RANGE prints an empty RANGE line");

    rc = run_script(argv_print_http_any, out, sizeof(out));
    (void)tap_int_eq("print legacy service with -V any exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "RANGE=\"\""),
            "-V any prints an empty RANGE line when the service has none");
    (void)tap_ok(out_has_line(out, "TCP=\"80\""),
            "-V any still prints the legacy TCP portrange");
}

static void test_crud(void)
{
    char out[OUT_SIZE];
    char *argv_create_zone[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-z", (char *)"scriptzone", NULL};
    char *argv_list_zones[] = {(char *)"vuurmuur_script", (char *)"-L",
            (char *)"-z", (char *)"any", NULL};
    char *argv_mod_zone[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-z", (char *)"scriptzone", (char *)"-V",
            (char *)"COMMENT", (char *)"-S", (char *)"from script", NULL};
    char *argv_print_zone[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-z", (char *)"scriptzone", NULL};
    char *argv_ren_zone[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-z", (char *)"scriptzone", (char *)"-S",
            (char *)"scriptzone2", NULL};
    char *argv_del_zone[] = {(char *)"vuurmuur_script", (char *)"-D",
            (char *)"-z", (char *)"scriptzone2", NULL};
    char *argv_create_svc[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-s", (char *)"scriptsvc", NULL};
    char *argv_mod_svc[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-s", (char *)"scriptsvc", (char *)"-V", (char *)"TCP",
            (char *)"-S", (char *)"80", NULL};
    char *argv_print_svc[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-s", (char *)"scriptsvc", NULL};
    char *argv_print_svc_v[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-P", (char *)"-s", (char *)"scriptsvc", NULL};
    char *argv_del_svc[] = {(char *)"vuurmuur_script", (char *)"-D",
            (char *)"-s", (char *)"scriptsvc", NULL};
    char *argv_mod_rules[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-r", (char *)"rules", (char *)"-V", (char *)"RULE",
            (char *)"-S", (char *)"accept service https from lan to dmz",
            (char *)"--append", NULL};
    char *argv_block[] = {(char *)"vuurmuur_script", (char *)"--block",
            (char *)"198.51.100.7", (char *)"--no-apply", NULL};
    char *argv_blocked[] = {(char *)"vuurmuur_script",
            (char *)"--list-blocked", NULL};
    char *argv_unblock[] = {(char *)"vuurmuur_script", (char *)"--unblock",
            (char *)"198.51.100.7", (char *)"--no-apply", NULL};
    int rc;

    rc = run_script(argv_create_zone, out, sizeof(out));
    (void)tap_int_eq("create zone exits 0", rc, 0);
    (void)tap_ok(fixture_has_file("state/zones/scriptzone/zone.config"),
            "create zone writes the zone file");

    rc = run_script(argv_list_zones, out, sizeof(out));
    (void)tap_int_eq("list zones after create exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "scriptzone"),
            "the new zone appears in the list");

    rc = run_script(argv_mod_zone, out, sizeof(out));
    (void)tap_int_eq("modify zone exits 0", rc, 0);
    rc = run_script(argv_print_zone, out, sizeof(out));
    (void)tap_int_eq("print modified zone exits 0", rc, 0);
    (void)tap_ok(out_has(out, "COMMENT=\"from script\""),
            "print modified zone shows the new comment");

    rc = run_script(argv_ren_zone, out, sizeof(out));
    (void)tap_int_eq("rename zone exits 0", rc, 0);
    (void)tap_ok(!fixture_has_file("state/zones/scriptzone/zone.config"),
            "rename removes the old zone file");
    (void)tap_ok(fixture_has_file("state/zones/scriptzone2/zone.config"),
            "rename writes the new zone file");
    rc = run_script(argv_list_zones, out, sizeof(out));
    (void)tap_int_eq("list zones after rename exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "scriptzone2"),
            "the renamed zone appears in the list");
    (void)tap_ok(!out_has_line(out, "scriptzone"),
            "the old zone name is gone from the list");

    rc = run_script(argv_del_zone, out, sizeof(out));
    (void)tap_int_eq("delete zone exits 0", rc, 0);
    (void)tap_ok(!fixture_has_file("state/zones/scriptzone2/zone.config"),
            "delete removes the zone file");

    rc = run_script(argv_create_svc, out, sizeof(out));
    (void)tap_int_eq("create service exits 0", rc, 0);
    rc = run_script(argv_mod_svc, out, sizeof(out));
    (void)tap_int_eq("modify service exits 0", rc, 0);
    rc = run_script(argv_print_svc, out, sizeof(out));
    (void)tap_int_eq("print service exits 0", rc, 0);
    (void)tap_ok(out_has(out, "TCP=\"80\""),
            "the modified service shows its TCP port range");
    rc = run_script(argv_del_svc, out, sizeof(out));
    (void)tap_int_eq("delete service exits 0", rc, 0);
    rc = run_script(argv_print_svc_v, out, sizeof(out));
    (void)tap_int_eq("printing the deleted service fails", rc, 3);
    (void)tap_ok(out_has(out, "doesn't exist"),
            "the deleted service is reported missing");

    rc = run_script(argv_mod_rules, out, sizeof(out));
    (void)tap_int_eq("append a rule exits 0", rc, 0);
    (void)tap_ok(fixture_file_has("state/rules/rules.conf",
                        "RULE=\"accept service https from lan to dmz\""),
            "appended rule reaches rules.conf");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf",
                        "RULE=\"separator\""),
            "append keeps the existing rules");

    rc = run_script(argv_block, out, sizeof(out));
    (void)tap_int_eq("block without apply exits 0", rc, 0);
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "RULE=\"block 198.51.100.7\""),
            "block appends the entry to blocklist.conf");
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "RULE=\"block 192.0.2.1\""),
            "block keeps the existing blocklist entry");
    rc = run_script(argv_blocked, out, sizeof(out));
    (void)tap_int_eq("list-blocked after block exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "198.51.100.7"),
            "list-blocked shows the blocked address");
    (void)tap_ok(out_has_line(out, "192.0.2.1"),
            "list-blocked keeps the fixture address");

    rc = run_script(argv_unblock, out, sizeof(out));
    (void)tap_int_eq("unblock without apply exits 0", rc, 0);
    (void)tap_ok(fixture_file_lacks("state/rules/blocklist.conf",
                        "198.51.100.7"),
            "unblock removes the entry from blocklist.conf");
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "RULE=\"block 192.0.2.1\""),
            "unblock keeps the fixture entry");
    rc = run_script(argv_blocked, out, sizeof(out));
    (void)tap_int_eq("list-blocked after unblock exits 0", rc, 0);
    (void)tap_ok(!out_has_line(out, "198.51.100.7"),
            "list-blocked no longer shows the unblocked address");
}

/* --block and --unblock synthesize -r blocklist -V RULE -S "block <ip>" while
 * getopt is still walking argv. A later -r/-V/-S or object type option used to
 * overwrite those fields, so the block rule landed in rules.conf (or failed on
 * an invalid variable) and the address was never blocked. */
static void test_block_option_conflicts(void)
{
    char out[OUT_SIZE];
    char *argv_block_rule[] = {(char *)"vuurmuur_script", (char *)"--block",
            (char *)"198.51.100.8", (char *)"-r", (char *)"rules",
            (char *)"--no-apply", NULL};
    char *argv_rule_block[] = {(char *)"vuurmuur_script", (char *)"-r",
            (char *)"rules", (char *)"--block", (char *)"198.51.100.9",
            (char *)"--no-apply", NULL};
    char *argv_block_var[] = {(char *)"vuurmuur_script", (char *)"--block",
            (char *)"198.51.100.10", (char *)"-V", (char *)"COMMENT",
            (char *)"-S", (char *)"evil", (char *)"--no-apply", NULL};
    char *argv_unblock_set[] = {(char *)"vuurmuur_script", (char *)"--unblock",
            (char *)"192.0.2.1", (char *)"-S", (char *)"198.51.100.11",
            (char *)"--no-apply", NULL};
    char *argv_block[] = {(char *)"vuurmuur_script", (char *)"--block",
            (char *)"198.51.100.12", (char *)"--no-apply", NULL};
    int rc;

    rc = run_script(argv_block_rule, out, sizeof(out));
    (void)tap_int_eq("block followed by -r is rejected", rc, 1);
    (void)tap_ok(out_has(out, "cannot be combined"),
            "block with -r explains the conflicting options");
    (void)tap_ok(fixture_file_lacks("state/rules/blocklist.conf",
                        "198.51.100.8"),
            "rejected block with -r leaves blocklist alone");
    (void)tap_ok(fixture_file_lacks("state/rules/rules.conf",
                        "198.51.100.8"),
            "rejected block with -r does not write rules.conf");

    rc = run_script(argv_rule_block, out, sizeof(out));
    (void)tap_int_eq("-r followed by block is rejected", rc, 1);
    (void)tap_ok(fixture_file_lacks("state/rules/blocklist.conf",
                        "198.51.100.9"),
            "rejected -r then block leaves blocklist alone");
    (void)tap_ok(fixture_file_lacks("state/rules/rules.conf",
                        "198.51.100.9"),
            "rejected -r then block does not write rules.conf");

    rc = run_script(argv_block_var, out, sizeof(out));
    (void)tap_int_eq("block followed by -V/-S is rejected", rc, 1);
    (void)tap_ok(out_has(out, "cannot be combined"),
            "block with -V/-S explains the conflicting options");
    (void)tap_ok(fixture_file_lacks("state/rules/blocklist.conf",
                        "198.51.100.10"),
            "rejected block with -V/-S leaves blocklist alone");

    rc = run_script(argv_unblock_set, out, sizeof(out));
    (void)tap_int_eq("unblock followed by -S is rejected", rc, 1);
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "RULE=\"block 192.0.2.1\""),
            "rejected unblock with -S keeps the fixture entry");

    rc = run_script(argv_block, out, sizeof(out));
    (void)tap_int_eq("block without conflicts still exits 0", rc, 0);
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "RULE=\"block 198.51.100.12\""),
            "plain block still appends to blocklist.conf");
}

/* A freshly created object is seeded with empty placeholders such as RULE=""
 * and TCP="". Appending to those keys must replace the placeholder or write
 * after a real value, not after the placeholder, or every multi-value reader
 * stops at the empty line and never sees the appended value. */
static void test_append_to_placeholder(void)
{
    char out[OUT_SIZE];
    char *argv_create_zone[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-z", (char *)"appendzone", NULL};
    char *argv_create_net[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-n", (char *)"home.appendzone", NULL};
    char *argv_mod_iface[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-n", (char *)"home.appendzone", (char *)"-V",
            (char *)"INTERFACE", (char *)"-S", (char *)"eth0", (char *)"-A",
            NULL};
    char *argv_mod_rule1[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-n", (char *)"home.appendzone", (char *)"-V",
            (char *)"RULE", (char *)"-S",
            (char *)"accept service http from any to any", (char *)"-A",
            NULL};
    char *argv_mod_rule2[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-n", (char *)"home.appendzone", (char *)"-V",
            (char *)"RULE", (char *)"-S",
            (char *)"accept service ssh from any to any", (char *)"-A",
            NULL};
    char *argv_print_net_iface[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-n", (char *)"home.appendzone", (char *)"-V",
            (char *)"INTERFACE", NULL};
    char *argv_print_net_rules[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-n", (char *)"home.appendzone", (char *)"-V",
            (char *)"RULE", NULL};
    char *argv_create_svc[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-s", (char *)"appendsvc", NULL};
    char *argv_mod_tcp1[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-s", (char *)"appendsvc", (char *)"-V", (char *)"TCP",
            (char *)"-S", (char *)"80", (char *)"-A", NULL};
    char *argv_mod_tcp2[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-s", (char *)"appendsvc", (char *)"-V", (char *)"TCP",
            (char *)"-S", (char *)"443", (char *)"-A", NULL};
    char *argv_print_svc_tcp[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-s", (char *)"appendsvc", (char *)"-V", (char *)"TCP",
            NULL};
    int rc;

    rc = run_script(argv_create_zone, out, sizeof(out));
    (void)tap_int_eq("append setup: create zone exits 0", rc, 0);
    rc = run_script(argv_create_net, out, sizeof(out));
    (void)tap_int_eq("append setup: create network exits 0", rc, 0);

    rc = run_script(argv_mod_iface, out, sizeof(out));
    (void)tap_int_eq("append interface to a fresh network exits 0", rc, 0);
    rc = run_script(argv_print_net_iface, out, sizeof(out));
    (void)tap_int_eq("print network interface exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "INTERFACE=\"eth0\""),
            "the appended interface is visible to the reader");

    rc = run_script(argv_mod_rule1, out, sizeof(out));
    (void)tap_int_eq("append the first network rule exits 0", rc, 0);
    rc = run_script(argv_mod_rule2, out, sizeof(out));
    (void)tap_int_eq("append the second network rule exits 0", rc, 0);
    rc = run_script(argv_print_net_rules, out, sizeof(out));
    (void)tap_int_eq("print network rules exits 0", rc, 0);
    (void)tap_ok(out_has_line(out,
                        "RULE=\"accept service http from any to any\""),
            "the first appended rule is visible to the reader");
    (void)tap_ok(out_has_line(out,
                        "RULE=\"accept service ssh from any to any\""),
            "the second appended rule is visible to the reader");

    rc = run_script(argv_create_svc, out, sizeof(out));
    (void)tap_int_eq("append setup: create service exits 0", rc, 0);
    rc = run_script(argv_mod_tcp1, out, sizeof(out));
    (void)tap_int_eq("append the first service port exits 0", rc, 0);
    rc = run_script(argv_mod_tcp2, out, sizeof(out));
    (void)tap_int_eq("append the second service port exits 0", rc, 0);
    rc = run_script(argv_print_svc_tcp, out, sizeof(out));
    (void)tap_int_eq("print service ports exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "TCP=\"80\""),
            "the first appended service port is visible to the reader");
    (void)tap_ok(out_has_line(out, "TCP=\"443\""),
            "the second appended service port is visible to the reader");
}

static void test_errors_and_gate(void)
{
    char out[OUT_SIZE];
    char *argv_version[] = {(char *)"vuurmuur_script", (char *)"--version",
            NULL};
    char *argv_dup_zone[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-C", (char *)"-z", (char *)"lan", NULL};
    char *argv_missing_zone[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-D", (char *)"-z", (char *)"missing", NULL};
    char *argv_missing_cmd[] = {(char *)"vuurmuur_script", (char *)"-z",
            (char *)"lan", NULL};
    char *argv_missing_type[] = {(char *)"vuurmuur_script", (char *)"-L",
            NULL};
    char *argv_bad_zone[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-z", (char *)"bad name", NULL};
    char *argv_bad_rules[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-r", (char *)"notaruleset", NULL};
    char *argv_missing_svc[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-P", (char *)"-s", (char *)"missing", NULL};
    char *argv_bad_portrange[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-M", (char *)"-s", (char *)"http", (char *)"-V",
            (char *)"TCP", (char *)"-S", (char *)"80,99999", NULL};
    char *argv_bw_ok[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-i", (char *)"lan", (char *)"-V", (char *)"BW_OUT",
            (char *)"-S", (char *)"4294967295", (char *)"--no-apply", NULL};
    char *argv_bw_big[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-M", (char *)"-i", (char *)"lan", (char *)"-V",
            (char *)"BW_OUT", (char *)"-S", (char *)"4294967296",
            (char *)"--no-apply", NULL};
    char *argv_bw_big2[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-M", (char *)"-i", (char *)"lan", (char *)"-V",
            (char *)"BW_IN", (char *)"-S", (char *)"9999999999",
            (char *)"--no-apply", NULL};
    char *argv_devices[] = {(char *)"vuurmuur_script",
            (char *)"--list-devices", NULL};
    int rc;

    unsetenv("VUURMUUR_ALLOW_NONROOT");
    if (geteuid() != 0) {
        rc = run_script(argv_version, out, sizeof(out));
        (void)tap_int_eq("without the opt-in the root gate exits 1", rc, 1);
        (void)tap_ok(out_has(out, "you are not root!"),
                "without the opt-in the root gate explains itself");

        setenv("VUURMUUR_ALLOW_NONROOT", "yes", 1);
        rc = run_script(argv_version, out, sizeof(out));
        (void)tap_int_eq(
                "an unknown opt-in value keeps the gate closed", rc, 1);
        (void)tap_ok(out_has(out, "you are not root!"),
                "an unknown opt-in value is refused as non-root");
    } else {
        rc = run_script(argv_version, out, sizeof(out));
        (void)tap_int_eq("as root the gate allows --version without opt-in",
                rc, 0);
        (void)tap_ok(!out_has(out, "you are not root!"),
                "as root the gate does not reject the run");

        setenv("VUURMUUR_ALLOW_NONROOT", "yes", 1);
        rc = run_script(argv_version, out, sizeof(out));
        (void)tap_int_eq("as root an unknown opt-in value is still ignored",
                rc, 0);
        (void)tap_ok(!out_has(out, "you are not root!"),
                "as root an unknown opt-in value does not reject the run");
    }
    setenv("VUURMUUR_ALLOW_NONROOT", "1", 1);

    rc = run_script(argv_dup_zone, out, sizeof(out));
    (void)tap_int_eq("creating an existing zone exits 4", rc, 4);
    (void)tap_ok(out_has(out, "already exists"),
            "duplicate create reports the collision");

    rc = run_script(argv_missing_zone, out, sizeof(out));
    (void)tap_int_eq("deleting a missing zone exits 3", rc, 3);
    (void)tap_ok(out_has(out, "doesn't exist"),
            "missing delete reports not found");

    rc = run_script(argv_missing_cmd, out, sizeof(out));
    (void)tap_int_eq("running without a command exits 1", rc, 1);
    (void)tap_ok(out_has(out, "missing command option"),
            "running without a command names the missing command");

    rc = run_script(argv_missing_type, out, sizeof(out));
    (void)tap_int_eq("listing without an object type exits 1", rc, 1);
    (void)tap_ok(out_has(out, "type option not set"),
            "listing without a type names the missing type");

    rc = run_script(argv_bad_zone, out, sizeof(out));
    (void)tap_int_eq("an invalid zone name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid zone name"),
            "an invalid zone name is rejected");

    rc = run_script(argv_bad_rules, out, sizeof(out));
    (void)tap_int_eq("an invalid ruleset name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid ruleset name"),
            "an invalid ruleset name is rejected");

    rc = run_script(argv_missing_svc, out, sizeof(out));
    (void)tap_int_eq("printing a missing service exits 3", rc, 3);
    (void)tap_ok(out_has(out, "service 'missing' doesn't exist"),
            "printing a missing service names it");

    rc = run_script(argv_bad_portrange, out, sizeof(out));
    (void)tap_int_eq("modifying a service with a bad portrange exits 1", rc,
            1);
    (void)tap_ok(out_has(out, "not a valid value for variable 'TCP'"),
            "the bad portrange is reported");
    (void)tap_ok(fixture_file_has("state/services/http", "TCP=\"80\""),
            "the rejected portrange leaves the service unchanged");

    rc = run_script(argv_bw_ok, out, sizeof(out));
    (void)tap_int_eq("modifying interface BW_OUT to UINT32_MAX exits 0", rc, 0);
    (void)tap_ok(fixture_file_has(
                        "state/interfaces/lan.conf", "BW_OUT=\"4294967295\""),
            "the maximum BW_OUT value is written");

    rc = run_script(argv_bw_big, out, sizeof(out));
    (void)tap_int_eq("a BW_OUT above UINT32_MAX exits 1", rc, 1);
    (void)tap_ok(out_has(out, "not a valid value for variable 'BW_IN'"),
            "an overflowing BW_OUT is reported");
    (void)tap_ok(fixture_file_has(
                        "state/interfaces/lan.conf", "BW_OUT=\"4294967295\""),
            "the rejected BW_OUT leaves the interface unchanged");

    rc = run_script(argv_bw_big2, out, sizeof(out));
    (void)tap_int_eq("a BW_IN above UINT32_MAX exits 1", rc, 1);
    (void)tap_ok(fixture_file_lacks(
                        "state/interfaces/lan.conf", "9999999999"),
            "the rejected BW_IN is not written");

    rc = run_script(argv_devices, out, sizeof(out));
    (void)tap_int_eq("list-devices exits 0", rc, 0);
    (void)tap_ok(out_has(out, "lo "), "list-devices includes loopback");
}

/* The long --debug spelling was declared without an argument while its handler
 * read optarg, so --debug and --debug 3 dereferenced NULL and died with
 * SIGSEGV, while --debug=3 and unknown options printed the help and exited 0.
 * Both spellings must work like -d and option errors must fail with status 1. */
/* Zone, network and host/group names must have the number of dotted parts
 * their type requires. A two-part host name used to split into an empty host
 * component and create or move a hidden .host file; a dotted zone name was
 * accepted for create and renamed the zone to its last part. */
static void test_wrong_arity_host_names(void)
{
    char out[OUT_SIZE];
    char *argv_seed_host_ok[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-o", (char *)"seed.home.lan", NULL};
    char *argv_ren_host_bad[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-R", (char *)"-o", (char *)"pc1.dmznet.dmz",
            (char *)"-S", (char *)"home.lan", NULL};
    char *argv_create_host_bad[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-o", (char *)"emptynet.dmz", NULL};
    char *argv_create_group_bad[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-g", (char *)"emptynet.dmz", NULL};
    char *argv_create_host_ok[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-o", (char *)"pc2.emptynet.dmz", NULL};
    char *argv_create_group_ok[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-g", (char *)"grp2.emptynet.dmz", NULL};
    char *argv_ren_host_ok[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-o", (char *)"pc2.emptynet.dmz", (char *)"-S",
            (char *)"pc3.emptynet.dmz", NULL};
    int rc;

    rc = run_script(argv_seed_host_ok, out, sizeof(out));
    (void)tap_int_eq("creating a valid host in the target network exits 0",
            rc, 0);

    rc = run_script(argv_ren_host_bad, out, sizeof(out));
    (void)tap_int_eq("renaming a host to a two-part name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid host name"),
            "the two-part host rename target is rejected");
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/dmznet/hosts/pc1.host"),
            "the existing host stays in its network");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/lan/networks/home/hosts/.host"),
            "the rejected rename does not create a hidden host file");

    rc = run_script(argv_create_host_bad, out, sizeof(out));
    (void)tap_int_eq("creating a host with a two-part name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid host name"),
            "the two-part host create name is rejected");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/dmz/networks/emptynet/hosts/.host"),
            "the rejected create does not write a hidden host file");

    rc = run_script(argv_create_group_bad, out, sizeof(out));
    (void)tap_int_eq("creating a group with a two-part name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid group name"),
            "the two-part group create name is rejected");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/dmz/networks/emptynet/groups/.group"),
            "the rejected create does not write a hidden group file");

    rc = run_script(argv_create_host_ok, out, sizeof(out));
    (void)tap_int_eq("creating a host with three parts exits 0", rc, 0);
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/emptynet/hosts/pc2.host"),
            "the valid host name creates the host file");

    rc = run_script(argv_create_group_ok, out, sizeof(out));
    (void)tap_int_eq("creating a group with three parts exits 0", rc, 0);
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/emptynet/groups/grp2.group"),
            "the valid group name creates the group file");

    rc = run_script(argv_ren_host_ok, out, sizeof(out));
    (void)tap_int_eq("renaming a host to a valid name exits 0", rc, 0);
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/emptynet/hosts/pc3.host"),
            "the valid host rename moves the file");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/dmz/networks/emptynet/hosts/pc2.host"),
            "the valid host rename removes the old file");
}

/* A zone is a single undotted name and a network is network.zone; a dotted
 * zone name used to be accepted, making a rename either a silent no-op or a
 * graft of the zone directory under its last dotted part. */
static void test_wrong_arity_zone_network_names(void)
{
    char out[OUT_SIZE];
    char *argv_create_zone_dotted[] = {(char *)"vuurmuur_script",
            (char *)"-C", (char *)"-z", (char *)"a.b", NULL};
    char *argv_create_network_short[] = {(char *)"vuurmuur_script",
            (char *)"-C", (char *)"-n", (char *)"lan", NULL};
    char *argv_create_network_long[] = {(char *)"vuurmuur_script",
            (char *)"-C", (char *)"-n", (char *)"home.lan.extra", NULL};
    char *argv_ren_zone_two_parts[] = {(char *)"vuurmuur_script",
            (char *)"-v", (char *)"-R", (char *)"-z", (char *)"lan",
            (char *)"-S", (char *)"evil.lan", NULL};
    char *argv_ren_zone_three_parts[] = {(char *)"vuurmuur_script",
            (char *)"-v", (char *)"-R", (char *)"-z", (char *)"lan",
            (char *)"-S", (char *)"xyz.lan.host", NULL};
    char *argv_ren_network_ok[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-n", (char *)"home.lan", (char *)"-S",
            (char *)"home2.lan", NULL};
    int rc;

    rc = run_script(argv_create_zone_dotted, out, sizeof(out));
    (void)tap_int_eq("creating a dotted zone name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid zone name"),
            "the dotted zone create name is rejected");
    (void)tap_ok(!fixture_has_file("state/zones/b/zone.config"),
            "the rejected zone create does not write the last part");

    rc = run_script(argv_create_network_short, out, sizeof(out));
    (void)tap_int_eq("creating a one-part network exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid network name"),
            "the one-part network create name is rejected");
    (void)tap_ok(!fixture_has_file("state/zones/lan/networks/network.config"),
            "the rejected network create does not write networks/network.config");

    rc = run_script(argv_create_network_long, out, sizeof(out));
    (void)tap_int_eq("creating a three-part network exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid network name"),
            "the three-part network create name is rejected");

    rc = run_script(argv_ren_zone_two_parts, out, sizeof(out));
    (void)tap_int_eq("renaming a zone to a two-part name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid zone name"),
            "the dotted zone rename target is rejected");
    (void)tap_ok(fixture_has_file("state/zones/lan/zone.config"),
            "the two-part zone rename leaves the original zone in place");
    (void)tap_ok(!fixture_has_file("state/zones/evil.lan/zone.config"),
            "the two-part zone rename does not create a dotted zone");

    rc = run_script(argv_ren_zone_three_parts, out, sizeof(out));
    (void)tap_int_eq("renaming a zone to a three-part name exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid zone name"),
            "the three-part zone rename target is rejected");
    (void)tap_ok(fixture_has_file("state/zones/lan/zone.config"),
            "the three-part zone rename leaves the original zone in place");
    (void)tap_ok(!fixture_has_file("state/zones/host/zone.config"),
            "the three-part zone rename does not graft the zone directory");

    rc = run_script(argv_ren_network_ok, out, sizeof(out));
    (void)tap_int_eq("renaming a network to a valid name exits 0", rc, 0);
    (void)tap_ok(fixture_has_file(
                        "state/zones/lan/networks/home2/network.config"),
            "the valid network rename moves the network");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/lan/networks/home/network.config"),
            "the valid network rename removes the old network");
}

static void test_debug_and_option_errors(void)
{
    char out[OUT_SIZE];
    char *argv_debug_short[] = {(char *)"vuurmuur_script", (char *)"-d",
            (char *)"3", (char *)"--version", NULL};
    char *argv_debug_long[] = {(char *)"vuurmuur_script", (char *)"--debug",
            (char *)"3", (char *)"--version", NULL};
    char *argv_debug_eq[] = {(char *)"vuurmuur_script", (char *)"--debug=3",
            (char *)"--version", NULL};
    char *argv_debug_missing[] = {(char *)"vuurmuur_script",
            (char *)"--debug", NULL};
    char *argv_debug_empty[] = {(char *)"vuurmuur_script",
            (char *)"--debug=", (char *)"--version", NULL};
    char *argv_debug_word[] = {(char *)"vuurmuur_script", (char *)"--debug",
            (char *)"loud", (char *)"--version", NULL};
    char *argv_debug_range[] = {(char *)"vuurmuur_script", (char *)"-d",
            (char *)"4", (char *)"--version", NULL};
    char *argv_unknown_long[] = {(char *)"vuurmuur_script",
            (char *)"--no-such-option", NULL};
    char *argv_unknown_short[] = {(char *)"vuurmuur_script", (char *)"-Q",
            NULL};
    int rc;

    rc = run_script(argv_debug_short, out, sizeof(out));
    (void)tap_int_eq("short -d 3 with --version exits 0", rc, 0);
    (void)tap_ok(out_has(out, "debug level: 3"),
            "short -d 3 reports the debug level");

    rc = run_script(argv_debug_long, out, sizeof(out));
    (void)tap_int_eq("--debug 3 with --version exits 0", rc, 0);
    (void)tap_ok(out_has(out, "debug level: 3"),
            "--debug 3 reports the debug level");

    rc = run_script(argv_debug_eq, out, sizeof(out));
    (void)tap_int_eq("--debug=3 with --version exits 0", rc, 0);
    (void)tap_ok(out_has(out, "debug level: 3"),
            "--debug=3 reports the debug level");

    rc = run_script(argv_debug_missing, out, sizeof(out));
    (void)tap_int_eq("--debug without a level exits 1", rc, 1);
    (void)tap_ok(!out_has(out, "Usage: vuurmuur_script"),
            "--debug without a level does not print the help");
    (void)tap_ok(out_has(out, "invalid command line option"),
            "--debug without a level reports a command-line error");

    rc = run_script(argv_debug_empty, out, sizeof(out));
    (void)tap_int_eq("--debug= with an empty level exits 1", rc, 1);
    (void)tap_ok(out_has(out, "illegal debug level"),
            "an empty debug level is rejected");

    rc = run_script(argv_debug_word, out, sizeof(out));
    (void)tap_int_eq("--debug with a non-numeric level exits 1", rc, 1);
    (void)tap_ok(out_has(out, "illegal debug level"),
            "a non-numeric debug level is rejected");

    rc = run_script(argv_debug_range, out, sizeof(out));
    (void)tap_int_eq("-d 4 exits 1", rc, 1);
    (void)tap_ok(out_has(out, "illegal debug level: 4, max: 3"),
            "an out-of-range debug level is reported");

    rc = run_script(argv_unknown_long, out, sizeof(out));
    (void)tap_int_eq("an unknown long option exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid command line option"),
            "an unknown long option reports a command-line error");
    (void)tap_ok(!out_has(out, "Usage: vuurmuur_script"),
            "an unknown long option does not print the help");

    rc = run_script(argv_unknown_short, out, sizeof(out));
    (void)tap_int_eq("an unknown short option exits 1", rc, 1);
    (void)tap_ok(out_has(out, "invalid command line option"),
            "an unknown short option reports a command-line error");
    (void)tap_ok(!out_has(out, "Usage: vuurmuur_script"),
            "an unknown short option does not print the help");
}

/* The zone COMMENT block in script_print() tested the ACTIVE guard, so
 * -V COMMENT printed nothing and -V ACTIVE printed COMMENT too. */
static void test_print_zone_variables(void)
{
    char out[OUT_SIZE];
    char *argv_comment[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-z", (char *)"lan", (char *)"-V", (char *)"COMMENT",
            NULL};
    char *argv_active[] = {(char *)"vuurmuur_script", (char *)"-P",
            (char *)"-z", (char *)"lan", (char *)"-V", (char *)"ACTIVE",
            NULL};
    char *argv_any[] = {(char *)"vuurmuur_script", (char *)"-P", (char *)"-z",
            (char *)"lan", (char *)"-V", (char *)"any", NULL};
    int rc;

    rc = run_script(argv_comment, out, sizeof(out));
    (void)tap_int_eq("print zone COMMENT exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "COMMENT=\"Lan\""),
            "print zone COMMENT shows the comment");
    (void)tap_ok(!out_has_line(out, "ACTIVE=\"Yes\""),
            "print zone COMMENT does not print ACTIVE");

    rc = run_script(argv_active, out, sizeof(out));
    (void)tap_int_eq("print zone ACTIVE exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "ACTIVE=\"Yes\""),
            "print zone ACTIVE shows the active value");
    (void)tap_ok(!out_has_line(out, "COMMENT=\"Lan\""),
            "print zone ACTIVE does not print COMMENT");

    rc = run_script(argv_any, out, sizeof(out));
    (void)tap_int_eq("print zone any exits 0", rc, 0);
    (void)tap_ok(out_has_line(out, "ACTIVE=\"Yes\""),
            "print zone any still shows ACTIVE");
    (void)tap_ok(out_has_line(out, "COMMENT=\"Lan\""),
            "print zone any still shows COMMENT");
}

/* Renaming an object used by rules, groups, networks or blocklist entries
 * must rewrite those references; deleting a referenced object must fail and
 * leave it in place. */
static void test_rename_updates_references(void)
{
    char out[OUT_SIZE];
    char *argv_add_rule[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-r", (char *)"rules", (char *)"-V", (char *)"RULE",
            (char *)"-S",
            (char *)"accept service http from pc1.dmznet.dmz to dmz "
                    "options in_int=\"lan\"",
            (char *)"--append", NULL};
    char *argv_ren_host[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-o", (char *)"pc1.dmznet.dmz", (char *)"-S",
            (char *)"pc2.dmznet.dmz", NULL};
    char *argv_ren_service[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-s", (char *)"http", (char *)"-S", (char *)"web", NULL};
    char *argv_ren_iface[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-i", (char *)"lan", (char *)"-S", (char *)"lan0", NULL};
    char *argv_del_host[] = {(char *)"vuurmuur_script", (char *)"-D",
            (char *)"-o", (char *)"pc2.dmznet.dmz", NULL};
    char *argv_del_service[] = {(char *)"vuurmuur_script", (char *)"-D",
            (char *)"-s", (char *)"web", NULL};
    char *argv_del_iface[] = {(char *)"vuurmuur_script", (char *)"-D",
            (char *)"-i", (char *)"lan0", NULL};
    int rc;

    rc = run_script(argv_add_rule, out, sizeof(out));
    (void)tap_int_eq("reference rename setup: append rule exits 0", rc, 0);
    (void)tap_ok(fixture_file_has("state/rules/rules.conf",
                        "pc1.dmznet.dmz"),
            "the rule references the host before the rename");

    rc = run_script(argv_ren_host, out, sizeof(out));
    (void)tap_int_eq("renaming a referenced host exits 0", rc, 0);
    (void)tap_ok(fixture_file_has(
                        "state/zones/dmz/networks/dmznet/hosts/pc2.host",
                        "COMMENT=\"pc1\""),
            "the host file is renamed");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf",
                        "pc2.dmznet.dmz"),
            "the rule follows the renamed host");
    (void)tap_ok(fixture_file_lacks("state/rules/rules.conf",
                        "pc1.dmznet.dmz"),
            "the rule no longer names the old host");
    (void)tap_ok(fixture_file_has(
                        "state/zones/dmz/networks/dmznet/groups/grp1.group",
                        "MEMBER=\"pc2\""),
            "the group membership follows the renamed host");

    rc = run_script(argv_ren_service, out, sizeof(out));
    (void)tap_int_eq("renaming a referenced service exits 0", rc, 0);
    (void)tap_ok(fixture_has_file("state/services/web"),
            "the service file is renamed");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf", "service web"),
            "the rule follows the renamed service");
    (void)tap_ok(fixture_file_lacks("state/rules/rules.conf", "service http"),
            "the rule no longer names the old service");

    rc = run_script(argv_ren_iface, out, sizeof(out));
    (void)tap_int_eq("renaming a referenced interface exits 0", rc, 0);
    (void)tap_ok(fixture_file_has(
                        "state/zones/lan/networks/home/network.config",
                        "INTERFACE=\"lan0\""),
            "the network follows the renamed interface");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf", "lan0"),
            "the rule option follows the renamed interface");

    rc = run_script(argv_del_host, out, sizeof(out));
    (void)tap_int_eq("deleting a rule/group referenced host fails", rc, 2);
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/dmznet/hosts/pc2.host"),
            "the referenced host file is left in place");

    rc = run_script(argv_del_service, out, sizeof(out));
    (void)tap_int_eq("deleting a rule referenced service fails", rc, 2);
    (void)tap_ok(fixture_has_file("state/services/web"),
            "the referenced service file is left in place");

    rc = run_script(argv_del_iface, out, sizeof(out));
    (void)tap_int_eq("deleting a network/rule referenced interface fails",
            rc, 2);
    (void)tap_ok(fixture_has_file("state/interfaces/lan0.conf"),
            "the referenced interface file is left in place");
}

/* Renaming a network or zone must also rewrite qualified names inside
 * rules and blocklist entries. */
static void test_zone_network_rename_references(void)
{
    char out[OUT_SIZE];
    char *argv_create_host[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-o", (char *)"h1.home.lan", NULL};
    char *argv_block[] = {(char *)"vuurmuur_script", (char *)"--block",
            (char *)"h1.home.lan", (char *)"--no-apply", NULL};
    char *argv_add_rule[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-r", (char *)"rules", (char *)"-V", (char *)"RULE",
            (char *)"-S", (char *)"accept service http from h1.home.lan to dmz",
            (char *)"--append", NULL};
    char *argv_ren_net[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-n", (char *)"home.lan", (char *)"-S", (char *)"home2.lan",
            NULL};
    char *argv_ren_zone[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-z", (char *)"lan", (char *)"-S", (char *)"lan2", NULL};
    int rc;

    rc = run_script(argv_create_host, out, sizeof(out));
    (void)tap_int_eq("zone rename setup: create host exits 0", rc, 0);
    rc = run_script(argv_block, out, sizeof(out));
    (void)tap_int_eq("zone rename setup: block host exits 0", rc, 0);
    rc = run_script(argv_add_rule, out, sizeof(out));
    (void)tap_int_eq("zone rename setup: append rule exits 0", rc, 0);

    rc = run_script(argv_ren_net, out, sizeof(out));
    (void)tap_int_eq("renaming a network exits 0", rc, 0);
    (void)tap_ok(fixture_has_file(
                        "state/zones/lan/networks/home2/hosts/h1.host"),
            "the host moves with the renamed network");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf", "h1.home2.lan"),
            "the rule follows the renamed network");
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "h1.home2.lan"),
            "the blocklist follows the renamed network");

    rc = run_script(argv_ren_zone, out, sizeof(out));
    (void)tap_int_eq("renaming a zone exits 0", rc, 0);
    (void)tap_ok(fixture_has_file(
                        "state/zones/lan2/networks/home2/hosts/h1.host"),
            "the host moves with the renamed zone");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf", "h1.home2.lan2"),
            "the rule follows the renamed zone");
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "h1.home2.lan2"),
            "the blocklist follows the renamed zone");
}

/* A host/group rename must not land on a name already used by another
 * zone-backend object type. */
static void test_cross_type_rename_collision(void)
{
    char out[OUT_SIZE];
    char *argv_host_onto_group[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-R", (char *)"-o", (char *)"pc1.dmznet.dmz",
            (char *)"-S", (char *)"grp1.dmznet.dmz", NULL};
    char *argv_group_onto_host[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-R", (char *)"-g", (char *)"grp1.dmznet.dmz",
            (char *)"-S", (char *)"pc1.dmznet.dmz", NULL};
    int rc;

    rc = run_script(argv_host_onto_group, out, sizeof(out));
    (void)tap_int_eq("renaming a host onto a group name exits 4", rc, 4);
    (void)tap_ok(out_has(out, "already exists"),
            "the cross-type host collision is reported");
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/dmznet/hosts/pc1.host"),
            "the colliding host stays in place");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/dmz/networks/dmznet/hosts/grp1.host"),
            "no host is created under the group name");

    rc = run_script(argv_group_onto_host, out, sizeof(out));
    (void)tap_int_eq("renaming a group onto a host name exits 4", rc, 4);
    (void)tap_ok(out_has(out, "already exists"),
            "the cross-type group collision is reported");
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/dmznet/groups/grp1.group"),
            "the colliding group stays in place");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/dmz/networks/dmznet/groups/pc1.group"),
            "no group is created under the host name");
}

/* A failed reference save must roll back the backend rename instead of
 * leaving the new object name behind while rules still name the old one. */
static void test_rename_failure_rolls_back_backend(void)
{
    char out[OUT_SIZE];
    char rules_dir[PATH_MAX];
    char *argv_add_rule[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-r", (char *)"rules", (char *)"-V", (char *)"RULE",
            (char *)"-S", (char *)"accept service http from pc1.dmznet.dmz to dmz",
            (char *)"--append", NULL};
    char *argv_ren_host[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-o", (char *)"pc1.dmznet.dmz", (char *)"-S",
            (char *)"pc2.dmznet.dmz", NULL};
    char *argv_ren_service[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-s", (char *)"http", (char *)"-S", (char *)"web", NULL};
    int rc;

    if (geteuid() == 0) {
        (void)fprintf(stdout,
                "# skipping read-only directory rollback checks as root\n");
        return;
    }

    rc = run_script(argv_add_rule, out, sizeof(out));
    (void)tap_int_eq("rename rollback setup: append rule exits 0", rc, 0);
    (void)tap_ok(fixture_file_has("state/rules/rules.conf",
                        "pc1.dmznet.dmz"),
            "rename rollback setup: rule references the old host");

    /* 0500 stays within MAX_PERMISSION=0700 (so vrmr_stat_ok() does not
     * repair it) while denying directory creation to the owner. */
    if (fixture_path(rules_dir, sizeof(rules_dir), "state/rules") < 0 ||
            chmod(rules_dir, 0500) != 0) {
        (void)tap_ok(0, "rename rollback: making rules directory read-only");
        return;
    }

    rc = run_script(argv_ren_host, out, sizeof(out));
    (void)tap_int_eq("host rename with read-only rules directory fails",
            rc, 2);
    (void)tap_ok(fixture_has_file(
                        "state/zones/dmz/networks/dmznet/hosts/pc1.host"),
            "failed host rename keeps the original host file");
    (void)tap_ok(!fixture_has_file(
                        "state/zones/dmz/networks/dmznet/hosts/pc2.host"),
            "failed host rename removes the new host file");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf",
                        "pc1.dmznet.dmz"),
            "failed host rename leaves rules naming the old host");
    (void)tap_ok(fixture_file_has(
                        "state/zones/dmz/networks/dmznet/groups/grp1.group",
                        "MEMBER=\"pc1\""),
            "failed host rename leaves group membership unchanged");

    rc = run_script(argv_ren_service, out, sizeof(out));
    (void)tap_int_eq("service rename with read-only rules directory fails",
            rc, 2);
    (void)tap_ok(fixture_has_file("state/services/http"),
            "failed service rename keeps the original service file");
    (void)tap_ok(!fixture_has_file("state/services/web"),
            "failed service rename removes the new service file");
    (void)tap_ok(fixture_file_has("state/rules/rules.conf", "service http"),
            "failed service rename leaves rules naming the old service");

    (void)chmod(rules_dir, 0700);
}

/* Rulesets are VRMR_TYPE_RULE objects: delete and rename have to reach the
 * textdir backend like the other object types, and a rename onto an existing
 * ruleset must not overwrite it. */
static void test_ruleset_delete_and_rename(void)
{
    char out[OUT_SIZE];
    char *argv_rename_exists[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-R", (char *)"-r", (char *)"rules", (char *)"-S",
            (char *)"blocklist", NULL};
    char *argv_delete_blocklist[] = {(char *)"vuurmuur_script", (char *)"-D",
            (char *)"-r", (char *)"blocklist", NULL};
    char *argv_rename_rules[] = {(char *)"vuurmuur_script", (char *)"-R",
            (char *)"-r", (char *)"rules", (char *)"-S", (char *)"blocklist",
            NULL};
    char *argv_create_rules[] = {(char *)"vuurmuur_script", (char *)"-C",
            (char *)"-r", (char *)"rules", NULL};
    char *argv_delete_rules[] = {(char *)"vuurmuur_script", (char *)"-D",
            (char *)"-r", (char *)"rules", NULL};
    int rc;

    rc = run_script(argv_rename_exists, out, sizeof(out));
    (void)tap_int_eq("renaming a ruleset onto an existing one exits 4", rc, 4);
    (void)tap_ok(out_has(out, "already exists"),
            "an existing rename target is reported");
    (void)tap_ok(fixture_has_file("state/rules/rules.conf"),
            "the refused rename keeps the source ruleset");
    (void)tap_ok(fixture_file_has(
                        "state/rules/blocklist.conf", "block 192.0.2.1"),
            "the refused rename keeps the target ruleset intact");

    rc = run_script(argv_delete_blocklist, out, sizeof(out));
    (void)tap_int_eq("deleting the blocklist ruleset exits 0", rc, 0);
    (void)tap_ok(!fixture_has_file("state/rules/blocklist.conf"),
            "deleting the blocklist removes its file");
    (void)tap_ok(fixture_has_file("state/rules/rules.conf"),
            "deleting the blocklist leaves rules intact");

    rc = run_script(argv_rename_rules, out, sizeof(out));
    (void)tap_int_eq("renaming rules to blocklist exits 0", rc, 0);
    (void)tap_ok(!fixture_has_file("state/rules/rules.conf"),
            "renaming rules removes the old ruleset file");
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "accept service http from lan to dmz"),
            "renaming rules moves its content to blocklist");

    rc = run_script(argv_create_rules, out, sizeof(out));
    (void)tap_int_eq("creating rules after the rename exits 0", rc, 0);
    (void)tap_ok(fixture_has_file("state/rules/rules.conf"),
            "the recreated ruleset file exists");

    rc = run_script(argv_delete_rules, out, sizeof(out));
    (void)tap_int_eq("deleting the rules ruleset exits 0", rc, 0);
    (void)tap_ok(!fixture_has_file("state/rules/rules.conf"),
            "deleting the rules ruleset removes its file");
}

/* Ruleset validation knows whether the target is 'rules' or 'blocklist':
 * normal rules are rejected for blocklist, block lines for rules. An
 * overlong RULE for network/interface is a commandline error, not an assert
 * abort, and ambiguous IPv4 literals such as 010.0.0.1 are refused. */
static void test_ruleset_and_length_validation(void)
{
    char out[OUT_SIZE];
    char long_rule[VRMR_MAX_RULE_LENGTH + 4] = "";
    char *argv_block_to_rules[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-M", (char *)"-r", (char *)"rules", (char *)"-V",
            (char *)"RULE", (char *)"-S", (char *)"block 9.9.9.9",
            (char *)"-A", NULL};
    char *argv_rule_to_blocklist[] = {(char *)"vuurmuur_script",
            (char *)"-v", (char *)"-M", (char *)"-r", (char *)"blocklist",
            (char *)"-V", (char *)"RULE", (char *)"-S",
            (char *)"accept service http from any to any", (char *)"-A",
            NULL};
    char *argv_valid_blocklist[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-r", (char *)"blocklist", (char *)"-V", (char *)"RULE",
            (char *)"-S", (char *)"block 10.0.0.5", (char *)"-A", NULL};
    char *argv_valid_rules[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-r", (char *)"rules", (char *)"-V", (char *)"RULE",
            (char *)"-S", (char *)"accept service ssh from any to any",
            (char *)"-A", NULL};
    char *argv_block_octal[] = {(char *)"vuurmuur_script",
            (char *)"--block", (char *)"010.0.0.1", (char *)"--no-apply",
            NULL};
    char *argv_block_short[] = {(char *)"vuurmuur_script",
            (char *)"--block", (char *)"1.2.3", (char *)"--no-apply", NULL};
    char *argv_block_hex[] = {(char *)"vuurmuur_script", (char *)"--block",
            (char *)"0x7f000001", (char *)"--no-apply", NULL};
    char *argv_block_valid[] = {(char *)"vuurmuur_script",
            (char *)"--block", (char *)"10.0.0.5", (char *)"--no-apply",
            NULL};
    char *argv_net_long[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-M", (char *)"-n", (char *)"home.lan", (char *)"-V",
            (char *)"RULE", (char *)"-S", long_rule, (char *)"-A", NULL};
    char *argv_iface_long[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-M", (char *)"-i", (char *)"lan", (char *)"-V",
            (char *)"RULE", (char *)"-S", long_rule, (char *)"-A", NULL};
    int rc;

    rc = run_script(argv_block_to_rules, out, sizeof(out));
    (void)tap_int_eq("block rule written to rules is rejected", rc, 1);
    (void)tap_ok(out_has(out, "only valid in the blocklist"),
            "block in rules explains the ruleset mismatch");
    (void)tap_ok(fixture_file_lacks("state/rules/rules.conf",
                        "block 9.9.9.9"),
            "rejected block rule is not written to rules.conf");

    rc = run_script(argv_rule_to_blocklist, out, sizeof(out));
    (void)tap_int_eq("normal rule written to blocklist is rejected", rc, 1);
    (void)tap_ok(out_has(out, "blocklist rules must have the form"),
            "normal rule in blocklist explains the ruleset mismatch");
    (void)tap_ok(fixture_file_lacks("state/rules/blocklist.conf",
                        "accept service http from any to any"),
            "rejected normal rule is not written to blocklist.conf");

    rc = run_script(argv_valid_blocklist, out, sizeof(out));
    (void)tap_int_eq("valid blocklist rule still succeeds", rc, 0);
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "block 10.0.0.5"),
            "valid blocklist rule is written");
    rc = run_script(argv_valid_rules, out, sizeof(out));
    (void)tap_int_eq("valid rules rule still succeeds", rc, 0);
    (void)tap_ok(fixture_file_has("state/rules/rules.conf",
                        "accept service ssh from any to any"),
            "valid rules rule is written");

    rc = run_script(argv_block_octal, out, sizeof(out));
    (void)tap_int_eq("blocking an octal IPv4 literal is rejected", rc, 1);
    (void)tap_ok(fixture_file_lacks("state/rules/blocklist.conf",
                        "010.0.0.1"),
            "octal literal is not stored in blocklist.conf");
    rc = run_script(argv_block_short, out, sizeof(out));
    (void)tap_int_eq("blocking a short IPv4 literal is rejected", rc, 1);
    rc = run_script(argv_block_hex, out, sizeof(out));
    (void)tap_int_eq("blocking a hex IPv4 literal is rejected", rc, 1);
    (void)tap_ok(fixture_file_lacks("state/rules/blocklist.conf",
                        "0x7f000001"),
            "ambiguous hex literal is not stored in blocklist.conf");
    rc = run_script(argv_block_valid, out, sizeof(out));
    (void)tap_int_eq("blocking a canonical IPv4 address still succeeds", rc,
            0);
    (void)tap_ok(fixture_file_has("state/rules/blocklist.conf",
                        "block 10.0.0.5"),
            "canonical IPv4 block entry is stored");

    memset(long_rule, 'a', sizeof(long_rule) - 1);
    long_rule[sizeof(long_rule) - 1] = '\0';
    rc = run_script(argv_net_long, out, sizeof(out));
    (void)tap_int_eq("overlong network RULE exits 1, not SIGABRT", rc, 1);
    (void)tap_ok(out_has(out, "to long") || out_has(out, "too long"),
            "overlong network RULE reports the length error");
    rc = run_script(argv_iface_long, out, sizeof(out));
    (void)tap_int_eq("overlong interface RULE exits 1, not SIGABRT", rc, 1);
    (void)tap_ok(out_has(out, "to long") || out_has(out, "too long"),
            "overlong interface RULE reports the length error");
}

/* A service storing RANGE portranges ignores legacy TCP/UDP writes, so the
 * script must reject those instead of reporting success, and accept RANGE. */
static void test_service_range_consistency(void)
{
    char out[OUT_SIZE];
    const char range_service[] = "ACTIVE=\"Yes\"\n"
                                 "RANGE=\"6;80*0\"\n"
                                 "TCP=\"22\"\n"
                                 "UDP=\"\"\n"
                                 "ICMP=\"\"\n"
                                 "GRE=\"\"\n"
                                 "AH=\"\"\n"
                                 "ESP=\"\"\n"
                                 "PROTO_41=\"\"\n"
                                 "BROADCAST=\"\"\n"
                                 "HELPER=\"\"\n"
                                 "COMMENT=\"RANGE only\"\n";
    char *argv_legacy_append[] = {(char *)"vuurmuur_script", (char *)"-v",
            (char *)"-M", (char *)"-s", (char *)"rsvc", (char *)"-V",
            (char *)"TCP", (char *)"-S", (char *)"8080", (char *)"-A", NULL};
    char *argv_legacy_clear[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-s", (char *)"rsvc", (char *)"-V", (char *)"TCP",
            (char *)"-S", (char *)"", (char *)"-O", NULL};
    char *argv_range_append[] = {(char *)"vuurmuur_script", (char *)"-M",
            (char *)"-s", (char *)"rsvc", (char *)"-V", (char *)"RANGE",
            (char *)"-S", (char *)"6;8080*0", (char *)"-A", NULL};
    int rc;

    rc = fixture_write("state/services/rsvc", range_service);
    (void)tap_int_eq("range fixture service is written", rc, 0);

    rc = run_script(argv_legacy_append, out, sizeof(out));
    (void)tap_int_eq("legacy TCP append to a RANGE service is rejected", rc,
            1);
    (void)tap_ok(out_has(out, "uses RANGE portranges"),
            "the rejected legacy write explains the RANGE service");
    (void)tap_ok(fixture_file_lacks("state/services/rsvc", "TCP=\"8080\""),
            "the ignored TCP value is not written");

    rc = run_script(argv_legacy_clear, out, sizeof(out));
    (void)tap_int_eq("legacy TCP clear on a RANGE service is rejected", rc,
            1);

    rc = run_script(argv_range_append, out, sizeof(out));
    (void)tap_int_eq("RANGE append to a RANGE service succeeds", rc, 0);
    (void)tap_ok(fixture_file_has("state/services/rsvc",
                        "RANGE=\"6;8080*0\""),
            "the appended RANGE entry is written");
}

int main(void)
{
    script_bin = getenv("VUURMUUR_SCRIPT_BIN");

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_version_help_paths();
    test_lists_and_prints();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_crud();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_block_option_conflicts();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_append_to_placeholder();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_print_service_range();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_errors_and_gate();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_wrong_arity_host_names();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_wrong_arity_zone_network_names();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_debug_and_option_errors();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_print_zone_variables();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_rename_updates_references();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_zone_network_rename_references();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_cross_type_rename_collision();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_rename_failure_rolls_back_backend();
    test_ruleset_delete_and_rename();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_ruleset_and_length_validation();
    fixture_close();

    if (fixture_open() != 0) {
        (void)fprintf(stderr, "fixture setup failed\n");
        return EXIT_FAILURE;
    }
    test_service_range_consistency();
    fixture_close();

    return tap_finish() != 0 ? 1 : 0;
}
