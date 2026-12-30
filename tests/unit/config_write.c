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

/* Tier 0: the vuurmuur.conf and vuurmuur_conf.conf writers. A failed write has
 * to return -1 and leave the previous config intact instead of truncating it
 * at fopen() and reporting success. They must also refuse symlinks and keep a
 * newly created config within MAX_PERMISSION. */

#include "config.h"
#include "vuurmuur.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../vuurmuur_conf/main.h"
#include "../lib/tap.h"
#include "../lib/vrmr_test.h"
#include "vrmr_exec_priv.h"

static char root[PATH_MAX];
static char config_path[PATH_MAX];
static char vc_path[PATH_MAX];
static char target_path[PATH_MAX];
static char link_path[PATH_MAX];

static struct rlimit saved_fsize;
static void (*saved_sigxfsz)(int);
static int limit_is_set;

static int capture_error(int errorcode ATTR_UNUSED, const char *head ATTR_UNUSED,
        char *fmt ATTR_UNUSED, ...) ATTR_FMT_PRINTF(3, 4);
static int capture_error(int errorcode ATTR_UNUSED, const char *head ATTR_UNUSED,
        char *fmt ATTR_UNUSED, ...)
{
    return 0;
}

static int begin_write_limit(rlim_t limit)
{
    struct rlimit rl;

    (void)fflush(stdout);
    (void)fflush(stderr);

    if (getrlimit(RLIMIT_FSIZE, &saved_fsize) != 0)
        return -1;

    rl.rlim_cur = limit;
    rl.rlim_max = saved_fsize.rlim_max;
    if (rl.rlim_cur > rl.rlim_max)
        rl.rlim_cur = rl.rlim_max;

    saved_sigxfsz = signal(SIGXFSZ, SIG_IGN);
    if (saved_sigxfsz == SIG_ERR)
        return -1;
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) {
        (void)signal(SIGXFSZ, saved_sigxfsz);
        return -1;
    }
    limit_is_set = 1;

    return 0;
}

static void end_write_limit(void)
{
    if (!limit_is_set)
        return;
    (void)setrlimit(RLIMIT_FSIZE, &saved_fsize);
    (void)signal(SIGXFSZ, saved_sigxfsz);
    limit_is_set = 0;
    (void)fflush(stdout);
    (void)fflush(stderr);
}

static int write_file(const char *path, const char *content, mode_t mode)
{
    FILE *fp = NULL;

    (void)unlink(path);
    fp = fopen(path, "w");
    if (fp == NULL)
        return -1;
    if (fputs(content, fp) < 0) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0)
        return -1;
    return chmod(path, mode);
}

static int read_file(const char *path, char *buf, size_t size)
{
    FILE *fp = NULL;
    size_t n = 0;

    if (size == 0)
        return -1;
    fp = fopen(path, "r");
    if (fp == NULL) {
        buf[0] = '\0';
        return -1;
    }
    n = fread(buf, 1, size - 1, fp);
    buf[n] = '\0';
    (void)fclose(fp);
    return (int)n;
}

static int count_dir_entries(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *entry = NULL;
    int count = 0;

    if (d == NULL)
        return -1;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
                strcmp(entry->d_name, "..") == 0)
            continue;
        count++;
    }
    (void)closedir(d);
    return count;
}

static mode_t file_mode(const char *path)
{
    struct stat st;

    if (stat(path, &st) != 0)
        return (mode_t)-1;
    return st.st_mode & 0777;
}

static void test_vrmr_write_configfile(struct vrmr_config *cfg)
{
    char content[4096] = "";
    int r = 0;
    int before = 0;

    /* a newly created file is bounded by MAX_PERMISSION (0700 -> 0600) */
    (void)unlink(config_path);
    r = vrmr_write_configfile(config_path, cfg);
    (void)tap_int_eq("config-write: writing a new config succeeds", r, 0);
    (void)tap_int_eq("config-write: new config mode respects MAX_PERMISSION",
            (long)file_mode(config_path), 0600);
    (void)read_file(config_path, content, sizeof(content));
    (void)tap_ok(strstr(content, "SERVICES_BACKEND=\"textdir\"") != NULL,
            "config-write: the written config contains the backend");
    (void)tap_ok(strstr(content, "CHECK_IPV6=\"No\"") != NULL,
            "config-write: the written config contains CHECK_IPV6");
    (void)tap_int_eq("config-write: success leaves no temporary file",
            count_dir_entries(root), 1);

    /* a failed write leaves the old file untouched and no temp behind */
    if (write_file(config_path, "OLD_CONFIG=\"keep\"\n", 0600) != 0) {
        (void)tap_ok(0, "config-write: cannot create the old config fixture");
        return;
    }
    before = count_dir_entries(root);
    if (begin_write_limit(16) != 0) {
        (void)tap_ok(0, "config-write: RLIMIT_FSIZE setup failed");
        return;
    }
    r = vrmr_write_configfile(config_path, cfg);
    end_write_limit();
    (void)tap_int_eq("config-write: a write fault returns -1", r, -1);
    (void)read_file(config_path, content, sizeof(content));
    (void)tap_str_eq("config-write: a write fault keeps the old config",
            content, "OLD_CONFIG=\"keep\"\n");
    (void)tap_int_eq("config-write: a write fault leaves no temporary file",
            count_dir_entries(root), before);

    /* a symlink at the target is refused and its target untouched */
    (void)unlink(target_path);
    (void)unlink(link_path);
    if (write_file(target_path, "TARGET\n", 0600) != 0 ||
            symlink(target_path, link_path) != 0) {
        (void)tap_ok(0, "config-write: cannot create the symlink fixture");
        return;
    }
    r = vrmr_write_configfile(link_path, cfg);
    (void)tap_int_eq("config-write: a symlink target is refused", r, -1);
    (void)read_file(target_path, content, sizeof(content));
    (void)tap_str_eq("config-write: the symlink target is untouched", content,
            "TARGET\n");
    (void)unlink(link_path);
    (void)unlink(target_path);

    /* /dev/full is not a regular file and must not be written either */
    if (access("/dev/full", F_OK) == 0) {
        r = vrmr_write_configfile((char *)"/dev/full", cfg);
        (void)tap_int_eq("config-write: /dev/full is refused", r, -1);
    }
}

static void test_write_vcconfigfile(void)
{
    struct vrmr_gui_conf gcnf;
    char content[2048] = "";
    int r = 0;
    int before = 0;

    memset(&gcnf, 0, sizeof(gcnf));
    gcnf.advanced_mode = 1;
    gcnf.draw_status = 1;
    gcnf.newrule_log = 1;
    gcnf.newrule_loglimit = 5;
    gcnf.logview_bufsize = 100;
    gcnf.background = 1;

    (void)unlink(vc_path);
    {
        mode_t before = umask(0);
        r = write_vcconfigfile(vc_path, &gcnf);
        mode_t after = umask(before);
        (void)tap_int_eq("config-write: TUI writer restores the umask",
                (long)after, 0);
    }
    (void)tap_int_eq("config-write: writing a new TUI config succeeds", r, 0);
    (void)tap_int_eq("config-write: new TUI config mode respects permissions",
            (long)file_mode(vc_path), 0600);
    (void)read_file(vc_path, content, sizeof(content));
    (void)tap_ok(strstr(content, "ADVANCED_MODE=\"Yes\"") != NULL,
            "config-write: the written TUI config contains its values");

    if (write_file(vc_path, "OLD_VC=\"keep\"\n", 0600) != 0) {
        (void)tap_ok(0, "config-write: cannot create the old TUI fixture");
        return;
    }
    before = count_dir_entries(root);
    if (begin_write_limit(16) != 0) {
        (void)tap_ok(0, "config-write: RLIMIT_FSIZE setup failed");
        return;
    }
    r = write_vcconfigfile(vc_path, &gcnf);
    end_write_limit();
    (void)tap_int_eq("config-write: TUI write fault returns -1", r, -1);
    (void)read_file(vc_path, content, sizeof(content));
    (void)tap_str_eq("config-write: TUI write fault keeps the old file",
            content, "OLD_VC=\"keep\"\n");
    (void)tap_int_eq("config-write: TUI write fault leaves no temporary file",
            count_dir_entries(root), before);

    (void)unlink(target_path);
    (void)unlink(link_path);
    if (write_file(target_path, "TARGET\n", 0600) != 0 ||
            symlink(target_path, link_path) != 0) {
        (void)tap_ok(0, "config-write: cannot create the TUI symlink fixture");
        return;
    }
    r = write_vcconfigfile(link_path, &gcnf);
    (void)tap_int_eq("config-write: TUI symlink target is refused", r, -1);
    (void)read_file(target_path, content, sizeof(content));
    (void)tap_str_eq("config-write: TUI symlink target is untouched", content,
            "TARGET\n");
    (void)unlink(link_path);
    (void)unlink(target_path);

    if (access("/dev/full", F_OK) == 0) {
        r = write_vcconfigfile((char *)"/dev/full", &gcnf);
        (void)tap_int_eq("config-write: TUI /dev/full is refused", r, -1);
    }
}

int main(void)
{
    const char *tmpdir = getenv("TMPDIR");
    struct vrmr_config cfg;

    if (tmpdir == NULL || tmpdir[0] == '\0')
        tmpdir = "/tmp";

    if (snprintf(root, sizeof(root), "%s/vuurmuur-test-configwrite-XXXXXX",
                tmpdir) >= (int)sizeof(root) || mkdtemp(root) == NULL) {
        (void)fprintf(stderr, "Bail out! mkdtemp in %s failed: %s\n", tmpdir,
                strerror(errno));
        return EXIT_FAILURE;
    }

    if (snprintf(config_path, sizeof(config_path), "%s/config.conf", root) >=
                    (int)sizeof(config_path) ||
            snprintf(vc_path, sizeof(vc_path), "%s/vuurmuur_conf.conf", root) >=
                    (int)sizeof(vc_path) ||
            snprintf(target_path, sizeof(target_path), "%s/target.conf",
                    root) >= (int)sizeof(target_path) ||
            snprintf(link_path, sizeof(link_path), "%s/link.conf", root) >=
                    (int)sizeof(link_path)) {
        (void)fprintf(stderr, "Bail out! temp paths too long\n");
        return EXIT_FAILURE;
    }

    if (vrmr_test_setup() < 0) {
        (void)fprintf(stdout, "Bail out! vrmr_test_setup failed\n");
        return EXIT_FAILURE;
    }

    vrmr_set_trusted_owner(geteuid(), getegid());
    vrprint.error = capture_error;

    cfg = vrmr_test_ctx.conf;
    cfg.max_permission = 0700;
    cfg.check_ipv6 = FALSE;
    (void)strlcpy(cfg.serv_backend_name, "textdir",
            sizeof(cfg.serv_backend_name));
    (void)strlcpy(cfg.zone_backend_name, "textdir",
            sizeof(cfg.zone_backend_name));
    (void)strlcpy(cfg.ifac_backend_name, "textdir",
            sizeof(cfg.ifac_backend_name));
    (void)strlcpy(cfg.rule_backend_name, "textdir",
            sizeof(cfg.rule_backend_name));
    (void)strlcpy(cfg.vuurmuur_logdir_location, "/tmp",
            sizeof(cfg.vuurmuur_logdir_location));

    test_vrmr_write_configfile(&cfg);
    test_write_vcconfigfile();

    (void)unlink(config_path);
    (void)unlink(vc_path);
    (void)unlink(target_path);
    (void)unlink(link_path);
    (void)rmdir(root);
    vrmr_test_teardown();

    return tap_finish();
}
