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

#include "config.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "../lib/tap.h"
#include "fixture.h"

static int path_join(char *dst, size_t size, const char *dir, const char *tail)
{
    int n = snprintf(dst, size, "%s/%s", dir, tail);
    if (n < 0 || (size_t)n >= size) {
        (void)tap_note("path too long: %s/%s", dir, tail);
        return -1;
    }
    return 0;
}

static int mkdir_mode(const char *path, mode_t mode)
{
    if (mkdir(path, mode) == 0) {
        (void)chmod(path, mode);
        return 0;
    }
    if (errno == EEXIST)
        return 0;
    return -1;
}

static int mkdir_p(const char *path, mode_t mode)
{
    char tmp[PATH_MAX];
    size_t len = strlen(path);

    if (len == 0 || len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir_mode(tmp, mode) < 0)
            return -1;
        *p = '/';
    }
    return mkdir_mode(tmp, mode);
}

static char *expand_sb(char *buf, const char *sb)
{
    size_t count = 0;
    char *out = NULL;
    char *o = NULL;

    if (strstr(buf, "@SB@") == NULL)
        return buf;

    for (const char *p = buf; *p != '\0'; p++) {
        if (strncmp(p, "@SB@", 4) == 0) {
            count += strlen(sb);
            p += 3;
        } else {
            count++;
        }
    }
    out = malloc(count + 1);
    if (out == NULL) {
        free(buf);
        return NULL;
    }
    o = out;
    for (const char *p = buf; *p != '\0'; p++) {
        if (strncmp(p, "@SB@", 4) == 0) {
            size_t n = strlen(sb);
            memcpy(o, sb, n);
            o += n;
            p += 3;
        } else {
            *o++ = *p;
        }
    }
    *o = '\0';
    free(buf);
    return out;
}

static char *slurp(const char *path, size_t *len)
{
    FILE *fp = fopen(path, "rb");
    char *buf = NULL;
    long size = 0;

    if (fp == NULL)
        return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    size = ftell(fp);
    if (size < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    buf = malloc((size_t)size + 1);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    if (size > 0 && fread(buf, 1, (size_t)size, fp) != (size_t)size) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    buf[size] = '\0';
    fclose(fp);
    *len = (size_t)size;
    return buf;
}

static int copy_file(const char *src, const char *dst, const char *sb)
{
    size_t len = 0;
    char *buf = slurp(src, &len);
    FILE *fp = NULL;

    if (buf == NULL) {
        (void)tap_note("cannot read fixture file %s: %s", src,
                strerror(errno));
        return -1;
    }
    buf = expand_sb(buf, sb);
    if (buf == NULL)
        return -1;
    len = strlen(buf);

    fp = fopen(dst, "wb");
    if (fp == NULL) {
        (void)tap_note("cannot write fixture file %s: %s", dst,
                strerror(errno));
        free(buf);
        return -1;
    }
    if (len > 0 && fwrite(buf, 1, len, fp) != len) {
        fclose(fp);
        free(buf);
        return -1;
    }
    fclose(fp);
    free(buf);
    (void)chmod(dst, 0600);
    return 0;
}

static int copy_tree(const char *from, const char *to, const char *sb)
{
    DIR *dir = opendir(from);
    struct dirent *de = NULL;

    if (dir == NULL) {
        (void)tap_note("cannot open fixture dir %s: %s", from,
                strerror(errno));
        return -1;
    }
    if (mkdir_p(to, 0700) < 0) {
        (void)tap_note("cannot create fixture dir %s: %s", to,
                strerror(errno));
        closedir(dir);
        return -1;
    }
    while ((de = readdir(dir)) != NULL) {
        char src[PATH_MAX];
        char dst[PATH_MAX];
        struct stat st;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (path_join(src, sizeof(src), from, de->d_name) < 0 ||
                path_join(dst, sizeof(dst), to, de->d_name) < 0) {
            closedir(dir);
            return -1;
        }
        if (stat(src, &st) != 0)
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (copy_tree(src, dst, sb) < 0) {
                closedir(dir);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            if (copy_file(src, dst, sb) < 0) {
                closedir(dir);
                return -1;
            }
        }
    }
    closedir(dir);
    return 0;
}

static int remove_tree(const char *path)
{
    struct stat st;

    if (lstat(path, &st) != 0)
        return errno == ENOENT ? 0 : -1;
    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        struct dirent *de = NULL;

        if (dir == NULL)
            return -1;
        while ((de = readdir(dir)) != NULL) {
            char child[PATH_MAX];
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (path_join(child, sizeof(child), path, de->d_name) < 0) {
                closedir(dir);
                return -1;
            }
            if (remove_tree(child) < 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return rmdir(path);
    }
    return unlink(path);
}

int tui_fixture_create(struct tui_fixture *fx, const char *tests_dir)
{
    /* Fixed short base: config-logging renders this path in snapshots, so a
     * caller's TMPDIR must not change the golden. */
    const char *tmp = "/tmp";
    char base[PATH_MAX];
    char overlay[PATH_MAX];
    char path[PATH_MAX];
    char help_src[PATH_MAX];
    char log_src[PATH_MAX];
    char conn_src[PATH_MAX];
    char conn_dst[PATH_MAX];
    char help_dir[PATH_MAX];
    char scripts_dir[PATH_MAX];
    char log_dir[PATH_MAX];
    char run_dir[PATH_MAX];
    char traffic_dir[PATH_MAX];
    char datadir[PATH_MAX];

    if (fx == NULL || tests_dir == NULL)
        return -1;
    if (tmp == NULL || tmp[0] == '\0')
        tmp = "/tmp";

    memset(fx, 0, sizeof(*fx));
    if (snprintf(fx->root, sizeof(fx->root), "%s/vuurmuur-tui-XXXXXX", tmp) >=
            (int)sizeof(fx->root)) {
        (void)tap_note("fixture path too long");
        return -1;
    }
    if (mkdtemp(fx->root) == NULL) {
        (void)tap_note("mkdtemp failed: %s", strerror(errno));
        return -1;
    }

    if (path_join(base, sizeof(base), tests_dir, "cases/common/etc") < 0 ||
            path_join(overlay, sizeof(overlay), tests_dir,
                    "tui/cases/common/etc") < 0 ||
            copy_tree(base, fx->root, fx->root) < 0 ||
            copy_tree(overlay, fx->root, fx->root) < 0)
        goto err;

    if (path_join(datadir, sizeof(datadir), fx->root, "share") < 0 ||
            path_join(help_dir, sizeof(help_dir), datadir, "help") < 0 ||
            path_join(scripts_dir, sizeof(scripts_dir), datadir, "scripts") <
                    0 ||
            path_join(log_dir, sizeof(log_dir), fx->root, "log") < 0 ||
            path_join(run_dir, sizeof(run_dir), fx->root, "run") < 0 ||
            path_join(traffic_dir, sizeof(traffic_dir), fx->root,
                    "traffic") < 0 ||
            mkdir_p(help_dir, 0700) < 0 ||
            mkdir_p(scripts_dir, 0700) < 0 || mkdir_p(log_dir, 0700) < 0 ||
            mkdir_p(run_dir, 0700) < 0 || mkdir_p(traffic_dir, 0700) < 0)
        goto err;

    if (path_join(help_src, sizeof(help_src), tests_dir,
                "../help/vuurmuur.hlp") < 0 ||
            path_join(path, sizeof(path), help_dir, "vuurmuur.hlp") < 0 ||
            copy_file(help_src, path, fx->root) < 0)
        goto err;

    if (path_join(log_src, sizeof(log_src), tests_dir,
                "tui/cases/common/log") < 0 ||
            copy_tree(log_src, log_dir, fx->root) < 0)
        goto err;

    if (path_join(conn_src, sizeof(conn_src), tests_dir,
                "tui/cases/common/connections.fixture") < 0 ||
            path_join(conn_dst, sizeof(conn_dst), fx->root,
                    "connections.fixture") < 0 ||
            copy_file(conn_src, conn_dst, fx->root) < 0)
        goto err;

    if (setenv("VUURMUUR_SYSCONFDIR", fx->root, 1) != 0 ||
            setenv("VUURMUUR_CONNTRACK_FIXTURE", conn_dst, 1) != 0 ||
            setenv("VUURMUUR_DATADIR", datadir, 1) != 0 ||
            setenv("VUURMUUR_TRUSTED_UID", "auto", 1) != 0 ||
            setenv("VUURMUUR_RUNDIR", run_dir, 1) != 0 ||
            setenv("VUURMUUR_TRAFFIC_DIR", traffic_dir, 1) != 0 ||
            setenv("VUURMUUR_HOSTNAME", "tui-host", 1) != 0 ||
            setenv("VUURMUUR_TEST_USERNAME", "tui-user", 1) != 0 ||
            setenv("LC_ALL", "C", 1) != 0 ||
            setenv("TERM", "xterm", 1) != 0)
        goto err;
    unsetenv("LINES");
    unsetenv("COLUMNS");
    return 0;

err:
    (void)remove_tree(fx->root);
    fx->root[0] = '\0';
    return -1;
}

void tui_fixture_destroy(struct tui_fixture *fx)
{
    if (fx == NULL || fx->root[0] == '\0')
        return;

    unsetenv("VUURMUUR_SYSCONFDIR");
    unsetenv("VUURMUUR_CONNTRACK_FIXTURE");
    unsetenv("VUURMUUR_DATADIR");
    unsetenv("VUURMUUR_TRUSTED_UID");
    unsetenv("VUURMUUR_RUNDIR");
    unsetenv("VUURMUUR_TRAFFIC_DIR");
    unsetenv("VUURMUUR_HOSTNAME");
    unsetenv("VUURMUUR_TEST_USERNAME");

    if (getenv("VRMR_TEST_KEEP") != NULL) {
        (void)tap_note("fixture kept at %s", fx->root);
        fx->root[0] = '\0';
        return;
    }
    (void)remove_tree(fx->root);
    fx->root[0] = '\0';
}
