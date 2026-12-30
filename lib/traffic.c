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
#include "vuurmuur.h"
#include "vrmr_exec_priv.h"
#include "netdev.h"

#define VRMR_TRAFFIC_RETENTION_MONTHS 13
#define VRMR_TRAFFIC_MAX_READ_DAYS (366 * 10)

struct vrmr_traffic_dev {
    char device[VRMR_MAX_INTERFACE_DEVICE];

    bool have_last;
    bool seen;
    bool dirty;

    /* device left /proc/net/dev while its day could not be written; keep the
     * pending day in memory and let the periodic flush retry it */
    bool retired;

    struct vrmr_traffic_counters last;

    int year;
    int month;
    int day;
    struct vrmr_traffic_counters hours[24];
};

struct vrmr_traffic {
    char dir[PATH_MAX];

    struct vrmr_traffic_dev *devs;
    size_t n_devs;
    size_t cap_devs;

    /* last local date the retention prune ran; initialized to 0 so the first
     * sample after startup cleans up old files */
    int prune_year;
    int prune_month;
    int prune_day;
};

static int traffic_days_in_month(int year, int month)
{
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30,
            31};
    int d;

    if (month < 1 || month > 12)
        return 0;

    d = days[month - 1];
    if (month == 2 &&
            ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0))
        d = 29;

    return d;
}

static int traffic_date_valid(int year, int month, int day)
{
    if (year < 1970 || year > 9999 || month < 1 || month > 12)
        return 0;
    if (day < 1 || day > traffic_days_in_month(year, month))
        return 0;
    return 1;
}

static void traffic_next_date(int *year, int *month, int *day)
{
    (*day)++;
    if (*day > traffic_days_in_month(*year, *month)) {
        *day = 1;
        (*month)++;
        if (*month > 12) {
            *month = 1;
            (*year)++;
        }
    }
}

static int traffic_date_cmp(int ay, int am, int ad, int by, int bm, int bd)
{
    if (ay != by)
        return ay < by ? -1 : 1;
    if (am != bm)
        return am < bm ? -1 : 1;
    if (ad != bd)
        return ad < bd ? -1 : 1;
    return 0;
}

static int traffic_date_name_parse(
        const char *name, int *year, int *month, int *day)
{
    int y = 0, m = 0, d = 0;

    if (name == NULL || strlen(name) != 10 || name[4] != '-' ||
            name[7] != '-')
        return 0;
    for (int i = 0; i < 10; i++) {
        if (i == 4 || i == 7)
            continue;
        if (!isdigit((unsigned char)name[i]))
            return 0;
    }
    if (sscanf(name, "%4d-%2d-%2d", &y, &m, &d) != 3)
        return 0;
    if (!traffic_date_valid(y, m, d))
        return 0;

    *year = y;
    *month = m;
    *day = d;
    return 1;
}

static int traffic_localtime(
        time_t now, int *year, int *month, int *day, int *hour)
{
    struct tm tm;

    if (now == (time_t)-1 || localtime_r(&now, &tm) == NULL)
        return -1;
    *year = tm.tm_year + 1900;
    *month = tm.tm_mon + 1;
    *day = tm.tm_mday;
    if (hour != NULL)
        *hour = tm.tm_hour;
    return 0;
}

static int traffic_device_valid(const char *device)
{
    size_t len;

    if (device == NULL)
        return 0;
    len = strlen(device);
    if (len == 0 || len >= VRMR_MAX_INTERFACE_DEVICE)
        return 0;
    if (strcmp(device, ".") == 0 || strcmp(device, "..") == 0)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)device[i];
        if (!isprint(c) || isspace(c) || c == '/')
            return 0;
    }
    return 1;
}

static const char *traffic_base_dir(const struct vrmr_config *cnf)
{
    if (cnf == NULL || cnf->traffic_dir[0] == '\0')
        return VRMR_DEFAULT_TRAFFIC_DIR;
    return cnf->traffic_dir;
}

static int traffic_day_path_dir(char *buf, size_t size, const char *base,
        const char *device, int year, int month, int day)
{
    int n;

    if (!traffic_device_valid(device))
        return -1;
    n = snprintf(buf, size, "%s/%s/%04d-%02d-%02d", base, device, year, month,
            day);
    if (n < 0 || (size_t)n >= size)
        return -1;
    return 0;
}

static int traffic_day_path(char *buf, size_t size,
        const struct vrmr_config *cnf, const char *device, int year, int month,
        int day)
{
    return traffic_day_path_dir(
            buf, size, traffic_base_dir(cnf), device, year, month, day);
}

static int traffic_mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    size_t len;

    if (path == NULL)
        return -1;
    len = strlen(path);
    if (len == 0 || len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);

    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0700) < 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0700) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

/* Parse one day file into the 24 hourly buckets. Missing files are not an
 * error: *exists is set to 0 and the buckets stay zero. Malformed lines are
 * skipped rather than treated as an error, so a truncated last line after a
 * crash cannot make all history unreadable. */
static int traffic_parse_day_file(
        const char *path, struct vrmr_traffic_counters *hours, int *exists)
{
    char line[512];
    FILE *fp = NULL;

    *exists = 0;
    fp = fopen(path, "r");
    if (fp == NULL) {
        if (errno == ENOENT)
            return 0;
        return -1;
    }
    *exists = 1;

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        unsigned int hour = 0;
        uint64_t rx_bytes = 0, rx_packets = 0, tx_bytes = 0, tx_packets = 0;
        char extra = '\0';
        int r;

        if (line[0] == '#' || line[0] == '\n')
            continue;

        r = sscanf(line, " %u %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                         " %c",
                &hour, &rx_bytes, &rx_packets, &tx_bytes, &tx_packets, &extra);
        if (r != 5 || hour > 23)
            continue;

        hours[hour].rx_bytes += rx_bytes;
        hours[hour].rx_packets += rx_packets;
        hours[hour].tx_bytes += tx_bytes;
        hours[hour].tx_packets += tx_packets;
    }

    if (ferror(fp)) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0)
        return -1;
    return 0;
}

/* Read one day into a caller-supplied array. Only the supplied array is
 * touched; the caller replaces its in-memory day state only on success, so a
 * failed read cannot make a later flush overwrite the existing history with
 * zeroes. */
static int traffic_read_day(struct vrmr_traffic *traffic, const char *device,
        int year, int month, int day, struct vrmr_traffic_counters *hours)
{
    char path[PATH_MAX];
    int exists = 0;
    int result;

    memset(hours, 0, 24 * sizeof(*hours));

    if (traffic_day_path_dir(path, sizeof(path), traffic->dir, device, year,
                month, day) < 0)
        return -1;

    result = traffic_parse_day_file(path, hours, &exists);
    if (result < 0) {
        vrmr_debug(LOW, "traffic: unable to read '%s': %s", path,
                strerror(errno));
        return -1;
    }
    return 0;
}

static int traffic_write_day(struct vrmr_traffic *traffic,
        const struct vrmr_traffic_dev *dev)
{
    char dir[PATH_MAX];
    char path[PATH_MAX];
    char tmp[PATH_MAX + 16];
    FILE *fp = NULL;
    int fd = -1;
    int failed = 0;
    int n;

    if (traffic_mkdir_p(traffic->dir) < 0)
        return -1;

    n = snprintf(dir, sizeof(dir), "%s/%s", traffic->dir, dev->device);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return -1;
    if (traffic_mkdir_p(dir) < 0)
        return -1;

    n = snprintf(path, sizeof(path), "%s/%04d-%02d-%02d", dir, dev->year,
            dev->month, dev->day);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    n = snprintf(tmp, sizeof(tmp), "%s.tmp-XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return -1;

    /* 0177 gives the 0600 we want and satisfies the secure temp check. */
    mode_t previous_umask = umask(0177);
    fd = mkstemp(tmp);
    (void)umask(previous_umask);
    if (fd < 0)
        return -1;
    fp = fdopen(fd, "w");
    if (fp == NULL) {
        (void)close(fd);
        (void)unlink(tmp);
        return -1;
    }

    if (fprintf(fp, "# vuurmuur traffic v1 device=%s\n", dev->device) < 0 ||
            fprintf(fp, "# hour rx_bytes rx_packets tx_bytes tx_packets\n") < 0)
        failed = 1;

    for (int h = 0; h < 24 && !failed; h++) {
        if (fprintf(fp, "%d %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",
                    h, dev->hours[h].rx_bytes, dev->hours[h].rx_packets,
                    dev->hours[h].tx_bytes, dev->hours[h].tx_packets) < 0)
            failed = 1;
    }
    if (!failed && fflush(fp) != 0)
        failed = 1;
    if (fclose(fp) != 0)
        failed = 1;

    if (failed || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}

static int traffic_read_proc(struct vrmr_netdev_entry **out, size_t *count)
{
    struct vrmr_netdev_entry *list = NULL;
    size_t n = 0, cap = 0;
    char proc_path[PATH_MAX];
    char line[512];
    FILE *fp = NULL;

    *out = NULL;
    *count = 0;

    vrmr_proc_resolve("/proc/net/dev", proc_path, sizeof(proc_path));
    fp = fopen(proc_path, "r");
    if (fp == NULL)
        return -1;

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        struct vrmr_netdev_entry entry;

        if (vrmr_netdev_parse_line(line, &entry) != 0)
            continue;

        if (n == cap) {
            size_t new_cap = cap == 0 ? 8 : cap * 2;
            struct vrmr_netdev_entry *new_list;

            if (new_cap < cap || new_cap > SIZE_MAX / sizeof(*new_list)) {
                free(list);
                (void)fclose(fp);
                return -1;
            }
            new_list = realloc(list, new_cap * sizeof(*new_list));
            if (new_list == NULL) {
                free(list);
                (void)fclose(fp);
                return -1;
            }
            list = new_list;
            cap = new_cap;
        }
        list[n++] = entry;
    }

    {
        int failed = ferror(fp);
        if (fclose(fp) != 0)
            failed = 1;
        if (failed) {
            free(list);
            return -1;
        }
    }

    *out = list;
    *count = n;
    return 0;
}

static int traffic_prune_dir(const char *base, time_t now)
{
    int year = 0, month = 0, day = 0;
    int cut_year = 0, cut_month = 0, cut_day = 0;
    char base_copy[PATH_MAX];
    DIR *dir = NULL;
    struct dirent *de = NULL;
    int ret = 0;

    if (traffic_localtime(now, &year, &month, &day, NULL) < 0)
        return -1;

    cut_year = year;
    cut_month = month - VRMR_TRAFFIC_RETENTION_MONTHS;
    while (cut_month <= 0) {
        cut_month += 12;
        cut_year--;
    }
    cut_day = day;
    if (cut_day > traffic_days_in_month(cut_year, cut_month))
        cut_day = traffic_days_in_month(cut_year, cut_month);

    if (strlcpy(base_copy, base, sizeof(base_copy)) >= sizeof(base_copy))
        return -1;

    dir = opendir(base_copy);
    if (dir == NULL) {
        if (errno == ENOENT)
            return 0;
        return -1;
    }
    int base_fd = dirfd(dir);
    if (base_fd < 0) {
        (void)closedir(dir);
        return -1;
    }

    while ((de = readdir(dir)) != NULL) {
        DIR *devdir = NULL;
        struct dirent *de2 = NULL;
        int dfd;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        /* Open relative to the already-open base and refuse symlinks, so a
         * swap between a path check and opendir cannot redirect pruning. */
        dfd = openat(base_fd, de->d_name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0) {
            if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP)
                continue;
            ret = -1;
            continue;
        }
        devdir = fdopendir(dfd);
        if (devdir == NULL) {
            (void)close(dfd);
            ret = -1;
            continue;
        }
        while ((de2 = readdir(devdir)) != NULL) {
            int fy = 0, fm = 0, fd = 0;

            if (!traffic_date_name_parse(de2->d_name, &fy, &fm, &fd))
                continue;
            if (traffic_date_cmp(fy, fm, fd, cut_year, cut_month, cut_day) >= 0)
                continue;
            if (unlinkat(dfd, de2->d_name, 0) < 0 && errno != ENOENT)
                ret = -1;
        }
        (void)closedir(devdir);
        (void)unlinkat(base_fd, de->d_name, AT_REMOVEDIR);
    }
    (void)closedir(dir);
    return ret;
}

struct vrmr_traffic *vrmr_traffic_new(const struct vrmr_config *cnf)
{
    struct vrmr_traffic *traffic = NULL;

    traffic = calloc(1, sizeof(*traffic));
    if (traffic == NULL)
        return NULL;

    if (strlcpy(traffic->dir, traffic_base_dir(cnf), sizeof(traffic->dir)) >=
            sizeof(traffic->dir)) {
        free(traffic);
        return NULL;
    }
    return traffic;
}

void vrmr_traffic_free(struct vrmr_traffic *traffic)
{
    if (traffic == NULL)
        return;
    free(traffic->devs);
    free(traffic);
}

static struct vrmr_traffic_dev *traffic_find_dev(
        struct vrmr_traffic *traffic, const char *device)
{
    for (size_t i = 0; i < traffic->n_devs; i++) {
        if (strcmp(traffic->devs[i].device, device) == 0)
            return &traffic->devs[i];
    }
    return NULL;
}

static struct vrmr_traffic_dev *traffic_get_dev(struct vrmr_traffic *traffic,
        const char *device, int year, int month, int day)
{
    struct vrmr_traffic_dev *dev = traffic_find_dev(traffic, device);

    if (dev != NULL)
        return dev;

    if (traffic->n_devs == traffic->cap_devs) {
        size_t new_cap = traffic->cap_devs == 0 ? 8 : traffic->cap_devs * 2;
        struct vrmr_traffic_dev *new_devs;

        if (new_cap < traffic->cap_devs ||
                new_cap > SIZE_MAX / sizeof(*new_devs))
            return NULL;
        new_devs = realloc(traffic->devs, new_cap * sizeof(*new_devs));
        if (new_devs == NULL)
            return NULL;
        traffic->devs = new_devs;
        traffic->cap_devs = new_cap;
    }

    dev = &traffic->devs[traffic->n_devs];
    memset(dev, 0, sizeof(*dev));
    (void)strlcpy(dev->device, device, sizeof(dev->device));
    dev->year = year;
    dev->month = month;
    dev->day = day;

    if (traffic_read_day(traffic, dev->device, year, month, day,
                dev->hours) < 0)
        return NULL;

    dev->dirty = true;
    traffic->n_devs++;
    return dev;
}

int vrmr_traffic_sample(struct vrmr_traffic *traffic, time_t now)
{
    struct vrmr_netdev_entry *cur = NULL;
    size_t n_cur = 0;
    int year = 0, month = 0, day = 0, hour = 0;
    int ret = 0;

    if (traffic == NULL)
        return -1;
    if (traffic_localtime(now, &year, &month, &day, &hour) < 0)
        return -1;

    if (year != traffic->prune_year || month != traffic->prune_month ||
            day != traffic->prune_day) {
        if (traffic_prune_dir(traffic->dir, now) < 0)
            ret = -1;
        traffic->prune_year = year;
        traffic->prune_month = month;
        traffic->prune_day = day;
    }

    if (traffic_read_proc(&cur, &n_cur) < 0)
        return -1;

    for (size_t i = 0; i < traffic->n_devs; i++)
        traffic->devs[i].seen = false;

    for (size_t i = 0; i < n_cur; i++) {
        struct vrmr_traffic_dev *dev = NULL;
        struct vrmr_traffic_counters cur_c;

        if (!traffic_device_valid(cur[i].device))
            continue;

        dev = traffic_get_dev(traffic, cur[i].device, year, month, day);
        if (dev == NULL) {
            ret = -1;
            continue;
        }
        dev->seen = true;
        dev->retired = false;

        if (dev->year != year || dev->month != month || dev->day != day) {
            struct vrmr_traffic_counters loaded[24];

            if (dev->dirty) {
                if (traffic_write_day(traffic, dev) < 0) {
                    /* keep the old day in memory so a failed flush cannot
                     * drop it; retry the rollover on the next sample */
                    ret = -1;
                    continue;
                }
                dev->dirty = false;
            }
            if (traffic_read_day(traffic, dev->device, year, month, day,
                        loaded) < 0) {
                /* leave the old-day state and the baseline untouched so the
                 * next sample retries the rollover; assigning the delta to
                 * the old day or overwriting the new day's history would
                 * both be wrong */
                ret = -1;
                continue;
            }
            dev->year = year;
            dev->month = month;
            dev->day = day;
            memcpy(dev->hours, loaded, sizeof(dev->hours));
            dev->dirty = true;
        }

        cur_c.rx_bytes = cur[i].recv_bytes;
        cur_c.rx_packets = cur[i].recv_packets;
        cur_c.tx_bytes = cur[i].trans_bytes;
        cur_c.tx_packets = cur[i].trans_packets;

        if (dev->have_last) {
            if (cur_c.rx_bytes < dev->last.rx_bytes ||
                    cur_c.rx_packets < dev->last.rx_packets ||
                    cur_c.tx_bytes < dev->last.tx_bytes ||
                    cur_c.tx_packets < dev->last.tx_packets) {
                /* counter reset / device recreated: discard this interval
                 * and take the new values as the new baseline */
                vrmr_debug(LOW, "traffic: counter reset on '%s'", dev->device);
            } else if (cur_c.rx_bytes != dev->last.rx_bytes ||
                       cur_c.rx_packets != dev->last.rx_packets ||
                       cur_c.tx_bytes != dev->last.tx_bytes ||
                       cur_c.tx_packets != dev->last.tx_packets) {
                dev->hours[hour].rx_bytes +=
                        cur_c.rx_bytes - dev->last.rx_bytes;
                dev->hours[hour].rx_packets +=
                        cur_c.rx_packets - dev->last.rx_packets;
                dev->hours[hour].tx_bytes +=
                        cur_c.tx_bytes - dev->last.tx_bytes;
                dev->hours[hour].tx_packets +=
                        cur_c.tx_packets - dev->last.tx_packets;
                dev->dirty = true;
            }
        } else {
            /* first sight: only establish the baseline, but make sure the
             * day file exists for an idle device too */
            dev->dirty = true;
        }

        dev->last = cur_c;
        dev->have_last = true;
    }
    free(cur);

    /* devices that disappeared from /proc/net/dev: flush their current day and
     * drop the in-memory baseline so a later re-appearance starts fresh. If the
     * flush fails, keep the pending day instead of discarding it; the periodic
     * flush retries it and a re-appearing device reuses the same state. */
    for (size_t i = 0; i < traffic->n_devs;) {
        struct vrmr_traffic_dev *dev = &traffic->devs[i];

        if (dev->seen) {
            i++;
            continue;
        }
        dev->have_last = false;

        if (dev->dirty) {
            if (dev->retired) {
                /* already failed once; wait for the periodic flush */
                i++;
                continue;
            }
            if (traffic_write_day(traffic, dev) < 0) {
                ret = -1;
                dev->retired = true;
                i++;
                continue;
            }
            dev->dirty = false;
        }

        traffic->devs[i] = traffic->devs[traffic->n_devs - 1];
        traffic->n_devs--;
    }

    return ret;
}

int vrmr_traffic_flush(struct vrmr_traffic *traffic)
{
    int ret = 0;

    if (traffic == NULL)
        return -1;

    for (size_t i = 0; i < traffic->n_devs; i++) {
        if (!traffic->devs[i].dirty)
            continue;
        if (traffic_write_day(traffic, &traffic->devs[i]) < 0) {
            ret = -1;
            continue;
        }
        traffic->devs[i].dirty = false;
    }
    return ret;
}

int vrmr_traffic_prune(const struct vrmr_config *cnf, time_t now)
{
    return traffic_prune_dir(traffic_base_dir(cnf), now);
}

int vrmr_traffic_read_days(const struct vrmr_config *cnf, const char *device,
        int year, int month, int start_day, int days,
        struct vrmr_traffic_counters *sum)
{
    int y, m, d;
    int found = 0;

    if (sum == NULL)
        return -1;
    memset(sum, 0, sizeof(*sum));
    if (cnf == NULL || !traffic_device_valid(device))
        return -1;
    if (!traffic_date_valid(year, month, start_day))
        return -1;

    if (days == 0)
        days = traffic_days_in_month(year, month) - start_day + 1;
    if (days < 1 || days > VRMR_TRAFFIC_MAX_READ_DAYS)
        return -1;

    y = year;
    m = month;
    d = start_day;
    for (int i = 0; i < days; i++) {
        char path[PATH_MAX];
        struct vrmr_traffic_counters hours[24];
        int exists = 0;
        int result;

        if (traffic_day_path(path, sizeof(path), cnf, device, y, m, d) < 0)
            return -1;

        memset(hours, 0, sizeof(hours));
        result = traffic_parse_day_file(path, hours, &exists);
        if (result < 0)
            return -1;
        if (exists) {
            found = 1;
            for (int h = 0; h < 24; h++) {
                sum->rx_bytes += hours[h].rx_bytes;
                sum->rx_packets += hours[h].rx_packets;
                sum->tx_bytes += hours[h].tx_bytes;
                sum->tx_packets += hours[h].tx_packets;
            }
        }
        traffic_next_date(&y, &m, &d);
    }

    return found ? 1 : 0;
}
