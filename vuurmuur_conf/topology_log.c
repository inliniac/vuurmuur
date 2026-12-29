/***************************************************************************
 *   Copyright (C) 2026 by Victor Julien                                   *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,        *
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of        *
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         *
 *   GNU General Public License for more details.                          *
 *                                                                         *
 *   You should have received a copy of the GNU General Public License     *
 *   along with this program; if not, write to the                         *
 *   Free Software Foundation, Inc.,                                       *
 *   59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.             *
 ***************************************************************************/

#include "main.h"
#include "topology_log.h"

#define LOG_CHUNK (16 * 1024)

void topology_log_close(struct topology_log *log)
{
    if (log->fd >= 0)
        (void)close(log->fd);
    log->fd = -1;
}

static bool seek_log(struct topology_log *log, off_t offset, bool skip_line)
{
    if (lseek(log->fd, offset, SEEK_SET) == (off_t)-1) {
        topology_log_close(log);
        return false;
    }
    log->offset = offset;
    log->used = 0;
    log->skip_line = skip_line;
    return true;
}

static void open_log(struct topology_log *log, bool at_end)
{
    topology_log_close(log);
    /* A missing, rotated, or non-regular file must not block the UI. */
    int fd = open(log->path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return;
    }

    log->fd = fd;
    log->dev = st.st_dev;
    log->ino = st.st_ino;
    off_t offset = at_end ? st.st_size : 0;
    char last;
    bool partial = offset > 0 &&
                   (pread(fd, &last, 1, offset - 1) != 1 || last != '\n');
    (void)seek_log(log, offset, partial);
}

void topology_log_start(struct topology_log *log, const char *path)
{
    *log = (struct topology_log){.path = path, .fd = -1};
    open_log(log, true);
}

static const char *read_device(const char *text, const char *key,
        char device[VRMR_MAX_INTERFACE_DEVICE])
{
    size_t key_len = strlen(key);
    if (strncmp(text, key, key_len) != 0)
        return text;
    const char *value = text + key_len;
    size_t len = strcspn(value, " ");
    if (len >= VRMR_MAX_INTERFACE_DEVICE || value[len] != ' ')
        return text;
    memcpy(device, value, len);
    device[len] = '\0';
    return value + len + 1;
}

static bool parse_event(const char *line, struct topology_event *event)
{
    struct log_record *record = &event->record;
    if (!vc_parse_traffic_log(line, record) || record->details[0] != '(' ||
            record->from[0] == '\0' || record->to[0] == '\0')
        return false;

    if (strcmp(record->action, "DROP") == 0 ||
            strcmp(record->action, "REJECT") == 0 ||
            strcmp(record->action, "SREJECT") == 0)
        event->kind = TOPOLOGY_DROP;
    else if (strcmp(record->action, "NFQUEUE") == 0 ||
             strcmp(record->action, "QUEUE") == 0)
        event->kind = TOPOLOGY_QUEUE;
    else if (strcmp(record->action, "ACCEPT") == 0)
        event->kind = TOPOLOGY_ACCEPT;
    else
        return false;

    event->in[0] = event->out[0] = '\0';
    const char *details = read_device(record->details + 1, "in: ", event->in);
    (void)read_device(details, "out: ", event->out);
    return true;
}

void topology_log_poll(struct topology_log *log,
        void (*on_event)(const struct topology_event *, void *), void *data)
{
    if (log->fd < 0)
        open_log(log, false);
    if (log->fd < 0)
        return;

    struct stat st;
    if (stat(log->path, &st) == 0) {
        if (st.st_dev != log->dev || st.st_ino != log->ino) {
            open_log(log, false);
            if (log->fd < 0 || fstat(log->fd, &st) != 0)
                return;
        }
        if (st.st_size < log->offset && !seek_log(log, 0, false))
            return;
        /* This is a live display, not a replay. Under load keep only the
         * most recent chunk and discard the potentially split first line. */
        if (st.st_size - log->offset > LOG_CHUNK &&
                !seek_log(log, st.st_size - LOG_CHUNK, true))
            return;
    }

    char bytes[LOG_CHUNK];
    ssize_t count = read(log->fd, bytes, sizeof(bytes));
    if (count < 0) {
        if (errno != EINTR && errno != EAGAIN)
            topology_log_close(log);
        return;
    }
    log->offset += count;
    for (ssize_t i = 0; i < count; i++) {
        if (bytes[i] == '\n') {
            if (!log->skip_line) {
                log->line[log->used] = '\0';
                struct topology_event event;
                if (parse_event(log->line, &event))
                    on_event(&event, data);
            }
            log->used = 0;
            log->skip_line = false;
        } else if (!log->skip_line) {
            if (log->used == sizeof(log->line) - 1 || bytes[i] == '\0')
                log->skip_line = true;
            else
                log->line[log->used++] = bytes[i];
        }
    }
}
