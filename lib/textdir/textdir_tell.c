/***************************************************************************
 *   Copyright (C) 2002-2019 by Victor Julien                              *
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

#include "textdir_plugin.h"

/* Match the whole key case-insensitively, mirroring ask_textdir(), so RULE
 * does not match a key that merely starts with the same characters and a
 * lowercase key in a hand-edited file can still be overwritten. */
static int textdir_line_matches_key(const char *line, const char *key)
{
    size_t key_len = strlen(key);

    return strncasecmp(line, key, key_len) == 0 && line[key_len] == '=';
}

/* A key with an empty value is a placeholder seeded by add_textdir(). */
static int textdir_line_value_is_empty(const char *line, const char *key)
{
    const char *value = line + strlen(key) + 1;

    if (*value == '"')
        value++;

    return *value == '"' || *value == '\n' || *value == '\r' ||
            *value == '\0';
}

/* Read one complete physical line, however long it is, so an existing long
 * line is kept in one piece instead of being split at the fgets() boundary.
 * Returns 1 with *line allocated, 0 at EOF, -1 on an allocation or read
 * error. */
static int textdir_read_line(FILE *fp, char **line)
{
    size_t cap = MAX_LINE_LENGTH;
    size_t len = 0;
    char *buf = NULL;

    *line = NULL;
    if (!(buf = malloc(cap))) {
        errno = ENOMEM;
        return (-1);
    }

    for (;;) {
        int c = fgetc(fp);

        if (c == EOF) {
            if (ferror(fp)) {
                int saved_errno = errno != 0 ? errno : EIO;

                free(buf);
                errno = saved_errno;
                return (-1);
            }
            if (len == 0) {
                free(buf);
                return (0);
            }
            break;
        }

        if (len + 2 > cap) {
            size_t new_cap = cap * 2;
            char *grown = NULL;

            if (new_cap < cap || !(grown = realloc(buf, new_cap))) {
                free(buf);
                errno = ENOMEM;
                return (-1);
            }
            buf = grown;
            cap = new_cap;
        }

        buf[len++] = (char)c;
        if (c == '\n')
            break;
    }

    buf[len] = '\0';
    *line = buf;
    return (1);
}

/* Validate and format a new KEY="value"\n line. Embedded line breaks would
 * inject extra settings into the object file, and a line too long for the
 * 512-byte reader would be rejected on the next read instead of silently
 * truncated. */
static int textdir_format_line(
        const char *question, const char *answer, char **out)
{
    size_t qlen = strlen(question);
    size_t alen = strlen(answer);
    size_t line_len = qlen + alen + 4;
    size_t buf_size = 0;
    char *buf = NULL;
    int n = 0;

    *out = NULL;

    if (strchr(answer, '\n') != NULL || strchr(answer, '\r') != NULL) {
        vrmr_error(-1, "Error",
                "value for '%s' contains a line break", question);
        return (-1);
    }

    if (line_len > MAX_LINE_LENGTH - 1) {
        vrmr_error(-1, "Error", "value for '%s' is too long", question);
        return (-1);
    }

    buf_size = line_len + 1;
    if (!(buf = malloc(buf_size))) {
        vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
        return (-1);
    }

    n = snprintf(buf, buf_size, "%s=\"%s\"\n", question, answer);
    if (n < 0 || (size_t)n >= buf_size) {
        vrmr_error(-1, "Internal Error", "formatting '%s' failed", question);
        free(buf);
        return (-1);
    }

    *out = buf;
    return (0);
}

/*

*/
int tell_textdir(void *backend, const char *name, const char *question,
        const char *answer, int overwrite, enum vrmr_objecttypes type)
{
    int retval = -1;
    char *file_location = NULL;
    char *line_ptr = NULL, *tmp_line_ptr = NULL;
    int i = 0, found = 0, skip = 0, read_rc = 0;
    FILE *fp = NULL;
    struct vrmr_list storelist;
    bool storelist_ready = false;
    struct vrmr_list_node *d_node = NULL;
    char tmp_location[PATH_MAX] = "";
    struct stat orig_stat, tmp_stat;
    int fd = -1, write_err = 0, lock_fd = -1;
    bool tmp_file = false;

    assert(backend && name && question && answer);

    vrmr_debug(HIGH,
            "question: %s, answer: %s, name: %s, overwrite: %d, type: %d",
            question, answer, name, overwrite, type);

    struct textdir_backend *tb = (struct textdir_backend *)backend;
    if (!tb->backend_open) {
        vrmr_error(-1, "Error", "backend not opened yet");
        return (-1);
    }

    /* only uppercase allowed */
    while (question[i]) {
        if ((question[i] >= 'a') && (question[i] <= 'z'))
            return (-1);
        ++i;
    }

    if (!(file_location = get_filelocation(backend, name, type)))
        return (-1);

    /* one writer at a time: the read-modify-rewrite below must not lose a
     * concurrent update from the TUI or script */
    if ((lock_fd = textdir_lock(tb, 1)) < 0)
        goto cleanup;

    /*
        first open the file for reading
    */
    if (!(fp = vuurmuur_fopen(tb->cfg, file_location, "r"))) {
        vrmr_error(-1, "Error", "unable to open file '%s' for reading: %s.",
                file_location, strerror(errno));
        goto cleanup;
    }

    /* initialize the store list */
    vrmr_list_setup(&storelist, free);
    storelist_ready = true;

    /*
        loop trough the current file
    */
    while ((read_rc = textdir_read_line(fp, &line_ptr)) == 1) {
        size_t line_len = strlen(line_ptr);

        /* an existing file whose last line lacks a newline must not run into
         * the setting written after it */
        if (line_len == 0 || line_ptr[line_len - 1] != '\n') {
            char *grown = realloc(line_ptr, line_len + 2);

            if (!grown) {
                vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
                goto cleanup;
            }
            grown[line_len] = '\n';
            grown[line_len + 1] = '\0';
            line_ptr = grown;
        }

        skip = 0;

        if (textdir_line_matches_key(line_ptr, question)) {
            if (overwrite && !found) {
                free(line_ptr);
                line_ptr = NULL;
                if (textdir_format_line(question, answer, &line_ptr) < 0)
                    goto cleanup;
                found = 1;
            } else if (overwrite && found) {
                skip = 1;
            } else {
                found = 1;
            }
        }

        /*
            now append the line to the storelist, except if we were told to skip
           this one. Then just free the data.
        */
        if (!skip) {
            if (vrmr_list_append(&storelist, line_ptr) == NULL) {
                vrmr_error(-1, "Internal Error",
                        "inserting line into temporary storage list failed");
                goto cleanup;
            }
            line_ptr = NULL;
        } else {
            free(line_ptr);
            line_ptr = NULL;
        }
    }
    if (read_rc < 0) {
        vrmr_error(-1, "Error", "reading '%s' failed: %s", file_location,
                strerror(errno));
        goto cleanup;
    }

    /*
        if we are not overwriting and the type of data is already found
       somewhere, we try to insert is just below the last one.
    */
    if (!overwrite && found) {
        struct vrmr_list_node *empty_node = NULL;

        if (textdir_format_line(question, answer, &line_ptr) < 0)
            goto cleanup;

        /*
            loop the list bottom up so we match the last one first. Insert
            after the last line with a value: appending after an empty
            placeholder would hide the value from all multi-value readers.
            If the key only has empty placeholders, replace the last one.
        */
        for (d_node = storelist.bot; d_node; d_node = d_node->prev) {
            if (!(tmp_line_ptr = d_node->data)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                goto cleanup;
            }

            if (!textdir_line_matches_key(tmp_line_ptr, question))
                continue;

            if (textdir_line_value_is_empty(tmp_line_ptr, question)) {
                if (empty_node == NULL)
                    empty_node = d_node;
                continue;
            }

            /*
                check if the line is the same. If so insert after it.
            */
            if (vrmr_list_insert_after(&storelist, d_node, line_ptr) ==
                    NULL) {
                vrmr_error(-1, "Internal Error",
                        "inserting line into temporary storage list "
                        "failed");
                goto cleanup;
            }

            /* after inserting we're done */
            line_ptr = NULL;
            break;
        }

        if (line_ptr != NULL && empty_node != NULL) {
            free(empty_node->data);
            empty_node->data = line_ptr;
            line_ptr = NULL;
        }

        /* we no longer need these */
        tmp_line_ptr = NULL;
    }

    /*
        if its not found, we insert it at the end of the list
    */
    if (found == 0) {
        if (textdir_format_line(question, answer, &line_ptr) < 0)
            goto cleanup;

        /* append into the list */
        if (vrmr_list_append(&storelist, line_ptr) == NULL) {
            vrmr_error(-1, "Internal Error",
                    "inserting line into temporary storage list failed");
            goto cleanup;
        }

        /* we no longer need this */
        line_ptr = NULL;
    }

    /* remember the original file's mode and owner for the replacement */
    if (fstat(fileno(fp), &orig_stat) != 0) {
        vrmr_error(-1, "Error", "stat of '%s' failed: %s.", file_location,
                strerror(errno));
        goto cleanup;
    }

    /* close the file */
    if (fclose(fp) != 0) {
        fp = NULL;
        vrmr_error(-1, "Error", "closing '%s' failed: %s.", file_location,
                strerror(errno));
        goto cleanup;
    }
    fp = NULL;

    /* write a temporary file next to the original so a failed write cannot
     * truncate the object; the rename below replaces it atomically */
    if (snprintf(tmp_location, sizeof(tmp_location), "%s.tmp.XXXXXX",
                file_location) >= (int)sizeof(tmp_location)) {
        vrmr_error(-1, "Error", "buffer overflow");
        goto cleanup;
    }

    fd = mkstemp(tmp_location);
    if (fd < 0) {
        vrmr_error(-1, "Error",
                "unable to create temporary file for '%s': %s", file_location,
                strerror(errno));
        goto cleanup;
    }
    tmp_file = true;

    if (!(fp = fdopen(fd, "w"))) {
        vrmr_error(-1, "Error", "unable to open temporary file '%s': %s",
                tmp_location, strerror(errno));
        goto cleanup;
    }
    fd = -1;

    /* print the list into the file */
    for (d_node = storelist.top; d_node; d_node = d_node->next) {
        if (d_node->data == NULL)
            continue;
        if (fprintf(fp, "%s", (char *)d_node->data) < 0) {
            write_err = errno != 0 ? errno : EIO;
            break;
        }
    }
    if (write_err == 0 && fflush(fp) != 0)
        write_err = errno != 0 ? errno : EIO;
    if (write_err == 0 && ferror(fp))
        write_err = errno != 0 ? errno : EIO;

    if (write_err != 0) {
        vrmr_error(-1, "Error", "writing '%s' failed: %s", file_location,
                strerror(write_err));
        goto cleanup;
    }

    /* preserve the owner and mode vuurmuur_fopen() expects on the object,
     * after writing so set-id bits are not cleared by the write */
    if (fstat(fileno(fp), &tmp_stat) != 0) {
        vrmr_error(-1, "Error", "stat of temporary file '%s' failed: %s",
                tmp_location, strerror(errno));
        goto cleanup;
    }
    if ((tmp_stat.st_uid != orig_stat.st_uid ||
                tmp_stat.st_gid != orig_stat.st_gid) &&
            fchown(fileno(fp), orig_stat.st_uid, orig_stat.st_gid) != 0) {
        vrmr_error(-1, "Error", "setting owner of '%s' failed: %s",
                tmp_location, strerror(errno));
        goto cleanup;
    }
    if (fchmod(fileno(fp), orig_stat.st_mode & 07777) != 0) {
        vrmr_error(-1, "Error", "setting mode of '%s' failed: %s",
                tmp_location, strerror(errno));
        goto cleanup;
    }

    if (fclose(fp) == EOF) {
        write_err = errno != 0 ? errno : EIO;
        fp = NULL;
        vrmr_error(-1, "Error", "writing '%s' failed: %s", file_location,
                strerror(write_err));
        goto cleanup;
    }
    fp = NULL;

    if (rename(tmp_location, file_location) != 0) {
        vrmr_error(-1, "Error", "replacing '%s' failed: %s", file_location,
                strerror(errno));
        goto cleanup;
    }
    tmp_file = false;
    retval = 0;

cleanup:
    free(line_ptr);
    if (fp != NULL) {
        (void)fclose(fp);
        fp = NULL;
    }
    if (fd >= 0)
        (void)close(fd);
    if (tmp_file)
        (void)unlink(tmp_location);

    /* destroy the temp storage */
    if (storelist_ready)
        vrmr_list_cleanup(&storelist);
    textdir_unlock(lock_fd);
    free(file_location);
    return (retval);
}
