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

/* Match the whole key, so RULE does not match a key that merely starts with
 * the same characters. */
static int textdir_line_matches_key(const char *line, const char *key)
{
    size_t key_len = strlen(key);

    return strncmp(line, key, key_len) == 0 && line[key_len] == '=';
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

/*

*/
int tell_textdir(void *backend, const char *name, const char *question,
        const char *answer, int overwrite, enum vrmr_objecttypes type)
{
    int retval = 0;
    char *file_location = NULL;
    char line[512] = "", *line_ptr = NULL, *tmp_line_ptr = NULL;
    int i = 0, found = 0, skip = 0;
    FILE *fp = NULL;
    struct vrmr_list storelist;
    struct vrmr_list_node *d_node = NULL;
    char tmp_location[PATH_MAX] = "";
    struct stat orig_stat, tmp_stat;
    int fd = -1, write_err = 0;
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

    /*
        first open the file for reading
    */
    if (!(fp = vuurmuur_fopen(tb->cfg, file_location, "r"))) {
        vrmr_error(-1, "Error", "unable to open file '%s' for reading: %s.",
                file_location, strerror(errno));
        free(file_location);
        return (-1);
    }

    /* initialize the store list */
    vrmr_list_setup(&storelist, free);

    /*
        loop trough the current file
    */
    while (fgets(line, MAX_LINE_LENGTH, fp) != NULL) {
        skip = 0;

        size_t line_size = sizeof(line);
        if (!(line_ptr = malloc(line_size))) {
            vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
            /* cleanup */
            vrmr_list_cleanup(&storelist);
            free(file_location);
            fclose(fp);
            return (-1);
        }

        if (textdir_line_matches_key(line, question)) {
            if (overwrite && !found) {
                snprintf(line_ptr, line_size, "%s=\"%s\"\n", question, answer);
                found = 1;
            } else if (overwrite && found) {
                skip = 1;
            } else {
                (void)strlcpy(line_ptr, line, line_size);
                found = 1;
            }
        } else {
            (void)strlcpy(line_ptr, line, line_size);
        }

        /*
            now append the line to the storelist, except if we were told to skip
           this one. Then just free the data.
        */
        if (!skip) {
            if (vrmr_list_append(&storelist, line_ptr) == NULL) {
                vrmr_error(-1, "Internal Error",
                        "inserting line into temporary storage list failed");
                /* cleanup */
                vrmr_list_cleanup(&storelist);
                free(line_ptr);
                free(file_location);
                fclose(fp);
                return (-1);
            }
        } else {
            /* free and null */
            free(line_ptr);
            line_ptr = NULL;
        }
    }

    /*
        if we are not overwriting and the type of data is already found
       somewhere, we try to insert is just below the last one.
    */
    if (!overwrite && found) {
        struct vrmr_list_node *empty_node = NULL;

        if (!(line_ptr = malloc(sizeof(line)))) {
            vrmr_error(-1, "Error", "malloc failed: %s", strerror(errno));
            /* cleanup */
            vrmr_list_cleanup(&storelist);
            free(file_location);
            fclose(fp);
            return (-1);
        }

        /* assemble the line */
        snprintf(line_ptr, sizeof(line), "%s=\"%s\"\n", question, answer);

        /*
            loop the list bottom up so we match the last one first. Insert
            after the last line with a value: appending after an empty
            placeholder would hide the value from all multi-value readers.
            If the key only has empty placeholders, replace the last one.
        */
        for (d_node = storelist.bot; d_node; d_node = d_node->prev) {
            if (!(tmp_line_ptr = d_node->data)) {
                vrmr_error(-1, "Internal Error", "NULL pointer");
                /* cleanup */
                vrmr_list_cleanup(&storelist);
                free(file_location);
                free(line_ptr);
                fclose(fp);
                return (-1);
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
                /* cleanup */
                vrmr_list_cleanup(&storelist);
                free(file_location);
                free(line_ptr);
                fclose(fp);
                return (-1);
            }

            /* after inserting we're done */
            line_ptr = NULL;
            break;
            /* Don't free line_ptr yet, because it might be used again in the
             * next iteration */
        }

        if (line_ptr != NULL && empty_node != NULL) {
            free(empty_node->data);
            empty_node->data = line_ptr;
            line_ptr = NULL;
        }

        /* we no longer need these */
        tmp_line_ptr = NULL;
        free(line_ptr);
        line_ptr = NULL;
    }

    /*
        if its not found, we insert it at the end of the list
    */
    if (found == 0) {
        /* first alloc */
        if (!(line_ptr = malloc(sizeof(line)))) {
            vrmr_error(-1, "Error", "malloc failed: %s.", strerror(errno));

            /* cleanup */
            vrmr_list_cleanup(&storelist);
            free(file_location);
            fclose(fp);
            return (-1);
        }

        snprintf(line_ptr, sizeof(line), "%s=\"%s\"\n", question, answer);

        /* append into the list */
        if (vrmr_list_append(&storelist, line_ptr) == NULL) {
            vrmr_error(-1, "Internal Error",
                    "inserting line into temporary storage list failed");
            /* cleanup */
            vrmr_list_cleanup(&storelist);
            free(file_location);
            free(line_ptr);
            fclose(fp);
            return (-1);
        }

        /* we no longer need this */
        line_ptr = NULL;
    }

    /* remember the original file's mode and owner for the replacement */
    if (fstat(fileno(fp), &orig_stat) != 0) {
        int saved_errno = errno;
        vrmr_error(-1, "Error", "stat of '%s' failed: %s.", file_location,
                strerror(saved_errno));

        /* cleanup */
        vrmr_list_cleanup(&storelist);
        free(file_location);
        (void)fclose(fp);
        return (-1);
    }

    /* close the file */
    if (fclose(fp) != 0) {
        int saved_errno = errno;
        vrmr_error(-1, "Error", "closing '%s' failed: %s.", file_location,
                strerror(saved_errno));

        /* cleanup */
        vrmr_list_cleanup(&storelist);
        free(file_location);
        return (-1);
    }
    fp = NULL;

    /* write a temporary file next to the original so a failed write cannot
     * truncate the object; the rename below replaces it atomically */
    if (snprintf(tmp_location, sizeof(tmp_location), "%s.tmp.XXXXXX",
                file_location) >= (int)sizeof(tmp_location)) {
        vrmr_error(-1, "Error", "buffer overflow");
        vrmr_list_cleanup(&storelist);
        free(file_location);
        return (-1);
    }

    fd = mkstemp(tmp_location);
    if (fd < 0) {
        vrmr_error(-1, "Error",
                "unable to create temporary file for '%s': %s", file_location,
                strerror(errno));
        vrmr_list_cleanup(&storelist);
        free(file_location);
        return (-1);
    }
    tmp_file = true;

    if (!(fp = fdopen(fd, "w"))) {
        int saved_errno = errno;
        vrmr_error(-1, "Error", "unable to open temporary file '%s': %s",
                tmp_location, strerror(saved_errno));
        retval = -1;
        goto write_cleanup;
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
        retval = -1;
        goto write_cleanup;
    }

    /* preserve the owner and mode vuurmuur_fopen() expects on the object,
     * after writing so set-id bits are not cleared by the write */
    if (fstat(fileno(fp), &tmp_stat) != 0) {
        int saved_errno = errno;
        vrmr_error(-1, "Error", "stat of temporary file '%s' failed: %s",
                tmp_location, strerror(saved_errno));
        retval = -1;
        goto write_cleanup;
    }
    if ((tmp_stat.st_uid != orig_stat.st_uid ||
                tmp_stat.st_gid != orig_stat.st_gid) &&
            fchown(fileno(fp), orig_stat.st_uid, orig_stat.st_gid) != 0) {
        int saved_errno = errno;
        vrmr_error(-1, "Error", "setting owner of '%s' failed: %s",
                tmp_location, strerror(saved_errno));
        retval = -1;
        goto write_cleanup;
    }
    if (fchmod(fileno(fp), orig_stat.st_mode & 07777) != 0) {
        int saved_errno = errno;
        vrmr_error(-1, "Error", "setting mode of '%s' failed: %s",
                tmp_location, strerror(saved_errno));
        retval = -1;
        goto write_cleanup;
    }

    if (fclose(fp) == EOF) {
        write_err = errno != 0 ? errno : EIO;
        fp = NULL;
        vrmr_error(-1, "Error", "writing '%s' failed: %s", file_location,
                strerror(write_err));
        retval = -1;
        goto write_cleanup;
    }
    fp = NULL;

    if (rename(tmp_location, file_location) != 0) {
        int saved_errno = errno;
        vrmr_error(-1, "Error", "replacing '%s' failed: %s", file_location,
                strerror(saved_errno));
        retval = -1;
        goto write_cleanup;
    }
    tmp_file = false;

write_cleanup:
    if (fp != NULL) {
        (void)fclose(fp);
        fp = NULL;
    }
    if (fd >= 0)
        (void)close(fd);
    if (tmp_file)
        (void)unlink(tmp_location);

    /* destroy the temp storage */
    vrmr_list_cleanup(&storelist);
    free(file_location);
    return (retval);
}
