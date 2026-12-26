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

#include "config.h"
#include "vuurmuur.h"
#include "vrmr_exec_priv.h"

int vrmr_read_proc_entry(const char *proc_entry, int *value)
{
    int retval = 0, result = 0;
    FILE *fp = NULL;
    size_t entry_length = 0, i = 0;

    vrmr_debug(HIGH, "** start **");

    entry_length = strlen(proc_entry);
    if (entry_length >= VRMR_MAX_PROC_ENTRY_LENGHT) {
        vrmr_error(-1, "Error", "proc_entry is too long (%d, max: %d)",
                (int)entry_length, VRMR_MAX_PROC_ENTRY_LENGHT);
        return (-1);
    }

    /* globbed entries are not supported: we would have to walk the tree */
    for (i = 0; i <= entry_length; i++) {
        if (proc_entry[i] == '*') {
            vrmr_error(-1, "Error",
                    "'%s' contains a wildcard, which cannot be read.",
                    proc_entry);
            return (-1);
        }
    }

    char path[PATH_MAX] = "";
    vrmr_proc_resolve(proc_entry, path, sizeof(path));

    if (retval >= 0) {
        fp = fopen(path, "r");
        if (!fp) {
            vrmr_error(-1, "Error", "Opening '%s' failed: %s", proc_entry,
                    strerror(errno));
            return (-1);
        } else {
            /* just read the first character */
            result = fgetc(fp);
            result = result - 48;

            fclose(fp);
            *value = result;
        }
    }

    return (retval);
}

int vrmr_set_proc_entry(struct vrmr_config *cnf, const char *proc_entry,
        int proc_set, const char *who)
{
    size_t i = 0, j = 0, entry_length = 0;
    int retval = 0;
    FILE *fp = NULL;

    char entry[VRMR_MAX_PROC_ENTRY_LENGHT] = "",
         entry_last[VRMR_MAX_PROC_ENTRY_LENGHT] = "",
         total_entry[VRMR_MAX_PROC_ENTRY_LENGHT * 2] = "";
    char path[PATH_MAX] = "";
    int proc_int = 0;

    assert(cnf);

    /* first check if we have an '*' in the proc_entry */
    entry_length = strlen(proc_entry);
    if (entry_length >= VRMR_MAX_PROC_ENTRY_LENGHT) {
        vrmr_error(-1, "Error", "proc_entry is too long (%d, max: %d)",
                (int)entry_length, VRMR_MAX_PROC_ENTRY_LENGHT);
        return (-1);
    }

    for (i = 0, j = 0; i <= entry_length; i++) {
        if (proc_entry[i] != '*') {
            if (proc_int == 0)
                entry[i] = proc_entry[i];

            if (proc_int == 1) {
                entry_last[j] = proc_entry[i];
                j++;
            }
        } else {
            entry[i] = '\0';
            proc_int = 1;
        }
    }

    if (proc_int == 1) {
        if (who == NULL) {
            vrmr_error(-1, "Error", "No 'who' supplied");
            return (-1);
        }

        snprintf(total_entry, sizeof(total_entry), "%s%s%s", entry, who,
                entry_last);
        if (!cnf->bash_out) {
            vrmr_proc_resolve(total_entry, path, sizeof(path));
            fp = fopen(path, "w");
            if (!fp) {
                vrmr_error(-1, "Error", "opening proc entry '%s' failed: %s",
                        total_entry, strerror(errno));
                retval = -1;
            } else {
                if (fputc(proc_set + 48, fp) == EOF) {
                    vrmr_error(-1, "Error",
                            "writing to proc entry '%s' failed: %s",
                            total_entry, strerror(errno));
                    retval = -1;
                }
                if (fclose(fp) != 0) {
                    vrmr_error(-1, "Error",
                            "closing proc entry '%s' failed: %s", total_entry,
                            strerror(errno));
                    retval = -1;
                }
                if (retval == 0) {
                    vrmr_debug(MEDIUM,
                            "setting '%d' to proc entry '%s' succesfull.",
                            proc_set, total_entry);
                }
            }
        } else {
            /* for bash output */
            fprintf(stdout, "echo \"%d\" > %s\n", proc_set, total_entry);
        }

    } else {
        if (!cnf->bash_out) {
            vrmr_proc_resolve(proc_entry, path, sizeof(path));
            if (!(fp = fopen(path, "w"))) {
                vrmr_error(-1, "Error", "Opening proc entry '%s' failed: %s",
                        proc_entry, strerror(errno));
                retval = -1;
            } else {
                if (fputc(proc_set + 48, fp) == EOF) {
                    vrmr_error(-1, "Error",
                            "writing to proc entry '%s' failed: %s",
                            proc_entry, strerror(errno));
                    retval = -1;
                }
                if (fclose(fp) != 0) {
                    vrmr_error(-1, "Error",
                            "closing proc entry '%s' failed: %s", proc_entry,
                            strerror(errno));
                    retval = -1;
                }
                if (retval == 0) {
                    vrmr_info("Info",
                            "Setting '%d' to proc entry '%s' succesfull.",
                            proc_set, proc_entry);
                }
            }
        } else {
            /* for bash output */
            fprintf(stdout, "echo \"%d\" > %s\n", proc_set, proc_entry);
        }
    }

    return (retval);
}
