/***************************************************************************
 *   Copyright (C) 2003-2019 by Victor Julien                              *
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

#include "main.h"

/* LogRule moved to main.h */

struct plain_log_record {
    int filtered;
    char line[512];
};

/* Parse the traffic log's header and optional packet details. */
bool vc_parse_traffic_log(const char *logline, struct log_record *logrule)
{
    const char *details_start = NULL;
    const char *prefix_start = NULL;
    size_t len = 0;

    vrmr_fatal_if_null(logline);
    vrmr_fatal_if_null(logrule);

    memset(logrule, 0, sizeof(*logrule));

    int from_offset = -1;
    if (sscanf(logline, "%3s %2s %9s %15s service %31s from %n", logrule->month,
                logrule->date, logrule->time, logrule->action, logrule->service,
                &from_offset) != 5 ||
            from_offset < 0)
        return false;

    /* A full host.network.zone name may fill the endpoint buffer. Count
     * the destination's trailing comma separately so it doesn't cost a byte. */
    const char *ws = " \t\r\n\v\f";
    const char *from = logline + from_offset;
    size_t from_len = strcspn(from, ws);
    if (from_len == 0 || from_len >= sizeof(logrule->from))
        return false;
    const char *to = from + from_len;
    to += strspn(to, ws);
    if (strncmp(to, "to", 2) != 0)
        return false;
    to += 2;
    size_t space = strspn(to, ws);
    if (space == 0)
        return false;
    to += space;
    size_t to_len = strcspn(to, ws);
    if (to_len > 0 && to[to_len - 1] == ',')
        to_len--;
    if (to_len == 0 || to_len >= sizeof(logrule->to))
        return false;
    memcpy(logrule->from, from, from_len);
    memcpy(logrule->to, to, to_len);

    /* remove the colon from time */
    len = StrMemLen(logrule->time);
    if (len > 0 && logrule->time[len - 1] == ':')
        logrule->time[len - 1] = '\0';

    prefix_start = strstr(logline, "prefix: \"");
    if (prefix_start != NULL) {
        prefix_start += 9;
        const char *prefix_end = strchr(prefix_start, '"');

        if (prefix_end != NULL) {
            size_t plen = (size_t)(prefix_end - prefix_start);

            if (plen >= sizeof(logrule->prefix))
                plen = sizeof(logrule->prefix) - 1;
            if (plen > 0) {
                memcpy(logrule->prefix, prefix_start, plen);
                logrule->prefix[plen] = '\0';
                if (logrule->prefix[plen - 1] == ' ')
                    logrule->prefix[plen - 1] = '\0';
            }
            details_start = strchr(prefix_end, '(');
        }
    } else {
        details_start = strrchr(logline, '(');
    }
    if (details_start != NULL) {
        strlcpy(logrule->details, details_start, sizeof(logrule->details));
        len = StrMemLen(logrule->details);
        if (len > 0 && logrule->details[len - 1] == '\n')
            logrule->details[len - 1] = '\0';
    }
    return true;
}

static void logline2plainlogrule(
        char *logline, struct plain_log_record *logrule)
{
    vrmr_fatal_if_null(logline);
    vrmr_fatal_if_null(logrule);

    (void)strlcpy(logrule->line, logline, sizeof(logrule->line));
}

/*

    Returncodes:
        0: not filtered
        1: filtered
*/
static int logrule_filtered(
        struct log_record *log_record, struct vrmr_filter *filter)
{
    char line[1024];

    vrmr_fatal_if_null(log_record);
    vrmr_fatal_if_null(filter);

    /*                            mo da ti  ac se fr to   pr  de */
    snprintf(line, sizeof(line), "%s %s %s: %s %s %s %s, '%s' %s",
            log_record->month, log_record->date, log_record->time,
            log_record->action, log_record->service, log_record->from,
            log_record->to, log_record->prefix, log_record->details);

    /*  check the regex

        If the regex matches, the line is not filtered, so we return 0.
    */
    if (regexec(&filter->reg, line, 0, NULL, 0) == 0) {
        if (filter->neg == FALSE)
            return (0);
        else
            return (1);
    } else {
        if (filter->neg == FALSE)
            return (1);
        else
            return (0);
    }
}

/*
    Returncodes:
        0: not filtered
        1: filtered
*/
static int plainlogrule_filtered(char *line, struct vrmr_filter *filter)
{
    vrmr_fatal_if_null(line);
    vrmr_fatal_if_null(filter);

    /*  check the regex

        If the regex matches, the line is not filtered, so we return 0.
    */
    if (regexec(&filter->reg, line, 0, NULL, 0) == 0) {
        if (filter->neg == FALSE)
            return (0);
        else
            return (1);
    } else {
        if (filter->neg == FALSE)
            return (1);
        else
            return (0);
    }
}

static int check_search_script(const char *script)
{
    struct stat stat_buf;

    vrmr_fatal_if_null(script);

    if (lstat(script, &stat_buf) == -1) {
        vrmr_error(-1, VR_ERR, gettext("checking failed for '%s': %s."), script,
                strerror(errno));
        return (0);
    }

    /* we wont open symbolic links */
    if (S_ISLNK(stat_buf.st_mode) == 1) {
        vrmr_error(-1, VR_ERR,
                gettext("opening file '%s': For security reasons Vuurmuur will "
                        "not allow following symbolic-links."),
                script);
        return (0);
    }

    /* only allow files and dirs */
    if (!S_ISREG(stat_buf.st_mode) && !S_ISDIR(stat_buf.st_mode)) {
        vrmr_error(-1, VR_ERR,
                gettext("opening file '%s': For security reasons Vuurmuur will "
                        "not allow opening anything other than a file or a "
                        "directory."),
                script);
        return (0);
    }

    /* if a file is writable by someone other than root, we refuse to open it */
    if (stat_buf.st_mode & S_IWGRP || stat_buf.st_mode & S_IWOTH) {
        vrmr_error(-1, VR_ERR,
                gettext("opening file '%s': For security reasons Vuurmuur will "
                        "not open files that are writable by 'group' or "
                        "'other'. Check the file content & permissions."),
                script);
        return (0);
    }

    /* we demand that all files are owned by root */
    if (stat_buf.st_uid != 0) {
        vrmr_error(-1, VR_ERR,
                gettext("opening file '%s': For security reasons Vuurmuur will "
                        "not open files that are not owned by root."),
                script);
        return (0);
    }

    return (1);
}

static void print_logrule(WINDOW *log_win, const struct log_record *log_record,
        size_t max_logrule_length, size_t cur_logrule_length, char hide_date,
        char hide_action, char hide_service, char hide_from, char hide_to,
        char hide_prefix, char hide_details)
{
    size_t tmpstr_i = 0;
    char print_str[256] = "";

    if (!hide_date) {
        /* DATE/TIME */
        tmpstr_i = StrLen(log_record->month) + 1 + 2 + 1 +
                   StrLen(log_record->time) + 1 +
                   1; // month, space, day, space, time, semicolon, space, nul
        if (cur_logrule_length + tmpstr_i >= max_logrule_length)
            tmpstr_i = max_logrule_length - cur_logrule_length;
        if (tmpstr_i > sizeof(print_str))
            tmpstr_i = sizeof(print_str);

        snprintf(print_str, tmpstr_i, "%s %2s %s:", log_record->month,
                log_record->date, log_record->time);
        wprintw(log_win, "%s", print_str);

        cur_logrule_length = cur_logrule_length + tmpstr_i - 1;

        // 1 SPACE
        if ((cur_logrule_length + 1) < max_logrule_length) {
            wprintw(log_win, " ");
            cur_logrule_length = cur_logrule_length + 1;
        }
    }

    if (!hide_action) {
        /* ACTION */
        if (strcmp(log_record->action, "DROP") == 0)
            wattron(log_win, vccnf.color_bgd_red | A_BOLD);
        else if (strcmp(log_record->action, "REJECT") == 0)
            wattron(log_win, vccnf.color_bgd_red | A_BOLD);
        else if (strcmp(log_record->action, "ACCEPT") == 0)
            wattron(log_win, vccnf.color_bgd_green | A_BOLD);
        else if (strcmp(log_record->action, "LOG") == 0)
            wattron(log_win, vccnf.color_bgd | A_BOLD);
        else if (strcmp(log_record->action, "SNAT") == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "MASQ") == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "DNAT") == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "BOUNCE") == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "PORTFW") == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "REDIRECT") == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else
            wattron(log_win, vccnf.color_bgd | A_BOLD);

        tmpstr_i = StrLen(log_record->action) + 1; // 1 nul, action
        if (tmpstr_i < 8)
            tmpstr_i = 8; /* min 8 because of the %-6s below */
        if (cur_logrule_length + tmpstr_i >= max_logrule_length)
            tmpstr_i = max_logrule_length - cur_logrule_length;
        if (tmpstr_i > sizeof(print_str))
            tmpstr_i = sizeof(print_str);

        snprintf(print_str, tmpstr_i, "%s", log_record->action);
        wprintw(log_win, "%-4s", print_str);

        cur_logrule_length = cur_logrule_length + tmpstr_i - 1;

        if (strcmp(log_record->action, "DROP") == 0)
            wattroff(log_win, vccnf.color_bgd_red | A_BOLD);
        else if (strcmp(log_record->action, "REJECT") == 0)
            wattroff(log_win, vccnf.color_bgd_red | A_BOLD);
        else if (strcmp(log_record->action, "ACCEPT") == 0)
            wattroff(log_win, vccnf.color_bgd_green | A_BOLD);
        else if (strcmp(log_record->action, "LOG") == 0)
            wattroff(log_win, vccnf.color_bgd | A_BOLD);
        else if (strcmp(log_record->action, "SNAT") == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "MASQ") == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "DNAT") == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "BOUNCE") == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "PORTFW") == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else if (strcmp(log_record->action, "REDIRECT") == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else
            wattroff(log_win, vccnf.color_bgd | A_BOLD);

        // 1 SPACE
        if ((cur_logrule_length + 1) < max_logrule_length) {
            wprintw(log_win, " ");
            cur_logrule_length = cur_logrule_length + 1;
        }
    }

    if (!hide_service) {
        /* SERVICE */
        wattron(log_win, vccnf.color_bgd_cyan | A_BOLD);

        tmpstr_i = StrLen(log_record->service) + 1; // 1 nul, service
        if (cur_logrule_length + tmpstr_i >= max_logrule_length)
            tmpstr_i = max_logrule_length - cur_logrule_length;
        if (tmpstr_i > sizeof(print_str))
            tmpstr_i = sizeof(print_str);

        snprintf(print_str, tmpstr_i, "%s", log_record->service);
        wprintw(log_win, "%s", print_str);

        cur_logrule_length = cur_logrule_length + tmpstr_i - 1;

        wattroff(log_win, vccnf.color_bgd_cyan | A_BOLD);

        /* 2 SPACES */
        if ((cur_logrule_length + 2) < max_logrule_length) {
            wprintw(log_win, "  ");
            cur_logrule_length = cur_logrule_length + 2;
        }
    }

    if (!hide_from) {
        /* FROM */
        if (strncmp(log_record->from, "firewall", 8) == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else
            wattron(log_win, vccnf.color_bgd | A_BOLD);

        tmpstr_i = StrLen(log_record->from) + 1; // 1 nul, from
        if (cur_logrule_length + tmpstr_i >= max_logrule_length)
            tmpstr_i = max_logrule_length - cur_logrule_length;
        if (tmpstr_i > sizeof(print_str))
            tmpstr_i = sizeof(print_str);

        snprintf(print_str, tmpstr_i, "%s", log_record->from);
        wprintw(log_win, "%s", print_str);

        cur_logrule_length = cur_logrule_length + tmpstr_i - 1;

        if (strncmp(log_record->from, "firewall", 8) == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else
            wattroff(log_win, vccnf.color_bgd | A_BOLD);
    }

    if (!hide_from && !hide_to) {
        /* 2 SPACES AND AN ARROW */
        if ((cur_logrule_length + 4) < max_logrule_length) {
            wprintw(log_win, " -> ");
            cur_logrule_length = cur_logrule_length + 4;
        }
    }

    if (!hide_to) {
        /* TO */
        if (strncmp(log_record->to, "firewall", 8) == 0)
            wattron(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else
            wattron(log_win, vccnf.color_bgd | A_BOLD);

        tmpstr_i = StrLen(log_record->to) + 1; // 1 nul, from
        if (cur_logrule_length + tmpstr_i >= max_logrule_length)
            tmpstr_i = max_logrule_length - cur_logrule_length;
        if (tmpstr_i > sizeof(print_str))
            tmpstr_i = sizeof(print_str);

        snprintf(print_str, tmpstr_i, "%s", log_record->to);
        wprintw(log_win, "%s", print_str);

        cur_logrule_length = cur_logrule_length + tmpstr_i - 1;

        if (strncmp(log_record->to, "firewall", 8) == 0)
            wattroff(log_win, vccnf.color_bgd_yellow | A_BOLD);
        else
            wattroff(log_win, vccnf.color_bgd | A_BOLD);
    }

    if (!hide_to || (hide_to && !hide_from)) {
        /* 2 SPACES */
        if ((cur_logrule_length + 2) < max_logrule_length) {
            wprintw(log_win, "  ");
            cur_logrule_length = cur_logrule_length + 2;
        }
    }

    if (!hide_prefix) {
        /* PREFIX */
        if (strcmp(log_record->prefix, "none") != 0 &&
                strlen(log_record->prefix) > 0) {
            wattron(log_win, vccnf.color_bgd_green);

            tmpstr_i = StrLen(log_record->prefix) + 2 +
                       1; // 1 nul, prefix, 2 quotes
            if (cur_logrule_length + tmpstr_i >= max_logrule_length)
                tmpstr_i = max_logrule_length - cur_logrule_length;
            if (tmpstr_i > sizeof(print_str))
                tmpstr_i = sizeof(print_str);

            snprintf(print_str, tmpstr_i, "'%s'", log_record->prefix);
            wprintw(log_win, "%s", print_str);

            cur_logrule_length = cur_logrule_length + tmpstr_i - 1;

            wattroff(log_win, vccnf.color_bgd_green);

            // 1 SPACE (only if we have a prefix)
            if ((cur_logrule_length + 1) < max_logrule_length) {
                wprintw(log_win, " ");
                cur_logrule_length = cur_logrule_length + 1;
            }
        }
    }

    if (!hide_details) {
        /* DETAILS */
        tmpstr_i =
                StrLen(log_record->details) + 1 + 1; // 1 nul, details, newline
        if (cur_logrule_length + tmpstr_i >= max_logrule_length)
            tmpstr_i = max_logrule_length - cur_logrule_length;
        if (tmpstr_i > sizeof(print_str))
            tmpstr_i = sizeof(print_str);

        snprintf(print_str, tmpstr_i, "%s", log_record->details);
        wprintw(log_win, "%s", print_str);
    }
}

/* The topology log pane uses Logview's normal, all-fields row format. */
void vc_draw_traffic_log_row(WINDOW *win, const struct log_record *record,
        size_t width)
{
    print_logrule(win, record, width, 0, 0, 0, 0, 0, 0, 0, 0);
}

static void print_plainlogrule(WINDOW *log_win, char *line,
        size_t max_logrule_length, size_t cur_logrule_length)
{
    size_t room = 0;

    if (line == NULL) {
        wprintw(log_win, "\n");
        return;
    }
    if (max_logrule_length > cur_logrule_length)
        room = max_logrule_length - cur_logrule_length;

    size_t rawlen = StrMemLen(line);
    if (rawlen == 0 || room < 2) {
        wprintw(log_win, "\n");
        return;
    }

#ifdef USE_WIDEC
    size_t chars = StrLen(line);
    if (chars != (size_t)-1 && chars != rawlen) {
        wchar_t wprint_str[512] = L"";
        size_t nconv = room - 1;
        size_t conv = 0;

        if (nconv >= sizeof(wprint_str) / sizeof(wprint_str[0]))
            nconv = sizeof(wprint_str) / sizeof(wprint_str[0]) - 1;
        conv = mbstowcs(wprint_str, line, nconv);
        if (conv != (size_t)-1) {
            wprint_str[conv] = L'\0';
            if (conv > 0 && wprint_str[conv - 1] == L'\n')
                wprint_str[conv - 1] = L'\0';
            wprintw(log_win, "%ls\n", wprint_str);
            return;
        }
    }
#endif /* USE_WIDEC */
    {
        char print_str[512] = "";
        size_t copy_len = rawlen;

        if (copy_len > room - 1)
            copy_len = room - 1;
        if (copy_len >= sizeof(print_str))
            copy_len = sizeof(print_str) - 1;
        memcpy(print_str, line, copy_len);
        print_str[copy_len] = '\0';
        while (copy_len > 0 &&
                (print_str[copy_len - 1] == '\n' ||
                        print_str[copy_len - 1] == '\r')) {
            copy_len--;
            print_str[copy_len] = '\0';
        }
        wprintw(log_win, "%s\n", print_str);
    }
}

static void sanitize_search_str(char *str, size_t size)
{
    size_t i = 0;

    for (i = 0; i < size; i++) {
        if (str[i] == '\'')
            str[i] = '_';
        else if (str[i] == '\"')
            str[i] = '_';
    }
}

struct logview_control {
    bool print; // do we print to screen this run?
    bool sleep; // do we sleep this run
    int queue;  // do we queue this one
    bool pause;

    bool use_filter;

    bool search_mode;
    bool search_stop;
    bool search_error;
    bool search_completed;
    uint32_t search_results;
};

#define READLINE_LEN 512

static void logview_apply_filter(struct vrmr_list *list, bool traffic_log,
        struct vrmr_filter *vfilter, bool use_filter)
{
    struct vrmr_list_node *d_node = NULL;

    if (list == NULL)
        return;
    for (d_node = list->top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        if (traffic_log) {
            struct log_record *log_record = d_node->data;
            log_record->filtered = use_filter
                    ? logrule_filtered(log_record, vfilter)
                    : 0;
        } else {
            struct plain_log_record *plainlog_record = d_node->data;
            plainlog_record->filtered = use_filter
                    ? plainlogrule_filtered(plainlog_record->line, vfilter)
                    : 0;
        }
    }
}

static int read_log_line(FILE *fp, const bool traffic_log,
        struct vrmr_filter *vfilter, struct logview_control *ctl,
        struct vrmr_list *logs, const uint32_t max_logs)
{
    /* read line from log */
    char *line = malloc(READLINE_LEN);
    vrmr_fatal_alloc("malloc", line);

    /* tail-safe read: 0 means nothing to show this run */
    if (vrmr_lineread(fp, line, READLINE_LEN) <= 0) {
        /* free the allocated buffer */
        free(line);
        return 0;
    }

    if (ctl->search_mode) {
        if (strncmp(line, "SL:EOF:", 7) == 0) {
            ctl->search_completed = true;
        } else if (strncmp(line, "SL:ERROR:", 9) == 0) {
            ctl->search_error = true;
            ctl->search_completed = true;
            line[StrMemLen(line) - 2] = '\0';
            vrmr_error(-1, VR_ERR, "%s", line);
        } else {
            ctl->search_results++;
        }

        if (ctl->search_completed) {
            /* if we bail out here it's because of an EOF or ERROR
               and we are not interested in the line. So free it. */
            free(line);
            return 0;
        }
    }

    /* insert the line into the buffer list */
    if (traffic_log) {
        /* here we can analyse the rule */
        struct log_record *log_record = calloc(1, sizeof(*log_record));
        vrmr_fatal_alloc("calloc", log_record);

        /* convert the raw line to our data structure */
        (void)vc_parse_traffic_log(line, log_record);

        /* if we have a filter check it now */
        if (ctl->use_filter) {
            log_record->filtered = logrule_filtered(log_record, vfilter);
        }

        /* now really insert the rule into the buffer */
        vrmr_fatal_if(vrmr_list_append(logs, log_record) == NULL);
    } else {
        /* here we can analyse the rule */
        struct plain_log_record *plainlog_record =
                malloc(sizeof(struct plain_log_record));
        vrmr_fatal_alloc("malloc", plainlog_record);

        /* we asume unfiltered (was filtered) */
        plainlog_record->filtered = 0;

        logline2plainlogrule(line, plainlog_record);

        /* if we have a filter check it now */
        if (ctl->use_filter) {
            plainlog_record->filtered =
                    plainlogrule_filtered(plainlog_record->line, vfilter);
        }

        /* now insert the rule */
        vrmr_fatal_if(vrmr_list_append(logs, plainlog_record) == NULL);
    }
    /* if the bufferlist is full, remove the oldest item from it
     */
    if (logs->len > max_logs) {
        vrmr_fatal_if(vrmr_list_remove_top(logs) < 0);
    }
    ctl->queue++;

    /* free the line string, we don't need it anymore */
    free(line);
    return 1;
}

struct logview_ctx {
    struct vrmr_ctx *vctx;
    struct vrmr_config *cnf;
    struct vrmr_zones *zones;
    struct vrmr_blocklist *blocklist;
    struct vrmr_interfaces *interfaces;
    struct vrmr_services *services;
    const char *logname;

    char *logfile;
    char traffic_log;

    struct vrmr_filter vfilter;
    struct logview_control control;
    struct vrmr_list LogBufferList;
    struct vrmr_list SearchBufferList;
    struct vrmr_list *buffer_ptr;
    unsigned int max_buffer_size;

    FILE *fp;
    FILE *traffic_fp;
    FILE *search_pipe;

    char hide_date, hide_action, hide_service, hide_from, hide_to,
            hide_prefix, hide_details;

    unsigned int offset, buffer_size, start_print;
    unsigned int first_draw;
    int max_height, max_width, max_onscreen;
    size_t max_logrule_length;

    int first_logline_done, first_line_partial;
    off_t logfile_size, logfile_fseek_offset;

    char *search_ptr;
    char search_string[PATH_MAX];
    char search[32];
    char search_script_checked, search_script_ok;
    bool show_banner;

    WINDOW *log_win;
    WINDOW *filter_ib_win;
    WINDOW *search_ib_win;
    PANEL *log_panel;
    PANEL *info_bar_panels[2];
    bool filter_bar_visible;
    char filter_bar_text[64];
    bool search_bar_visible;
    char search_bar_text[48];

    const char *key_choices[8];
    const char *cmd_choices[8];
    const char *nt_key_choices[6];
    const char *nt_cmd_choices[6];
    struct ui_topbar topbar;

    bool fatal_error;
    bool cleaned;
};

static void logview_destroy_widgets(struct logview_ctx *ctx)
{
    if (ctx->info_bar_panels[0] != NULL) {
        (void)del_panel(ctx->info_bar_panels[0]);
        ctx->info_bar_panels[0] = NULL;
    }
    if (ctx->info_bar_panels[1] != NULL) {
        (void)del_panel(ctx->info_bar_panels[1]);
        ctx->info_bar_panels[1] = NULL;
    }
    if (ctx->log_panel != NULL) {
        (void)del_panel(ctx->log_panel);
        ctx->log_panel = NULL;
    }
    if (ctx->filter_ib_win != NULL) {
        (void)ui_delwin(ctx->filter_ib_win);
        ctx->filter_ib_win = NULL;
    }
    if (ctx->search_ib_win != NULL) {
        (void)ui_delwin(ctx->search_ib_win);
        ctx->search_ib_win = NULL;
    }
    if (ctx->log_win != NULL) {
        (void)ui_delwin(ctx->log_win);
        ctx->log_win = NULL;
    }
    ctx->filter_bar_visible = false;
    ctx->filter_bar_text[0] = '\0';
    ctx->search_bar_visible = false;
    ctx->search_bar_text[0] = '\0';
}

static void logview_cleanup(struct logview_ctx *ctx)
{
    if (ctx == NULL || ctx->cleaned)
        return;
    ctx->cleaned = true;
    logview_destroy_widgets(ctx);
    vrmr_filter_cleanup(&ctx->vfilter);
    (void)vrmr_list_cleanup(&ctx->LogBufferList);
    (void)vrmr_list_cleanup(&ctx->SearchBufferList);
    if (ctx->search_ptr != NULL) {
        free(ctx->search_ptr);
        ctx->search_ptr = NULL;
    }
    if (ctx->traffic_fp != NULL) {
        (void)fclose(ctx->traffic_fp);
        ctx->traffic_fp = NULL;
    }
    if (ctx->search_pipe != NULL) {
        (void)pclose(ctx->search_pipe);
        ctx->search_pipe = NULL;
    }
    ctx->fp = NULL;
}

static void logview_init_choices(struct logview_ctx *ctx)
{
    ctx->key_choices[0] = "F12";
    ctx->key_choices[1] = "m";
    ctx->key_choices[2] = "s";
    ctx->key_choices[3] = "f";
    ctx->key_choices[4] = "p";
    ctx->key_choices[5] = "c";
    ctx->key_choices[6] = "1-7";
    ctx->key_choices[7] = "F10";
    ctx->cmd_choices[0] = gettext("help");
    ctx->cmd_choices[1] = gettext("manage");
    ctx->cmd_choices[2] = gettext("search");
    ctx->cmd_choices[3] = gettext("filter");
    ctx->cmd_choices[4] = gettext("pause");
    ctx->cmd_choices[5] = gettext("clear");
    ctx->cmd_choices[6] = gettext("hide");
    ctx->cmd_choices[7] = gettext("back");

    ctx->nt_key_choices[0] = "F12";
    ctx->nt_key_choices[1] = "s";
    ctx->nt_key_choices[2] = "f";
    ctx->nt_key_choices[3] = "p";
    ctx->nt_key_choices[4] = "c";
    ctx->nt_key_choices[5] = "F10";
    ctx->nt_cmd_choices[0] = gettext("help");
    ctx->nt_cmd_choices[1] = gettext("search");
    ctx->nt_cmd_choices[2] = gettext("filter");
    ctx->nt_cmd_choices[3] = gettext("pause");
    ctx->nt_cmd_choices[4] = gettext("clear");
    ctx->nt_cmd_choices[5] = gettext("back");
}

static void logview_load_initial(struct logview_ctx *ctx)
{
    char *line = NULL;

    while (1) {
        line = malloc(READLINE_LEN);
        vrmr_fatal_alloc("malloc", line);

        if (fgets(line, READLINE_LEN, ctx->fp) == NULL) {
            free(line);
            clearerr(ctx->fp);
            break;
        }

        /* ignore the first line only when fseek landed in the middle of it */
        if (ctx->first_line_partial && !ctx->first_logline_done) {
            ctx->first_logline_done = 1;
            free(line);
            continue;
        }

        /* if the line doesn't end with a newline character we rewind and try
         * again. */
        long linelen = (long)StrMemLen(line);
        if (linelen > 0 && linelen < READLINE_LEN - 1 &&
                line[linelen - 1] != '\n') {
            (void)fseek(ctx->fp, -linelen, SEEK_CUR);
            free(line);
            break;
        }

        if (ctx->traffic_log) {
            struct log_record *log_record = calloc(1, sizeof(*log_record));
            vrmr_fatal_alloc("calloc", log_record);

            (void)vc_parse_traffic_log(line, log_record);

            vrmr_fatal_if(
                    vrmr_list_append(ctx->buffer_ptr, log_record) == NULL);
            if (ctx->buffer_ptr->len > ctx->max_buffer_size)
                vrmr_fatal_if(vrmr_list_remove_top(ctx->buffer_ptr) < 0);
            log_record = NULL;
            ctx->control.queue++;
        } else {
            struct plain_log_record *plainlog_record =
                    malloc(sizeof(struct plain_log_record));
            vrmr_fatal_alloc("malloc", plainlog_record);

            plainlog_record->filtered = 0;
            logline2plainlogrule(line, plainlog_record);

            vrmr_fatal_if(
                    vrmr_list_append(ctx->buffer_ptr, plainlog_record) ==
                    NULL);
            if (ctx->buffer_ptr->len > ctx->max_buffer_size)
                vrmr_fatal_if(vrmr_list_remove_top(ctx->buffer_ptr) < 0);
            plainlog_record = NULL;
            ctx->control.queue++;
        }
        free(line);
    }
}

static void logview_sync_filter_bar(struct logview_ctx *ctx)
{
    const char *filter = ctx->control.use_filter ? ctx->vfilter.str : "none";
    char desired[64] = "";

    if (ctx->info_bar_panels[0] == NULL || ctx->filter_ib_win == NULL)
        return;
    if (strcmp(filter, "none") == 0) {
        if (ctx->filter_bar_visible) {
            (void)hide_panel(ctx->info_bar_panels[0]);
            ctx->filter_bar_visible = false;
        }
        return;
    }
    (void)snprintf(desired, sizeof(desired), gettext("Filter: %s"), filter);
    if (ctx->filter_bar_visible &&
            strcmp(ctx->filter_bar_text, desired) == 0)
        return;
    if (!ctx->filter_bar_visible)
        (void)show_panel(ctx->info_bar_panels[0]);
    wclear(ctx->filter_ib_win);
    wprintw(ctx->filter_ib_win, "%s", desired);
    (void)strlcpy(
            ctx->filter_bar_text, desired, sizeof(ctx->filter_bar_text));
    ctx->filter_bar_visible = true;
}

static void logview_sync_search_bar(struct logview_ctx *ctx)
{
    char desired[64] = "";

    if (ctx->info_bar_panels[1] == NULL || ctx->search_ib_win == NULL)
        return;
    if (strcmp(ctx->search, "none") == 0) {
        if (ctx->search_bar_visible) {
            (void)hide_panel(ctx->info_bar_panels[1]);
            ctx->search_bar_visible = false;
        }
        return;
    }
    (void)snprintf(
            desired, sizeof(desired), gettext("Search: %s"), ctx->search);
    if (ctx->search_bar_visible &&
            strcmp(ctx->search_bar_text, desired) == 0)
        return;
    if (!ctx->search_bar_visible)
        (void)show_panel(ctx->info_bar_panels[1]);
    wclear(ctx->search_ib_win);
    wprintw(ctx->search_ib_win, "%s", desired);
    (void)strlcpy(
            ctx->search_bar_text, desired, sizeof(ctx->search_bar_text));
    ctx->search_bar_visible = true;
}

static void logview_sync_bars(struct logview_ctx *ctx)
{
    logview_sync_filter_bar(ctx);
    logview_sync_search_bar(ctx);
}

static void logview_compute(struct logview_ctx *ctx)
{
    struct vrmr_list_node *d_node = NULL;
    unsigned int run_count = 0;
    int delta = 0;
    int filtered_lines = 0;

    ctx->buffer_size = ctx->buffer_ptr->len;
    if (!ctx->control.use_filter) {
        if (ctx->offset != 0 &&
                ctx->offset > (ctx->buffer_size - ctx->max_onscreen))
            ctx->offset = ctx->buffer_size - ctx->max_onscreen;

        if (ctx->max_onscreen >= (int)ctx->buffer_size)
            ctx->start_print = 0;
        else
            ctx->start_print =
                    ctx->buffer_size - ctx->max_onscreen - ctx->offset;

        if (vrmr_debug_level >= HIGH)
            ui_status_print(
                    "buf_size: %u, max_onscr: %d, start: %d, o: %u, p: %d, "
                    "q: %d, s: %d",
                    ctx->buffer_size, ctx->max_onscreen,
                    (int)ctx->start_print, ctx->offset, ctx->control.print,
                    ctx->control.queue, ctx->control.sleep);
    } else {
        for (d_node = ctx->buffer_ptr->bot, run_count = 0, delta = 0,
            filtered_lines = 0;
                run_count < ctx->buffer_size;
                d_node = d_node->prev, run_count++) {
            if (ctx->traffic_log) {
                vrmr_fatal_if_null(d_node->data);
                struct log_record *log_record = d_node->data;

                if (log_record->filtered == 0) {
                    delta++;
                    ctx->first_draw = ctx->buffer_size - run_count - 1;
                } else {
                    filtered_lines++;
                }
            } else {
                vrmr_fatal_if_null(d_node->data);
                struct plain_log_record *plainlog_record = d_node->data;

                if (plainlog_record->filtered == 0) {
                    delta++;
                    ctx->first_draw = ctx->buffer_size - run_count - 1;
                } else {
                    filtered_lines++;
                }
            }

            if (delta == (int)(ctx->max_onscreen + ctx->offset))
                break;
        }
        ctx->start_print = ctx->first_draw;
        if (delta < ctx->max_onscreen)
            ctx->offset = 0;

        if (vrmr_debug_level >= HIGH)
            ui_status_print(
                    "filter :st: %d, max: %d, buf: %u, del: %d, fil: %d, "
                    "run: %d, fir: %d, offset: %u",
                    (int)ctx->start_print, ctx->max_onscreen,
                    ctx->buffer_size, delta, filtered_lines, (int)run_count,
                    (int)ctx->first_draw, ctx->offset);
    }

    if (vrmr_debug_level >= LOW)
        ui_status_print(
                "buf_size: %u, max_onscr: %d, start: %d, o: %u, p: %d, q: "
                "%d, s: %d",
                ctx->buffer_size, ctx->max_onscreen, (int)ctx->start_print,
                ctx->offset, ctx->control.print, ctx->control.queue,
                ctx->control.sleep);
}

static void logview_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct logview_ctx *ctx = view->ctx;
    int max_height = area.h;
    int max_width = area.w;

    (void)app;
    if (max_height < 1 || max_width < 1)
        getmaxyx(stdscr, max_height, max_width);

    logview_destroy_widgets(ctx);

    ctx->max_height = max_height;
    ctx->max_width = max_width;
    ctx->max_logrule_length = (size_t)(max_width - 2);
    ctx->max_onscreen = max_height - 8;
    if (ctx->max_buffer_size < (unsigned int)ctx->max_onscreen)
        ctx->max_buffer_size = (unsigned int)ctx->max_onscreen;

    /* create the info bar window, start hidden */
    ctx->filter_ib_win = newwin(1, 32, 3, 2);
    vrmr_fatal_if_null(ctx->filter_ib_win);
    wbkgd(ctx->filter_ib_win, vccnf.color_win);
    ctx->info_bar_panels[0] = new_panel(ctx->filter_ib_win);
    vrmr_fatal_if_null(ctx->info_bar_panels[0]);
    (void)hide_panel(ctx->info_bar_panels[0]);

    /* create the info bar window, start hidden */
    ctx->search_ib_win = newwin(1, 32, 3, max_width - 32 - 2);
    vrmr_fatal_if_null(ctx->search_ib_win);
    wbkgd(ctx->search_ib_win, vccnf.color_win);
    ctx->info_bar_panels[1] = new_panel(ctx->search_ib_win);
    vrmr_fatal_if_null(ctx->info_bar_panels[1]);
    (void)hide_panel(ctx->info_bar_panels[1]);

    /* create the log window */
    ctx->log_win = newwin(max_height - 8, max_width - 2, 4, 1);
    vrmr_fatal_if_null(ctx->log_win);
    wbkgd(ctx->log_win, vccnf.color_bgd);
    ctx->log_panel = new_panel(ctx->log_win);
    vrmr_fatal_if_null(ctx->log_panel);
    keypad(ctx->log_win, TRUE);

    if (ctx->show_banner)
        wprintw(ctx->log_win, gettext("Logview starting.\n"));

    ctx->filter_bar_visible = false;
    ctx->filter_bar_text[0] = '\0';
    ctx->search_bar_visible = false;
    ctx->search_bar_text[0] = '\0';

    /* A rebuilt window lost its contents; force a render of the current list
     * while keeping the initial banner on an empty, never-drawn log. */
    if (!ctx->show_banner)
        ctx->control.print = true;
}

static void logview_draw(struct ui_view *view, struct ui_app *app)
{
    struct logview_ctx *ctx = view->ctx;
    struct vrmr_list_node *d_node = NULL;
    unsigned int i = 0;
    int drawn_lines = 0;

    if (ctx == NULL)
        return;

    /* While a dialog or menu is on top, leave the info bars hidden so their
     * panels cannot be raised above the child modal's window. */
    if (ui_app_top(app) == view)
        logview_sync_bars(ctx);

    if (!ctx->control.print)
        return;

    logview_compute(ctx);

    if (ctx->control.search_mode) {
        if (!ctx->control.pause)
            ui_status_print(
                    gettext("Search in progress: %u matches so far. SPACE "
                            "to pause, 'S' to stop."),
                    ctx->control.search_results);
        else
            ui_status_print(
                    gettext("Search PAUSED: %u matches so far. SPACE to "
                            "continue, 'S' to stop."),
                    ctx->control.search_results);
    }

    werase(ctx->log_win);
    ctx->show_banner = false;

    for (i = 0, d_node = ctx->buffer_ptr->top, drawn_lines = 0; d_node;
            d_node = d_node->next, i++) {
        if (i >= ctx->start_print && drawn_lines < ctx->max_onscreen) {
            size_t cur_logrule_length = 0;

            if (ctx->traffic_log) {
                vrmr_fatal_if_null(d_node->data);
                struct log_record *log_record = d_node->data;

                if (!ctx->control.use_filter ||
                        (ctx->control.use_filter && !log_record->filtered)) {
                    drawn_lines++;
                    print_logrule(ctx->log_win, log_record,
                            ctx->max_logrule_length, cur_logrule_length,
                            ctx->hide_date, ctx->hide_action,
                            ctx->hide_service, ctx->hide_from, ctx->hide_to,
                            ctx->hide_prefix, ctx->hide_details);
                    waddch(ctx->log_win, '\n');
                }
            } else {
                vrmr_fatal_if_null(d_node->data);
                struct plain_log_record *plainlog_record = d_node->data;

                if (!ctx->control.use_filter ||
                        (ctx->control.use_filter &&
                                !plainlog_record->filtered)) {
                    drawn_lines++;
                    print_plainlogrule(ctx->log_win,
                            plainlog_record->line, ctx->max_logrule_length,
                            cur_logrule_length);
                }
            }
        } else if (drawn_lines >= ctx->max_onscreen) {
            break;
        }
    }

    ctx->control.print = false;
    ctx->control.queue = 0;
    ctx->control.sleep = false;
}

static int logview_tick(struct ui_view *view, struct ui_app *app)
{
    struct logview_ctx *ctx = view->ctx;
    unsigned int read_this_tick = 0;
    bool changed = false;

    if (ctx == NULL)
        return 0;
    if (ctx->fatal_error) {
        view->done = true;
        return 0;
    }

    if (ctx->control.pause) {
        /* The 100ms event timeout replaces the old pause sleep. */
        ctx->control.sleep = false;
    } else {
        for (;;) {
            int r = read_log_line(ctx->fp, ctx->traffic_log, &ctx->vfilter,
                    &ctx->control, ctx->buffer_ptr, ctx->max_buffer_size);

            if (r == 0) {
                /* detect log rotation or truncation while tailing */
                if (!ctx->control.search_mode && ctx->fp != NULL &&
                        ctx->fp == ctx->traffic_fp && ctx->logfile != NULL) {
                    struct stat path_stat;
                    struct stat fd_stat;

                    if (stat(ctx->logfile, &path_stat) == 0 &&
                            fstat(fileno(ctx->fp), &fd_stat) == 0) {
                        bool rotated = (path_stat.st_dev != fd_stat.st_dev ||
                                path_stat.st_ino != fd_stat.st_ino);
                        off_t pos = ftello(ctx->fp);
                        bool truncated = (!rotated && pos >= 0 &&
                                path_stat.st_size < pos);

                        if (rotated) {
                            (void)fclose(ctx->traffic_fp);
                            ctx->traffic_fp = vuurmuur_fopen(
                                    ctx->cnf, ctx->logfile, "r");
                            if (ctx->traffic_fp != NULL) {
                                ctx->fp = ctx->traffic_fp;
                                ui_status_print(
                                        gettext(
                                                "Logfile rotated, "
                                                "reopened."));
                                changed = true;
                            } else {
                                ctx->fp = NULL;
                                ui_status_print(
                                        gettext("Reopening rotated logfile "
                                                "failed."));
                                view->done = true;
                                return 0;
                            }
                        } else if (truncated) {
                            if (fseeko(ctx->fp, 0, SEEK_SET) == 0) {
                                clearerr(ctx->fp);
                                ui_status_print(
                                        gettext("Logfile was truncated, "
                                                "re-reading."));
                                changed = true;
                            }
                        }
                    }
                }
                ctx->control.sleep = true;
                if (ctx->control.queue > 0)
                    ctx->control.print = true;
                break;
            }

            read_this_tick++;
            if (ctx->control.search_mode &&
                    ctx->control.queue > (ctx->max_onscreen / 3)) {
                ctx->control.print = true;
                break;
            }
            if (read_this_tick >= ctx->max_buffer_size) {
                ctx->control.print = true;
                break;
            }
        }
    }

    if (ctx->control.search_mode) {
        if (ctx->control.search_stop)
            ctx->control.search_completed = true;

        if (ctx->control.search_completed) {
            if (ctx->search_pipe != NULL &&
                    pclose(ctx->search_pipe) < 0)
                vrmr_error(-1, VR_ERR,
                        gettext("closing search pipe failed: %s."),
                        strerror(errno));
            ctx->search_pipe = NULL;
            ctx->fp = ctx->traffic_fp;
            ctx->control.search_mode = false;

            if (ctx->control.search_stop) {
                ui_status_print(
                        gettext("Search canceled. Press SPACE to return to "
                                "normal logging."));
                ctx->control.search_stop = false;
            } else if (ctx->control.search_error) {
                ui_status_print(
                        gettext("Search ERROR. Press SPACE to return to "
                                "normal logging."));
                ctx->control.search_error = false;
            } else {
                ui_status_print(
                        gettext("Search done: %u matches. Press SPACE to "
                                "return to normal logging."),
                        ctx->control.search_results);
            }

            ctx->control.pause = true;
            free(ctx->search_ptr);
            ctx->search_ptr = NULL;
            ctx->control.search_results = 0;
            (void)strlcpy(ctx->search, "none", sizeof(ctx->search));
            changed = true;
        }
    }

    if (ctx->control.print)
        changed = true;
    if (changed)
        ui_app_mark_dirty(app);
    return 0;
}

static int logview_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct logview_ctx *ctx = view->ctx;

    (void)app;

    if (ctx == NULL)
        return 0;
    if (ctx->fatal_error) {
        view->done = true;
        return 0;
    }

    switch (ch) {
        /* scrolling */
        case KEY_UP:
            ctx->offset++;
            ctx->control.print = true;
            break;

        case KEY_DOWN:
            if (ctx->offset)
                ctx->offset--;
            ctx->control.print = true;
            break;

        case KEY_PPAGE:
            ctx->offset = ctx->offset + ctx->max_onscreen - 1;
            ctx->control.print = true;
            break;

        case KEY_NPAGE: {
            unsigned int page = ctx->max_onscreen - 1;
            if (page > ctx->offset)
                ctx->offset = 0;
            else
                ctx->offset = ctx->offset - page;
            ctx->control.print = true;
            break;
        }

        case 262: /* home */
            ctx->offset = ctx->buffer_ptr->len;
            ctx->control.print = true;
            break;

        case 360: /* end */
            ctx->offset = 0;
            ctx->control.print = true;
            break;

        /* filter */
        case 'f':
        case 'F':
        case 10: {
            WINDOW *wait_win = NULL;
            PANEL *wait_panel = NULL;

            if (ch != 10) {
                filter_input_box(&ctx->vfilter);
            } else {
                vrmr_filter_cleanup(&ctx->vfilter);
            }

            if (ctx->vfilter.reg_active == TRUE) {
                ui_status_print(
                        gettext("Active filter: '%s' (press 'enter' to "
                                "clear)."),
                        ctx->vfilter.str);
                ctx->control.use_filter = true;
            } else if (ctx->control.use_filter &&
                    ctx->vfilter.reg_active == FALSE) {
                ui_status_print(gettext("Filter removed."));
                ctx->control.use_filter = false;
            }

            logview_sync_filter_bar(ctx);

            /* create a little wait dialog */
            wait_win = create_newwin(5, 40, (ctx->max_height - 5) / 2,
                    (ctx->max_width - 40) / 2,
                    gettext("One moment please..."), vccnf.color_win);
            vrmr_fatal_if_null(wait_win);
            wait_panel = new_panel(wait_win);
            vrmr_fatal_if_null(wait_panel);
            mvwprintw(wait_win, 2, 2,
                    gettext("Applying changed filter..."));
            update_panels();
            doupdate();

            logview_apply_filter(ctx->buffer_ptr, ctx->traffic_log,
                    &ctx->vfilter, ctx->control.use_filter);
            if (ctx->buffer_ptr != &ctx->LogBufferList)
                logview_apply_filter(&ctx->LogBufferList, ctx->traffic_log,
                        &ctx->vfilter, ctx->control.use_filter);

            /* destroy the wait dialog */
            (void)del_panel(wait_panel);
            (void)ui_delwin(wait_win);
            ctx->control.print = true;
            ctx->offset = 0;
            break;
        }

        /* clear the screen */
        case 'c':
            werase(ctx->log_win);
            vrmr_fatal_if(vrmr_list_cleanup(ctx->buffer_ptr) < 0);
            vrmr_list_setup(ctx->buffer_ptr, free);
            ctx->control.print = true;
            break;

        /* quit */
        case 27:
        case 'q':
        case 'Q':
        case KEY_F(10):
            if (ctx->control.search_mode) {
                ui_status_print(
                        gettext("Search in progress. Press 'S' to stop "
                                "current search."));
                usleep(600000);
            } else if (ctx->control.search_completed) {
                ui_status_print(
                        gettext("Please first close the current search by "
                                "pressing SPACE."));
                usleep(600000);
            } else {
                view->done = true;
            }
            break;

        /* pause the logging or searching */
        case 'p':
        case 32: /* spacebar */
            if (ctx->control.pause) {
                /* here we do the final cleanup for the search mode. */
                if (ctx->control.search_completed) {
                    vrmr_fatal_if(vrmr_list_cleanup(ctx->buffer_ptr) < 0);
                    ctx->buffer_ptr = &ctx->LogBufferList;
                    logview_apply_filter(&ctx->LogBufferList,
                            ctx->traffic_log, &ctx->vfilter,
                            ctx->control.use_filter);
                    ctx->control.search_completed = false;
                    ctx->control.print = true;
                    ctx->control.pause = false;
                }

                if (!ctx->control.search_mode)
                    ui_status_print(
                            gettext("Continue viewing the log."));
                else
                    ui_status_print(gettext("Continue searching."));

                ctx->control.pause = false;
            } else {
                ctx->control.pause = true;
                ctx->control.sleep = true;

                if (!ctx->control.search_mode)
                    ui_status_print(
                            gettext("*** PAUSED *** (press 'p' to "
                                    "continue)"));
            }
            break;

        case '1': /* one */
            if (ctx->traffic_log == 1) {
                if (ctx->hide_date == 0)
                    ctx->hide_date = 1;
                else
                    ctx->hide_date = 0;

                ui_status_print("%s: %s.", STR_THE_DATE_IS_NOW,
                        ctx->hide_date ? gettext("hidden")
                                       : gettext("visible"));
                ctx->control.print = true;
            } else {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
            }
            break;

        case '2':
            if (ctx->traffic_log == 1) {
                if (ctx->hide_action == 0)
                    ctx->hide_action = 1;
                else
                    ctx->hide_action = 0;

                ui_status_print("%s: %s.", STR_THE_ACTION_IS_NOW,
                        ctx->hide_action ? gettext("hidden")
                                         : gettext("visible"));
                ctx->control.print = true;
            } else {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
            }
            break;

        case '3':
            if (ctx->traffic_log == 1) {
                if (ctx->hide_service == 0)
                    ctx->hide_service = 1;
                else
                    ctx->hide_service = 0;

                ui_status_print("%s: %s.", STR_THE_SERVICE_IS_NOW,
                        ctx->hide_service ? gettext("hidden")
                                          : gettext("visible"));
                ctx->control.print = true;
            } else {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
            }
            break;

        case '4':
            if (ctx->traffic_log == 1) {
                if (ctx->hide_from == 0)
                    ctx->hide_from = 1;
                else
                    ctx->hide_from = 0;

                ui_status_print("%s: %s.", STR_THE_SOURCE_IS_NOW,
                        ctx->hide_from ? gettext("hidden")
                                       : gettext("visible"));
                ctx->control.print = true;
            } else {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
            }
            break;

        case '5':
            if (ctx->traffic_log == 1) {
                if (ctx->hide_to == 0)
                    ctx->hide_to = 1;
                else
                    ctx->hide_to = 0;

                ui_status_print("%s: %s.",
                        STR_THE_DESTINATION_IS_NOW,
                        ctx->hide_to ? gettext("hidden")
                                     : gettext("visible"));
                ctx->control.print = 1;
            } else {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
            }
            break;

        case '6':
            if (ctx->traffic_log == 1) {
                if (ctx->hide_prefix == 0)
                    ctx->hide_prefix = 1;
                else
                    ctx->hide_prefix = 0;

                ui_status_print("%s: %s.", STR_THE_PREFIX_IS_NOW,
                        ctx->hide_prefix ? gettext("hidden")
                                         : gettext("visible"));
                ctx->control.print = true;
            } else {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
            }
            break;

        case '7':
            if (ctx->traffic_log == 1) {
                if (ctx->hide_details == 0)
                    ctx->hide_details = 1;
                else
                    ctx->hide_details = 0;

                ui_status_print("%s: %s.", STR_THE_DETAILS_ARE_NOW,
                        ctx->hide_details ? gettext("hidden")
                                          : gettext("visible"));
                ctx->control.print = true;
            } else {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
            }
            break;

        /* search */
        case 's':
            if (ctx->control.search_mode) {
                ui_status_print(
                        gettext("Already searching. Press 'S' to stop "
                                "current search."));
                usleep(600000);
            } else if (ctx->control.search_completed) {
                ui_status_print(
                        gettext("Please first close the current search by "
                                "pressing SPACE."));
                usleep(600000);
            } else {
                if (!ctx->search_script_checked) {
                    if (snprintf(ctx->search_string,
                                sizeof(ctx->search_string),
                                "%s/vuurmuur-searchlog.sh",
                                vccnf.scripts_location) >=
                            (int)sizeof(ctx->search_string)) {
                        vrmr_error(-1, VR_ERR,
                                gettext("opening pipe failed: %s."),
                                strerror(errno));
                        ctx->search_script_ok = 0;
                    } else {
                        if (check_search_script(ctx->search_string) != 1) {
                            ctx->search_script_ok = 0;
                        } else {
                            ctx->search_script_ok = 1;
                        }
                        ctx->search_script_checked = 1;
                    }
                }

                if (ctx->search_script_ok) {
                    if ((ctx->search_ptr = input_box(32,
                                 gettext("Search"),
                                 gettext("What do you want to search "
                                         "for?")))) {
                        sanitize_search_str(
                                ctx->search_ptr, strlen(ctx->search_ptr));

                        vrmr_list_setup(&ctx->SearchBufferList, free);
                        ctx->buffer_ptr = &ctx->SearchBufferList;
                        ctx->traffic_fp = ctx->fp;

                        if (snprintf(ctx->search_string,
                                    sizeof(ctx->search_string),
                                    "/bin/bash '%s/vuurmuur-searchlog.sh' "
                                    "'%s' '%s/' '%s' 2>/dev/null",
                                    vccnf.scripts_location, ctx->logname,
                                    ctx->vctx->conf
                                            .vuurmuur_logdir_location,
                                    ctx->search_ptr) >=
                                (int)sizeof(ctx->search_string)) {
                            vrmr_error(-1, VR_ERR,
                                    gettext("opening pipe failed: %s."),
                                    strerror(errno));
                            ctx->fatal_error = true;
                            view->done = true;
                            return 0;
                        }
                        vrmr_debug(NONE, "search_string: '%s'.",
                                ctx->search_string);

                        if (!(ctx->search_pipe =
                                        popen(ctx->search_string, "r"))) {
                            vrmr_error(-1, VR_ERR,
                                    gettext("opening pipe failed: %s."),
                                    strerror(errno));
                            ctx->fatal_error = true;
                            view->done = true;
                            return 0;
                        }

                        ctx->fp = ctx->search_pipe;
                        ctx->control.search_mode = true;

                        ui_status_print(
                                gettext("Search started. Press 'S' to stop "
                                        "searching."));
                        ctx->control.print = 1;

                        (void)strlcpy(ctx->search, ctx->search_ptr,
                                sizeof(ctx->search));
                    }
                } else {
                    vrmr_error(-1, VR_ERR,
                            "%s", gettext("search script was not ok, search is "
                                    "disabled."));
                }
            }
            break;

        /* emergency search stop */
        case 'S':
            if (ctx->control.search_mode)
                ctx->control.search_stop = true;
            else
                ui_status_print(gettext("No search in progress."));
            break;

        /* blocklist add */
        case 'b':
        case 'B':
            if (zones_blocklist_reload(
                        ctx->vctx, ctx->blocklist, ctx->zones) == 0)
                (void)zones_blocklist_add_one(
                        ctx->vctx, ctx->blocklist, ctx->zones);
            break;

        case 'm':
        case 'M':
            if (ctx->traffic_log != 1) {
                vrmr_warning(VR_WARN, "%s", STR_LOGGING_OPTS_NOT_AVAIL);
                break;
            }
            statevent(ctx->vctx, ctx->cnf, STATEVENTTYPE_LOG,
                    ctx->buffer_ptr,
                    /* no ct */ NULL,
                    /* no connreq*/ NULL, ctx->zones, ctx->blocklist,
                    ctx->interfaces, ctx->services);
            break;

        case KEY_F(12):
        case 'h':
        case 'H':
        case '?':
            print_help(":[VUURMUUR:LOGVIEW]:");
            break;
    } /* end switch(ch) */
    return 0;
}

static const struct ui_topbar *logview_topbar(struct ui_view *view)
{
    struct logview_ctx *ctx = view->ctx;

    ctx->topbar.title = gettext("Logview");
    if (ctx->traffic_log == 1) {
        ctx->topbar.keys = ctx->key_choices;
        ctx->topbar.cmds = ctx->cmd_choices;
        ctx->topbar.n = 8;
    } else {
        ctx->topbar.keys = ctx->nt_key_choices;
        ctx->topbar.cmds = ctx->nt_cmd_choices;
        ctx->topbar.n = 6;
    }
    return &ctx->topbar;
}

static WINDOW *logview_focus_win(struct ui_view *view)
{
    struct logview_ctx *ctx = view->ctx;

    return ctx->log_win;
}

static void logview_destroy(struct ui_view *view)
{
    struct logview_ctx *ctx = view->ctx;

    if (ctx != NULL)
        logview_cleanup(ctx);
}

static const struct ui_view_ops logview_ops = {
    .name = "logview",
    .layout = logview_layout,
    .draw = logview_draw,
    .key = logview_key,
    .tick = logview_tick,
    .topbar = logview_topbar,
    .focus_win = logview_focus_win,
    .destroy = logview_destroy,
};

int logview_section(struct vrmr_ctx *vctx, struct vrmr_config *cnf,
        struct vrmr_zones *zones, struct vrmr_blocklist *blocklist,
        struct vrmr_interfaces *interfaces, struct vrmr_services *services,
        /*@null@*/ char *logname)
{
    struct logview_ctx ctx;
    struct ui_app *app = ui_app_current();
    struct ui_view *view = NULL;
    WINDOW *wait_win = NULL;
    PANEL *wait_panel = NULL;
    struct stat stat_buf;

    /* safety */
    vrmr_fatal_if_null(zones);
    vrmr_fatal_if_null(blocklist);

    if (app == NULL || !app->initialized)
        return (-1);

    memset(&ctx, 0, sizeof(ctx));
    ctx.vctx = vctx;
    ctx.cnf = cnf;
    ctx.zones = zones;
    ctx.blocklist = blocklist;
    ctx.interfaces = interfaces;
    ctx.services = services;
    ctx.max_buffer_size = vccnf.logview_bufsize;
    (void)strlcpy(ctx.search, "none", sizeof(ctx.search));
    logview_init_choices(&ctx);

    /* init filter */
    vrmr_filter_setup(&ctx.vfilter);

    /* if no logfile is supplied, we assume trafficlog */
    if (!logname) {
        ctx.traffic_log = 1;
        ctx.logfile = vctx->conf.trafficlog_location;
        logname = "traffic.log";
    } else {
        if (strcmp(logname, "error.log") == 0) {
            ctx.logfile = vctx->conf.errorlog_location;
        } else if (strcmp(logname, "vuurmuur.log") == 0) {
            ctx.logfile = vctx->conf.vuurmuurlog_location;
        } else if (strcmp(logname, "audit.log") == 0) {
            ctx.logfile = vctx->conf.auditlog_location;
        } else if (strcmp(logname, "debug.log") == 0) {
            ctx.logfile = vctx->conf.debuglog_location;
        } else if (strcmp(logname, "traffic.log") == 0) {
            ctx.traffic_log = 1;
            ctx.logfile = vctx->conf.trafficlog_location;
        } else if (strcmp(logname, "connections.log") == 0) {
            ctx.traffic_log = 1;
            ctx.logfile = vctx->conf.connlog_location;
        } else if (strcmp(logname, "connnew.log") == 0) {
            ctx.traffic_log = 1;
            ctx.logfile = vctx->conf.connnewlog_location;
        } else {
            vrmr_fatal("unknown logfile '%s'", logname);
        }
    }
    ctx.logname = logname;

    /* setup the buffer */
    vrmr_list_setup(&ctx.LogBufferList, free);
    vrmr_list_setup(&ctx.SearchBufferList, free);
    ctx.buffer_ptr = &ctx.LogBufferList;

    /* begin with the selected log file */
    ctx.traffic_fp = vuurmuur_fopen(ctx.cnf, ctx.logfile, "r");
    if (ctx.traffic_fp == NULL) {
        vrmr_error(-1, VR_ERR,
                gettext("opening logfile '%s' failed: %s."), ctx.logfile,
                strerror(errno));
        logview_cleanup(&ctx);
        return (-1);
    }
    ctx.fp = ctx.traffic_fp;

    vrmr_debug(LOW, "opening '%s' successful.",
            vctx->conf.trafficlog_location);

    /* set up the logwin */
    getmaxyx(stdscr, ctx.max_height, ctx.max_width);
    ctx.max_logrule_length = (size_t)(ctx.max_width - 2);
    ctx.max_onscreen = ctx.max_height - 8;
    /* check if the buffersize is sane */
    if (ctx.max_buffer_size < (unsigned int)ctx.max_onscreen)
        ctx.max_buffer_size = (unsigned int)ctx.max_onscreen;

    /*  get the size of the logfile and check if were asking to much of
        fseek. If so, ask less. */
    if (stat(ctx.logfile, &stat_buf) == -1) {
        vrmr_error(-1, VR_ERR,
                gettext("could not examine the logfile: %s."),
                strerror(errno));
        (void)fclose(ctx.traffic_fp);
        ctx.traffic_fp = NULL;
        ctx.fp = NULL;
        logview_cleanup(&ctx);
        return (-1);
    }

    ctx.logfile_size = stat_buf.st_size;
    ctx.logfile_fseek_offset =
            -((off_t)ctx.max_buffer_size * READLINE_LEN);
    if (ctx.logfile_fseek_offset < -ctx.logfile_size)
        ctx.logfile_fseek_offset = -ctx.logfile_size;

    /* listen at the logfile_fseek_offset point in the file, so we start with
     * a populated buffer */
    if (fseek(ctx.fp, ctx.logfile_fseek_offset, SEEK_END) < 0) {
        vrmr_error(-1, VR_ERR, gettext("fseek failed: %s."),
                strerror(errno));
        (void)fclose(ctx.traffic_fp);
        ctx.traffic_fp = NULL;
        ctx.fp = NULL;
        logview_cleanup(&ctx);
        return (-1);
    }
    ctx.first_line_partial = (ftell(ctx.fp) > 0);

    ui_status_print(
            gettext("Loading loglines into memory (trying to load %u "
                    "lines)..."),
            ctx.max_buffer_size);

    /* create a little wait dialog */
    wait_win = create_newwin(5, 40, (ctx.max_height - 5) / 2,
            (ctx.max_width - 40) / 2, gettext("One moment please..."),
            vccnf.color_win);
    vrmr_fatal_if_null(wait_win);
    wait_panel = new_panel(wait_win);
    vrmr_fatal_if_null(wait_panel);

    /* print the topmenu options: the nt_ functions are for non-trafficlog use
     */
    if (ctx.traffic_log == 1) {
        draw_top_menu_into(app->shell.top.w, gettext("Logview"), 8,
                ctx.key_choices, 8, ctx.cmd_choices);
    } else {
        draw_top_menu_into(app->shell.top.w, gettext("Logview"), 6,
                ctx.nt_key_choices, 6, ctx.nt_cmd_choices);
    }
    mvwprintw(wait_win, 2, 4, gettext("Loading log ..."));
    update_panels();
    doupdate();

    /* load the initial lines */
    logview_load_initial(&ctx);

    ui_status_print(
            gettext("Loading loglines into memory... loaded %d lines."),
            (int)ctx.buffer_ptr->len);

    /* destroy the wait dialog */
    (void)del_panel(wait_panel);
    (void)ui_delwin(wait_win);
    wait_panel = NULL;
    wait_win = NULL;

    ctx.show_banner = true;
    ctx.control.print = (ctx.control.queue > 0);

    view = ui_view_new(&logview_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    if (!ctx.cleaned)
        ui_view_free(view);

    ui_status_print(gettext("Ready."));
    return (ctx.fatal_error ? -1 : 0);
}
