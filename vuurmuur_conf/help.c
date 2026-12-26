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

struct vrmr_status vuurmuur_status;

#define UTF8_TRUE TRUE
#define UTF8_FALSE FALSE

struct helpword {
    char newline;
    char *word;
    size_t line_num;
};

/* wide variant */
struct whelpword {
    char newline;
    wchar_t *word;
    size_t line_num;
};

static void free_helpword(void *ptr)
{
    struct helpword *hw = NULL;

    if (!ptr)
        return;

    hw = (struct helpword *)ptr;
    if (hw->word != NULL)
        free(hw->word);
    free(hw);
}

/* parse a line from the helpfile */
int read_helpline(struct vrmr_list *help_list, const char *line)
{
    char oneword[512] = "";
    size_t i = 0;
    size_t k = 0;
    struct helpword *hw = NULL;

    for (i = 0, k = 0; i < StrMemLen(line); i++) {
        if (line[i] == ' ' || line[i] == '\n') {
            oneword[k] = '\0';
            k = 0;

            /* only add a word to the list if it really contains characters */
            if (StrLen(oneword) > 0) {
                /* get some mem for the word struct */
                hw = malloc(sizeof(struct helpword));
                vrmr_fatal_alloc("malloc", hw);
                hw->word = NULL;
                hw->newline = 0;
                hw->line_num = 0;

                hw->word = strdup(oneword);
                vrmr_fatal_alloc("strdup", hw->word);

                vrmr_fatal_if(vrmr_list_append(help_list, hw) == NULL);
            }

            /* the newline is a special word */
            if ((i == 0 && line[i] == '\n') ||

                    (i > 0 && line[i] == '\n' &&
                            (line[i - 1] == '.' || line[i - 1] == '?' ||
                                    line[i - 1] == '!' || line[i - 1] == ':' ||
                                    (line[i - 1] == ',' &&
                                            i == (StrMemLen(line) - 1))))) {
                /* get some mem for the word struct */
                hw = malloc(sizeof(struct helpword));
                vrmr_fatal_alloc("malloc", hw);
                hw->word = NULL;
                hw->newline = 1;
                hw->line_num = 0;

                vrmr_fatal_if(vrmr_list_append(help_list, hw) == NULL);
            }
        } else {
            oneword[k] = line[i];
            k++;
        }
    }

    return (0);
}

#ifdef USE_WIDEC
/* parse a line from the UTF-8 helpfile */
int read_wide_helpline(struct vrmr_list *help_list, wchar_t *line)
{
    wchar_t oneword[512] = L"";
    size_t i = 0;
    int k = 0;
    struct whelpword *hw = NULL;

    for (i = 0, k = 0; i < wcslen(line); i++) {
        if (line[i] == L' ' || line[i] == L'\n') {
            oneword[k] = L'\0';
            k = 0;

            /* only add a word to the list if it really contains characters */
            if (wcslen(oneword) > 0) {
                hw = malloc(sizeof(*hw));
                vrmr_fatal_alloc("malloc", hw);
                hw->word = NULL;
                hw->newline = 0;
                hw->line_num = 0;

                hw->word = calloc(wcslen(oneword) + 1, sizeof(wchar_t));
                vrmr_fatal_alloc("calloc", hw->word);
                wcsncpy(hw->word, oneword, wcslen(oneword) + 1);

                vrmr_fatal_if(vrmr_list_append(help_list, hw) == NULL);
            }

            /* the newline is a special word */
            if ((i == 0 && line[i] == L'\n') ||

                    (i > 0 && line[i] == L'\n' &&
                            (line[i - 1] == L'.' || line[i - 1] == L'?' ||
                                    line[i - 1] == L'!' ||
                                    line[i - 1] == L':' ||
                                    (line[i - 1] == L',' &&
                                            i == (wcslen(line) - 1))))) {
                /* get some mem for the word struct */
                hw = malloc(sizeof(*hw));
                vrmr_fatal_alloc("malloc", hw);
                hw->word = NULL;
                hw->newline = 1;
                hw->line_num = 0;

                vrmr_fatal_if(vrmr_list_append(help_list, hw) == NULL);
            }
        } else {
            oneword[k] = line[i];
            k++;
        }
    }

    return (0);
}
#endif /* USE_WIDEC */

static int read_helpfile(struct vrmr_list *help_list, const char *part)
{
    char line[128] = "";
    FILE *fp = NULL;
    char inrange = 0;
    char helpfile[PATH_MAX] = "";

    /* safety */
    vrmr_fatal_if_null(help_list);
    vrmr_fatal_if_null(part);

    /* setup the list */
    vrmr_list_setup(help_list, free_helpword);

    /* TRANSLATORS: translate this to you language code: so for
       'ru' use 'vuurmuur-ru.hlp', for 'pt_BR' use
       'vuurmuur-pt_BR.hlp'
     */
    if (snprintf(helpfile, sizeof(helpfile), "%s/%s", vccnf.helpfile_location,
                gettext("vuurmuur.hlp")) >= (int)sizeof(helpfile))
        return (-1);
    vrmr_sanitize_path(helpfile, sizeof(helpfile));

    /* open the file */
    fp = fopen(helpfile, "r");
    if (fp == NULL) {
        vrmr_debug(NONE,
                "opening '%s' failed: %s, "
                "falling back to default.",
                helpfile, strerror(errno));

        /* language helpfile does not exist, try to fall back to default */
        if (snprintf(helpfile, sizeof(helpfile), "%s/vuurmuur.hlp",
                    vccnf.helpfile_location) >= (int)sizeof(helpfile))
            return (-1);
        vrmr_sanitize_path(helpfile, sizeof(helpfile));

        if (!(fp = fopen(helpfile, "r"))) {
            vrmr_error(-1, VR_ERR, "%s %s: %s", STR_OPENING_FILE_FAILED,
                    helpfile, strerror(errno));
            return (-1);
        }
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (inrange) {
            if (strcmp(line, ":[END]:\n") == 0) {
                /* implied inrange = 0; */
                break;
            }
        }

        if (inrange) {
            if (read_helpline(help_list, line) < 0) {
                fclose(fp);
                return (-1);
            }
        } else {
            if (strncmp(line, part, StrMemLen(part)) == 0)
                inrange = 1;
        }
    }
    fclose(fp);
    return (0);
}

#ifdef USE_WIDEC
int read_wide_helpfile(struct vrmr_list *help_list, wchar_t *part)
{
    wchar_t line[128] = L"";
    FILE *fp = NULL;
    char inrange = 0;
    char helpfile[256] = "";

    /* safety */
    vrmr_fatal_if_null(help_list);
    vrmr_fatal_if_null(part);

    /* setup the list */
    vrmr_list_setup(help_list, free_helpword);

    if (utf8_mode == 1) {
        /* TRANSLATORS: translate this to you language code: so for
          'ru' use 'vuurmuur-ru.UTF-8.hlp', for 'pt_BR' use
          'vuurmuur-pt_BR.UTF-8.hlp'
        */
        if (snprintf(helpfile, sizeof(helpfile), "%s/%s",
                    vccnf.helpfile_location,
                    gettext("vuurmuur.UTF-8.hlp")) >= (int)sizeof(helpfile)) {
            return (-1);
        }
        vrmr_sanitize_path(helpfile, sizeof(helpfile));

        /* open the file */
        fp = fopen(helpfile, "r");
    }

    if (fp == NULL) {
        if (utf8_mode == 1)
            vrmr_debug(NONE,
                    "opening '%s' failed: "
                    "%s, falling back to non UTF-8 language file.",
                    helpfile, strerror(errno));

        /* UTF-8 language helpfile does not exist,
           try to fall back to default */

        /* TRANSLATORS: translate this to you language code: so for
           'ru' use 'vuurmuur-ru.hlp', for 'pt_BR' use
           'vuurmuur-pt_BR.hlp'
         */
        if (snprintf(helpfile, sizeof(helpfile), "%s/%s",
                    vccnf.helpfile_location,
                    gettext("vuurmuur.hlp")) >= (int)sizeof(helpfile)) {
            return (-1);
        }
        vrmr_sanitize_path(helpfile, sizeof(helpfile));

        /* open the file */
        fp = fopen(helpfile, "r");
        if (fp == NULL) {
            vrmr_debug(NONE,
                    "opening '%s' failed: %s, "
                    "falling back to default.",
                    helpfile, strerror(errno));

            /* language helpfile does not exist, try to fall back to default */
            if (snprintf(helpfile, sizeof(helpfile), "%s/vuurmuur.hlp",
                        vccnf.helpfile_location) >= (int)sizeof(helpfile)) {
                return (-1);
            }
            vrmr_sanitize_path(helpfile, sizeof(helpfile));

            if (!(fp = fopen(helpfile, "r"))) {
                vrmr_error(-1, VR_ERR, "%s %s: %s", STR_OPENING_FILE_FAILED,
                        helpfile, strerror(errno));
                return (-1);
            }
        }
    }

    while (fgetws(line, wsizeof(line), fp) != NULL) {
        if (inrange) {
            if (wcscmp(line, L":[END]:\n") == 0) {
                /* implied inrange = 0; */
                break;
            }
        }

        if (inrange) {
            if (read_wide_helpline(help_list, line) < 0) {
                fclose(fp);
                return (-1);
            }
        } else {
            if (wcsncmp(line, part, wcslen(part)) == 0)
                inrange = 1;
        }
    }

    fclose(fp);
    return (0);
}
#endif /* USE_WIDEC */

static void set_lines(struct vrmr_list *help_list, size_t width)
{
    size_t line_width = 0, line_num = 1;
    struct helpword *hw = NULL, *next_hw = NULL;
    struct vrmr_list_node *d_node = NULL, *next_d_node = NULL;

    /* safety */
    vrmr_fatal_if_null(help_list);

    for (d_node = help_list->top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        hw = d_node->data;

        if (hw->word != NULL && !hw->newline) {
            /* get the next word */
            if ((next_d_node = d_node->next)) {
                vrmr_fatal_if_null(next_d_node->data);
                next_hw = next_d_node->data;

                /* middle in sentence, so we add a space to the word */
                if (next_hw->word != NULL && next_hw->newline == 0) {
                    size_t wlen = StrLen(hw->word) + 1;
                    /* don't add this on the current line */
                    if (line_width > 0 &&
                            (line_width > width ||
                                    wlen >= width - line_width)) {
                        line_width = wlen;
                        line_num++;
                    } else {
                        line_width = line_width + wlen;
                    }
                    if (line_width > width)
                        line_width = width;
                    hw->line_num = line_num;
                }
                /* end of sentence, so no trailing space */
                else if (next_hw->word == NULL && next_hw->newline == 1) {
                    size_t wlen = StrLen(hw->word);
                    /* don't add this on the current line */
                    if (line_width > 0 &&
                            (line_width > width ||
                                    wlen >= width - line_width)) {
                        line_width = wlen;
                        line_num++;
                    } else {
                        line_width = line_width + wlen;
                    }
                    if (line_width > width)
                        line_width = width;
                    hw->line_num = line_num;
                } else {
                    vrmr_fatal("undefined state");
                }
            }
            /* end of text, doc has no trailing new-line */
            else {
                size_t wlen = StrLen(hw->word);
                if (line_width > 0 &&
                        (line_width > width || wlen >= width - line_width)) {
                    line_width = wlen;
                    line_num++;
                } else {
                    line_width = line_width + wlen;
                }
                if (line_width > width)
                    line_width = width;
                hw->line_num = line_num;
            }
        } else if (hw->word == NULL && hw->newline) {
            hw->line_num = line_num;
            line_num++;
            line_width = 0;
        } else {
            vrmr_fatal("undefined state");
        }
    }
}

#ifdef USE_WIDEC
static void set_wide_lines(struct vrmr_list *help_list, int width)
{
    int line_width = 0, line_num = 1;
    struct whelpword *hw = NULL, *next_hw = NULL;
    struct vrmr_list_node *d_node = NULL, *next_d_node = NULL;

    /* safety */
    vrmr_fatal_if_null(help_list);

    for (d_node = help_list->top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        hw = d_node->data;

        if (hw->word != NULL && !hw->newline) {
            /* get the next word */
            if ((next_d_node = d_node->next)) {
                vrmr_fatal_if_null(next_d_node->data);
                next_hw = next_d_node->data;

                /* middle in sentence, so we add a space to the word */
                if (next_hw->word != NULL && next_hw->newline == 0) {
                    int wlen = (int)wcslen(hw->word) + 1;
                    if (line_width > 0 &&
                            (line_width > width || wlen >= width - line_width)) {
                        line_width = wlen;
                        line_num++;
                    } else {
                        line_width = line_width + wlen;
                    }
                    if (line_width > width)
                        line_width = width;
                    hw->line_num = line_num;
                }
                /* end of sentence, so no trailing space */
                else if (next_hw->word == NULL && next_hw->newline == 1) {
                    int wlen = (int)wcslen(hw->word);
                    if (line_width > 0 &&
                            (line_width > width || wlen >= width - line_width)) {
                        line_width = wlen;
                        line_num++;
                    } else {
                        line_width = line_width + wlen;
                    }
                    if (line_width > width)
                        line_width = width;
                    hw->line_num = line_num;
                } else {
                    vrmr_fatal("undefined state");
                }
            }
            /* end of text, doc has no trailing new-line */
            else {
                int wlen = (int)wcslen(hw->word);
                if (line_width > 0 &&
                        (line_width > width || wlen >= width - line_width)) {
                    line_width = wlen;
                    line_num++;
                } else {
                    line_width = line_width + wlen;
                }
                if (line_width > width)
                    line_width = width;
                hw->line_num = line_num;
            }
        } else if (hw->word == NULL && hw->newline) {
            hw->line_num = line_num;
            line_num++;
            line_width = 0;
        } else {
            vrmr_fatal("undefined state");
        }
    }
}
#endif /* USE_WIDEC */

static void do_print(WINDOW *printwin, struct vrmr_list *list,
        size_t start_print, size_t end_print)
{
    struct helpword *hw = NULL, *next_hw = NULL;
    struct vrmr_list_node *d_node = NULL, *next_d_node = NULL;

    /* print the text */
    for (d_node = list->top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        hw = d_node->data;

        if (hw->line_num >= start_print && hw->line_num <= end_print) {
            if (hw->word != NULL) {
                if ((next_d_node = d_node->next)) {
                    vrmr_fatal_if_null(next_d_node->data);
                    next_hw = next_d_node->data;

                    /* end of sentence */
                    if (next_hw->word == NULL && next_hw->newline == 1) {
                        wprintw(printwin, "%s", hw->word);
                    }
                    /* middle in sentence */
                    else if (next_hw->line_num > hw->line_num) {
                        wprintw(printwin, "%s\n", hw->word);
                    }
                    /* next one is only a dot */
                    else if (next_hw->word != NULL &&
                             strcmp(next_hw->word, ".") == 0) {
                        wprintw(printwin, "%s", hw->word);
                    } else {
                        wprintw(printwin, "%s ", hw->word);
                    }
                }
                /* end of text */
                else {
                    wprintw(printwin, "%s", hw->word);
                }
            }
            /* new line */
            else {
                wprintw(printwin, "\n");
            }
        }
    }
}

#ifdef USE_WIDEC
static void do_wide_print(WINDOW *printwin, struct vrmr_list *list,
        int start_print, int end_print)
{
    struct whelpword *hw = NULL, *next_hw = NULL;
    struct vrmr_list_node *d_node = NULL, *next_d_node = NULL;

    /* print the text */
    for (d_node = list->top; d_node; d_node = d_node->next) {
        vrmr_fatal_if_null(d_node->data);
        hw = d_node->data;

        if ((int)hw->line_num >= start_print &&
                (int)hw->line_num <= end_print) {
            if (hw->word != NULL) {
                if ((next_d_node = d_node->next)) {
                    vrmr_fatal_if_null(next_d_node->data);
                    next_hw = next_d_node->data;

                    /* end of sentence */
                    if (next_hw->word == NULL && next_hw->newline == 1) {
                        wprintw(printwin, "%ls", hw->word);
                    }
                    /* middle in sentence */
                    else if (next_hw->line_num > hw->line_num) {
                        wprintw(printwin, "%ls\n", hw->word);
                    }
                    /* next one is only a dot */
                    else if (next_hw->word != NULL &&
                             wcscmp(next_hw->word, L".") == 0) {
                        wprintw(printwin, "%ls", hw->word);
                    } else {
                        wprintw(printwin, "%ls ", hw->word);
                    }
                }
                /* end of text */
                else {
                    wprintw(printwin, "%ls", hw->word);
                }
            }
            /* new line */
            else {
                wprintw(printwin, "\n");
            }
        }
    }
}
#endif /* USE_WIDEC */

static int help_clamp_geom(int max_height, int max_width, int *height,
        int *width, int *starty, int *startx)
{
    if (max_height < 5 || max_width < 8)
        return (-1);
    if (*height < 5)
        *height = 5;
    if (*height > max_height)
        *height = max_height;
    if (*width < 8)
        *width = 8;
    if (*width > max_width - 2 && max_width > 10)
        *width = max_width - 2;
    if (*width > max_width)
        *width = max_width;
    if (*starty < 0)
        *starty = 0;
    if (*starty + *height > max_height)
        *starty = max_height - *height;
    if (*startx < 0)
        *startx = 0;
    if (*startx + *width > max_width)
        *startx = max_width - *width;
    if (*startx < 0)
        *startx = 0;
    return (0);
}

enum print_list_mode {
    PRINT_MODE_HELP,
    PRINT_MODE_STATUS,
    PRINT_MODE_ABOUT,
};

struct print_list_ctx {
    struct vrmr_list *list;
    const char *title;
    enum print_list_mode mode;
    char utf8;
    bool wide;
    WINDOW *boxwin;
    WINDOW *printwin;
    PANEL *panel_box;
    PANEL *panel_print;
    int height;
    int width;
    int starty;
    int startx;
    size_t start_print;
    size_t end_print;
    struct ui_topbar topbar;
    const char *keys[1];
    const char *cmds[1];
};

static void print_list_cleanup(struct print_list_ctx *ctx)
{
    if (ctx->panel_box != NULL) {
        (void)del_panel(ctx->panel_box);
        ctx->panel_box = NULL;
    }
    if (ctx->panel_print != NULL) {
        (void)del_panel(ctx->panel_print);
        ctx->panel_print = NULL;
    }
    if (ctx->printwin != NULL) {
        (void)ui_delwin(ctx->printwin);
        ctx->printwin = NULL;
    }
    if (ctx->boxwin != NULL) {
        (void)ui_delwin(ctx->boxwin);
        ctx->boxwin = NULL;
    }
}

static size_t print_list_last_line(struct vrmr_list *list, bool wide)
{
    if (list->len == 0 || list->bot == NULL || list->bot->data == NULL)
        return 0;
    if (wide) {
#ifdef USE_WIDEC
        struct whelpword *hw = list->bot->data;
        return hw->line_num;
#else
        return 0;
#endif
    }
    struct helpword *hw = list->bot->data;
    return hw->line_num;
}

static int print_list_geometry(struct print_list_ctx *ctx, int max_height,
        int max_width)
{
    ctx->width = 72;
    switch (ctx->mode) {
        case PRINT_MODE_HELP:
            ctx->height = max_height - 6;
            ctx->startx = max_width - ctx->width - 5;
            ctx->starty = 3;
            break;
        case PRINT_MODE_STATUS:
            ctx->height = max_height - 6;
            ctx->startx = (max_width - ctx->width) / 2;
            ctx->starty = 3;
            break;
        case PRINT_MODE_ABOUT:
            ctx->height = max_height - 8;
            ctx->startx = (max_width - ctx->width) / 2;
            ctx->starty = 4;
            break;
    }
    return help_clamp_geom(max_height, max_width, &ctx->height, &ctx->width,
            &ctx->starty, &ctx->startx);
}

static void print_list_layout(struct ui_view *view, struct ui_app *app,
        struct ui_rect area)
{
    struct print_list_ctx *ctx = view->ctx;
    int max_height = 0, max_width = 0;
    size_t size = 0;

    (void)app;
    (void)area;
    getmaxyx(stdscr, max_height, max_width);
    if (print_list_geometry(ctx, max_height, max_width) < 0) {
        view->done = true;
        return;
    }

    print_list_cleanup(ctx);

    if (ctx->wide) {
#ifdef USE_WIDEC
        set_wide_lines(ctx->list, ctx->width - 4);
#endif
    } else {
        set_lines(ctx->list, (size_t)(ctx->width - 4));
    }

    size_t maxline = print_list_last_line(ctx->list, ctx->wide);
    if (ctx->start_print < 1)
        ctx->start_print = 1;
    if (maxline > 0 && ctx->start_print > maxline)
        ctx->start_print = maxline;
    size_t rows = (ctx->height > 2) ? (size_t)(ctx->height - 2) : 1;
    ctx->end_print = ctx->start_print + rows - 1;

    ctx->boxwin = create_newwin(
            ctx->height, ctx->width, ctx->starty, ctx->startx, ctx->title,
            vccnf.color_win);
    vrmr_fatal_if_null(ctx->boxwin);
    ctx->panel_box = new_panel(ctx->boxwin);
    vrmr_fatal_if_null(ctx->panel_box);
    ctx->printwin = newwin(ctx->height - 2, ctx->width - 4, ctx->starty + 1,
            ctx->startx + 2);
    vrmr_fatal_if_null(ctx->printwin);
    (void)wbkgd(ctx->printwin, vccnf.color_win);
    ctx->panel_print = new_panel(ctx->printwin);
    vrmr_fatal_if_null(ctx->panel_print);
    keypad(ctx->printwin, TRUE);

    size = StrLen(gettext("Press <F10> to close this window."));
    mvwprintw(ctx->boxwin, ctx->height - 1, (int)(ctx->width - size) / 2,
            " %s ", gettext("Press <F10> to close this window."));
}

static void print_list_draw(struct ui_view *view, struct ui_app *app)
{
    struct print_list_ctx *ctx = view->ctx;

    (void)app;
    if (ctx->printwin == NULL)
        return;
    (void)werase(ctx->printwin);
    if (ctx->list->len == 0) {
        wprintw(ctx->printwin,
                gettext("The requested helptext was not found.\n"));
    }
#ifdef USE_WIDEC
    if (ctx->wide)
        do_wide_print(ctx->printwin, ctx->list, (int)ctx->start_print,
                (int)ctx->end_print);
    else
#endif
        do_print(ctx->printwin, ctx->list, ctx->start_print, ctx->end_print);
}

static int print_list_key(struct ui_view *view, struct ui_app *app, int ch)
{
    struct print_list_ctx *ctx = view->ctx;

    (void)app;
    switch (ch) {
        case KEY_RESIZE:
            break;
        case KEY_DOWN:
            if (ctx->list->len > 0) {
                size_t maxline = print_list_last_line(ctx->list, ctx->wide);
                if (maxline > 0 && ctx->end_print < maxline) {
                    ctx->start_print++;
                    ctx->end_print++;
                }
            }
            break;
        case KEY_UP:
            if (ctx->list->len > 0 && ctx->start_print > 1) {
                ctx->start_print--;
                ctx->end_print--;
            }
            break;
        case KEY_PPAGE: {
            if (ctx->list->len > 0) {
                size_t up = (size_t)((ctx->height - 2) / 3);
                if (ctx->start_print > 1) {
                    size_t max_up = ctx->start_print - 1;
                    if (up > max_up)
                        up = max_up;
                    ctx->start_print -= up;
                    ctx->end_print -= up;
                }
            }
            break;
        }
        case KEY_NPAGE: {
            if (ctx->list->len > 0) {
                size_t down = (size_t)((ctx->height - 2) / 3);
                size_t maxline = print_list_last_line(ctx->list, ctx->wide);
                if (maxline > 0 && ctx->end_print < maxline) {
                    size_t max_down = maxline - ctx->end_print;
                    if (down > max_down)
                        down = max_down;
                    ctx->start_print += down;
                    ctx->end_print += down;
                }
            }
            break;
        }
        default:
            view->done = true;
            view->result = 0;
            break;
    }
    return 0;
}

static WINDOW *print_list_focus(struct ui_view *view)
{
    struct print_list_ctx *ctx = view->ctx;

    return ctx->printwin;
}

static const struct ui_topbar *print_list_topbar(struct ui_view *view)
{
    struct print_list_ctx *ctx = view->ctx;

    if (ctx->mode != PRINT_MODE_ABOUT)
        return NULL;
    return &ctx->topbar;
}

static void print_list_destroy(struct ui_view *view)
{
    struct print_list_ctx *ctx = view->ctx;

    if (ctx != NULL)
        print_list_cleanup(ctx);
}

static const struct ui_view_ops print_list_ops = {
    .name = "print-list",
    .layout = print_list_layout,
    .draw = print_list_draw,
    .key = print_list_key,
    .topbar = print_list_topbar,
    .focus_win = print_list_focus,
    .destroy = print_list_destroy,
};

static void print_list_modal(struct vrmr_list *list, const char *title,
        enum print_list_mode mode, char utf8)
{
    struct ui_app *app = ui_app_current();
    struct print_list_ctx ctx;
    struct ui_view *view = NULL;

    if (app == NULL || !app->initialized)
        return;
    memset(&ctx, 0, sizeof(ctx));
    ctx.list = list;
    ctx.title = title;
    ctx.mode = mode;
    ctx.utf8 = utf8;
#ifdef USE_WIDEC
    ctx.wide = (utf8 == UTF8_TRUE);
#else
    ctx.wide = false;
#endif
    ctx.start_print = 1;
    ctx.end_print = 0;
    if (mode == PRINT_MODE_ABOUT) {
        ctx.keys[0] = "F10";
        ctx.cmds[0] = gettext("back");
        ctx.topbar.title = gettext("About");
        ctx.topbar.keys = (const char **)ctx.keys;
        ctx.topbar.cmds = (const char **)ctx.cmds;
        ctx.topbar.n = 1;
    }
    view = ui_view_new(&print_list_ops, &ctx, UI_LAYER_MODAL);
    (void)ui_app_modal_run(app, view);
    print_list_cleanup(&ctx);
}

void print_help(const char *part)
{
    struct vrmr_list HelpList;

#ifdef USE_WIDEC
    if (utf8_mode == FALSE) {
#endif /* USE_WIDEC */
        if (read_helpfile(&HelpList, part) < 0)
            return;
        print_list_modal(
                &HelpList, gettext("Help"), PRINT_MODE_HELP, UTF8_FALSE);
        vrmr_list_cleanup(&HelpList);
#ifdef USE_WIDEC
    } else {
        wchar_t wpart[32] = L"";
        memset(wpart, 0, sizeof(wpart));
        size_t mbslen = mbstowcs(NULL, part, 0);
        if (mbslen == (size_t)-1) {
            vrmr_error(-1, VR_INTERR, "mbstowcs(): %s", strerror(errno));
            return;
        }
        if (mbslen >= 32) {
            vrmr_debug(NONE, "mbslen %" PRIuMAX, (uintmax_t) mbslen);
            return;
        }
        mbstowcs(wpart, part, mbslen);
        vrmr_debug(
                LOW, "part: %s, wpart %ls, %" PRIuMAX, part, wpart,
                (uintmax_t) wsizeof(wpart));

        if (read_wide_helpfile(&HelpList, wpart) < 0)
            return;
        print_list_modal(
                &HelpList, gettext("Help"), PRINT_MODE_HELP, UTF8_TRUE);
        vrmr_list_cleanup(&HelpList);
    }
#endif /* USE_WIDEC */
}

void print_status(void)
{
    /* should not happen */
    if (vuurmuur_status.StatusList.len == 0) {
        (void)read_helpline(&vuurmuur_status.StatusList,
                gettext("No problems were detected in the current setup.\n"));
    }

    print_list_modal(&vuurmuur_status.StatusList, gettext("Status"),
            PRINT_MODE_STATUS, UTF8_FALSE);
}

void setup_statuslist(void)
{
    /* initialize */
    memset(&vuurmuur_status, 0, sizeof(vuurmuur_status));
    memset(&vuurmuur_status.StatusList, 0, sizeof(vuurmuur_status.StatusList));

    vuurmuur_status.vuurmuur = 1;
    vuurmuur_status.vuurmuur_log = 1;

    vuurmuur_status.zones = 1;
    vuurmuur_status.interfaces = 1;
    vuurmuur_status.services = 1;
    vuurmuur_status.rules = 1;

    vuurmuur_status.shm = 1;
    vuurmuur_status.backend = 1;
    vuurmuur_status.config = 1;
    vuurmuur_status.settings = 1;
    vuurmuur_status.system = 1;

    /* setup the status list */
    vrmr_list_setup(&vuurmuur_status.StatusList, free_helpword);
}

void print_about(void)
{
    int max_height = 0, max_width = 0, height = 0, width = 0, startx = 0,
        starty = 0;
    struct vrmr_list about_list;

    char about_version_string[sizeof(version_string) + 16];

    (void)max_height;
    (void)max_width;
    (void)height;
    (void)width;
    (void)startx;
    (void)starty;

    /* create the about version string */
    snprintf(about_version_string, sizeof(about_version_string),
            "Version: %s\n", version_string);

    vrmr_list_setup(&about_list, free_helpword);

    char copyright[64];
    snprintf(copyright, sizeof(copyright), "%s.\n", VUURMUUR_COPYRIGHT);
    (void)read_helpline(&about_list, "Vuurmuur_conf\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "=============\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, about_version_string);
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, copyright);
    (void)read_helpline(&about_list,
            "This program is distributed under the terms of the GPL2+.\n");
    (void)read_helpline(&about_list, "\n");

    (void)read_helpline(&about_list, "Support\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "=======\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "Website: http://www.vuurmuur.org/\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list,
            "Mailinglist: http://sourceforge.net/mail/?group_id=114382\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list,
            "Forum: http://sourceforge.net/forum/?group_id=114382\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "IRC: irc://irc.freenode.net/vuurmuur\n");
    (void)read_helpline(&about_list, "\n");

    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "Thanks to\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "=========\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list, "Philippe Baumgart (documentation).\n");
    (void)read_helpline(
            &about_list, "Michiel Bodewes (website development).\n");
    (void)read_helpline(&about_list,
            "Nicolas Dejardin <zephura(at)free(dot)fr> (French "
            "translation).\n");
    (void)read_helpline(&about_list,
            "Adi Kriegisch (coding, documentation, Debian packages).\n");
    (void)read_helpline(&about_list, "Sebastian Marten (documentation).\n");
    (void)read_helpline(&about_list, "Holger Ohmacht (German translation).\n");
    (void)read_helpline(
            &about_list, "Hugo Ribeiro (Brazilian Portuguese translation).\n");
    (void)read_helpline(&about_list,
            "Aleksandr Shubnik <alshu(at)tut(dot)by> (rpm "
            "development, Russian translation).\n");
    (void)read_helpline(
            &about_list, "Per Olav Siggerud (Norwegian translation).\n");
    (void)read_helpline(&about_list, "Alexandre Simon (coding).\n");
    (void)read_helpline(
            &about_list, "Stefan Ubbink (Gentoo ebuilds, coding).\n");
    (void)read_helpline(&about_list, "Rob de Wit (wiki hosting).\n");
    (void)read_helpline(&about_list, "\n");
    (void)read_helpline(&about_list,
            "See: http://www.vuurmuur.org/trac/wiki/Credits for "
            "the latest information.\n");
    (void)read_helpline(&about_list, "\n");

    print_list_modal(
            &about_list, gettext("About"), PRINT_MODE_ABOUT, UTF8_FALSE);

    vrmr_list_cleanup(&about_list);
}
