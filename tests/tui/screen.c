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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "screen.h"

enum {
    SCREEN_STATE_GROUND = 0,
    SCREEN_STATE_ESC,
    SCREEN_STATE_CSI,
    SCREEN_STATE_CHARSET,
    SCREEN_STATE_OSC,
};

static void row_clear(struct tui_screen *s, int y)
{
    if (y < 0 || y >= s->rows)
        return;
    memset(s->cells[y], ' ', (size_t)s->cols);
    s->cells[y][s->cols] = '\0';
}

static void screen_clear_all(struct tui_screen *s)
{
    for (int y = 0; y < s->rows; y++)
        row_clear(s, y);
    s->y = 0;
    s->x = 0;
}

static void region_scroll_up(struct tui_screen *s, int top, int bot, int n)
{
    int height = bot - top + 1;

    if (n <= 0)
        return;
    if (top < 0 || bot >= s->rows || top > bot)
        return;
    if (n >= height) {
        for (int y = top; y <= bot; y++)
            row_clear(s, y);
        return;
    }
    for (int y = top; y <= bot - n; y++)
        memcpy(s->cells[y], s->cells[y + n], (size_t)s->cols);
    for (int y = bot - n + 1; y <= bot; y++)
        row_clear(s, y);
}

static void region_scroll_down(struct tui_screen *s, int top, int bot, int n)
{
    int height = bot - top + 1;

    if (n <= 0)
        return;
    if (top < 0 || bot >= s->rows || top > bot)
        return;
    if (n >= height) {
        for (int y = top; y <= bot; y++)
            row_clear(s, y);
        return;
    }
    for (int y = bot; y >= top + n; y--)
        memcpy(s->cells[y], s->cells[y - n], (size_t)s->cols);
    for (int y = top; y < top + n; y++)
        row_clear(s, y);
}

static void line_feed(struct tui_screen *s)
{
    if (s->y == s->scroll_bot) {
        region_scroll_up(s, s->scroll_top, s->scroll_bot, 1);
        s->y = s->scroll_bot;
    } else if (s->y + 1 < s->rows) {
        s->y++;
    }
}

static char acs_char(char c)
{
    switch (c) {
        case 'q':
            return '-';
        case 'x':
            return '|';
        case 'l':
        case 'k':
        case 'm':
        case 'j':
        case 't':
        case 'u':
        case 'v':
        case 'w':
        case 'n':
            return '+';
        case 'a':
            return '#';
        default:
            return c;
    }
}

static void put_mapped(struct tui_screen *s, char c)
{
    if (s->x >= s->cols) {
        if (s->autowrap) {
            s->x = 0;
            line_feed(s);
        } else {
            s->x = s->cols - 1;
        }
    }
    if (s->y >= 0 && s->y < s->rows && s->x >= 0 && s->x < s->cols) {
        if (s->insert_mode && s->x + 1 < s->cols) {
            memmove(&s->cells[s->y][s->x + 1],
                    &s->cells[s->y][s->x],
                    (size_t)(s->cols - s->x - 1));
        }
        s->cells[s->y][s->x] = c;
    }
    s->x++;
    s->last_ch = c;
    s->has_last = 1;
}

static void put_char(struct tui_screen *s, char c)
{
    if (s->acs)
        c = acs_char(c);
    put_mapped(s, c);
}

static int parse_params(const char *p, int *vals, int max)
{
    int n = 0;
    int v = 0;
    int have = 0;

    while (*p != '\0' && *p != '?' && *p != '>' && *p != ' ' && *p != '<' &&
            *p != '=') {
        if (*p >= '0' && *p <= '9') {
            v = v * 10 + (*p - '0');
            have = 1;
        } else if (*p == ';') {
            if (n < max)
                vals[n++] = have ? v : 0;
            v = 0;
            have = 0;
        } else {
            break;
        }
        p++;
    }
    if ((have || n > 0) && n < max)
        vals[n++] = v;
    return n;
}

static int param_or(const int *vals, int n, int idx, int def)
{
    if (idx < n && vals[idx] > 0)
        return vals[idx];
    return def;
}

static void handle_csi(struct tui_screen *s, const char *csi, char final)
{
    int vals[8] = {0};
    const char *params = csi;
    int private_mode = 0;

    if (params[0] == '?') {
        private_mode = 1;
        params++;
    } else if (params[0] == '>' || params[0] == '<' || params[0] == '=') {
        params++;
    }
    int n = parse_params(params, vals, 8);

    if (private_mode) {
        for (int i = 0; i < n; i++) {
            if (vals[i] == 7)
                s->autowrap = (final == 'h');
            else if (vals[i] == 4)
                s->insert_mode = (final == 'h');
            else if (final == 'h' &&
                    (vals[i] == 1049 || vals[i] == 1047 || vals[i] == 47))
                screen_clear_all(s);
        }
        return;
    }

    switch (final) {
        case 'H':
        case 'f': {
            int row = param_or(vals, n, 0, 1);
            int col = param_or(vals, n, 1, 1);
            s->y = row - 1;
            s->x = col - 1;
            if (s->y < 0)
                s->y = 0;
            if (s->y >= s->rows)
                s->y = s->rows - 1;
            if (s->x < 0)
                s->x = 0;
            if (s->x >= s->cols)
                s->x = s->cols - 1;
            break;
        }
        case 'A':
            s->y -= param_or(vals, n, 0, 1);
            if (s->y < 0)
                s->y = 0;
            break;
        case 'B':
            s->y += param_or(vals, n, 0, 1);
            if (s->y >= s->rows)
                s->y = s->rows - 1;
            break;
        case 'C':
            s->x += param_or(vals, n, 0, 1);
            if (s->x >= s->cols)
                s->x = s->cols - 1;
            break;
        case 'D':
            s->x -= param_or(vals, n, 0, 1);
            if (s->x < 0)
                s->x = 0;
            break;
        case 'E': {
            int k = param_or(vals, n, 0, 1);
            s->y += k;
            if (s->y >= s->rows)
                s->y = s->rows - 1;
            s->x = 0;
            break;
        }
        case 'I': {
            int k = param_or(vals, n, 0, 1);
            for (int i = 0; i < k; i++) {
                s->x = (s->x / 8 + 1) * 8;
                if (s->x >= s->cols)
                    s->x = s->cols - 1;
            }
            break;
        }
        case 'Z': {
            int k = param_or(vals, n, 0, 1);
            for (int i = 0; i < k && s->x > 0; i++)
                s->x = ((s->x - 1) / 8) * 8;
            break;
        }
        case 'F': {
            int k = param_or(vals, n, 0, 1);
            s->y -= k;
            if (s->y < 0)
                s->y = 0;
            s->x = 0;
            break;
        }
        case 'G':
            s->x = param_or(vals, n, 0, 1) - 1;
            if (s->x < 0)
                s->x = 0;
            if (s->x >= s->cols)
                s->x = s->cols - 1;
            break;
        case 'd':
            s->y = param_or(vals, n, 0, 1) - 1;
            if (s->y < 0)
                s->y = 0;
            if (s->y >= s->rows)
                s->y = s->rows - 1;
            break;
        case 'J': {
            int mode = (n > 0) ? vals[0] : 0;
            if (mode == 2 || mode == 3) {
                for (int y = 0; y < s->rows; y++)
                    row_clear(s, y);
            } else if (mode == 1) {
                for (int y = 0; y < s->y; y++)
                    row_clear(s, y);
                memset(s->cells[s->y], ' ', (size_t)s->x);
                s->cells[s->y][s->cols] = '\0';
            } else {
                if (s->y >= 0 && s->y < s->rows) {
                    for (int x = s->x; x < s->cols; x++)
                        s->cells[s->y][x] = ' ';
                }
                for (int y = s->y + 1; y < s->rows; y++)
                    row_clear(s, y);
            }
            break;
        }
        case 'K': {
            int mode = (n > 0) ? vals[0] : 0;
            if (s->y >= 0 && s->y < s->rows) {
                if (mode == 2) {
                    row_clear(s, s->y);
                } else if (mode == 1) {
                    for (int x = 0; x <= s->x && x < s->cols; x++)
                        s->cells[s->y][x] = ' ';
                } else {
                    for (int x = s->x; x < s->cols; x++)
                        s->cells[s->y][x] = ' ';
                }
            }
            break;
        }
        case 'X': {
            int k = param_or(vals, n, 0, 1);
            if (s->y >= 0 && s->y < s->rows) {
                for (int x = s->x; x < s->x + k && x < s->cols; x++)
                    s->cells[s->y][x] = ' ';
            }
            break;
        }
        case 'P': {
            int k = param_or(vals, n, 0, 1);
            if (s->y >= 0 && s->y < s->rows) {
                for (int x = s->x; x < s->cols; x++) {
                    if (x + k < s->cols)
                        s->cells[s->y][x] = s->cells[s->y][x + k];
                    else
                        s->cells[s->y][x] = ' ';
                }
            }
            break;
        }
        case '@': {
            int k = param_or(vals, n, 0, 1);
            if (s->y >= 0 && s->y < s->rows) {
                for (int x = s->cols - 1; x >= s->x; x--) {
                    if (x - k >= s->x)
                        s->cells[s->y][x] = s->cells[s->y][x - k];
                    else
                        s->cells[s->y][x] = ' ';
                }
            }
            break;
        }
        case 'L': {
            int k = param_or(vals, n, 0, 1);
            int bot = s->scroll_bot;
            if (k > bot - s->y + 1)
                k = bot - s->y + 1;
            for (int y = bot; y >= s->y + k; y--)
                memcpy(s->cells[y], s->cells[y - k], (size_t)s->cols);
            for (int y = s->y; y < s->y + k; y++)
                row_clear(s, y);
            break;
        }
        case 'M': {
            int k = param_or(vals, n, 0, 1);
            int bot = s->scroll_bot;
            if (k > bot - s->y + 1)
                k = bot - s->y + 1;
            for (int y = s->y; y <= bot - k; y++)
                memcpy(s->cells[y], s->cells[y + k], (size_t)s->cols);
            for (int y = bot - k + 1; y <= bot; y++)
                row_clear(s, y);
            break;
        }
        case 'b': {
            int k = param_or(vals, n, 0, 1);
            if (s->has_last) {
                for (int i = 0; i < k; i++)
                    put_mapped(s, s->last_ch);
            }
            break;
        }
        case 'h':
        case 'l':
            for (int i = 0; i < n; i++) {
                if (vals[i] == 4)
                    s->insert_mode = (final == 'h');
            }
            break;
        case 'r': {
            int top = param_or(vals, n, 0, 1) - 1;
            int bot = param_or(vals, n, 1, s->rows) - 1;
            if (top < 0)
                top = 0;
            if (bot >= s->rows)
                bot = s->rows - 1;
            if (top <= bot) {
                s->scroll_top = top;
                s->scroll_bot = bot;
                s->y = top;
                s->x = 0;
            }
            break;
        }
        case 'S':
            region_scroll_up(s, s->scroll_top, s->scroll_bot,
                    param_or(vals, n, 0, 1));
            break;
        case 'T':
            region_scroll_down(s, s->scroll_top, s->scroll_bot,
                    param_or(vals, n, 0, 1));
            break;
        case 's':
            s->saved_y = s->y;
            s->saved_x = s->x;
            break;
        case 'u':
            s->y = s->saved_y;
            s->x = s->saved_x;
            break;
        default:
            break;
    }
    if (s->y < 0)
        s->y = 0;
    if (s->y >= s->rows)
        s->y = s->rows - 1;
    if (s->x < 0)
        s->x = 0;
    if (s->x >= s->cols)
        s->x = s->cols - 1;
}

int tui_screen_init(struct tui_screen *s, int rows, int cols)
{
    if (s == NULL || rows <= 0 || cols <= 0)
        return -1;
    memset(s, 0, sizeof(*s));
    s->rows = rows;
    s->cols = cols;
    s->scroll_top = 0;
    s->scroll_bot = rows - 1;
    s->autowrap = 1;
    s->cells = calloc((size_t)rows, sizeof(char *));
    if (s->cells == NULL)
        return -1;
    for (int y = 0; y < rows; y++) {
        s->cells[y] = malloc((size_t)cols + 1);
        if (s->cells[y] == NULL) {
            tui_screen_free(s);
            return -1;
        }
        row_clear(s, y);
    }
    return 0;
}

int tui_screen_resize(struct tui_screen *s, int rows, int cols)
{
    char **cells = NULL;

    if (s == NULL || rows <= 0 || cols <= 0)
        return -1;
    cells = calloc((size_t)rows, sizeof(char *));
    if (cells == NULL)
        return -1;
    for (int y = 0; y < rows; y++) {
        cells[y] = malloc((size_t)cols + 1);
        if (cells[y] == NULL) {
            for (int i = 0; i < y; i++)
                free(cells[i]);
            free(cells);
            return -1;
        }
        memset(cells[y], ' ', (size_t)cols);
        cells[y][cols] = '\0';
    }
    /* A real terminal preserves the overlapping area on resize (top-left)
     * and blanks newly exposed cells.  Ncurses relies on that when it sends
     * incremental repaint updates. */
    if (s->cells != NULL) {
        int copy_rows = rows < s->rows ? rows : s->rows;
        int copy_cols = cols < s->cols ? cols : s->cols;
        for (int y = 0; y < copy_rows; y++)
            memcpy(cells[y], s->cells[y], (size_t)copy_cols);
        for (int y = 0; y < s->rows; y++)
            free(s->cells[y]);
        free(s->cells);
    }
    s->cells = cells;
    s->rows = rows;
    s->cols = cols;
    if (s->y >= rows)
        s->y = rows - 1;
    if (s->x >= cols)
        s->x = cols - 1;
    if (s->saved_y >= rows)
        s->saved_y = rows - 1;
    if (s->saved_x >= cols)
        s->saved_x = cols - 1;
    s->scroll_top = 0;
    s->scroll_bot = rows - 1;
    s->state = SCREEN_STATE_GROUND;
    s->csi_len = 0;
    s->csi[0] = '\0';
    return 0;
}

void tui_screen_free(struct tui_screen *s)
{
    if (s == NULL)
        return;
    if (s->cells != NULL) {
        for (int y = 0; y < s->rows; y++)
            free(s->cells[y]);
        free(s->cells);
    }
    memset(s, 0, sizeof(*s));
}

void tui_screen_feed(struct tui_screen *s, const char *data, size_t len)
{
    if (s == NULL || data == NULL)
        return;

    for (size_t i = 0; i < len; i++) {
        unsigned char uc = (unsigned char)data[i];
        char c = (char)uc;

        switch (s->state) {
            case SCREEN_STATE_GROUND:
                if (c == '\x1b') {
                    s->state = SCREEN_STATE_ESC;
                } else if (c == '\r') {
                    s->x = 0;
                } else if (c == '\n') {
                    line_feed(s);
                } else if (c == '\b') {
                    if (s->x > 0)
                        s->x--;
                } else if (c == '\t') {
                    s->x = (s->x / 8 + 1) * 8;
                    if (s->x >= s->cols)
                        s->x = s->cols - 1;
                } else if (c == '\a') {
                    /* ignore */
                } else if (uc == 0x0e) {
                    /* SO: shift out to the line-drawing charset */
                    s->acs = 1;
                } else if (uc == 0x0f) {
                    /* SI: shift back in */
                    s->acs = 0;
                } else if (uc == 0x80) {
                    /* ncurses 6.2 terminates a REP run of blanks with this
                     * high-bit blank sentinel in C locale */
                    put_char(s, ' ');
                } else if (uc >= 0x20 && uc < 0x7f) {
                    put_char(s, c);
                }
                break;

            case SCREEN_STATE_ESC:
                if (c == '[') {
                    s->state = SCREEN_STATE_CSI;
                    s->csi_len = 0;
                    s->csi[0] = '\0';
                } else if (c == '(' || c == ')') {
                    s->state = SCREEN_STATE_CHARSET;
                } else if (c == ']') {
                    s->state = SCREEN_STATE_OSC;
                } else if (c == '7') {
                    s->saved_y = s->y;
                    s->saved_x = s->x;
                    s->state = SCREEN_STATE_GROUND;
                } else if (c == '8') {
                    s->y = s->saved_y;
                    s->x = s->saved_x;
                    s->state = SCREEN_STATE_GROUND;
                } else if (c == 'M') {
                    if (s->y == s->scroll_top)
                        region_scroll_down(
                                s, s->scroll_top, s->scroll_bot, 1);
                    else if (s->y > 0)
                        s->y--;
                    s->state = SCREEN_STATE_GROUND;
                } else if (c == 'D') {
                    line_feed(s);
                    s->state = SCREEN_STATE_GROUND;
                } else if (c == 'E') {
                    s->x = 0;
                    line_feed(s);
                    s->state = SCREEN_STATE_GROUND;
                } else {
                    s->state = SCREEN_STATE_GROUND;
                }
                break;

            case SCREEN_STATE_CSI:
                if (uc >= 0x40 && uc <= 0x7e) {
                    handle_csi(s, s->csi, c);
                    s->state = SCREEN_STATE_GROUND;
                } else if (s->csi_len + 1 < sizeof(s->csi)) {
                    s->csi[s->csi_len++] = c;
                    s->csi[s->csi_len] = '\0';
                } else {
                    s->state = SCREEN_STATE_GROUND;
                }
                break;

            case SCREEN_STATE_CHARSET:
                s->acs = (c == '0');
                s->state = SCREEN_STATE_GROUND;
                break;

            case SCREEN_STATE_OSC:
                if (c == '\a')
                    s->state = SCREEN_STATE_GROUND;
                else if (c == '\x1b')
                    s->state = SCREEN_STATE_ESC;
                break;

            default:
                s->state = SCREEN_STATE_GROUND;
                break;
        }
    }
}

int tui_screen_contains(const struct tui_screen *s, const char *needle)
{
    if (s == NULL || needle == NULL || needle[0] == '\0')
        return 0;
    for (int y = 0; y < s->rows; y++) {
        if (strstr(s->cells[y], needle) != NULL)
            return 1;
    }
    return 0;
}

char *tui_screen_snapshot(const struct tui_screen *s)
{
    size_t cap = 0;
    size_t len = 0;
    char *out = NULL;
    int last = -1;

    if (s == NULL || s->cells == NULL)
        return NULL;

    cap = (size_t)s->rows * ((size_t)s->cols + 2) + 2;
    out = malloc(cap);
    if (out == NULL)
        return NULL;
    out[0] = '\0';

    for (int y = 0; y < s->rows; y++) {
        int row_len = s->cols;
        while (row_len > 0 && s->cells[y][row_len - 1] == ' ')
            row_len--;
        if (row_len > 0)
            last = y;
    }
    /* preserve leading blank rows and stop at the last non-blank row */
    if (last >= 0) {
        for (int y = 0; y <= last; y++) {
            int row_len = s->cols;
            while (row_len > 0 && s->cells[y][row_len - 1] == ' ')
                row_len--;
            if (len + (size_t)row_len + 1 >= cap)
                break;
            memcpy(out + len, s->cells[y], (size_t)row_len);
            len += (size_t)row_len;
            out[len++] = '\n';
            out[len] = '\0';
        }
    }
    return out;
}

void tui_screen_dump(const struct tui_screen *s, const char *label)
{
    char *snap = tui_screen_snapshot(s);
    char *line = NULL;
    char *save = NULL;

    if (snap == NULL)
        return;
    if (label == NULL)
        label = "screen";
    for (line = strtok_r(snap, "\n", &save); line != NULL;
            line = strtok_r(NULL, "\n", &save)) {
        (void)fprintf(stderr, "# %s: %s\n", label, line);
    }
    free(snap);
}
